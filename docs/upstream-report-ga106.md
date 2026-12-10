# GA106 (RTX 3060 12GB LHR) support for open-iov-3090-rs, plus GA10x correctness fixes

Branch: `ga106-v2`, based on `upstream/main` 342bc71. Targets luke/open-iov-3090-rs.
Setup used for all results below: a single Proxmox VE 9 host (kernel
7.0.14-pve) with an AMD EPYC CPU whose IOMMU operates in translated
(non-passthrough, AMD-Vi) DMA mode, one RTX 3060 12GB LHR GA106
(`10de:2504`) passed through with the stock 570.144 open guest driver, Debian 13
guests. All runs without `iommu=pt` unless stated.

Production status: This branch is deployed persistently on a Proxmox host
through the systemd + DKMS packaging in `packaging/` (the DKMS bundle ships the
verified Rust object so the host needs no Rust toolchain), with
`PROFILES=7680m,2g` in `/etc/vgpu-rs.conf`. The GA106 boots at host start via the
`vgpu-rs` oneshot unit (preflight + FLR + `modprobe` + mdev-type wait), and the
module is never auto-loaded by alias because it has no PCI alias table.

## 1. Summary

This branch is a GA106 (RTX 3060 12GB LHR) port that works end to end: guests are
admitted, the 570.144 GSP-RM boots, and CUDA + NVENC operate in the Debian 13
guests (`pci-4g` slice). Getting there required fixing several GA10x-class bugs
that only manifest when the IOMMU is in a translated (non-passthrough) DMA mode
(the missing sysmem flush buffer, non-stall interrupt loss, and the CE guard
reject path), plus a split-RPC denial path that never matched the guest's
`_issueRpcLarge` receive framing, a status-ring reply path that could drop
replies, and a status-reply batch whose seqNum plan double-incremented the
sequence (record `i` got `S+2i`), leaving an unrecoverable gap. Separate from the
port is a feature PR (operator-defined mdev slice sizes, `profiles=`), a ctl
`preflight`, and a pre-takeover identity gate.

## 2. Bug reports

### a. GA10x sysmem flush buffer never programmed (continuous IO_PAGE_FAULT at IOVA 0)

- Symptom: Once the GSP is up, the guest/GPU raises a continuous stream of
  AMD-Vi `IO_PAGE_FAULT`s targeting IOVA 0, at a rate of roughly 2 per second,
  even though the guest is otherwise working. With `iommu=pt` the same
  condition is silent: the GPU simply does physical reads of physical page 0.
- Root cause: On GA102/GA106, CPU-RM is responsible for programming the host GPU
  sysmem flush buffer registers
  `NV_PFB_NISO_FLUSH_SYSMEM_ADDR` (0x100c10) and `_HI` (0x100c40), as OGKM
  570.144 does in `kmemsysInitFlushSysmemBuffer_GA100` /
  `kmemsysProgramSysmemFlushBuffer_GA100`. This branch did not program them, so
  the GPU's periodic flush reads IOVA 0, which faults under a translated IOMMU
  domain. (GB202 programs its own `FBHUB0_PCIE_FLUSH_SYSMEM_ADDR` on the GSP
  side, so it is unaffected.)
- Fix (`589ae55`): Program one coherent page into these registers before FWSEC /
  booter load (HI before LO, as OGKM writes it), with readback verification, and
  free it only after clean teardown when the GSP is no longer running. The
  guest BAR0 model shadows both registers per VM: guest writes never reach the
  physical GPU and guest reads never leak the host flush-buffer address (the old
  code let guest reads return the host DMA address).
- Verification: After the fix, 0 IO_PAGE_FAULTs observed over the single-VM and
  multi-VM runs, and the fault-count-heavy boot log is clean.

### b. Split (>64K) RPC denial path did not match `_issueRpcLarge`

- Symptom: On GA106 during CUDA init, PERF control RPCs `0x2080a079` and
  `0x2080a0a4` (payloads ~82 KiB and ~66 KiB) are delivered to the mdev as
  multi-record (>64K) splits. The denial reply was malformed and the guest
  emitted Xid 119 instead of gracefully continuing.
- Root cause (`924944f`): The previous split path tracked only a byte count and
  echoed a zero-filled reply around the lead header. It did not match the
  guest's `_issueRpcLarge` receive expectations (rpc.c). Specifically: no
  seqNum validation (the VRPC header `sequence` is not set on this message-queue
  transport; the per-record sequence that increments by exactly 1 is the queue
  element seqNum at offset 0x24), no continuation count cap, and interleaved
  records left stale split state behind. The reply was also not framed as
  `FN_CONTINUATION_RECORD` (function 71) continuation records.
- Fix: Reassemble the request into a per-mdev 256 KiB buffer (zeroed per
  transaction, freed at mdev release). Validate continuations against the GSP
  queue-element seqNum (lead + k, from `GSPRM_ELEM_SEQ_OFF` 0x24), cap the
  ingress continuation count, require exact-fill completion, and abort a split
  (single error reply + ratelimited observed/expected log) on malformed,
  out-of-sequence or interleaved records. The denial reply is framed as a lead
  record followed by fn-71 continuation records carrying `NV_ERR_NOT_SUPPORTED`
  (0x56), echoing only the bytes actually written in the current transaction, so
  the guest's `_issueRpcLarge` receive path reconstructs it.
- Verification: After the fix, guest Xid 119 disappears during CUDA init; the
  PERF RPCs are denied cleanly and CUDA continues.

### c. Non-stall interrupt loss (commit 989ab37)

- Symptom: An NVENC session stalled after roughly an hour with no error: the
  guest encode endpoint stopped and no Xid or fault was emitted. A non-stall
  completion was lost for good and the guest waiter hung silently.
- Root cause (`989ab37`): `raise_nonstall_mask` masked incoming completion bits
  with the guest's LEAF_EN before latching them. By that point the kmod poller
  had already W1C-cleared the physical bits, so a completion that arrived while
  the guest had that leaf disabled (OpenRM toggles the enables while servicing)
  was never latched and never delivered. Per OGKM 570.144 `dev_vm.h` (GA102)
  and `intr_nonstall_tu102.c`: LEAF is latched status independent of LEAF_EN,
  TOP reflects pending AND enabled, and enables only gate assertion. Masking
  before latching therefore dropped completions that should have been latched.
- Fix (`989ab37`): Bits are now always latched regardless of LEAF_EN. TOP is
  recomputed from LEAF & LEAF_EN for the leaf pair (this also fixes the TOP
  index for the odd leaf of a pair). MSI-X 0 is raised only for pending &
  enabled with TOP_EN set. `LEAF_EN_SET` / `TOP_EN_SET` writes return
  `RaiseMsix0` when they expose already-pending bits, and `LEAF_EN_CLEAR`
  recomputes TOP, so enabling a leaf/TOP after the fact delivers the catch-up
  interrupt. Unit tests cover latch-while-disabled, top-disabled catch-up, W1C,
  the unchanged all-enabled path, and the GSP vector 155 path.
- Verification: The 2 h NVENC stress on the fixed build ran 130 h264 + 124 hevc
  60 s sessions with 0 stalls, and the 4 h overnight soak (all fixes) ran 231
  h264 + 241 hevc sessions with 0 stalls (see Results).

### d. Reply loss / seq desync under status-ring pressure (commit 3ed2a49)

- Symptom: Under guest overload the host logged 'status queue full' and the
  guest then reported a permanent
  `GspMsgQueueReceiveStatus: Bad sequence number`, after which the command never
  completed.
- Root cause (`3ed2a49`): When the guest status ring was full the reply posters
  gave up after ~20 x 0.5-1 ms and returned -ENOSPC, which callers ignored. The
  command had already been consumed, so the reply was lost and the guest waited
  forever. In addition `guest_post_status_record` advanced q_stat_wp/seq before
  publishing, so the guest observed a sequence number pointing at a record that
  had not been written yet - a permanent desync. Separately, OpenRM drains
  response continuations only for bidirectional large RPCs: `GSP_RM_CONTROL`
  (rpc.c:9954, NV_TRUE) whereas `GSP_RM_ALLOC` uses single-send/single-recv
  `_issueRpcAndWait` (rpc.c:10125).
- Fix (`3ed2a49`): Both posters now apply backpressure (wait for space; abort
  only on thread stop, queue unlink, reset or dispatch disallowed; ratelimited
  warn after 1 s) and commit wp/seq only after a successful writePtr publish,
  unlinking the queue on publish failure. Denied >64K `GSP_RM_ALLOC` RPCs get a
  single lead reply, while `GSP_RM_CONTROL` keeps lead + fn-71 continuations;
  the Rust `ContinuationSplitter` mirrors the rpc.c rule with tests.
- Verification: The 4 h overnight soak included two overload phases (12
  concurrent encodes) with no seq desync and no Xid. Honest caveat: the overload
  never filled the status ring, so the backpressure path is not yet exercised on
  hardware (see Results).

### e. CE guard: block-linear physical copies and silent doorbell block (commit 982dadb)

- Symptom: An in-guest copy that uses a block-linear physical source/destination
  could stall the compute channel forever - the guest waited without any error.
- Root cause (`982dadb`): Physical (DST_TYPE/SRC_TYPE PHYSICAL) block-linear
  copies were rejected outright (PhysDstBlocked) even when fully inside the
  guest's slice. Worse, any guard reject dropped the work and blocked the
  doorbell silently, so the guest never saw a completion and waited forever.
- Fix (`982dadb`): Block-linear physical copies now get the exact block-linear
  footprint (`ce_blocklinear_surface_bytes`, as for virtual DST) and go through
  the same aperture routing as pitch copies: LOCAL_FB contained + rebased with
  inst_base exclusion, SYSMEM pinned. Reject now only on invalid geometry,
  out-of-slice, inst_base overlap or unpinnable. Any reject writes the channel's
  RC error notifier, quarantines only that channel, and raises the non-stall
  interrupt so guest RM observes a channel error instead of hanging.
  Non-contiguous SYSMEM physical copies still reject (now visibly). Six new
  block-linear tests added.
- Verification: The 4 h overnight soak reported 0 CE guard rejects; non-
  contiguous SYSMEM physical copies remain rejected (see Known issues).

### f. Note (already handled upstream): RUSD raw-GPA and fault-method-buffer translation

For context only - not part of this diff. On the older `ga106-port` tree we hit
two further translation issues: a raw guest physical address in the
INIT_USER_SHARED_DATA RPC (`0x20800afe`) and the PROMOTE_FAULT_METHOD_BUFFERS
command (`0xa06c010a`). The newer upstream tree this branch is based on already
handles both - the RUSD page is host-owned and the fault-method-buffer GPA
translation is done in Rust (`hw/src/mdev_rpc.rs`). We did not need to touch
either.

### g. Verus 0.2026.12.06 times out at the default resource limit

`run-verus.sh` invokes Verus with the default `--rlimit` and Verus 0.2026.12.06
times out on three pre-existing `fbheap` proofs. Raising the limit to
`--rlimit 20` passes: 538 verified, 0 errors.

### h. seqNum double-increment in batched split replies (commit 2dcf474)

- Symptom: A denied >64K `GSP_RM_CONTROL` reply split into a lead record plus an
  `FN_CONTINUATION_RECORD` (function 71) continuation was sequenced wrongly.
  `guest_post_status_records` stamped record `i` with `seq + i` while also
  incrementing `seq` every iteration, so record `i` got `S+2i`: the lead was
  stamped S and the continuation S+2. The guest consumed the lead (seqNum S),
  then reported `Expected S+1 got S+2` on the continuation.
  `GspMsgQueueReceiveStatus` (message_queue_cpu.c) only skips seqNums older than
  the current one, so this gap is unrecoverable: a permanent GSP channel desync
  after which the command never completes.
- Root cause (`2dcf474`): The per-record seqNum was the base plus a per-record
  offset (`seq + i`) AND `seq` was incremented in the loop, doubling the
  increment for every record. The write cursor was also advanced by the record
  count rather than by the sum of the encoded element counts, and nothing
  validated the plan against what was actually encoded.
- Fix (`2dcf474`): A pure `split_reply_seq_plan()` plans the whole batch before
  touching the ring: contiguous stamps `S..S+n-1` (one rxSeqNum per record), the
  write cursor advanced by the SUM of the per-record element counts (ring-
  wrapped), and commit `q_stat_seq = S+n` only after a successful writePtr
  publish. The encode/write loop reproduces the plan and verifies each encoded
  element count against the plan (mismatch -> -EMSGSIZE), and the ring-space
  check uses the planned total so a full queue never truncates a batch.
- Denial framing cleanup: The reply chunking is now derived from the byte
  remainder - continuations supply exactly `total - lead` bytes chunked at the
  record payload cap, with no empty padding frames the guest would not read -
  and the Rust `ContinuationSplitter` lead `length` carries only its own bytes
  plus the VRPC header, never the whole message (a full-message lead makes the
  guest's `entryLength = min(bufSize, length)` equal the entire reply, so it
  leaves the continuations undrained). A new test ports the guest's
  `_issueRpcLarge` send and receive loops (rpc.c) and sweeps split totals
  65457..262144 for zero leftover records and zero missing bytes, plus a
  regression test for the exact 96048 byte denied CONTROL split.
- Hit in production: During a user-space application's startup (PERF control
  0x2080a637, 96 KiB payload) on the deployed GA106 host, before this fix.
- Verification: On hardware the same denial now returns cleanly with no desync,
  and `nvidia-smi` dynamic fields read OK.

## 3. Feature PR summary

- GA106 profile: `SupportedProfile::Ga106Rtx3060` (id 3) shares the GA102 policy
  - CE classes, alloc-class allowlist, runlists 0-4 and 6, VA domain.
  `GA106_DESCRIPTOR` reuses the GA102 caps, the 570.144 firmware manifest and the
  GA102 register map. This is valid because OGKM 570.144 dispatches GA106 to the
  GA102 HAL, and linux-firmware `ga106/gsp` resolves to `ga102/gsp`.
- Measured hardware facts pinned in the descriptor: PMC_BOOT_0 0xb76000a1
  (arch/impl 0x176), a 12288 MiB (12 GiB) device with a usable FbHeap of
  11966 MiB. PCI admission adds `0x2504` only; `detect_chip` pairs 0x2504 with
  arch/impl 0x176, and a PCI ID / silicon mismatch is refused (fail-closed).
  Guest identity presents `10de:2504` / `1043:8818` rev a1.
- `profiles=` module parameter (`e7a5e10`): operator-defined slice sizes, 1-8
  comma-separated `<N>g` or `<N>m` entries, each >= 1 GiB, 2 MiB aligned,
  <= usable heap, no duplicates. Invalid lists fail module init with -EINVAL.
  Each entry registers an mdev type `pci-<N>g` / `pci-<N>m` with
  `max_instances = min(usable/size, 16)`; runtime availability still goes
  through the existing heap/slot accounting. The parser is a pure, kernel-free
  header (`vgpu_rs_mdev_profiles.h`) unit-tested in isolation. The `ctl create`
  command accepts any registered type and `load --profiles` passes the list
  through. The default empty value leaves the built-in `1g/2g/4g/8g` set
  unchanged.
- Pre-takeover identity gate (`589ae55`): before power-lock / driver release,
  require function 0, no SR-IOV VFs, and the bound driver (read under
  `device_lock`) to be none or `vfio-pci`, and re-check the binding right before
  `device_release_driver`. Unload also calls `pm_runtime_allow()` for symmetry
  with vfio-pci.
- ctl `preflight` (`1cefcc5`): read-only check before any bind/reset/insmod -
  root, BDF/function 0, vendor+device allowlist (GA102 0x2204, GA106 0x2504,
  GB202 0x2b85), driver none or vfio-pci, SR-IOV numvfs 0, IOMMU group limited
  to the device's own functions, no process holding the VFIO group or cdev, no
  kvm/qemu cmdline referencing the bus:dev, and per-family firmware present.
  Unreadable inputs FAIL. `--unbind` releases only vfio-pci.

## 4. Test results

Single VM, 4 GiB slice, translated (non-passthrough) DMA:
| Check | Result |
|---|---|
| CUDA FP16 4096x4096 matmul | ~190 it/s (~26 TFLOPS), correctness OK |
| NVENC h264 / hevc | OK |

Three VMs concurrently (`7680m` + `2g` + `2g`) via Proxmox native `hostpci`
`mdev=`:
| Check | Result |
|---|---|
| CUDA it/s | 107.5 / 259 / 256 |
| NVENC h264 / hevc | 67 fps / 69 fps at 720p30 |
| canaries | OK |
| restart cycle with scrub | 2048 MiB scrubbed in ~4 s, neighbour survived |
| IO_PAGE_FAULTs | 0 |
| Xid | none |

Soak (translated, non-passthrough DMA):

- 3 h soak (pre-interrupt-fix build): host clean; CUDA OK for the full 3 h, but
  one NVENC session stalled after ~59 min - this is what led to the non-stall
  interrupt fix (989ab37).
- 2 h NVENC stress (interrupt fix): 130 h264 + 124 hevc 60 s sessions, 0 stalls;
  7/7 restart cycles with in-guest CUDA/canary/hevc; CUDA ~179 it/s with 11/11
  canaries; 0 IOMMU faults/errors.
- 4 h overnight soak (all fixes, `profiles=7680m,2g`, 3 VMs at 7.5 GiB + 2 GiB +
  2 GiB): 231 h264 sessions (0 stalls, 2 transient ffmpeg errors that recovered),
  241 hevc sessions (0 stalls); 15/15 restart cycles PASS (2 GiB scrub 0.9-1.3 s);
  CUDA 176 it/s mean with 23/23 canaries; two overload phases (12 concurrent
  encodes) with no seq desync / Xid; 0 IOMMU faults; 0 module/host errors; 0 CE
  guard rejects. Honest note: the overload did not fill the status ring, so the
  backpressure path from 3ed2a49 is not yet exercised on hardware.

## 5. Known issues / open questions

- Guests get no RUSD telemetry from the host page copy. Per the code
  (`hw/src/mdev_rpc.rs`), INIT_USER_SHARED_DATA (0x20800afe) saves the guest's
  physical address and forwards `cfg.rusd_dma` (a host-owned coherent DMA page)
  to the GSP instead, restoring the guest PA in the reply; the telemetry is
  written to the host page and never reaches the guest's page.
- One FWSEC-FRTS failure (rc=-16, garbage FB size read) occurred on an immediate
  reload after teardown+FLR on the older tree. It has not reproduced since with
  sleeps added, but remains unexplained.
- Non-contiguous SYSMEM physical CE copies are still rejected. They now reject
  visibly (RC error notifier + channel quarantine + non-stall IRQ) rather than
  silently blocking the doorbell. Contiguous block-linear physical copies are
  handled (982dadb).
- NVENC throughput numbers in the tests are CPU-bound at the source (lavfi), so
  they are a floor rather than a GPU ceiling.
- Two transient ffmpeg session errors occurred during the 4 h overnight soak (one
  h264 session that recovered on its own); see Results.

## 6. Commits on `ga106-v2` beyond `upstream/main` (342bc71)

- 2dcf474 mdev_rpc: fix seqNum double-increment in batched split replies
- 10bb6b6 docs: GA106 port report (bugs found, fixes, test results)
- 29917f4 packaging: fix dkms MAKE quoting and install-dkms capture/trap
- 982dadb ce guard: exact block-linear physical footprint; fail fast on reject
- 3ed2a49 mdev_rpc: never drop guest replies; frame split denials per bBidirectional
- 989ab37 guest_boot: latch non-stall interrupts regardless of LEAF_EN; catch-up MSI
- 02e0f0a packaging: DKMS bundle with shipped Rust object, systemd start unit
- e7a5e10 mdev: operator-defined slice sizes via profiles= module param
- 589ae55 kmod: program GA10x sysmem flush buffer; pre-takeover identity gate
- 924944f mdev_rpc: harden split >64K RPC denial (seqNum, caps, exact fill)
- 8331699 arch: add GA106 (RTX 3060 LHR) profile on the GA102 HAL; Verus rlimit 20
- 1cefcc5 ctl: read-only preflight before load; --unbind releases only vfio-pci
