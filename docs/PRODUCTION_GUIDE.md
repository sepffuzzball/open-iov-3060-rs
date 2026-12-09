# Deployment & Verification Guide

> [!WARNING]
> This is experimental kernel code that takes full control of a GPU. It can crash the host or lose data. Do not rely on it to isolate guests you do not trust.

Operator guide for building, deploying, verifying, and operating **`open-iov-lab-rs`** (`vgpu_rs.ko`) on NVIDIA GA102 (GeForce RTX 3090) and GB202 (GeForce RTX 5090) hosts running Linux `>= 6.13` / Proxmox VE `vfio-mdev`.

---

## 1. Architecture Overview

`open-iov-lab-rs` partitions a single physical GA102 GPU into isolated, contiguous, 2 MiB-aligned real VRAM slices per VM — with no host-RAM VRAM shadowing, no CPU copy emulation, and no pushbuffer QMD decoding.

```text
+-------------------------------------------------------------------+
|  Guest VMs (NVIDIA 570.144 open/proprietary driver inside guest)  |
|  VM 0: /sys/bus/mdev/devices/<uuid-0>  (e.g. pci-8g)              |
|  VM 1: /sys/bus/mdev/devices/<uuid-1>  (e.g. pci-8g)              |
+-------------------------------+-----------------------------------+
                                | VFIO-mdev (PCI config, BAR0/BAR1, IRQ, DMA)
+-------------------------------v-----------------------------------+
|  kmod/ (vgpu_rs.ko — thin Linux C shim)                           |
|  - vgpu_rs_kmod.c: PCI/power lock, BAR0/PRAMIN WC, firmware, DMA  |
|  - mdev_{vfio,mmu,ce,rpc,bar}.c + vgpu_rs_ce_shadow.c             |
|  - Links prebuilt vgpu_rs_rust.o_shipped via Kbuild / dkms.conf   |
+-------------------------------+-----------------------------------+
                                | C ABI (include/vgpu_rs.h)
+-------------------------------v-----------------------------------+
|  ffi/ + staticlib/ (Kani-verified C ABI, panic=abort)             |
|  - Bounds/null/alignment validation & opaque storage wrappers     |
+-------------------------------+-----------------------------------+
|  hw/ (vgpu-hw, #![no_std], #![forbid(unsafe_code)])               |
|  - GA102 570.144 GSP-RM boot/teardown FSM, WPR2 layout, RPC codec |
|  - Guest emulated BAR0/GSP model, Forward/Verbatim channel proxy  |
+-------------------------------+-----------------------------------+
|  core/ (vgpu-core, #![no_std], #![forbid(unsafe_code)], Verus)    |
|  - FbHeap slice/scrub state machine, GMMU leaf relocation,        |
|    CE guard, HandleMap, TokenMap, RPC allowlist, release proofs   |
+-------------------------------------------------------------------+
                                | Physical PCIe BAR0 / DMA
+-------------------------------v-----------------------------------+
|  Physical NVIDIA GA102 (RTX 3090, 24 GiB GDDR6X, GSP-RM 570.144)  |
+-------------------------------------------------------------------+
```

---

## 2. Supported Hardware, Firmware & Profiles

| Component | Requirement / Verified Target |
| :--- | :--- |
| **GPU** | NVIDIA GeForce RTX 3090 (GA102, 24 GiB GDDR6X) and GeForce RTX 5090 (GB202, 32 GiB GDDR7) |
| **GSP Firmware** | NVIDIA `570.144` under `/lib/firmware/nvidia/ga102/gsp/` (`gsp-570.144.bin`, `bootloader-570.144.bin`, `booter_load-570.144.bin`, `booter_unload-570.144.bin`) or `/lib/firmware/nvidia/gb202/gsp/` (`gsp-570.144.bin`, `bootloader-570.144.bin`, `fmc-570.144.bin`) |
| **Host Kernel** | Linux `>= 6.13` (tested on Linux `7.0` Proxmox VE & Ubuntu `x86_64`) with IOMMU (`intel_iommu=on` / `amd_iommu=on`), `vfio`, `vfio_iommu_type1`, and `mdev` |
| **Guest Driver** | Unmodified NVIDIA Linux `570.144` (GA102 & GB202); unmodified Windows Server 2022 WDDM `572.83` (GA102 only) |
| **mdev Profiles** | `pci-1g`, `pci-2g`, `pci-4g`, `pci-8g` (fixed contiguous 2 MiB-aligned real VRAM slices) |

> **Hardware-verified baseline (RTX 3090, `570.144`, Proxmox Linux 7.0):** Up to **4 concurrent KVM VMs** (`pci-4g` × 4, `16 GiB` disjoint VRAM) and **2 concurrent VMs** (`pci-8g` × 2) running heterogeneous workloads simultaneously — **CUDA 3D 4×SSAA Raytracer** (`1,661 FPS`) + **cuBLAS Tensor Cores** (`140.7 TF`), **Google Chrome WebGL 2.0**, **Vulkan 1.4.303** (`211.2 GB/s`, `0` errs) + **OpenGL 4.6** (`19,050 FPS`), and **NVENC 13.0** + **3-Process CUDA** + **128 MiB Pinned PCIe DMA** (`24.13 GB/s`) — with **0 Xids**, **0 MMU faults**, **0 IOMMU faults**, **5/5 live adversarial isolation tests passing**, **97.7%–101.0% of direct VFIO passthrough compute/bandwidth/DMA performance**, and clean `WPR2_HI=0x00000000` teardown.

---

## 3. Formal Verification Boundary & Proof Counts

Run the full verification suite locally with `./scripts/verify.sh`:

| Layer | Tool | Verified Result | Scope |
| :--- | :--- | :--- | :--- |
| `core/` (`vgpu-core`) | **Verus** | **940 verified, 0 errors** (0 `assume`, 0 `admit`, 0 `external_body`) | Arch profiles, range/slice arithmetic, GMMU v2/v3 VID/SYS leaf bounds & kind sanitization, ReBAR BAR1 partitioning, block-level `FbHeap::in_slice` poison/RM-overlap proofs, scrub state machine, `HandleMap`/`TokenMap`, CE precopy & shadow ring, allowlist & release safety |
| `ffi/` (`vgpu-ffi`) | **Kani** | **41/41 harnesses verified** | C ABI pointer/null/slice/integer safety across exported `extern "C"` wrappers |
| Workspace | **`cargo test --offline`** | **61/61 tests passing** | Core invariants, GA102 & GB202 simulators, guest boot FSM, GMMU v2/v3 mirroring, CE shadow scanner, dual-flavor proxy, `vgsp_gtrace` replay |
| Workspace | **`cargo clippy --offline --all-targets -- -D warnings`** | **0 warnings** | Pedantic lints, `panic`/`unwrap`/`expect`/`as`/indexing/float denied |

### Trust Boundary

- **Machine-checked (Rust):** All isolation arithmetic, slice allocation/scrubbing transitions, handle/token namespace separation, GMMU v2/v3 leaf relocation, CE shadow ring & geometry checks, and FFI boundary conversions live in `core/`, `hw/`, and `ffi/`.
- **Unverified TCB (Linux C shim + host):** `kmod/vgpu_rs_kmod.c`, `kmod/mdev_{vfio,mmu,ce,rpc,bar}.c`, and `kmod/vgpu_rs_ce_shadow.c` perform PCI/power management, coherent DMA setup, WC PRAMIN MMIO access, VFIO/mdev kernel callbacks, and external mutex serialization around FFI calls. Formal verification does not cover the C kernel module, the hardware, or NVIDIA's firmware.

---

## 4. Security & Multi-VM Isolation Design

Findings from AI-assisted review rounds across the initial bring-up and subsequent PRs have been addressed in the design below. There has been no independent human security audit yet.

1. **Disjoint Physical VRAM Slices (`FbHeap`):** Every mdev receives a contiguous 2 MiB-aligned slice strictly outside GSP WPR2, RM heap allocations, and the 96 MiB reserved `region[0]`. Verus proves `FbHeap::in_slice` rejects any overlap with RM-owned, poisoned, or unowned blocks.
2. **Physical WC PRAMIN VRAM Scrubbing & Quarantine:**
   - **Boot scrub:** All allocatable VRAM (~24.2 GiB) is physically zero-filled through the write-combining PRAMIN window and readback-verified (~9.9 s on RTX 3090) before `FbHeap` marks blocks `FreeClean`.
   - **Release scrub:** Removing an mdev physically zero-fills and readback-verifies its entire slice (8 GiB in ~8.5 s) before blocks return to `FreeClean`. Any readback mismatch quarantines the affected blocks permanently.
3. **Disjoint Handle & Doorbell-Token Namespaces:** Each VM gets a distinct `HandleMap` prefix and a disjoint `TokenMap` host channel window (e.g., `0..127` for VM 0, `128..255` for VM 1), preventing cross-VM handle forgery or channel doorbell hijacking.
4. **Fail-Closed CE Guard & Instance-Block Protection:** Physical Copy Engine pushes are parsed and validated for linear, pitched, and cross-segment bounds against the VM's slice. Host channel instance blocks, RAMFC, and control structures are protected across CPU PRAMIN access, GPU page-table mirroring, and CE checks.
5. **Explicit BAR0 Read-Only Allowlist:** Guest BAR0 accesses are mediated through an explicit allowlist rather than direct passthrough of privileged host MMIO ranges.
6. **Fail-Closed RPC Translation & Concurrency Hardening:** Guest GSP-RM RPC payloads are copied and translated in a separate host-owned buffer (eliminating TOCTOU races), with external kernel locks serializing all Rust FFI map and heap operations.
7. **VFIO DMA Unmap Revocation & Synchronous Reset:** VFIO `dma_unmap` callbacks unpin guest pages and immediately flush the physical GPU MMU; VFIO device reset runs synchronously to drain in-flight state.
8. **Transactional Singleton Arbitration:** Shared GPU singleton objects (UVM fault/shadow/access-counter buffers and golden context capture) are arbitrated transactionally under dedicated locks so concurrent VMs cannot corrupt or leak shared state.

---

## 5. Operator Quickstart

### 5.1 Host Preparation

1. Enable IOMMU translation in BIOS/UEFI and kernel cmdline (`intel_iommu=on` or `amd_iommu=on` with DMA translation enabled — do **not** use `iommu=pt` for multi-tenant isolation).
2. Blacklist host `nvidia` and `nouveau` drivers on the target RTX 3090 and bind the GPU (`0000:81:00.0` in examples below) to `vfio-pci` at boot.
3. Install the four `570.144` GA102 GSP firmware binaries under `/lib/firmware/nvidia/ga102/gsp/`.
4. Install kernel headers (`pve-headers-$(uname -r)` on Proxmox or `linux-headers-$(uname -r)` on Ubuntu) and `uuid-runtime` (`uuidgen`).
5. For building `vgpu_rs_rust.o_shipped` from source: install Rust `nightly` with the `rust-src` component (`rustup component add rust-src --toolchain nightly`).

### 5.2 Build

```bash
# Build both vgpu_rs_rust.o_shipped (Rust nightly) and vgpu_rs.ko (Kbuild)
./scripts/vgpu-rs-ctl.sh build

# Or build each stage independently:
./scripts/vgpu-rs-ctl.sh build --rust-only
KDIR=/lib/modules/$(uname -r)/build ./scripts/vgpu-rs-ctl.sh build --kmod-only
```

### 5.3 DKMS Installation (Automatic Rebuilds on Proxmox / Ubuntu Kernel Upgrades)

Once `kmod/vgpu_rs_rust.o_shipped` has been built, register the module with DKMS so future kernel upgrades rebuild `vgpu_rs.ko` automatically without needing a nightly Rust toolchain on the host:

```bash
VER=0.6.0
sudo mkdir -p "/usr/src/vgpu_rs-${VER}"
sudo cp kmod/dkms.conf kmod/Kbuild kmod/*.h kmod/mdev_*.c \
        kmod/vgpu_rs_kmod.c kmod/vgpu_rs_ce_shadow.c \
        kmod/vgpu_rs_rust.o_shipped include/vgpu_rs.h \
        "/usr/src/vgpu_rs-${VER}/"

sudo dkms add -m vgpu_rs -v "${VER}"
sudo dkms build -m vgpu_rs -v "${VER}"
sudo dkms install -m vgpu_rs -v "${VER}"
```

Verify installation with `dkms status vgpu_rs`.

### 5.4 Load, Create mdevs, Inspect, Remove & Unload

```bash
BDF=0000:81:00.0

# 1. Reset PCI GPU, boot GA102 570.144 GSP-RM, scrub VRAM, and verify mdev types
sudo ./scripts/vgpu-rs-ctl.sh load "${BDF}"

# 2. Create two 8 GiB vGPU slices (or up to four 4g slices)
sudo ./scripts/vgpu-rs-ctl.sh create "${BDF}" 8g
sudo ./scripts/vgpu-rs-ctl.sh create "${BDF}" 8g
# Output includes sysfsdev=/sys/bus/mdev/devices/<uuid> and the Verus FbHeap slice

# 3. Inspect module state, available_instances, active UUIDs, and dmesg warnings
./scripts/vgpu-rs-ctl.sh status "${BDF}"

# 4. Remove an mdev cleanly (runs physical WC VRAM scrub + readback verify)
sudo ./scripts/vgpu-rs-ctl.sh remove <uuid>

# 5. Unload vgpu_rs and verify "M3.1 teardown CLEAN (WPR2_HI=0x00000000)"
sudo ./scripts/vgpu-rs-ctl.sh unload "${BDF}"
# Or force-remove any remaining mdevs before unloading:
sudo ./scripts/vgpu-rs-ctl.sh unload "${BDF}" --force
```

### 5.5 Custom mdev Slice Sizes (`profiles=`)

By default `vgpu_rs.ko` exposes the fixed `pci-1g`, `pci-2g`, `pci-4g`, `pci-8g`
slice types, whose per-chip `max_instances` and pretty-name overrides are tuned
per GPU.  Pass the `profiles=` module parameter to replace that set with
operator-chosen sizes:

```bash
sudo ./scripts/vgpu-rs-ctl.sh load "${BDF}" --profiles 7g,3g,2g,1g
```

Each entry is `<N>g` (GiB) or `<N>m` (MiB), e.g. `7g` or `7168m`, and registers
a slice type named `pci-7g` / `pci-7168m`.  The following constraints are
enforced at module load; on any violation the module refuses to start with a
clear `pr_err` and `-EINVAL`:

- 1..8 entries (no `profiles=`, or a blank value, selects the built-in set);
- each size >= 1 GiB and a multiple of 2 MiB;
- each size <= the usable heap (the Verus-verified FbHeap pool);
- no duplicate sizes, and no overflow while parsing.

Each custom type follows the same admission path as the built-in types: it is
backed by `vgpu_fbheap_alloc_slice()` (2 MiB-aligned), and its
`available_instances` reflects the remaining contiguous heap plus the global VM
cap, exactly like the fixed profiles.  `create` accepts any registered type by
name, with or without the `pci-` prefix:

```bash
sudo ./scripts/vgpu-rs-ctl.sh create "${BDF}" 7g
sudo ./scripts/vgpu-rs-ctl.sh create "${BDF}" pci-7g   # same type
sudo ./scripts/vgpu-rs-ctl.sh create "${BDF}" 7168m    # same 7 GiB slice
```

The `status` command always lists whatever types are actually registered, and
`load --profiles` waits for at least one mdev type to appear (rather than
requiring the fixed four) before reporting success.

---

## 6. QEMU & Proxmox VE Attachment

### Direct QEMU Command Line

> **Important (Required for CUDA / `nvidia-uvm`):** Always attach the vGPU behind a **`pcie-root-port`** (`bus=rp1`, guest BDF `0000:01:00.0`) rather than directly on `pcie.0`. `nvidia-uvm`'s `getPCIELinkRateMBps` queries the upstream PCIe link status and fails with `NV_ERR_INVALID_STATE (0x40)` if the GPU is placed directly on the root complex.

Pass the `sysfsdev` path printed by `vgpu-rs-ctl.sh create`:

```bash
qemu-system-x86_64 \
  -machine q35,accel=kvm \
  ... \
  -device pcie-root-port,id=rp1,slot=1 \
  -device vfio-pci,bus=rp1,sysfsdev=/sys/bus/mdev/devices/<uuid>,display=off
```

### Proxmox VE (`qm`)

Attach an existing mdev via `args:` in `/etc/pve/qemu-server/<vmid>.conf` (or via `qm set`):

```bash
# Attach pre-created mdev behind a PCIe root port on VM 101:
qm set 101 --args "-device pcie-root-port,id=rp1,slot=1 -device vfio-pci,bus=rp1,sysfsdev=/sys/bus/mdev/devices/<uuid>"
```

Ensure the VM uses `machine: q35` and `bios: ovmf` (or SeaBIOS with 64-bit MMIO enabled) and runs the matching NVIDIA `570.144` guest driver.

---

## 6.5 Live Verification & Performance Benchmarks (Direct VFIO vs `vgpu_rs`)

Run the reproducible host-side suites against 4 active `pci-4g` VMs:
- `./scripts/live_isolation_suite.sh` — **5/5 PASS** (8 GiB 4-VM VRAM pattern isolation `errs=0`, BAR0 PF negative probe `0x00000000`, mid-CUDA `kill -9` crash containment with `errs=0` on active neighbors, `0xDEADBEEF` physical WC PRAMIN scrub in `~3.2s` + `deadbeef_hits=0` after reassignment, and `vgpu-rs-ctl.sh status` check).
- `./scripts/perf_profile.sh` & `./scripts/live_compute_bench.sh` — Measures Direct VFIO vs 1-VM / 2-VM / 4-VM GDDR6X bandwidth, cuBLAS FP32/FP16 Tensor Cores, pinned PCIe H2D/D2H DMA, allocation latency, kernel launch latency, and OpenGL 4.6 (`gl3d`).
- `./scripts/heterogeneous_4vm_showcase.sh` — Runs 4 distinct real GPU workloads concurrently across `vm1..vm4` (CUDA 3D Raytracer + cuBLAS, Chrome WebGL 2.0, Vulkan 1.4.303 + OpenGL 4.6, NVENC 13.0 + 3-Process CUDA + 128 MiB PCIe DMA) and captures 1280×720 PNGs + host fault audit.

### Apples-to-Apples Performance on RTX 3090 (`0000:c6:00.0`, same `vm1.qcow2` & binaries)

| Benchmark | Direct VFIO Passthrough | `vgpu_rs` V1 (Initial) | `vgpu_rs` V11 (Hardened, 1-VM) | V11 vs Bare-VFIO |
| :--- | :---: | :---: | :---: | :---: |
| **GDDR6X D2D Bandwidth** | `837.7 GB/s` | `841.6 GB/s` | **`842.2 GB/s`** | **100.5%** |
| **cuBLAS FP32 SGEMM** | `26.12 TFLOP/s` | `25.80 TFLOP/s` | **`25.98 TFLOP/s`** | **99.5%** |
| **cuBLAS FP16 Tensor Core** | `137.72 TFLOP/s` | `137.97 TFLOP/s` | **`139.04 TFLOP/s`** | **101.0%** |
| **Pinned PCIe H2D DMA** | `26.16 GB/s` | `0.44 GB/s` | **`25.56 GB/s`** | **97.7%** (58× vs V1) |
| **Pinned PCIe D2H DMA** | `26.29 GB/s` | `0.43 GB/s` | **`26.36 GB/s`** | **100.2%** (61× vs V1) |
| **64 MiB `cudaMalloc` + Map** | `1.48 ms` | `276.94 ms` | **`3.94 ms`** | **2.7×** (70× faster vs V1) |
| **Kernel Launch Batch (1k)** | `2.71 us` | `148.81 us` | **`62.42 us`** | VFIO doorbell VM-exit floor |
| **OpenGL 4.6 Tiny-Draw (`gl3d`)** | `28,966 FPS` | `1,615 FPS` | **`19,050 FPS`** | **65.8%** (11.8× vs V1) |

> **Why compute, Tensor Cores, bandwidth & PCIe DMA match bare VFIO (~100%):** A lock-free 65,536-bit page-table Bloom filter (`pt_page_bloom`), contiguous 2 MiB host DMA runs for guest sysmem (`pin_run`), pre-applied sysmem→VRAM page-table updates, and WC-fenced PRAMIN access ensure unchanged compute/3D doorbells bypass redundant PRAMIN walks and MMU flushes while VRAM and PCIe DMA run directly on physical RTX 3090 hardware with zero shadowing.

---

## 7. Troubleshooting

| Symptom | Cause & Resolution |
| :--- | :--- |
| `load` refuses: `bound to 'nvidia'` or `'nouveau'` | A host GPU driver owns the device. Blacklist it and bind the GPU to `vfio-pci` (or pass `--unbind` to `vgpu-rs-ctl.sh load <bdf> --unbind` once no host Xorg/compute processes use the card). |
| `load` fails: `Missing GA102 570.144 GSP firmware file(s)` | Place `gsp-570.144.bin`, `bootloader-570.144.bin`, `booter_load-570.144.bin`, and `booter_unload-570.144.bin` in `/lib/firmware/nvidia/ga102/gsp/`. |
| `vgpu_boot_check_clean FAILED` in `dmesg` | The GPU still has an active WPR2 lock (`WPR2_HI != 0`) from an earlier unclean shutdown. Perform a PCI function reset (`echo 1 > /sys/bus/pci/devices/<bdf>/reset`) or power-cycle the host if WPR2 remains latched. |
| `create` fails with `available_instances=0` or `alloc_slice FAILED` | Either the type's instance cap (`4g` × 4, `8g` × 2) is reached or contiguous 2 MiB VRAM blocks are exhausted/quarantined. Check `./scripts/vgpu-rs-ctl.sh status` and `dmesg \| grep vgpu_rs`. |
| `physical VRAM scrub FAILED — slice quarantined!` | Hardware readback after WC zero-fill saw non-zero data. `FbHeap` intentionally quarantines those blocks to prevent cross-VM leakage; inspect `dmesg`, evacuate VMs, and reload/reset the GPU. |
| `unload` reports `M3.1 teardown FAILED` | GSP-RM did not clear `WPR2_HI` on exit; the module intentionally clears bus-master and leaks DMA mappings to avoid host UAF. Do **not** reload without a full host reboot / PCIe reset. |
