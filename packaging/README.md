# vgpu_rs persistent install (DKMS + systemd)

This directory packages `vgpu_rs.ko` so it can be installed **persistently** on a
Proxmox VE host that has:

- kernel headers for the running kernel (`pve-headers-$(uname -r)`),
- `gcc`,
- `dkms`,

but **no Rust toolchain**. The verified Rust core is shipped as a prebuilt
`vgpu_rs_rust.o_shipped`; only the thin C VFIO-mdev shim is compiled on the host.
The bundle and the C shim contain the `sysmem flush buffer` marker string and the
Rust `vgpu_*` symbols; the host never invokes `cargo`.

## Layout

| Path | Purpose |
|---|---|
| `dkms/dkms.conf` | DKMS template. `PACKAGE_VERSION` is written at bundle time from `git describe --always --dirty` (the single version source). |
| `make-dkms-bundle.sh` | Run on the **dev machine** (has Rust). Builds the shipped Rust object, builds a verification `vgpu_rs.ko`, then produces `dist/vgpu_rs-<ver>-dkms.tar.gz`. |
| `install-dkms.sh` | Run as **root on the target host**. Extracts to `/usr/src/vgpu_rs-<ver>`, runs `dkms add/build/install`, verifies vermagic, does **not** load the module. |
| `systemd/vgpu-rs.service` | One-shot boot unit that loads the module via `vgpu-rs-start`. |
| `systemd/vgpu-rs-start` | Preflight + FLR + `modprobe vgpu_rs ...` + wait for mdev types. Installed to `/usr/local/sbin/`. |
| `etc/vgpu-rs.conf.example` | Operator config (`BDF=`, `PROFILES=`). Copy to `/etc/vgpu-rs.conf`. |
| `etc/modprobe-vgpu-rs.conf` | Comment-only/zpolicy file. See below. |

## 1. Build the bundle (dev machine only)

```bash
# From the repository root.  KDIR only needs to be a real kernel build tree
# (used for the verification build); default is the pve 7.0.14-32-pve scratch
# headers, or /lib/modules/$(uname -r)/build.
./packaging/make-dkms-bundle.sh
# or
KDIR=/usr/src/linux-headers-$(uname -r) ./packaging/make-dkms-bundle.sh
```

This will:
1. run `make -C kmod rust-obj` to (re)build `kmod/vgpu_rs_rust.o_shipped`;
2. run `make -C kmod modules-shipped` (no `cargo`) to build a verification
   `vgpu_rs.ko` and assert it contains `sysmem flush buffer`;
3. create `dist/vgpu_rs-<ver>-dkms.tar.gz` plus `dist/vgpu_rs-<ver>-dkms.tar.gz.sha256`.

`<ver>` is derived from `git describe --always --dirty`, sanitized to DKMS-safe
characters (`[A-Za-z0-9._]`, `-` replaced by `.`). Run it on the same commit you
are deploying. Copy the tarball to the host.

## 2. Install on the host

As root, copy the tarball to the host and run:

```bash
install -m 0755 packaging/systemd/vgpu-rs-start  /usr/local/sbin/vgpu-rs-start
install -m 0755 scripts/vgpu-rs-ctl.sh           /usr/local/sbin/vgpu-rs-ctl
install -m 0644 packaging/etc/vgpu-rs.conf.example /etc/vgpu-rs.conf
# edit /etc/vgpu-rs.conf: set BDF to the real GPU (e.g. 0000:81:00.0) and PROFILES
cp dist/vgpu_rs-<ver>-dkms.tar.gz /root/
./packaging/install-dkms.sh /root/vgpu_rs-<ver>-dkms.tar.gz
```

`install-dkms.sh` (run as root) will:
- verify the bundle's `SHA256SUMS`;
- copy the source to `/usr/src/vgpu_rs-<ver>`;
- `dkms add -m vgpu_rs -v <ver>`, `dkms build ... -k $(uname -r)`,
  `dkms install ... -k $(uname -r)`;
- compare the installed module's `vermagic` with `$(uname -r)` (prefix match);
- **not** load the module.

It is idempotent: re-running for the same version first removes any existing
registration and source tree.

`--remove <ver>` uninstalls and deletes the source tree:

```bash
./packaging/install-dkms.sh --remove 0.6.0
```

## 3. Configure and enable the boot unit

Create `/etc/vgpu-rs.conf` from the example, then:

```bash
# /etc/vgpu-rs.conf
BDF=0000:81:00.0
PROFILES=7680m,2g      # or leave empty for built-in 1g/2g/4g/8g

systemctl daemon-reload
systemctl enable --now vgpu-rs.service
```

The unit is `Type=oneshot` with `RemainAfterExit=yes`; `ExecStart` runs
`vgpu-rs-start` and `ExecStop` runs `rmmod vgpu_rs`. It is ordered
`After=systemd-modules-load.service` and `Before=pve-guests.service`, so it runs
before any guest that uses the vGPU. It does **not** start `pve-guests`.

`vgpu-rs-start`:
1. runs `vgpu-rs-ctl preflight "$BDF"` and aborts on any failure;
2. issues a PCI function-level reset via `/sys/.../$BDF/reset`, sleeps 2 s;
3. `modprobe vgpu_rs bdf=$BDF hazard_ack=1 boot_gsp=1 [profiles=$PROFILES]`;
4. waits up to 60 s for each requested mdev type dir to appear under
   `/sys/bus/pci/devices/$BDF/mdev_supported_types/` (custom sizes are exposed as
   `pci-<size>`; an empty `PROFILES` waits for the built-in `pci-1g/2g/4g/8g`);
5. on failure exits non-zero and leaves the module state as-is (no retry).

## 4. Disable the SR-IOV / host-NVIDIA stack

`vgpu_rs` uses the **physical function** directly via VFIO-mdev - it does **not**
need SR-IOV virtual functions. Any host-side NVIDIA/SR-IOV machinery that claims
the GPU must be stopped so the PF is unbound or bound to `vfio-pci` (which
`vgpu-rs-ctl preflight` verifies). Disable, generically, every unit that matches:

```bash
# Proxmox's native helper (per PCI id or ALL):
systemctl disable --now 'pve-nvidia-sriov@ALL.service'
# or, for specific cards:
systemctl disable --now 'pve-nvidia-sriov@0000:81:00.0.service'

# geforce-sriov boot units (names may vary by version - enumerate first):
systemctl list-unit-files | grep -iE 'geforce|nvidia-vgpu'
systemctl disable --now geforce-sriov-livepatch.service
systemctl disable --now geforce-sriov-activate.service
systemctl disable --now geforce-sriov-activate-finish.service
systemctl disable --now geforce-sriov-retype.path geforce-sriov-retype.service

# NVIDIA vGPU host daemons (leave the physical card to vgpu_rs):
systemctl disable --now nvidia-vgpud.service nvidia-vgpu-mgr.service

# If the NVIDIA host driver is bound, unload it / blacklist it so the PF is free:
#   lsmod | grep -E '^nvidia'
#   modprobe -r nvidia \  (likely also nvidia_uvm, nvidia_drm)
#   echo 'blacklist nvidia' >/etc/modprobe.d/blacklist-nvidia.conf   (as needed)
```

After stopping these, verify the GPU is unbound or bound to `vfio-pci`; the
`vgpu-rs-ctl preflight` step will refuse to run otherwise.

## 5. Firmware path requirement

The module boots the real NVIDIA GSP-RM and requests firmware with
`request_firmware`. Place the **570.144** firmware in the exact paths the kernel
expects (these are checked by `vgpu-rs-ctl preflight`):

- GA102 (RTX 3090): `/lib/firmware/nvidia/ga102/gsp/`
  - `gsp-570.144.bin`
  - `bootloader-570.144.bin`
  - `booter_load-570.144.bin`
  - `booter_unload-570.144.bin`
- GA106 (RTX 3060): shares the GA102 HAL and the identical 570.144 blobs
  - `/lib/firmware/nvidia/ga102/gsp/` (the `linux-firmware ga106/gsp` package
    maps to `ga102/gsp`)
- GB202 (RTX 5090): `/lib/firmware/nvidia/gb202/gsp/`
  - `gsp-570.144.bin`
  - `bootloader-570.144.bin`
  - `fmc-570.144.bin`

If firmware is missing, the start unit fails during preflight.

## 6. Attach the vGPU to a VM (Proxmox)

Use the physical GPU's BDF and the **mdev profile name**. Proxmox exposes each
slice as `mdev=pci-<size>` where `<size>` is the profile you configured, e.g.
`pci-7680m`, `pci-2g`, `pci-8g`. In the VM config (or via `qm set`):

```
hostpci0: 0000:81:00.0,pcie=1,mdev=pci-7680m
```

or, for the built-in default set:

```
hostpci0: 0000:81:00.0,pcie=1,mdev=pci-8g
```

Keep `pcie=1`. The `mdev=` type must be one the module actually registered
(`vgpu-rs-ctl status $BDF` lists them).

**Guest driver**: use the unmodified NVIDIA Linux **570.144** driver inside the
guest. Other versions are not expected to work; the firmware/guest driver
versions are pinned together.

## 7. Skip on a given boot

Add `vgpu_rs.skip` to the kernel command line to leave the module unloaded for
one boot (useful for recovery):

```
# in /etc/default/grub:
GRUB_CMDLINE_LINUX="... vgpu_rs.skip"
# then: update-grub && reboot
```

The systemd unit has `ConditionKernelCommandLine=!vgpu_rs.skip`, so it is skipped;
`vgpu-rs-start` never runs and `vgpu_rs.ko` is not loaded that boot.

## 8. Rollback

```bash
systemctl disable --now vgpu-rs.service         # unload (rmmod) and disable
./packaging/install-dkms.sh --remove <ver>      # dkms remove + delete /usr/src/vgpu_rs-<ver>
```

## Notes on auto-load and `modprobe-vgpu-rs.conf`

`vgpu_rs.ko` has no `MODULE_DEVICE_TABLE` / `MODULE_ALIAS` (check with
`modinfo -F alias vgpu_rs` - it prints nothing), so it is **never** auto-loaded by
PCI alias matching. It is only loaded explicitly by name. A `blacklist vgpu_rs`
line therefore is not needed: blacklisting only suppresses alias auto-loads, and
there are no aliases to suppress (and `modprobe vgpu_rs` still loads it by name
even if blacklisted, so it would be harmless but pointless). `packaging/etc/
modprobe-vgpu-rs.conf` is a comment-only policy file documenting this; install it
to `/etc/modprobe.d/` for consistency. If the module is auto-loaded because it
appears in `/etc/modules` or `/etc/modules-load.d/`, remove it there instead.
