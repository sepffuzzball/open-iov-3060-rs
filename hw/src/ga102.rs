//! GA102 (`570.144`) register offsets, bitmasks, PCI IDs, firmware constants,
//! PRI-error / ucode-fuse helpers, and top-down WPR2 layout calculation.
//!
//! All constants and invariants are pinned strictly to GA102 (`PMC_BOOT_0[28:20]
//! == 0x172`) and GSP firmware `570.144` (Inventory A §1 & §5).

// ---------------------------------------------------------------------------
// PCI identity & firmware pinning
// ---------------------------------------------------------------------------

/// NVIDIA PCI vendor ID (`0x10de`).
pub const PCI_VENDOR_NVIDIA: u16 = 0x10de;

/// GA102 (RTX 3090) PCI device ID (`0x2204`).
pub const PCI_DEVICE_GA102: u16 = 0x2204;

/// GA102 reference PCI subsystem device ID (`0x147d`).
pub const PCI_SUBSYS_GA102: u16 = 0x147d;

/// GA102 A1 silicon PCI revision ID (`0xa1`).
pub const PCI_REV_A1: u8 = 0xa1;

/// GA102 architecture/implementation code in `PMC_BOOT_0[28:20]` (`0x172`).
///
/// The host claim path asserts this value directly from hardware rather than
/// trusting any module parameter override.
pub const GA102_ARCH_IMPL: u32 = 0x172;

/// Expected GA102 `NV_PMC_BOOT_0` value (`0xb720_00a1`).
pub const GA102_PMC_BOOT_0: u32 = 0xb720_00a1;

/// Expected GA102 `NV_PMC_BOOT_42` value (`0x172a_1000`), used for HAL selection.
pub const GA102_PMC_BOOT_42: u32 = 0x172a_1000;

// ---------------------------------------------------------------------------
// GA106 (RTX 3060 12 GB LHR) constants shared with the GA102 HAL
// ---------------------------------------------------------------------------
//
// GA106 dispatches to the GA102 implementations for booter load/unload, GSP-RM
// boot, and FWSEC. linux-firmware `nvidia/ga106/gsp` is a symlink to
// `nvidia/ga102/gsp`, so the `570.144` blobs are bit-identical. Only the
// `0x2504` LHR SKU is a supported target; the non-LHR `0x2503` is not.

/// GA106 (RTX 3060 12 GB LHR) PCI device ID (`0x2504`).
pub const PCI_DEVICE_GA106: u16 = 0x2504;

/// GA106 architecture/implementation code in `PMC_BOOT_0[28:20]` (`0x176`).
pub const GA106_ARCH_IMPL: u32 = 0x176;

/// Expected GA106 `NV_PMC_BOOT_0` value (`0xb760_00a1`).
pub const GA106_PMC_BOOT_0: u32 = 0xb760_00a1;

/// Expected GA106 `NV_PMC_BOOT_42` value (`0x176a_1000`), used to seed the
/// guest-visible identity. `detect_chip` decodes the `0x176` chip-id field from
/// the register rather than requiring this exact full word, so this constant is
/// informational/identity-only.
pub const GA106_PMC_BOOT_42: u32 = 0x176a_1000;

/// Pinned GSP firmware version string. Every wire struct layout (WPR meta,
/// `GspSystemInfo`, VRPC 3.0, `PROMOTE_CTX`, GSCI) is pinned to `570.144`.
pub const FW_VERSION: &str = "570.144";

/// Linux-firmware relative path for the GA102 GSP ELF image.
pub const FW_GSP_PATH: &str = "nvidia/ga102/gsp/gsp-570.144.bin";

/// Linux-firmware relative path for the GA102 FMC bootloader (`desc v5`, 24 KiB).
pub const FW_BOOTLOADER_PATH: &str = "nvidia/ga102/gsp/bootloader-570.144.bin";

/// Linux-firmware relative path for the GA102 SEC2 Booter Load HS image.
pub const FW_BOOTER_LOAD_PATH: &str = "nvidia/ga102/gsp/booter_load-570.144.bin";

/// Linux-firmware relative path for the GA102 SEC2 Booter Unload HS image.
pub const FW_BOOTER_UNLOAD_PATH: &str = "nvidia/ga102/gsp/booter_unload-570.144.bin";

// ---------------------------------------------------------------------------
// BAR0 geometry, PMC, FB sizing, and WPR2 registers
// ---------------------------------------------------------------------------

/// BAR0 MMIO aperture length on GA102 (16 MiB).
pub const BAR0_SIZE: u32 = 0x0100_0000;

/// `NV_PMC_BOOT_0` (`0x0000`): chip architecture/implementation in `[28:20]`.
pub const REG_PMC_BOOT_0: u32 = 0x0000;

/// `NV_PMC_BOOT_1` (`0x0004`): VGPU field (0 selects the physical GSP path).
pub const REG_PMC_BOOT_1: u32 = 0x0004;

/// `NV_PMC_BOOT_42` (`0x0a00`): HAL selection register (`0x172a_1000` on GA102).
pub const REG_PMC_BOOT_42: u32 = 0x0a00;

/// Bit shift of the 9-bit chip arch/impl field inside `NV_PMC_BOOT_0`.
pub const PMC_BOOT_0_ARCH_IMPL_SHIFT: u32 = 20;

/// 9-bit mask for `NV_PMC_BOOT_0[28:20]`.
pub const PMC_BOOT_0_ARCH_IMPL_MASK: u32 = 0x1ff;

/// `NV_PBUS_VBIOS_SCRATCH_0E` (`0x1438`): FWSEC-FRTS completion status register.
///
/// After FWSEC-FRTS halts, `(val >> 16)` must equal `0`; any non-zero value
/// indicates an FWSEC-FRTS failure requiring FWSEC-SB + Booter Unload cleanup.
pub const REG_VBIOS_SCRATCH_0E: u32 = 0x1438;

/// `NV_PBUS_VBIOS_SCRATCH_15` (`0x1454`): FWSEC-SB completion status register
/// (`val & 0xffff == 0` on success).
pub const REG_VBIOS_SCRATCH_15: u32 = 0x1454;

/// `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE` (`0x100ce0`): framebuffer size encoded
/// as `lower_scale [3:0]`, `lower_mag [9:4]`, and ECC mode in bit 30.
pub const REG_LOCAL_MEMORY_RANGE: u32 = 0x0010_0ce0;

/// Lower scale mask (`[3:0]`) in `REG_LOCAL_MEMORY_RANGE`.
pub const LOCAL_MEMORY_RANGE_SCALE_MASK: u32 = 0x0f;

/// Lower magnitude shift (`[9:4]`) in `REG_LOCAL_MEMORY_RANGE`.
pub const LOCAL_MEMORY_RANGE_MAG_SHIFT: u32 = 4;

/// Lower magnitude mask (`[9:4]`, 6 bits) in `REG_LOCAL_MEMORY_RANGE`.
pub const LOCAL_MEMORY_RANGE_MAG_MASK: u32 = 0x3f;

/// ECC mode bit (bit 30) in `REG_LOCAL_MEMORY_RANGE`; when set, usable FB is
/// reduced by 1/16 (`raw * 15 / 16`).
pub const LOCAL_MEMORY_RANGE_ECC_BIT: u32 = 1 << 30;

/// `NV_USABLE_FB_SIZE_IN_MB` (`0x1183a4`): GA10x register reporting usable
/// framebuffer size in MiB (read by `kmemsysReadUsableFbSize_GA102`).
pub const REG_USABLE_FB_SIZE_IN_MB: u32 = 0x0011_83a4;

/// `NV_PFB_PRI_MMU_WPR2_ADDR_LO` (`0x1fa824`): WPR2 lower 4 KiB-page bound in
/// bits `[31:4]`. After FWSEC-FRTS, `VAL == frts_offset >> 12`.
pub const REG_WPR2_ADDR_LO: u32 = 0x001f_a824;

/// `NV_PFB_PRI_MMU_WPR2_ADDR_HI` (`0x1fa828`): WPR2 upper 4 KiB-page bound.
///
/// **Dirty-board check (must run before `pci_set_master`):** a non-zero value
/// before claim indicates a failed prior teardown; only a host reboot recovers
/// a locked WPR2.
pub const REG_WPR2_ADDR_HI: u32 = 0x001f_a828;

/// Bit shift for the 28-bit `VAL` field in `WPR2_ADDR_LO` / `WPR2_ADDR_HI`.
pub const WPR2_ADDR_VAL_SHIFT: u32 = 4;

/// 28-bit mask for the shifted `VAL` field in `WPR2_ADDR_LO` / `WPR2_ADDR_HI`.
pub const WPR2_ADDR_VAL_MASK: u32 = 0x0fff_ffff;

// ---------------------------------------------------------------------------
// PRI error sentinels
// ---------------------------------------------------------------------------

/// High-16-bit mask isolating the `0xbadf_xxxx` NVIDIA PRI error prefix.
pub const PRI_ERROR_MASK: u32 = 0xffff_0000;

/// PRI error sentinel prefix (`0xbadf_0000`).
///
/// A PRI error read on a fuse register has bit 31 set and would otherwise
/// falsely decode as ucode fuse version 32, selecting the wrong signature.
pub const PRI_ERROR_SENTINEL: u32 = 0xbadf_0000;

/// Specific DMACTL PRI error (`0xbadf_6003`) observed if the GSP falcon is
/// reset while GSP-RM is still running without first suspending via fn 47.
pub const PRI_ERROR_DMACTL_GSP_ALIVE: u32 = 0xbadf_6003;

// ---------------------------------------------------------------------------
// GFW boot, BSI scratch, PROM VBIOS window, and FWSEC V3 constants
// ---------------------------------------------------------------------------

/// `NV_PGC6_BSI_SECURE_SCRATCH_14` (`0x1180f8`): bit 26 is
/// `BOOT_STAGE_3_HANDOFF`, polled during `CORE_RESUME` (10 s timeout).
pub const REG_BSI_SECURE_SCRATCH_14: u32 = 0x0011_80f8;

/// `BOOT_STAGE_3_HANDOFF` bit (bit 26) in `REG_BSI_SECURE_SCRATCH_14`.
pub const BSI_SCRATCH_14_BOOT_STAGE_3_HANDOFF: u32 = 1 << 26;

/// `NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_PRIV_LEVEL_MASK` (`0x118128`): GFW
/// boot status privilege level mask checked alongside `REG_GFW_BOOT_PROGRESS`.
pub const REG_GFW_BOOT_PLM: u32 = 0x0011_8128;

/// Bit 0 (`READ_PROTECTION_LEVEL0`) of `REG_GFW_BOOT_PLM`: must be set once
/// GFW lowers its read-protection mask for level-0 host reads.
pub const GFW_PLM_LEVEL0: u32 = 1;

/// `NV_PGC6_AON_SECURE_SCRATCH_GROUP_05_0_GFW_BOOT` (`0x118234`): low byte
/// reaches `0xff` once GPU firmware (GFW) boot completes.
pub const REG_GFW_BOOT_PROGRESS: u32 = 0x0011_8234;

/// Low-byte mask for `REG_GFW_BOOT_PROGRESS`.
pub const GFW_BOOT_PROGRESS_MASK: u32 = 0xff;

/// Completion value (`0xff`) for `REG_GFW_BOOT_PROGRESS & 0xff`.
pub const GFW_BOOT_PROGRESS_OK: u32 = 0xff;

/// Maximum time to wait for GFW boot completion: 2,050 ms (`2_050_000` us).
pub const GFW_BOOT_TIMEOUT_US: u64 = 2_050_000;

/// BAR0 PROM window base (`0x300000`) from which the board VBIOS (<= 1 MiB) is
/// read to extract the FWSEC V3 descriptor.
pub const REG_PROM_BASE: u32 = 0x0030_0000;

/// Maximum VBIOS image length mapped through `REG_PROM_BASE` (1 MiB).
pub const PROM_MAX_BYTES: u32 = 0x0010_0000;

/// FWSEC descriptor version required on GA102 (V3).
pub const FWSEC_DESC_V3: u32 = 3;

/// Production FWSEC V3 application ID (`0x85`).
pub const FWSEC_APP_ID_PROD: u32 = 0x85;

/// Debug FWSEC V3 application ID (`0x45`), unconditionally refused on host.
pub const FWSEC_APP_ID_DEBUG: u32 = 0x45;

/// FWSEC DMEM interface command `0x15` (FRTS): sets up FRTS and brings WPR2 up.
pub const FWSEC_CMD_FRTS: u32 = 0x15;

/// FWSEC DMEM interface command `0x19` (SB): teardown / scrub path before
/// Booter Unload drops WPR2.
pub const FWSEC_CMD_SB: u32 = 0x19;

/// FRTS region media type `2` (framebuffer / FB).
pub const FWSEC_FRTS_MEDIA_FB: u32 = 2;

/// FRTS region size in 4 KiB pages (`0x100` = 256 pages = 1 MiB).
pub const FWSEC_FRTS_SIZE_4K: u32 = 0x100;

// ---------------------------------------------------------------------------
// Fuses (production check and RSA3K signature selection)
// ---------------------------------------------------------------------------

/// `NV_FUSE_OPT_SECURE_GSP_DEBUG_DIS` (`0x82074c`): bit 0 must be set on
/// production silicon; debug-fused boards (bit 0 clear) are refused.
pub const REG_FUSE_GSP_DEBUG_DIS: u32 = 0x0082_074c;

/// Production-silicon bit (bit 0) inside `REG_FUSE_GSP_DEBUG_DIS`.
pub const FUSE_DEBUG_DIS_PROD_BIT: u32 = 1;

/// Base of the 16 SEC2 ucode version fuse registers (`0x824140 + 4*(id-1)`).
/// Selects the RSA3K signature for `booter_load` / `booter_unload`.
pub const REG_FUSE_SEC2_UCODE1: u32 = 0x0082_4140;

/// Base of the 16 GSP ucode version fuse registers (`0x8241c0 + 4*(id-1)`).
/// Selects the RSA3K signature for FWSEC V3 on the GSP falcon.
pub const REG_FUSE_GSP_UCODE1: u32 = 0x0082_41c0;

/// Stride in bytes between consecutive ucode fuse registers (`4`).
pub const FUSE_UCODE_STRIDE: u32 = 4;

/// Minimum valid 1-based ucode ID for fuse lookup (`1`).
pub const FUSE_UCODE_MIN_ID: u32 = 1;

/// Maximum valid 1-based ucode ID for fuse lookup (`16`).
pub const FUSE_UCODE_MAX_ID: u32 = 16;

// ---------------------------------------------------------------------------
// PTIMER & doorbells
// ---------------------------------------------------------------------------

/// `NV_PTIMER_TIME_0` (`0x9400`): low 32 bits of wall-clock nanoseconds.
/// Must be written *after* `REG_PTIMER_TIME_1` (`0x9410`).
pub const REG_PTIMER_TIME_0: u32 = 0x9400;

/// `NV_PTIMER_TIME_1` (`0x9410`): high 32 bits of wall-clock nanoseconds.
/// Must be written *before* `REG_PTIMER_TIME_0` (`0x9400`).
pub const REG_PTIMER_TIME_1: u32 = 0x9410;

/// `NV_PTIMER_TIME_0_PRIV_LEVEL_MASK` (`0x9430`): bit 4 indicates whether the
/// host is permitted to seed `TIME_1`/`TIME_0` prior to queueing fn 72/73.
pub const REG_PTIMER_PLM: u32 = 0x9430;

/// Bit 4 of `REG_PTIMER_PLM` gating the pre-boot PTIMER write.
pub const PTIMER_PLM_WRITE_BIT: u32 = 1 << 4;

/// Host->GSP command queue doorbell (`0x110c00`, `FALCON_QUEUE_HEAD(0)`),
/// written with `0` after submitting a command queue record.
pub const REG_GSP_QUEUE_DOORBELL: u32 = 0x0011_0c00;

/// Usermode channel work-submit doorbell (`0x810090`).
pub const REG_USERMODE_DOORBELL: u32 = 0x0081_0090;

/// GA10x VF work-submit doorbell (`0xbb0090` = `0xb80000 + 0x30090`).
/// Host tokens are written here unchanged to kick GR/CE channels.
pub const REG_VF_DOORBELL: u32 = 0x00bb_0090;

/// `NV_PBUS_BAR0_WINDOW` (`0x1700`): 64 KiB-aligned VRAM base selector for PRAMIN.
pub const REG_PBUS_BAR0_WINDOW: u32 = 0x0000_1700;

/// `NV_PRAMIN` aperture base inside BAR0 (`0x700000`, 1 MiB).
pub const REG_PRAMIN_BASE: u32 = 0x0070_0000;

/// `NV_PRAMIN` aperture byte length (`1 MiB`).
pub const PRAMIN_SIZE: u32 = 0x0010_0000;

/// GA102 PF MMU TLB invalidate PDB/VA low register (`0xb830a0`).
pub const REG_MMU_INV_LO: u32 = 0x00b8_30a0;

/// GA102 PF MMU TLB invalidate PDB/VA high register (`0xb830a4`).
pub const REG_MMU_INV_HI: u32 = 0x00b8_30a4;

/// GA102 PF MMU TLB invalidate trigger register (`0xb830b0`).
pub const REG_MMU_INV_TRIGGER: u32 = 0x00b8_30b0;

/// Canonical GA102 MMU invalidate trigger value (`ALL_VA | ALL_PDB | SYS_MEMBAR | TRIGGER`).
pub const MMU_INV_TRIGGER_ALL: u32 = 0x8000_0023;

// ---------------------------------------------------------------------------
// GSP and SEC2 Falcon / RISC-V register map
// ---------------------------------------------------------------------------

/// GSP Falcon register block base (`0x110000`).
pub const GSP_FALCON_BASE: u32 = 0x0011_0000;

/// GSP RISC-V PRI register block base (`0x111000`).
pub const GSP_RISCV_BASE: u32 = 0x0011_1000;

/// SEC2 Falcon register block base (`0x840000`).
pub const SEC2_FALCON_BASE: u32 = 0x0084_0000;

/// SEC2 RISC-V PRI register block base (`0x841000`).
pub const SEC2_RISCV_BASE: u32 = 0x0084_1000;

/// Falcon `IRQSCLR` relative offset (`0x0004`, W1C).
pub const FALCON_IRQSCLR_OFF: u32 = 0x0004;

/// Falcon `IRQSTAT` relative offset (`0x0008`).
pub const FALCON_IRQSTAT_OFF: u32 = 0x0008;

/// Falcon `MAILBOX0` relative offset (`0x0040`).
pub const FALCON_MAILBOX0_OFF: u32 = 0x0040;

/// Falcon `MAILBOX1` relative offset (`0x0044`).
pub const FALCON_MAILBOX1_OFF: u32 = 0x0044;

/// Falcon `OS` relative offset (`0x0080`): receives FMC `app_version` after
/// Booter Load and again after `CORE_RESUME`.
pub const FALCON_OS_OFF: u32 = 0x0080;

/// Falcon `RM` relative offset (`0x0084`): receives `PMC_BOOT_0` after reset.
pub const FALCON_RM_OFF: u32 = 0x0084;

/// Falcon `HWCFG2` relative offset (`0x00f4`): bit 10 = RISC-V present,
/// bit 12 = `MEM_SCRUBBING`, bit 31 = `RESET_READY`.
pub const FALCON_HWCFG2_OFF: u32 = 0x00f4;

/// Falcon `CPUCTL` relative offset (`0x0100`): bit 1 = `STARTCPU`, bit 4 = `HALTED`.
pub const FALCON_CPUCTL_OFF: u32 = 0x0100;

/// Falcon `BOOTVEC` relative offset (`0x0104`).
pub const FALCON_BOOTVEC_OFF: u32 = 0x0104;

/// Falcon `DMACTL` relative offset (`0x010c`).
pub const FALCON_DMACTL_OFF: u32 = 0x010c;

/// Falcon `DMATRFBASE` relative offset (`0x0110`).
pub const FALCON_DMATRFBASE_OFF: u32 = 0x0110;

/// Falcon `DMATRFMOFFS` relative offset (`0x0114`).
pub const FALCON_DMATRFMOFFS_OFF: u32 = 0x0114;

/// Falcon `DMATRFCMD` relative offset (`0x0118`).
pub const FALCON_DMATRFCMD_OFF: u32 = 0x0118;

/// Falcon `DMATRFFBOFFS` relative offset (`0x011c`).
pub const FALCON_DMATRFFBOFFS_OFF: u32 = 0x011c;

/// Falcon `DMATRFBASE1` relative offset (`0x0128`).
pub const FALCON_DMATRFBASE1_OFF: u32 = 0x0128;

/// Falcon `CPUCTL_ALIAS` relative offset (`0x0130`), used when `CPUCTL.ALIAS_EN` is set.
pub const FALCON_CPUCTL_ALIAS_OFF: u32 = 0x0130;

/// Falcon `ENGINE` reset register relative offset (`0x03c0`).
pub const FALCON_ENGINE_OFF: u32 = 0x03c0;

/// Falcon `FBIF_TRANSCFG(0)` relative offset (`0x0600`), programmed to coherent
/// sysmem prior to BROM DMA execution.
pub const FALCON_FBIF_TRANSCFG0_OFF: u32 = 0x0600;

/// Falcon `FBIF_CTL` relative offset (`0x0624`), bit 7 = `ALLOW_PHYS_NO_CTX`.
pub const FALCON_FBIF_CTL_OFF: u32 = 0x0624;

/// RISC-V `CPUCTL` relative offset (`0x0388`; `0x111388` on GSP).
/// Bit 7 (`ACTIVE_STAT`) indicates the GA102 RISC-V core is active.
pub const RISCV_CPUCTL_OFF: u32 = 0x0388;

/// RISC-V `IRQMASK` relative offset (`0x0528`; `0x111528` on GSP).
pub const RISCV_IRQMASK_OFF: u32 = 0x0528;

/// RISC-V `IRQDEST` relative offset (`0x052c`; `0x11152c` on GSP).
pub const RISCV_IRQDEST_OFF: u32 = 0x052c;

/// FALCON2 `BROM_MOD_SEL` relative offset (`0x0180`); `1` selects RSA3K.
pub const RISCV_BROM_MOD_SEL_OFF: u32 = 0x0180;

/// FALCON2 `BROM_CURR_UCODE_ID` relative offset (`0x0198`).
pub const RISCV_BROM_CURR_UCODE_ID_OFF: u32 = 0x0198;

/// FALCON2 `BROM_ENGIDMASK` relative offset (`0x019c`).
pub const RISCV_BROM_ENGIDMASK_OFF: u32 = 0x019c;

/// FALCON2 `BROM_PARAADDR(0)` relative offset (`0x0210`), holding the DMEM
/// offset of the RSA3K signature block.
pub const RISCV_BROM_PARAADDR0_OFF: u32 = 0x0210;

/// RISC-V `BCR_CTRL` relative offset (`0x0668`; `0x111668` on GSP).
/// Written with `0x111` (`CORE_RISCV | VALID | BRFETCH`) to boot RISC-V.
pub const RISCV_BCR_CTRL_OFF: u32 = 0x0668;

/// Absolute GSP `MAILBOX0` (`0x110040`). Holds low 32 bits of libos-args DMA
/// on boot, and reads `0x8000_0000` once GSP-RM finishes suspending on fn 47.
pub const REG_GSP_MAILBOX0: u32 = GSP_FALCON_BASE + FALCON_MAILBOX0_OFF;

/// Absolute GSP `MAILBOX1` (`0x110044`). Holds high 32 bits of libos-args DMA.
pub const REG_GSP_MAILBOX1: u32 = GSP_FALCON_BASE + FALCON_MAILBOX1_OFF;

/// Absolute GSP `FALCON_OS` (`0x110080`). Written with `app_version` after
/// Booter Load and again after `CORE_RESUME`.
pub const REG_GSP_FALCON_OS: u32 = GSP_FALCON_BASE + FALCON_OS_OFF;

/// Absolute GSP `FALCON_RM` (`0x110084`). Written with `PMC_BOOT_0` after reset.
pub const REG_GSP_FALCON_RM: u32 = GSP_FALCON_BASE + FALCON_RM_OFF;

/// Absolute GSP `HWCFG2` (`0x1100f4`).
pub const REG_GSP_HWCFG2: u32 = GSP_FALCON_BASE + FALCON_HWCFG2_OFF;

/// Absolute GSP `CPUCTL` (`0x110100`).
pub const REG_GSP_CPUCTL: u32 = GSP_FALCON_BASE + FALCON_CPUCTL_OFF;

/// Absolute GSP `ENGINE` (`0x1103c0`).
pub const REG_GSP_ENGINE: u32 = GSP_FALCON_BASE + FALCON_ENGINE_OFF;

/// Absolute GSP `RISCV_CPUCTL` (`0x111388`), bit 7 = `ACTIVE_STAT`.
pub const REG_GSP_RISCV_CPUCTL: u32 = GSP_RISCV_BASE + RISCV_CPUCTL_OFF;

/// Absolute GSP `RISCV_IRQMASK` (`0x111528`).
pub const REG_GSP_RISCV_IRQMASK: u32 = GSP_RISCV_BASE + RISCV_IRQMASK_OFF;

/// Absolute GSP `RISCV_IRQDEST` (`0x11152c`).
pub const REG_GSP_RISCV_IRQDEST: u32 = GSP_RISCV_BASE + RISCV_IRQDEST_OFF;

/// Absolute GSP `RISCV_BCR_CTRL` (`0x111668`).
pub const REG_GSP_RISCV_BCR_CTRL: u32 = GSP_RISCV_BASE + RISCV_BCR_CTRL_OFF;

/// Absolute SEC2 `MAILBOX0` (`0x840040`). Must read `0` after Booter Load,
/// `CORE_RESUME`, and Booter Unload.
pub const REG_SEC2_MAILBOX0: u32 = SEC2_FALCON_BASE + FALCON_MAILBOX0_OFF;

/// Absolute SEC2 `MAILBOX1` (`0x840044`).
pub const REG_SEC2_MAILBOX1: u32 = SEC2_FALCON_BASE + FALCON_MAILBOX1_OFF;

/// Absolute SEC2 `HWCFG2` (`0x8400f4`).
pub const REG_SEC2_HWCFG2: u32 = SEC2_FALCON_BASE + FALCON_HWCFG2_OFF;

/// Absolute SEC2 `CPUCTL` (`0x840100`).
pub const REG_SEC2_CPUCTL: u32 = SEC2_FALCON_BASE + FALCON_CPUCTL_OFF;

/// Absolute SEC2 `ENGINE` (`0x8403c0`).
pub const REG_SEC2_ENGINE: u32 = SEC2_FALCON_BASE + FALCON_ENGINE_OFF;

/// Absolute SEC2 `RISCV_BCR_CTRL` (`0x841668`).
pub const REG_SEC2_RISCV_BCR_CTRL: u32 = SEC2_RISCV_BASE + RISCV_BCR_CTRL_OFF;

// ---------------------------------------------------------------------------
// Falcon / RISC-V bitmasks and status constants
// ---------------------------------------------------------------------------

/// `FALCON_HWCFG2` bit 10: RISC-V core is present on this falcon.
pub const FALCON_HWCFG2_RISCV_PRESENT: u32 = 1 << 10;

/// `FALCON_HWCFG2` bit 12: IMEM/DMEM scrubbing in progress; must clear after
/// every engine reset pulse before touching `FALCON_RM` or `BCR_CTRL`.
pub const FALCON_HWCFG2_MEM_SCRUBBING: u32 = 1 << 12;

/// `FALCON_HWCFG2` bit 31: falcon is ready for reset.
pub const FALCON_HWCFG2_RESET_READY: u32 = 1 << 31;

/// `FALCON_CPUCTL` bit 1: start falcon execution from `BOOTVEC`.
pub const FALCON_CPUCTL_STARTCPU: u32 = 1 << 1;

/// `FALCON_CPUCTL` bit 4: falcon core is halted.
pub const FALCON_CPUCTL_HALTED: u32 = 1 << 4;

/// `FALCON_CPUCTL` bit 6: start via `FALCON_CPUCTL_ALIAS` (`0x130`).
pub const FALCON_CPUCTL_ALIAS_EN: u32 = 1 << 6;

/// `FALCON_ENGINE` bit 0: assert engine reset.
pub const FALCON_ENGINE_RESET: u32 = 1;

/// `FALCON_DMATRFCMD` bit 0: transfer queue full.
pub const FALCON_DMATRFCMD_FULL: u32 = 1 << 0;

/// `FALCON_DMATRFCMD` bit 1: transfer engine idle.
pub const FALCON_DMATRFCMD_IDLE: u32 = 1 << 1;

/// `FALCON_DMATRFCMD` bit 2: secure IMEM transfer (`SEC`).
pub const FALCON_DMATRFCMD_SEC: u32 = 1 << 2;

/// `FALCON_DMATRFCMD` bit 4: destination is IMEM (otherwise DMEM).
pub const FALCON_DMATRFCMD_IMEM: u32 = 1 << 4;

/// `FALCON_DMATRFCMD` bits `[10:8]`: 256-byte transfer size (`6 << 8`).
pub const FALCON_DMATRFCMD_SIZE_256B: u32 = 6 << 8;

/// `FALCON_DMATRFCMD` bit 16: set DMEM VA tag (`SET_DMTAG`).
pub const FALCON_DMATRFCMD_SET_DMTAG: u32 = 1 << 16;

/// `FBIF_CTL` bit 7: allow physical DMA transfers without a bound context.
pub const FALCON_FBIF_CTL_ALLOW_PHYS_NO_CTX: u32 = 1 << 7;

/// `FBIF_TRANSCFG` bits `[2:0]` mask (`TARGET [1:0] | MEM_TYPE [2]`).
pub const FALCON_FBIF_TRANSCFG_MASK: u32 = 0x0007;

/// `FBIF_TRANSCFG(0)` value selecting physical coherent system memory
/// (`TARGET = COHERENT_SYSMEM (1) | MEM_TYPE = PHYSICAL (1 << 2)` = `0x5`).
pub const FALCON_FBIF_TRANSCFG_SYS_COH: u32 = 0x0005;

/// `RISCV_BCR_CTRL` bit 0: `VALID` (core switch acknowledged).
pub const RISCV_BCR_CTRL_VALID: u32 = 1 << 0;

/// `RISCV_BCR_CTRL` bit 4: `CORE_RISCV` (1 = RISC-V, 0 = Falcon).
pub const RISCV_BCR_CTRL_CORE_RISCV: u32 = 1 << 4;

/// `RISCV_BCR_CTRL` bit 8: `BRFETCH` (boot-ROM fetch enabled).
pub const RISCV_BCR_CTRL_BRFETCH: u32 = 1 << 8;

/// `RISCV_CPUCTL` (`0x111388`) bit 7: GA102 RISC-V active status bit.
pub const RISCV_CPUCTL_ACTIVE_STAT: u32 = 1 << 7;

/// `RISCV_BCR_CTRL` value (`0x001`) switching the core to Falcon mode (`VALID`).
pub const RISCV_BCR_CTRL_BOOT_FALCON: u32 = 0x0001;

/// `RISCV_BCR_CTRL` value (`0x111`) switching the core to RISC-V mode
/// (`CORE_RISCV (0x10) | VALID (0x01) | BRFETCH (0x100)`).
pub const RISCV_BCR_CTRL_BOOT_RISCV: u32 = 0x0111;

/// `RISCV_BROM_MOD_SEL` value (`1`) selecting RSA3K signature verification.
pub const RISCV_BROM_MOD_SEL_RSA3K: u32 = 1;

/// `GSP MAILBOX0` value (`0x8000_0000`) signalling GSP-RM has finished
/// suspending after `FN_UNLOADING_GUEST_DRIVER` (fn 47).
pub const GSP_MAILBOX0_SUSPENDED: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// GspFwWprMeta and top-down GA102 WPR2 layout constants
// ---------------------------------------------------------------------------

/// `GspFwWprMeta` magic value (`0xdc3a_ae21_371a_60b3`) for `570.144`.
pub const GSP_FW_WPR_META_MAGIC: u64 = 0xdc3a_ae21_371a_60b3;

/// `GspFwWprMeta` structure revision (`1`).
pub const GSP_FW_WPR_META_REVISION: u64 = 1;

/// `GspFwWprMeta` flag enabling `CLOCK_BOOST` during GSP boot.
pub const GSP_FW_WPR_META_FLAG_CLOCK_BOOST: u32 = 1;

/// VGA workspace carved at the very top of FB (`fb - 1 MiB`).
pub const VGA_WORKSPACE_SIZE: u64 = 0x0010_0000;

/// FRTS region size (1 MiB = `0x100 * 4 KiB`), placed directly below VGA.
pub const FRTS_SIZE: u64 = 0x0010_0000;

/// Non-WPR heap size (1 MiB), placed directly below WPR2.
pub const NON_WPR_HEAP_SIZE: u64 = 0x0010_0000;

/// WPR2 end / base alignment (128 KiB).
pub const WPR_END_ALIGN: u64 = 0x0002_0000;

/// Bootloader (`bootloader-570.144.bin`) placement alignment (4 KiB).
pub const BOOTLOADER_ALIGN: u64 = 0x1000;

/// `.fwimage` placement alignment (64 KiB).
pub const FWIMAGE_ALIGN: u64 = 0x0001_0000;

/// Default GA102 `570.144` FMC bootloader size (24 KiB = `0x6000`).
pub const GA102_DEFAULT_BOOTLOADER_SIZE: u64 = 0x6000;

/// GA102 LibOS 3 baremetal OS carveout in the WPR heap formula (22 MiB).
pub const GA102_HEAP_OS_CARVEOUT: u64 = 22 * 1024 * 1024;

/// Base RM heap overhead in the WPR heap formula (8 MiB).
pub const GA102_HEAP_BASE_OVERHEAD: u64 = 8 * 1024 * 1024;

/// Per-GiB FB scaling term in the GA102 WPR heap formula (4 MiB per GiB).
pub const GA102_HEAP_PER_GB: u64 = 4 * 1024 * 1024;

/// Minimum GA102 WPR heap size (88 MiB, vs 64 MiB on TU104).
pub const GA102_HEAP_MIN: u64 = 88 * 1024 * 1024;

/// Maximum GA102 WPR heap size (280 MiB, vs 256 MiB on TU104).
pub const GA102_HEAP_MAX: u64 = 280 * 1024 * 1024;

// ---------------------------------------------------------------------------
// GA102 hardware execution facts (Inventory A §5)
// ---------------------------------------------------------------------------

/// GA102 local memory size per TPC (`0x4b_0000`). Using TU104's `0x32_0000`
/// triggers Xid 13 (`SKEDCHECK05`).
pub const GA102_LMEM_TPC_SIZE: u32 = 0x004b_0000;

/// GA102 host GPFIFO ring modulus (`8`); mismatching `gpFifoEntries` breaks on
/// the first ring wrap.
pub const GA102_HOST_RING_MODULUS: u32 = 8;

/// Channel `internalFlags` bit `0x40` (GSP-owned): wedges GSP-RM and is banned.
pub const BANNED_CHANNEL_INTERNAL_FLAG_GSP_OWNED: u32 = 0x40;

/// RM control queried from GSP-RM to size TSG fault method buffers instead of
/// hardcoding the insufficient `0x2000`.
pub const CTRL_CE_GET_FAULT_METHOD_BUFFER_SIZE: u32 = 0x2080_2a08;

// ---------------------------------------------------------------------------
// Helpers: PRI error, chip ID, ucode fuse selection, FB size, WPR2 layout
// ---------------------------------------------------------------------------

/// Returns `true` iff `val` carries the NVIDIA PRI error sentinel prefix
/// (`0xbadf_xxxx`).
#[must_use]
pub const fn is_pri_error(val: u32) -> bool {
    (val & PRI_ERROR_MASK) == PRI_ERROR_SENTINEL
}

/// Extracts the 9-bit architecture/implementation code from `NV_PMC_BOOT_0`.
#[must_use]
pub const fn extract_arch_impl(pmc_boot_0: u32) -> u32 {
    pmc_boot_0.wrapping_shr(PMC_BOOT_0_ARCH_IMPL_SHIFT) & PMC_BOOT_0_ARCH_IMPL_MASK
}

/// Returns `true` iff `pmc_boot_0` is not a PRI error and identifies GA102
/// (`0x172`).
#[must_use]
pub const fn is_ga102_boot0(pmc_boot_0: u32) -> bool {
    !is_pri_error(pmc_boot_0) && extract_arch_impl(pmc_boot_0) == GA102_ARCH_IMPL
}

/// Returns `true` iff `pmc_boot_0` is not a PRI error and identifies GA106
/// (`0x176`).
///
/// GA106 shares the GA102 boot path, so `check_clean_board` accepts either the
/// GA102 (`0x172`) or GA106 (`0x176`) chip-id field through this predicate.
#[must_use]
pub const fn is_ga106_boot0(pmc_boot_0: u32) -> bool {
    !is_pri_error(pmc_boot_0) && extract_arch_impl(pmc_boot_0) == GA106_ARCH_IMPL
}

/// Computes the BAR0 offset of the GSP ucode fuse register for 1-based
/// `ucode_id` (`1..=16`): `0x8241c0 + 4 * (ucode_id - 1)`.
#[must_use]
pub const fn gsp_ucode_fuse_reg(ucode_id: u32) -> Option<u32> {
    ucode_fuse_reg(REG_FUSE_GSP_UCODE1, ucode_id)
}

/// Computes the BAR0 offset of the SEC2 ucode fuse register for 1-based
/// `ucode_id` (`1..=16`): `0x824140 + 4 * (ucode_id - 1)`.
#[must_use]
pub const fn sec2_ucode_fuse_reg(ucode_id: u32) -> Option<u32> {
    ucode_fuse_reg(REG_FUSE_SEC2_UCODE1, ucode_id)
}

const fn ucode_fuse_reg(base: u32, ucode_id: u32) -> Option<u32> {
    if ucode_id < FUSE_UCODE_MIN_ID || ucode_id > FUSE_UCODE_MAX_ID {
        return None;
    }
    let Some(idx) = ucode_id.checked_sub(1) else {
        return None;
    };
    let Some(delta) = idx.checked_mul(FUSE_UCODE_STRIDE) else {
        return None;
    };
    base.checked_add(delta)
}

/// Decodes the GA102 ucode fuse version from a raw fuse register value
/// (`0` when no bit is burnt, otherwise `highest_set_bit + 1` in `1..=32`).
///
/// Refuses any `0xbadf_xxxx` PRI error sentinel by returning `None`.
#[must_use]
pub const fn decode_hsfw_fuse_version(fuse_val: u32) -> Option<u32> {
    if is_pri_error(fuse_val) {
        return None;
    }
    if fuse_val == 0 {
        return Some(0);
    }
    32u32.checked_sub(fuse_val.leading_zeros())
}

/// Decodes the 1-based ucode fuse version (`1..=32`) from a raw fuse register
/// value (`1 << (v - 1)`), refusing `0` and any `0xbadf_xxxx` PRI error
/// sentinel.
#[must_use]
pub const fn decode_fuse_version(fuse_val: u32) -> Option<u8> {
    if fuse_val == 0 || is_pri_error(fuse_val) {
        return None;
    }
    let Some(ver) = 32u32.checked_sub(fuse_val.leading_zeros()) else {
        return None;
    };
    // `ver` is in `1..=32`.
    let [b0, _, _, _] = ver.to_le_bytes();
    Some(b0)
}

/// Selects the 0-based RSA3K signature index (`0..=31`) from a raw GSP/SEC2
/// ucode fuse register value (`1 << sig_idx`).
///
/// Refuses `0` (unblown / read failure) and every PRI error sentinel
/// (`0xbadf_xxxx`, which has bit 31 set and would otherwise falsely decode as
/// fuse version 32 / index 31).
#[must_use]
pub const fn select_fuse_sig_idx(fuse_val: u32) -> Option<u8> {
    let Some(ver) = decode_fuse_version(fuse_val) else {
        return None;
    };
    ver.checked_sub(1)
}

/// Decodes total usable framebuffer bytes from `REG_LOCAL_MEMORY_RANGE`
/// (`0x100ce0`), accounting for `lower_scale`, `lower_mag`, and ECC bit 30.
///
/// Returns `None` on a PRI error sentinel, overflow, or zero FB size.
#[must_use]
pub fn decode_local_memory_range(reg_val: u32) -> Option<u64> {
    if is_pri_error(reg_val) {
        return None;
    }
    let scale = reg_val & LOCAL_MEMORY_RANGE_SCALE_MASK;
    let mag = reg_val.wrapping_shr(LOCAL_MEMORY_RANGE_MAG_SHIFT) & LOCAL_MEMORY_RANGE_MAG_MASK;
    if mag == 0 {
        return None;
    }
    let base_bytes = u64::from(mag).checked_shl(20)?;
    let raw_bytes = base_bytes.checked_shl(scale)?;
    if (reg_val & LOCAL_MEMORY_RANGE_ECC_BIT) != 0 {
        raw_bytes.checked_div(16)?.checked_mul(15)
    } else {
        Some(raw_bytes)
    }
}

/// Computed GA102 top-down WPR2 framebuffer carveout layout (`GspFwWprMeta`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WprLayout {
    /// Total framebuffer size in bytes used as the layout ceiling.
    pub fb_bytes: u64,
    /// Non-WPR heap base offset (1 MiB immediately below WPR2).
    pub non_wpr_heap_offset: u64,
    /// Non-WPR heap size in bytes (`1 MiB`).
    pub non_wpr_heap_size: u64,
    /// Start of WPR2 (`== wpr_heap_offset`, 128 KiB aligned).
    pub wpr_start: u64,
    /// End of WPR2 (128 KiB aligned, equals top of FRTS).
    pub wpr_end: u64,
    /// GSP-RM WPR heap base offset (equals `wpr_start`).
    pub wpr_heap_offset: u64,
    /// GSP-RM WPR heap size in bytes (clamped to `88..=280 MiB` on GA102).
    pub wpr_heap_size: u64,
    /// `.fwimage` base offset inside WPR2 (64 KiB aligned).
    pub fwimage_offset: u64,
    /// `.fwimage` size in bytes.
    pub fwimage_size: u64,
    /// FMC bootloader base offset inside WPR2 (4 KiB aligned below FRTS).
    pub bootloader_offset: u64,
    /// FMC bootloader size in bytes.
    pub bootloader_size: u64,
    /// FRTS region base offset inside WPR2 (1 MiB below `wpr_end`).
    pub frts_offset: u64,
    /// FRTS region size in bytes (`1 MiB`).
    pub frts_size: u64,
    /// VGA workspace base offset (`fb_bytes - 1 MiB`).
    pub vga_workspace_offset: u64,
    /// VGA workspace size in bytes (`1 MiB`).
    pub vga_workspace_size: u64,
}

impl WprLayout {
    /// Returns the 4 KiB page index expected in `WPR2_ADDR_LO[31:4]` after
    /// FWSEC-FRTS brings WPR2 up (`frts_offset >> 12`).
    #[must_use]
    pub const fn expected_frts_wpr2_lo_val(&self) -> u64 {
        self.frts_offset.wrapping_shr(12)
    }

    /// Returns the total usable framebuffer bytes below the non-WPR heap.
    #[must_use]
    pub const fn usable_fb_end(&self) -> u64 {
        self.non_wpr_heap_offset
    }
}

const MIB: u64 = 1u64 << 20;
const PRESCRUBBED_TOP_FB: u64 = 256 * MIB;
const GA102_HEAP_PER_GB_96K: u64 = 96 * 1024;
const GA102_HEAP_CLIENT_ALLOC: u64 = (48 * 1024) * 2048; // 96 MiB
const GIB_ROUND_MASK: u64 = (1u64 << 30) - 1;

fn align_down(val: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align.checked_sub(1)?;
    Some(val & !mask)
}

fn align_up(val: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    let mask = align.checked_sub(1)?;
    Some(val.checked_add(mask)? & !mask)
}

/// Computes the exact GA102 (`570.144`) top-down WPR2 layout matching
/// `kgspInitRm` / `kgspGetFwHeapSize`:
///
/// - VGA workspace = `fb_bytes - 1 MiB`
/// - `wpr_end` = `align_down(vga_workspace_offset, 128 KiB)`
/// - FRTS = 1 MiB directly below `wpr_end` (`frts_offset = wpr_end - 1 MiB`)
/// - Bootloader = `bootloader_size`, 4 KiB-aligned below FRTS
/// - `.fwimage` = `fwimage_size`, 64 KiB-aligned below bootloader
/// - GA102 WPR heap = `22 MiB + 8 MiB + align_up(96 KiB * fb_gb, 1 MiB) + 96 MiB`,
///   clamped to `[88 MiB, min(280 MiB, prescrubbed_cap)]`, 1 MiB-aligned below `.fwimage`
/// - `wpr_start` = `wpr_heap_offset - 1 MiB` (1 MiB slot for `GspFwWprMeta`)
/// - Non-WPR heap = 1 MiB directly below `wpr_start`
///
/// Returns `None` if any size is zero or `fb_bytes` is too small to hold the
/// carveouts without underflow.
#[must_use]
pub fn compute_wpr_layout(
    fb_bytes: u64,
    bootloader_size: u64,
    fwimage_size: u64,
) -> Option<WprLayout> {
    if fb_bytes == 0 || bootloader_size == 0 || fwimage_size == 0 {
        return None;
    }

    let vga_workspace_offset = fb_bytes.checked_sub(VGA_WORKSPACE_SIZE)?;
    let wpr_end = align_down(vga_workspace_offset, WPR_END_ALIGN)?;
    let frts_offset = wpr_end.checked_sub(FRTS_SIZE)?;

    let boot_raw = frts_offset.checked_sub(bootloader_size)?;
    let bootloader_offset = align_down(boot_raw, BOOTLOADER_ALIGN)?;

    let fw_raw = bootloader_offset.checked_sub(fwimage_size)?;
    let fwimage_offset = align_down(fw_raw, FWIMAGE_ALIGN)?;

    let wpr_meta_size = MIB;
    let anterior = wpr_meta_size.checked_add(NON_WPR_HEAP_SIZE)?;
    let posterior = align_up(fb_bytes.checked_sub(fwimage_offset)?, MIB)?;
    let fb_gb = fb_bytes
        .checked_add(GIB_ROUND_MASK)
        .map_or(fb_bytes.wrapping_shr(30), |rounded| rounded.wrapping_shr(30));

    let per_gb = align_up(GA102_HEAP_PER_GB_96K.checked_mul(fb_gb)?, MIB)?;
    let client = align_up(GA102_HEAP_CLIENT_ALLOC, MIB)?;
    let raw_heap = GA102_HEAP_OS_CARVEOUT
        .checked_add(GA102_HEAP_BASE_OVERHEAD)?
        .checked_add(per_gb)?
        .checked_add(client)?;

    let max_scrubbed = anterior
        .checked_add(posterior)
        .and_then(|used| PRESCRUBBED_TOP_FB.checked_sub(used))
        .map_or(GA102_HEAP_MAX, |rem| rem & !(MIB - 1));
    let heap_cap = GA102_HEAP_MAX.min(max_scrubbed);
    let target_heap = raw_heap.clamp(GA102_HEAP_MIN, heap_cap.max(GA102_HEAP_MIN));

    let heap_raw = fwimage_offset.checked_sub(target_heap)?;
    let wpr_heap_offset = align_down(heap_raw, MIB)?;
    let wpr_heap_size = align_down(fwimage_offset.checked_sub(wpr_heap_offset)?, MIB)?;
    let wpr_start = wpr_heap_offset.checked_sub(wpr_meta_size)?;

    let non_wpr_heap_offset = wpr_start.checked_sub(NON_WPR_HEAP_SIZE)?;
    if non_wpr_heap_offset == 0 {
        return None;
    }

    Some(WprLayout {
        fb_bytes,
        non_wpr_heap_offset,
        non_wpr_heap_size: NON_WPR_HEAP_SIZE,
        wpr_start,
        wpr_end,
        wpr_heap_offset,
        wpr_heap_size,
        fwimage_offset,
        fwimage_size,
        bootloader_offset,
        bootloader_size,
        frts_offset,
        frts_size: FRTS_SIZE,
        vga_workspace_offset,
        vga_workspace_size: VGA_WORKSPACE_SIZE,
    })
}
