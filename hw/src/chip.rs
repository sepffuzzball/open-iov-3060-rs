//! Multi-GPU chip catalog, separate `NV_PMC_BOOT_0` / `NV_PMC_BOOT_42`
//! silicon identity decoders, static chip descriptors, and early PCI/silicon
//! admission gating (PR #5).
//!
//! Design invariants:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`.
//! - Diagnostic chip/series catalog (`ChipId`, `GpuSeries`) is separated from
//!   executable authorization (`SupportedProfile`). Only validated GA102
//!   RTX 3090 (`10de:2204`, `0x172`) resolves to
//!   `Some(SupportedProfile::Ga102Rtx3090)` in PR #5; all other 20xx/30xx/
//!   40xx/50xx/60xx cards resolve to `profile: None` and fail closed BEFORE
//!   driver unbind, BAR1 resize, MMIO writes, bus mastering, or firmware loads.
//! - `NV_PMC_BOOT_0` (`[28:20]` + bit 8 `ARCHITECTURE_1` as MSB = full 10-bit,
//!   matching Linux `nova-core/gpu/regs.rs`) and `NV_PMC_BOOT_42` (`[29:24]`
//!   arch + `[23:20]` impl = full 10-bit) have separate decoders so neither
//!   bit 8 of `BOOT_0` nor bit 29 of `BOOT_42` is ever dropped and
//!   contradictory identity fails closed.
//! - Static descriptor data (`ChipDescriptor`) is separated from measured
//!   runtime PF resources (`MeasuredPfResources`, e.g. negotiated BAR1 length).

#![allow(missing_docs, clippy::as_conversions, clippy::cast_possible_truncation)]

use vgpu_core::arch::{
    BootProtocol, GpuSeries, MmuFormat, ProfileCaps, RpcAbiVersion, SupportedProfile, profile_caps,
};

use crate::ga102::{
    BAR0_SIZE, FW_BOOTER_LOAD_PATH, FW_BOOTER_UNLOAD_PATH, FW_BOOTLOADER_PATH, FW_GSP_PATH,
    GA102_ARCH_IMPL, GA102_PMC_BOOT_0, GA102_PMC_BOOT_42, GA106_ARCH_IMPL, GA106_PMC_BOOT_0,
    GA106_PMC_BOOT_42, MMU_INV_TRIGGER_ALL, PCI_DEVICE_GA102, PCI_DEVICE_GA106, PCI_REV_A1,
    PCI_VENDOR_NVIDIA, PMC_BOOT_0_ARCH_IMPL_MASK,
    PMC_BOOT_0_ARCH_IMPL_SHIFT, PRAMIN_SIZE, REG_FUSE_GSP_DEBUG_DIS, REG_FUSE_GSP_UCODE1,
    REG_FUSE_SEC2_UCODE1, REG_GFW_BOOT_PROGRESS, REG_GSP_RISCV_CPUCTL, REG_LOCAL_MEMORY_RANGE,
    REG_MMU_INV_HI, REG_MMU_INV_LO, REG_MMU_INV_TRIGGER, REG_PBUS_BAR0_WINDOW, REG_PMC_BOOT_0,
    REG_PMC_BOOT_42, REG_PRAMIN_BASE, REG_USABLE_FB_SIZE_IN_MB, REG_VF_DOORBELL, REG_WPR2_ADDR_HI,
    REG_WPR2_ADDR_LO, is_pri_error,
};
use crate::gb202::{
    FW_GB202_BOOTLOADER_PATH, FW_GB202_FMC_PATH, FW_GB202_GSP_PATH, GB202_ARCH_IMPL,
    GB202_BAR0_SIZE, GB202_PMC_BOOT_0, GB202_PMC_BOOT_42, PCI_DEVICE_GB202,
    REG_GB202_BAR0_WINDOW, REG_GB202_FUSE_GSP_DEBUG_DIS, REG_GB202_THERM_I2CS_SCRATCH,
};

// ---------------------------------------------------------------------------
// Register read state & separate BOOT_0 / BOOT_42 decoders
// ---------------------------------------------------------------------------

/// Explicit status of a BAR0 register read during silicon identity probing.
///
/// Distinguishes an unread register, a failed/sentinel read, and a clean value
/// so probing never confuses `0` or `0xbadf_xxxx` with a valid chip ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegReadState {
    /// Register has not been read.
    Unread,
    /// Read failed at the transport layer or returned a PRI/bus sentinel.
    ReadFailed,
    /// Register read returned `val`.
    Valid(u32),
}

/// Decoded legacy `NV_PMC_BOOT_0` (`0x0000`) fields matching Linux `nova-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boot0Decoded {
    pub raw: u32,
    /// Legacy 9-bit `PMC_BOOT_0[28:20]` arch/impl code (`0x172` on GA102).
    pub arch_impl_9b: u16,
    /// Full 10-bit `PMC_BOOT_0` arch/impl code combining legacy `[28:20]` with
    /// bit 8 (`ARCHITECTURE_1`) as the MSB:
    /// `((raw >> 20) & 0x1ff) | (((raw >> 8) & 1) << 9)`.
    pub arch_impl_10b: u16,
    /// Major silicon revision `PMC_BOOT_0[7:4]`.
    pub major_rev: u8,
    /// Minor silicon revision `PMC_BOOT_0[3:0]`.
    pub minor_rev: u8,
}

/// Decoded `NV_PMC_BOOT_42` (`0x0a00`) fields matching Linux `nova-core`.
///
/// Architecture occupies bits `[29:24]` (6 bits, including bit 29) and
/// implementation occupies bits `[23:20]` (4 bits), forming a 10-bit combined
/// chip code `(arch_6b << 4) | impl_4b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boot42Decoded {
    pub raw: u32,
    /// 6-bit architecture code `PMC_BOOT_42[29:24]` (`0x17` Ampere, `0x1b` Blackwell).
    pub arch_6b: u8,
    /// 4-bit implementation code `PMC_BOOT_42[23:20]` (`0x2` on GA102/GB202).
    pub impl_4b: u8,
    /// Full 10-bit combined `PMC_BOOT_42[29:20]` code (`(arch_6b << 4) | impl_4b`).
    pub arch_impl_10b: u16,
    /// Major silicon revision `PMC_BOOT_42[19:16]`.
    pub major_rev: u8,
    /// Minor silicon revision `PMC_BOOT_42[15:12]`.
    pub minor_rev: u8,
}

/// Returns `true` iff a raw 32-bit BAR0 identity register value is a known
/// invalid/sentinel reading (`0`, `0xffff_ffff`, or `0xbadf_xxxx`).
#[must_use]
pub const fn is_invalid_identity_reg(raw: u32) -> bool {
    raw == 0u32 || raw == u32::MAX || is_pri_error(raw)
}

/// Decode `NV_PMC_BOOT_0` (`0x0000`) into its legacy 9-bit, full 10-bit
/// (with bit 8 `ARCHITECTURE_1` as MSB), and revision fields.
#[must_use]
pub const fn decode_pmc_boot_0(raw: u32) -> Boot0Decoded {
    let arch_impl_9b = ((raw >> PMC_BOOT_0_ARCH_IMPL_SHIFT) & PMC_BOOT_0_ARCH_IMPL_MASK) as u16;
    let arch_1_msb = (((raw >> 8) & 1) << 9) as u16;
    let arch_impl_10b = arch_impl_9b | arch_1_msb;
    let major_rev = ((raw >> 4) & 0xf) as u8;
    let minor_rev = (raw & 0xf) as u8;
    Boot0Decoded {
        raw,
        arch_impl_9b,
        arch_impl_10b,
        major_rev,
        minor_rev,
    }
}

/// Decode `NV_PMC_BOOT_42` (`0x0a00`) with separate 6-bit architecture `[29:24]`
/// and 4-bit implementation `[23:20]` fields (never truncating bit 29).
#[must_use]
pub const fn decode_pmc_boot_42(raw: u32) -> Boot42Decoded {
    let arch_6b = ((raw >> 24) & 0x3f) as u8;
    let impl_4b = ((raw >> 20) & 0x0f) as u8;
    let arch_impl_10b = ((raw >> 20) & 0x3ff) as u16;
    let major_rev = ((raw >> 16) & 0x0f) as u8;
    let minor_rev = ((raw >> 12) & 0x0f) as u8;
    Boot42Decoded {
        raw,
        arch_6b,
        impl_4b,
        arch_impl_10b,
        major_rev,
        minor_rev,
    }
}

// ---------------------------------------------------------------------------
// Diagnostic chip catalog (zero authorization power by itself)
// ---------------------------------------------------------------------------

/// Diagnostic NVIDIA silicon identifier (`(arch << 4) | impl`).
///
/// Unrecognized or future silicon (including RTX 60xx) maps to [`ChipId::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ChipId {
    Unknown = 0x000,
    // RTX 20xx (Turing, arch 0x16)
    Tu102 = 0x162,
    Tu104 = 0x164,
    Tu106 = 0x166,
    Tu117 = 0x167,
    Tu116 = 0x168,
    // RTX 30xx (Ampere, arch 0x17)
    Ga102 = 0x172,
    Ga104 = 0x174,
    Ga106 = 0x176,
    Ga107 = 0x177,
    // RTX 40xx (Ada Lovelace, arch 0x19)
    Ad102 = 0x192,
    Ad103 = 0x193,
    Ad104 = 0x194,
    Ad106 = 0x196,
    Ad107 = 0x197,
    // RTX 50xx (Blackwell, arch 0x1b)
    Gb202 = 0x1b2,
    Gb203 = 0x1b3,
    Gb205 = 0x1b5,
    Gb206 = 0x1b6,
    Gb207 = 0x1b7,
}

/// Map a 10-bit `(arch_6b << 4) | impl_4b` silicon code to a diagnostic [`ChipId`].
#[must_use]
pub const fn chip_from_arch_impl(code: u16) -> ChipId {
    match code {
        0x162 => ChipId::Tu102,
        0x164 => ChipId::Tu104,
        0x166 => ChipId::Tu106,
        0x167 => ChipId::Tu117,
        0x168 => ChipId::Tu116,
        0x172 => ChipId::Ga102,
        0x174 => ChipId::Ga104,
        0x176 => ChipId::Ga106,
        0x177 => ChipId::Ga107,
        0x192 => ChipId::Ad102,
        0x193 => ChipId::Ad103,
        0x194 => ChipId::Ad104,
        0x196 => ChipId::Ad106,
        0x197 => ChipId::Ad107,
        0x1b2 => ChipId::Gb202,
        0x1b3 => ChipId::Gb203,
        0x1b5 => ChipId::Gb205,
        0x1b6 => ChipId::Gb206,
        0x1b7 => ChipId::Gb207,
        _ => ChipId::Unknown,
    }
}

/// Diagnostic product series for a [`ChipId`].
#[must_use]
pub const fn chip_series(chip: ChipId) -> GpuSeries {
    match chip {
        ChipId::Unknown => GpuSeries::Unknown,
        ChipId::Tu102 | ChipId::Tu104 | ChipId::Tu106 | ChipId::Tu116 | ChipId::Tu117 => {
            GpuSeries::Turing20
        }
        ChipId::Ga102 | ChipId::Ga104 | ChipId::Ga106 | ChipId::Ga107 => GpuSeries::Ampere30,
        ChipId::Ad102 | ChipId::Ad103 | ChipId::Ad104 | ChipId::Ad106 | ChipId::Ad107 => {
            GpuSeries::Ada40
        }
        ChipId::Gb202 | ChipId::Gb203 | ChipId::Gb205 | ChipId::Gb206 | ChipId::Gb207 => {
            GpuSeries::Blackwell50
        }
    }
}

// ---------------------------------------------------------------------------
// Static register map, firmware manifest, guest identity, & descriptors
// ---------------------------------------------------------------------------

/// Exact BAR0 register offsets consumed by `hw` and `kmod` for a supported profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegMap {
    pub pmc_boot_0: u32,
    pub pmc_boot_42: u32,
    pub pbus_bar0_window: u32,
    pub pramin_base: u32,
    pub pramin_size: u32,
    pub local_memory_range: u32,
    pub usable_fb_size_mb: u32,
    pub wpr2_addr_lo: u32,
    pub wpr2_addr_hi: u32,
    pub gfw_boot_progress: u32,
    pub fuse_gsp_debug_dis: u32,
    pub gsp_ucode_fuse0: u32,
    pub sec2_ucode_fuse0: u32,
    pub gsp_riscv_cpuctl: u32,
    /// Physical VF work-submit doorbell MMIO offset (`0x00bb0090` on GA102).
    pub vf_doorbell: u32,
    /// PF MMU TLB invalidate control registers (`0x00b830a0/30a4/30b0` on GA102).
    pub mmu_inv_lo: u32,
    pub mmu_inv_hi: u32,
    pub mmu_inv_trigger: u32,
    /// Canonical trigger value (`ALL_VA | ALL_PDB | SYS_MEMBAR | TRIGGER`).
    pub mmu_inv_trigger_val: u32,
}

/// Validated GA102 (`570.144`) register map sourced from [`crate::ga102`].
pub const GA102_REG_MAP: RegMap = RegMap {
    pmc_boot_0: REG_PMC_BOOT_0,
    pmc_boot_42: REG_PMC_BOOT_42,
    pbus_bar0_window: REG_PBUS_BAR0_WINDOW,
    pramin_base: REG_PRAMIN_BASE,
    pramin_size: PRAMIN_SIZE,
    local_memory_range: REG_LOCAL_MEMORY_RANGE,
    usable_fb_size_mb: REG_USABLE_FB_SIZE_IN_MB,
    wpr2_addr_lo: REG_WPR2_ADDR_LO,
    wpr2_addr_hi: REG_WPR2_ADDR_HI,
    gfw_boot_progress: REG_GFW_BOOT_PROGRESS,
    fuse_gsp_debug_dis: REG_FUSE_GSP_DEBUG_DIS,
    gsp_ucode_fuse0: REG_FUSE_GSP_UCODE1,
    sec2_ucode_fuse0: REG_FUSE_SEC2_UCODE1,
    gsp_riscv_cpuctl: REG_GSP_RISCV_CPUCTL,
    vf_doorbell: REG_VF_DOORBELL,
    mmu_inv_lo: REG_MMU_INV_LO,
    mmu_inv_hi: REG_MMU_INV_HI,
    mmu_inv_trigger: REG_MMU_INV_TRIGGER,
    mmu_inv_trigger_val: MMU_INV_TRIGGER_ALL,
};

/// Validated GB202 RTX 5090 (`570.144`) register map sourced from [`crate::gb202`].
pub const GB202_REG_MAP: RegMap = RegMap {
    pmc_boot_0: REG_PMC_BOOT_0,
    pmc_boot_42: REG_PMC_BOOT_42,
    pbus_bar0_window: REG_GB202_BAR0_WINDOW,
    pramin_base: REG_PRAMIN_BASE,
    pramin_size: PRAMIN_SIZE,
    local_memory_range: 0,
    usable_fb_size_mb: REG_USABLE_FB_SIZE_IN_MB,
    wpr2_addr_lo: REG_WPR2_ADDR_LO,
    wpr2_addr_hi: REG_WPR2_ADDR_HI,
    gfw_boot_progress: REG_GB202_THERM_I2CS_SCRATCH,
    fuse_gsp_debug_dis: REG_GB202_FUSE_GSP_DEBUG_DIS,
    gsp_ucode_fuse0: 0,
    sec2_ucode_fuse0: 0,
    gsp_riscv_cpuctl: REG_GSP_RISCV_CPUCTL,
    vf_doorbell: REG_VF_DOORBELL,
    mmu_inv_lo: REG_MMU_INV_LO,
    mmu_inv_hi: REG_MMU_INV_HI,
    mmu_inv_trigger: REG_MMU_INV_TRIGGER,
    mmu_inv_trigger_val: MMU_INV_TRIGGER_ALL,
};

/// Fixed firmware manifest identifier passed across the FFI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FirmwareManifestId {
    None = 0,
    /// GA102 `570.144` (GSP ELF + RISC-V FMC bootloader + SEC2 Booter Load/Unload).
    Ga102R570_144 = 1,
    /// GB202 `570.144` (GSP ELF + RISC-V bootloader + FSP-COT GSP-FMC ELF32).
    Gb202R570_144 = 2,
}

/// Fixed firmware blob filenames for a validated [`FirmwareManifestId`].
///
/// `booter_load` and `booter_unload` are `Option` so Blackwell GB202 uses
/// `fmc` (FSP Chain-of-Trust) instead of legacy SEC2 booters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareManifest {
    pub id: FirmwareManifestId,
    pub gsp: &'static str,
    pub bootloader: &'static str,
    pub booter_load: Option<&'static str>,
    pub booter_unload: Option<&'static str>,
    pub fmc: Option<&'static str>,
}

/// Validated GA102 `570.144` firmware manifest.
pub const GA102_FW_MANIFEST: FirmwareManifest = FirmwareManifest {
    id: FirmwareManifestId::Ga102R570_144,
    gsp: FW_GSP_PATH,
    bootloader: FW_BOOTLOADER_PATH,
    booter_load: Some(FW_BOOTER_LOAD_PATH),
    booter_unload: Some(FW_BOOTER_UNLOAD_PATH),
    fmc: None,
};

/// Validated GB202 `570.144` firmware manifest.
pub const GB202_FW_MANIFEST: FirmwareManifest = FirmwareManifest {
    id: FirmwareManifestId::Gb202R570_144,
    gsp: FW_GB202_GSP_PATH,
    bootloader: FW_GB202_BOOTLOADER_PATH,
    booter_load: None,
    booter_unload: None,
    fmc: Some(FW_GB202_FMC_PATH),
};

/// Look up the fixed firmware manifest for a wire `fw_manifest_id`.
#[must_use]
pub const fn firmware_manifest_for_id(id: u32) -> Option<FirmwareManifest> {
    if id == FirmwareManifestId::Ga102R570_144 as u32 {
        Some(GA102_FW_MANIFEST)
    } else if id == FirmwareManifestId::Gb202R570_144 as u32 {
        Some(GB202_FW_MANIFEST)
    } else {
        None
    }
}

/// Guest-visible virtual PCI / BAR0 identity profile (kept distinct from host
/// silicon identity so Windows 572.83 / Linux 570.144 guest replies remain
/// bit-for-bit stable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestIdentityProfile {
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub pci_subsys_vendor: u16,
    pub pci_subsys_device: u16,
    pub pci_rev: u8,
    pub bar0_pmc_boot_0: u32,
    pub bar0_pmc_boot_42: u32,
}

/// Validated GA102 RTX 3090 guest-visible identity (matches `mdev_init_pci_cfg`
/// byte-for-byte for Windows 572.83 & Linux 570.144 guest compatibility).
pub const GA102_GUEST_IDENTITY: GuestIdentityProfile = GuestIdentityProfile {
    pci_vendor: PCI_VENDOR_NVIDIA,
    pci_device: PCI_DEVICE_GA102,
    pci_subsys_vendor: 0x1458,
    pci_subsys_device: 0x4044,
    pci_rev: PCI_REV_A1,
    bar0_pmc_boot_0: GA102_PMC_BOOT_0,
    bar0_pmc_boot_42: GA102_PMC_BOOT_42,
};

/// Validated GB202 RTX 5090 guest-visible identity.
pub const GB202_GUEST_IDENTITY: GuestIdentityProfile = GuestIdentityProfile {
    pci_vendor: PCI_VENDOR_NVIDIA,
    pci_device: PCI_DEVICE_GB202,
    pci_subsys_vendor: 0x10de,
    pci_subsys_device: 0x204d,
    pci_rev: PCI_REV_A1,
    bar0_pmc_boot_0: GB202_PMC_BOOT_0,
    bar0_pmc_boot_42: GB202_PMC_BOOT_42,
};

/// Validated GA106 RTX 3060 12 GB LHR guest-visible identity.
pub const GA106_GUEST_IDENTITY: GuestIdentityProfile = GuestIdentityProfile {
    pci_vendor: PCI_VENDOR_NVIDIA,
    pci_device: PCI_DEVICE_GA106,
    pci_subsys_vendor: 0x1043,
    pci_subsys_device: 0x8818,
    pci_rev: PCI_REV_A1,
    bar0_pmc_boot_0: GA106_PMC_BOOT_0,
    bar0_pmc_boot_42: GA106_PMC_BOOT_42,
};

/// Static compile-time descriptor for a GPU chip.
///
/// Unsupported chips carry diagnostic identity (`chip_id`, `series`) with
/// `profile: None`, `caps: None`, `fw_manifest: FirmwareManifestId::None`,
/// `regs: None`, and `guest_id: None` so they have ZERO executable authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipDescriptor {
    pub chip_id: ChipId,
    pub series: GpuSeries,
    pub profile: Option<SupportedProfile>,
    pub caps: Option<ProfileCaps>,
    pub fw_manifest: FirmwareManifestId,
    pub regs: Option<RegMap>,
    pub guest_id: Option<GuestIdentityProfile>,
}

/// Validated static descriptor for GA102 RTX 3090 (`10de:2204`, `570.144`).
pub const GA102_DESCRIPTOR: ChipDescriptor = ChipDescriptor {
    chip_id: ChipId::Ga102,
    series: GpuSeries::Ampere30,
    profile: Some(SupportedProfile::Ga102Rtx3090),
    caps: Some(ProfileCaps {
        series: GpuSeries::Ampere30,
        mmu_format: MmuFormat::GmmuV2,
        boot_protocol: BootProtocol::AmpereBooterHs,
        rpc_abi: RpcAbiVersion::R570_144,
        gpu_va_bits: 49,
        gpfifo_va_bits: 40,
        dma_mask_bits: 40,
        bar0_min_size: BAR0_SIZE,
        supports_rebar_bar1: true,
    }),
    fw_manifest: FirmwareManifestId::Ga102R570_144,
    regs: Some(GA102_REG_MAP),
    guest_id: Some(GA102_GUEST_IDENTITY),
};

/// Validated static descriptor for GA106 RTX 3060 12 GB LHR (`10de:2504`, `570.144`).
///
/// GA106 shares the GA102 caps, firmware manifest (`Ga102R570_144`), register
/// map, and boot path. Only the guest-visible PCI identity differs.
pub const GA106_DESCRIPTOR: ChipDescriptor = ChipDescriptor {
    chip_id: ChipId::Ga106,
    series: GpuSeries::Ampere30,
    profile: Some(SupportedProfile::Ga106Rtx3060),
    caps: Some(ProfileCaps {
        series: GpuSeries::Ampere30,
        mmu_format: MmuFormat::GmmuV2,
        boot_protocol: BootProtocol::AmpereBooterHs,
        rpc_abi: RpcAbiVersion::R570_144,
        gpu_va_bits: 49,
        gpfifo_va_bits: 40,
        dma_mask_bits: 40,
        bar0_min_size: BAR0_SIZE,
        supports_rebar_bar1: true,
    }),
    fw_manifest: FirmwareManifestId::Ga102R570_144,
    regs: Some(GA102_REG_MAP),
    guest_id: Some(GA106_GUEST_IDENTITY),
};

/// Validated static descriptor for GB202 RTX 5090 (`10de:2b85`, `570.144`).
pub const GB202_DESCRIPTOR: ChipDescriptor = ChipDescriptor {
    chip_id: ChipId::Gb202,
    series: GpuSeries::Blackwell50,
    profile: Some(SupportedProfile::Gb202Rtx5090),
    caps: Some(ProfileCaps {
        series: GpuSeries::Blackwell50,
        mmu_format: MmuFormat::GmmuV3,
        boot_protocol: BootProtocol::BlackwellFmc,
        rpc_abi: RpcAbiVersion::R570_144,
        gpu_va_bits: 57,
        gpfifo_va_bits: 40,
        dma_mask_bits: 52,
        bar0_min_size: GB202_BAR0_SIZE,
        supports_rebar_bar1: true,
    }),
    fw_manifest: FirmwareManifestId::Gb202R570_144,
    regs: Some(GB202_REG_MAP),
    guest_id: Some(GB202_GUEST_IDENTITY),
};

/// Construct a diagnostic-only (non-executable) descriptor for an unsupported chip.
#[must_use]
pub const fn unsupported_chip_descriptor(chip_id: ChipId) -> ChipDescriptor {
    ChipDescriptor {
        chip_id,
        series: chip_series(chip_id),
        profile: None,
        caps: None,
        fw_manifest: FirmwareManifestId::None,
        regs: None,
        guest_id: None,
    }
}

/// Runtime PF resources measured from PCI/hardware (strictly separated from
/// static [`ChipDescriptor`] metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeasuredPfResources {
    pub bar0_len: u64,
    pub negotiated_bar1_len: u64,
    pub usable_fb_bytes: u64,
}

// ---------------------------------------------------------------------------
// Early PCI candidate prefilter & silicon identity validation
// ---------------------------------------------------------------------------

/// Pure early PCI prefilter called immediately after BDF lookup and BEFORE
/// power management, driver unbind, BAR1 resize, or MMIO mapping.
///
/// Enables ONLY validated PCI IDs: `10de:2204` (GA102 RTX 3090),
/// `10de:2504` (GA106 RTX 3060 12 GB LHR), and `10de:2b85` (GB202 RTX 5090).
#[must_use]
pub const fn pci_is_supported_candidate(pci_vendor: u16, pci_device: u16) -> bool {
    pci_vendor == PCI_VENDOR_NVIDIA
        && (pci_device == PCI_DEVICE_GA102
            || pci_device == PCI_DEVICE_GA106
            || pci_device == PCI_DEVICE_GB202)
}

/// Inputs to silicon identity detection after BAR0 is legally mapped for read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipProbeInput {
    pub pci_vendor: u16,
    pub pci_device: u16,
    pub boot0: RegReadState,
    pub boot42: RegReadState,
}

/// Verified detection result bound to a validated [`SupportedProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedChip {
    pub descriptor: ChipDescriptor,
    pub profile: SupportedProfile,
    pub caps: ProfileCaps,
    pub regs: RegMap,
    pub guest_id: GuestIdentityProfile,
    pub boot0: Boot0Decoded,
    pub boot42: Boot42Decoded,
}

/// Fail-closed detection errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipDetectError {
    /// PCI vendor/device is not an enabled candidate in this build.
    UnsupportedPciId,
    /// Required identity register (`BOOT_0` or `BOOT_42`) was not read.
    MissingIdentity,
    /// Identity register read failed or returned `0`, `0xffff_ffff`, or `0xbadf_xxxx`.
    InvalidRegisterRead,
    /// `BOOT_0` and `BOOT_42` report contradictory architecture/implementation codes.
    ContradictoryIdentity,
    /// Silicon identity is recognized (or unknown) but has no validated profile.
    UnsupportedSilicon(ChipId),
}

/// Validate PCI candidate and `BOOT_0` + `BOOT_42` silicon identity.
///
/// Fails closed on:
/// - Any PCI ID outside the enabled candidate set (`10de:2204` in PR #5)
/// - Any unread, failed, zero, all-ones, or PRI-sentinel identity register
/// - Contradictory full 10-bit `BOOT_0` (`[28:20]` + bit 8 MSB) vs full 10-bit
///   `BOOT_42[29:20]` (including bit 8 of `BOOT_0` and bit 29 of `BOOT_42`)
/// - Valid PCI ID paired with non-GA102 silicon (e.g. GB202, AD102, GA104, TU102)
pub fn detect_chip(input: &ChipProbeInput) -> Result<DetectedChip, ChipDetectError> {
    if !pci_is_supported_candidate(input.pci_vendor, input.pci_device) {
        return Err(ChipDetectError::UnsupportedPciId);
    }

    let raw_boot0 = match input.boot0 {
        RegReadState::Unread => return Err(ChipDetectError::MissingIdentity),
        RegReadState::ReadFailed => return Err(ChipDetectError::InvalidRegisterRead),
        RegReadState::Valid(v) => {
            if is_invalid_identity_reg(v) {
                return Err(ChipDetectError::InvalidRegisterRead);
            }
            v
        }
    };

    let raw_boot42 = match input.boot42 {
        RegReadState::Unread => return Err(ChipDetectError::MissingIdentity),
        RegReadState::ReadFailed => return Err(ChipDetectError::InvalidRegisterRead),
        RegReadState::Valid(v) => {
            if is_invalid_identity_reg(v) {
                return Err(ChipDetectError::InvalidRegisterRead);
            }
            v
        }
    };

    let b0 = decode_pmc_boot_0(raw_boot0);
    let b42 = decode_pmc_boot_42(raw_boot42);

    // Contradictory identity evidence MUST fail closed using BOTH full 10-bit
    // codes (`BOOT_0` bit 8 MSB + `[28:20]` vs `BOOT_42[29:20]`).
    if b42.arch_impl_10b != b0.arch_impl_10b {
        return Err(ChipDetectError::ContradictoryIdentity);
    }

    let chip_id = chip_from_arch_impl(b42.arch_impl_10b);
    let arch_impl = u32::from(b0.arch_impl_10b);
    match (input.pci_device, chip_id) {
        (PCI_DEVICE_GA102, ChipId::Ga102) if arch_impl == GA102_ARCH_IMPL => {
            let profile = SupportedProfile::Ga102Rtx3090;
            let caps = profile_caps(profile);
            Ok(DetectedChip {
                descriptor: GA102_DESCRIPTOR,
                profile,
                caps,
                regs: GA102_REG_MAP,
                guest_id: GA102_GUEST_IDENTITY,
                boot0: b0,
                boot42: b42,
            })
        }
        (PCI_DEVICE_GA106, ChipId::Ga106) if arch_impl == GA106_ARCH_IMPL => {
            let profile = SupportedProfile::Ga106Rtx3060;
            let caps = profile_caps(profile);
            Ok(DetectedChip {
                descriptor: GA106_DESCRIPTOR,
                profile,
                caps,
                regs: GA102_REG_MAP,
                guest_id: GA106_GUEST_IDENTITY,
                boot0: b0,
                boot42: b42,
            })
        }
        (PCI_DEVICE_GB202, ChipId::Gb202) if arch_impl == GB202_ARCH_IMPL => {
            let profile = SupportedProfile::Gb202Rtx5090;
            let caps = profile_caps(profile);
            Ok(DetectedChip {
                descriptor: GB202_DESCRIPTOR,
                profile,
                caps,
                regs: GB202_REG_MAP,
                guest_id: GB202_GUEST_IDENTITY,
                boot0: b0,
                boot42: b42,
            })
        }
        _ => Err(ChipDetectError::UnsupportedSilicon(chip_id)),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]
mod tests {
    use super::*;

    /// Test-only probe lifecycle harness mirroring the exact production
    /// ordering in `kmod/vgpu_rs_kmod.c`:
    /// `pci_candidate` -> `power_lock` -> `release_bound_driver` ->
    /// temporary BAR0 identity page (`begin_identity_probe` -> read `BOOT_0` &
    /// `BOOT_42` -> `end_identity_probe`) -> `detect_chip` + manifest check ->
    /// `try_rebar_bar1` -> `enable_and_map_bar0` -> `check_clean_board` ->
    /// `set_bus_master` -> `request_firmware`.
    trait ProbeLifecycleOps {
        fn pci_vendor_device(&self) -> (u16, u16);
        fn power_lock(&mut self);
        fn release_bound_driver(&mut self);
        fn begin_identity_probe(&mut self) -> bool;
        fn read_id_bar0(&mut self, off: u32) -> RegReadState;
        fn end_identity_probe(&mut self);
        fn try_rebar_bar1(&mut self);
        fn enable_and_map_bar0(&mut self, pramin_base: u32, pramin_size: u32) -> bool;
        fn check_clean_board(&mut self) -> bool;
        fn set_bus_master(&mut self);
        fn request_firmware(&mut self, path: &'static str) -> bool;
    }

    fn run_probe_admission<O: ProbeLifecycleOps>(
        ops: &mut O,
    ) -> Result<DetectedChip, ChipDetectError> {
        let (vendor, device) = ops.pci_vendor_device();
        if !pci_is_supported_candidate(vendor, device) {
            return Err(ChipDetectError::UnsupportedPciId);
        }

        ops.power_lock();
        ops.release_bound_driver();

        if !ops.begin_identity_probe() {
            return Err(ChipDetectError::InvalidRegisterRead);
        }
        let boot0 = ops.read_id_bar0(REG_PMC_BOOT_0);
        let boot42 = ops.read_id_bar0(REG_PMC_BOOT_42);
        ops.end_identity_probe();

        let detected = detect_chip(&ChipProbeInput {
            pci_vendor: vendor,
            pci_device: device,
            boot0,
            boot42,
        })?;

        let Some(fw) = firmware_manifest_for_id(detected.descriptor.fw_manifest as u32) else {
            return Err(ChipDetectError::UnsupportedSilicon(
                detected.descriptor.chip_id,
            ));
        };

        // ReBAR runs ONLY after silicon identity and manifest validation pass.
        if detected.caps.supports_rebar_bar1 {
            ops.try_rebar_bar1();
        }
        if !ops.enable_and_map_bar0(detected.regs.pramin_base, detected.regs.pramin_size) {
            return Err(ChipDetectError::InvalidRegisterRead);
        }
        if !ops.check_clean_board() {
            return Err(ChipDetectError::InvalidRegisterRead);
        }

        ops.set_bus_master();
        if !ops.request_firmware(fw.gsp) || !ops.request_firmware(fw.bootloader) {
            return Err(ChipDetectError::InvalidRegisterRead);
        }
        if let Some(load) = fw.booter_load {
            if !ops.request_firmware(load) {
                return Err(ChipDetectError::InvalidRegisterRead);
            }
        }
        if let Some(unload) = fw.booter_unload {
            if !ops.request_firmware(unload) {
                return Err(ChipDetectError::InvalidRegisterRead);
            }
        }
        if let Some(fmc) = fw.fmc {
            if !ops.request_firmware(fmc) {
                return Err(ChipDetectError::InvalidRegisterRead);
            }
        }
        Ok(detected)
    }

    #[test]
    fn boot0_and_boot42_decoders_preserve_full_10bit_codes_and_reject_contradictions() {
        // Real GA102 RTX 3090 fixture.
        let b0 = decode_pmc_boot_0(GA102_PMC_BOOT_0);
        let b42 = decode_pmc_boot_42(GA102_PMC_BOOT_42);
        assert_eq!(b0.arch_impl_9b, 0x172);
        assert_eq!(b0.arch_impl_10b, 0x172);
        assert_eq!(b0.major_rev, 0xa);
        assert_eq!(b0.minor_rev, 0x1);
        assert_eq!(b42.arch_6b, 0x17);
        assert_eq!(b42.impl_4b, 0x2);
        assert_eq!(b42.arch_impl_10b, 0x172);
        assert_eq!(b42.major_rev, 0xa);
        assert_eq!(b42.minor_rev, 0x1);

        // Real GA106 RTX 3060 12 GB LHR fixture (0x176 chip-id) decodes and admits.
        let a0 = decode_pmc_boot_0(GA106_PMC_BOOT_0);
        let a42 = decode_pmc_boot_42(GA106_PMC_BOOT_42);
        assert_eq!(a0.arch_impl_9b, 0x176);
        assert_eq!(a0.arch_impl_10b, 0x176);
        assert_eq!(a0.major_rev, 0xa);
        assert_eq!(a0.minor_rev, 0x1);
        assert_eq!(a42.arch_6b, 0x17);
        assert_eq!(a42.impl_4b, 0x6);
        assert_eq!(a42.arch_impl_10b, 0x176);
        assert_eq!(chip_from_arch_impl(a42.arch_impl_10b), ChipId::Ga106);

        let ga106_det = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA106,
            boot0: RegReadState::Valid(GA106_PMC_BOOT_0),
            boot42: RegReadState::Valid(GA106_PMC_BOOT_42),
        })
        .unwrap();
        assert_eq!(ga106_det.profile, SupportedProfile::Ga106Rtx3060);
        assert_eq!(ga106_det.descriptor, GA106_DESCRIPTOR);
        assert_eq!(ga106_det.regs, GA102_REG_MAP);
        assert_eq!(ga106_det.guest_id, GA106_GUEST_IDENTITY);
        assert_eq!(ga106_det.regs.pramin_base, REG_PRAMIN_BASE);
        assert_eq!(ga106_det.guest_id.pci_device, 0x2504);
        assert_eq!(ga106_det.guest_id.pci_subsys_vendor, 0x1043);
        assert_eq!(ga106_det.guest_id.pci_subsys_device, 0x8818);

        // GA102 PCI paired with GA106 silicon (and vice versa) MUST fail closed.
        let cross_ga106 = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA102,
            boot0: RegReadState::Valid(GA106_PMC_BOOT_0),
            boot42: RegReadState::Valid(GA106_PMC_BOOT_42),
        })
        .unwrap_err();
        assert_eq!(cross_ga106, ChipDetectError::UnsupportedSilicon(ChipId::Ga106));
        let cross_ga102 = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA106,
            boot0: RegReadState::Valid(GA102_PMC_BOOT_0),
            boot42: RegReadState::Valid(GA102_PMC_BOOT_42),
        })
        .unwrap_err();
        assert_eq!(cross_ga102, ChipDetectError::UnsupportedSilicon(ChipId::Ga102));

        // Two BOOT_0 values differing ONLY in bit 8 (ARCHITECTURE_1 MSB) MUST decode differently!
        let b0_bit8 = decode_pmc_boot_0(GA102_PMC_BOOT_0 | (1u32 << 8));
        assert_eq!(b0_bit8.arch_impl_9b, 0x172);
        assert_eq!(b0_bit8.arch_impl_10b, 0x372);
        assert_ne!(b0.arch_impl_10b, b0_bit8.arch_impl_10b);

        // Passing the bit-8-flipped BOOT_0 alongside unchanged GA102 BOOT_42 MUST fail closed!
        let err_b0_bit8 = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA102,
            boot0: RegReadState::Valid(GA102_PMC_BOOT_0 | (1u32 << 8)),
            boot42: RegReadState::Valid(GA102_PMC_BOOT_42),
        })
        .unwrap_err();
        assert_eq!(err_b0_bit8, ChipDetectError::ContradictoryIdentity);

        // Two BOOT_42 values differing ONLY in bit 29 MUST decode differently!
        let b42_bit29 = decode_pmc_boot_42(GA102_PMC_BOOT_42 | (1u32 << 29));
        assert_ne!(b42.arch_6b, b42_bit29.arch_6b);
        assert_ne!(b42.arch_impl_10b, b42_bit29.arch_impl_10b);
        assert_eq!(b42_bit29.arch_6b, 0x37);
        assert_eq!(b42_bit29.arch_impl_10b, 0x372);

        // Passing the bit-29-flipped BOOT_42 alongside valid GA102 BOOT_0 MUST fail closed!
        let err = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA102,
            boot0: RegReadState::Valid(GA102_PMC_BOOT_0),
            boot42: RegReadState::Valid(GA102_PMC_BOOT_42 | (1u32 << 29)),
        })
        .unwrap_err();
        assert_eq!(err, ChipDetectError::ContradictoryIdentity);

        // Passing BOTH bit-8-flipped BOOT_0 and bit-29-flipped BOOT_42 agrees on 0x372 (Unknown)
        // and MUST still fail closed as UnsupportedSilicon(Unknown).
        let err_both = detect_chip(&ChipProbeInput {
            pci_vendor: PCI_VENDOR_NVIDIA,
            pci_device: PCI_DEVICE_GA102,
            boot0: RegReadState::Valid(GA102_PMC_BOOT_0 | (1u32 << 8)),
            boot42: RegReadState::Valid(GA102_PMC_BOOT_42 | (1u32 << 29)),
        })
        .unwrap_err();
        assert_eq!(err_both, ChipDetectError::UnsupportedSilicon(ChipId::Unknown));

        // Blackwell GB202 (0x1b2) BOOT_42 decodes cleanly as diagnostic ChipId::Gb202
        // with series Blackwell50 and ZERO executable profile.
        let gb202_b42 = decode_pmc_boot_42(0x1b2a_1000);
        assert_eq!(gb202_b42.arch_6b, 0x1b);
        assert_eq!(gb202_b42.impl_4b, 0x2);
        assert_eq!(chip_from_arch_impl(gb202_b42.arch_impl_10b), ChipId::Gb202);
        let gb_desc = unsupported_chip_descriptor(ChipId::Gb202);
        assert_eq!(gb_desc.series, GpuSeries::Blackwell50);
        assert_eq!(gb_desc.profile, None);
        assert_eq!(gb_desc.regs, None);
        assert_eq!(gb_desc.fw_manifest, FirmwareManifestId::None);

        // Unread, ReadFailed, zero, all-ones, and PRI-error register states fail closed.
        for bad_state in [
            RegReadState::Unread,
            RegReadState::ReadFailed,
            RegReadState::Valid(0),
            RegReadState::Valid(u32::MAX),
            RegReadState::Valid(0xbadf_0000),
            RegReadState::Valid(0xbadf_6003),
        ] {
            assert!(
                detect_chip(&ChipProbeInput {
                    pci_vendor: PCI_VENDOR_NVIDIA,
                    pci_device: PCI_DEVICE_GA102,
                    boot0: bad_state,
                    boot42: RegReadState::Valid(GA102_PMC_BOOT_42),
                })
                .is_err()
            );
            assert!(
                detect_chip(&ChipProbeInput {
                    pci_vendor: PCI_VENDOR_NVIDIA,
                    pci_device: PCI_DEVICE_GA102,
                    boot0: RegReadState::Valid(GA102_PMC_BOOT_0),
                    boot42: bad_state,
                })
                .is_err()
            );
        }
    }

    #[test]
    fn fake_probe_backend_zero_side_effects_on_unsupported_cards_and_silicon_mismatch() {
        struct FakeProbe {
            vendor: u16,
            device: u16,
            boot0: RegReadState,
            boot42: RegReadState,
            clean_board: bool,
            power_locks: u32,
            unbinds: u32,
            id_probe_begins: u32,
            id_probe_ends: u32,
            resizes: u32,
            perm_bar0_enables: u32,
            mapped_pramin_base: u32,
            mapped_pramin_size: u32,
            mmio_reads: u32,
            clean_checks: u32,
            bus_master_enables: u32,
            fw_requests: u32,
            seq: [u8; 16],
            seq_len: usize,
        }
        impl FakeProbe {
            fn new(vendor: u16, device: u16, boot0: RegReadState, boot42: RegReadState) -> Self {
                Self {
                    vendor,
                    device,
                    boot0,
                    boot42,
                    clean_board: true,
                    power_locks: 0,
                    unbinds: 0,
                    id_probe_begins: 0,
                    id_probe_ends: 0,
                    resizes: 0,
                    perm_bar0_enables: 0,
                    mapped_pramin_base: 0,
                    mapped_pramin_size: 0,
                    mmio_reads: 0,
                    clean_checks: 0,
                    bus_master_enables: 0,
                    fw_requests: 0,
                    seq: [0; 16],
                    seq_len: 0,
                }
            }
            fn rec(&mut self, tag: u8) {
                if self.seq_len < self.seq.len() {
                    self.seq[self.seq_len] = tag;
                    self.seq_len += 1;
                }
            }
        }
        impl ProbeLifecycleOps for FakeProbe {
            fn pci_vendor_device(&self) -> (u16, u16) {
                (self.vendor, self.device)
            }
            fn power_lock(&mut self) {
                self.power_locks += 1;
                self.rec(1);
            }
            fn release_bound_driver(&mut self) {
                self.unbinds += 1;
                self.rec(2);
            }
            fn begin_identity_probe(&mut self) -> bool {
                self.id_probe_begins += 1;
                self.rec(3);
                true
            }
            fn read_id_bar0(&mut self, off: u32) -> RegReadState {
                self.mmio_reads += 1;
                match off {
                    REG_PMC_BOOT_0 => self.boot0,
                    REG_PMC_BOOT_42 => self.boot42,
                    _ => RegReadState::ReadFailed,
                }
            }
            fn end_identity_probe(&mut self) {
                self.id_probe_ends += 1;
                self.rec(4);
            }
            fn try_rebar_bar1(&mut self) {
                self.resizes += 1;
                self.rec(5);
            }
            fn enable_and_map_bar0(&mut self, pramin_base: u32, pramin_size: u32) -> bool {
                self.perm_bar0_enables += 1;
                self.mapped_pramin_base = pramin_base;
                self.mapped_pramin_size = pramin_size;
                self.rec(6);
                true
            }
            fn check_clean_board(&mut self) -> bool {
                self.clean_checks += 1;
                self.rec(7);
                self.clean_board
            }
            fn set_bus_master(&mut self) {
                self.bus_master_enables += 1;
                self.rec(8);
            }
            fn request_firmware(&mut self, _path: &'static str) -> bool {
                self.fw_requests += 1;
                self.rec(9);
                true
            }
        }

        // 1. Known unsupported PCI IDs across 20xx, 30xx sibling, 40xx, 50xx sibling, and non-NVIDIA
        //    MUST trigger ZERO power locks, ZERO unbinds, ZERO resizes, ZERO MMIO ops, ZERO FW loads!
        for &(ven, dev) in &[
            (0x10deu16, 0x1e04u16), // RTX 2080 Ti (TU102)
            (0x10deu16, 0x2206u16), // RTX 3080 (GA102 different SKU)
            (0x10deu16, 0x2484u16), // RTX 3070 (GA104)
            (0x10deu16, 0x2503u16), // GA106 RTX 3060 non-LHR SKU (not supported)
            (0x10deu16, 0x2684u16), // RTX 4090 (AD102)
            (0x10deu16, 0x2c02u16), // RTX 5080 (GB203)
            (0x8086u16, 0x2204u16), // non-NVIDIA vendor with matching device ID
        ] {
            let mut p = FakeProbe::new(
                ven,
                dev,
                RegReadState::Valid(GA102_PMC_BOOT_0),
                RegReadState::Valid(GA102_PMC_BOOT_42),
            );
            assert_eq!(run_probe_admission(&mut p), Err(ChipDetectError::UnsupportedPciId));
            assert_eq!(p.power_locks, 0);
            assert_eq!(p.unbinds, 0);
            assert_eq!(p.id_probe_begins, 0);
            assert_eq!(p.id_probe_ends, 0);
            assert_eq!(p.resizes, 0);
            assert_eq!(p.perm_bar0_enables, 0);
            assert_eq!(p.mmio_reads, 0);
            assert_eq!(p.clean_checks, 0);
            assert_eq!(p.bus_master_enables, 0);
            assert_eq!(p.fw_requests, 0);
        }

        // 2. Valid PCI ID (10de:2204) with mismatched or contradictory silicon
        //    MUST fail closed BEFORE any BAR1 resize, permanent BAR0 map,
        //    clean-board check, bus-master enable, or firmware request!
        for &(b0, b42, expect) in &[
            (0xbb20_00a1u32, 0x1b2a_1000u32, ChipDetectError::UnsupportedSilicon(ChipId::Gb202)),
            (0xb740_00a1u32, 0x174a_1000u32, ChipDetectError::UnsupportedSilicon(ChipId::Ga104)),
            (GA102_PMC_BOOT_0 | (1u32 << 8), GA102_PMC_BOOT_42, ChipDetectError::ContradictoryIdentity),
            (GA102_PMC_BOOT_0, GA102_PMC_BOOT_42 | (1u32 << 29), ChipDetectError::ContradictoryIdentity),
        ] {
            let mut p = FakeProbe::new(
                PCI_VENDOR_NVIDIA,
                PCI_DEVICE_GA102,
                RegReadState::Valid(b0),
                RegReadState::Valid(b42),
            );
            assert_eq!(run_probe_admission(&mut p), Err(expect));
            assert_eq!(p.id_probe_begins, 1);
            assert_eq!(p.id_probe_ends, 1);
            assert_eq!(p.mmio_reads, 2);
            assert_eq!(p.resizes, 0);
            assert_eq!(p.perm_bar0_enables, 0);
            assert_eq!(p.clean_checks, 0);
            assert_eq!(p.bus_master_enables, 0);
            assert_eq!(p.fw_requests, 0);
        }

        // 3. Dirty board fails closed BEFORE bus mastering or firmware requests.
        let mut dirty_p = FakeProbe::new(
            PCI_VENDOR_NVIDIA,
            PCI_DEVICE_GA102,
            RegReadState::Valid(GA102_PMC_BOOT_0),
            RegReadState::Valid(GA102_PMC_BOOT_42),
        );
        dirty_p.clean_board = false;
        assert_eq!(
            run_probe_admission(&mut dirty_p),
            Err(ChipDetectError::InvalidRegisterRead)
        );
        assert_eq!(dirty_p.clean_checks, 1);
        assert_eq!(dirty_p.bus_master_enables, 0);
        assert_eq!(dirty_p.fw_requests, 0);

        // 4. Valid GA102 RTX 3090 runs exact order:
        //    power_lock -> unbind -> id_probe -> end_id_probe -> rebar ->
        //    perm_map(descriptor geometry) -> clean_check -> bus_master -> 4x fw.
        let mut ok_p = FakeProbe::new(
            PCI_VENDOR_NVIDIA,
            PCI_DEVICE_GA102,
            RegReadState::Valid(GA102_PMC_BOOT_0),
            RegReadState::Valid(GA102_PMC_BOOT_42),
        );
        let det = run_probe_admission(&mut ok_p).unwrap();
        assert_eq!(det.profile, SupportedProfile::Ga102Rtx3090);
        assert_eq!(det.regs, GA102_REG_MAP);
        assert_eq!(det.guest_id, GA102_GUEST_IDENTITY);
        assert_eq!(ok_p.id_probe_begins, 1);
        assert_eq!(ok_p.id_probe_ends, 1);
        assert_eq!(ok_p.mmio_reads, 2);
        assert_eq!(ok_p.resizes, 1);
        assert_eq!(ok_p.perm_bar0_enables, 1);
        assert_eq!(ok_p.mapped_pramin_base, GA102_REG_MAP.pramin_base);
        assert_eq!(ok_p.mapped_pramin_size, GA102_REG_MAP.pramin_size);
        assert_eq!(ok_p.clean_checks, 1);
        assert_eq!(ok_p.bus_master_enables, 1);
        assert_eq!(ok_p.fw_requests, 4);
        assert_eq!(&ok_p.seq[..ok_p.seq_len], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9]);

        // 5. Valid GB202 RTX 5090 (10de:2b85 + 0x1b2) loads 3 FW blobs (gsp, bootloader, fmc).
        let mut ok_gb = FakeProbe::new(
            PCI_VENDOR_NVIDIA,
            PCI_DEVICE_GB202,
            RegReadState::Valid(GB202_PMC_BOOT_0),
            RegReadState::Valid(GB202_PMC_BOOT_42),
        );
        let det_gb = run_probe_admission(&mut ok_gb).unwrap();
        assert_eq!(det_gb.profile, SupportedProfile::Gb202Rtx5090);
        assert_eq!(det_gb.regs, GB202_REG_MAP);
        assert_eq!(det_gb.guest_id, GB202_GUEST_IDENTITY);
        assert_eq!(ok_gb.fw_requests, 3);

        // 6. Valid GA106 RTX 3060 12 GB LHR (10de:2504 + 0x176) runs the same
        //    order as GA102 (rebar -> perm_map -> clean -> bus_master -> 4x fw)
        //    and exposes the GA106 guest identity. It shares GA102_REG_MAP.
        let mut ok_ga106 = FakeProbe::new(
            PCI_VENDOR_NVIDIA,
            PCI_DEVICE_GA106,
            RegReadState::Valid(GA106_PMC_BOOT_0),
            RegReadState::Valid(GA106_PMC_BOOT_42),
        );
        let det_ga106 = run_probe_admission(&mut ok_ga106).unwrap();
        assert_eq!(det_ga106.profile, SupportedProfile::Ga106Rtx3060);
        assert_eq!(det_ga106.regs, GA102_REG_MAP);
        assert_eq!(det_ga106.guest_id, GA106_GUEST_IDENTITY);
        assert_eq!(ok_ga106.resizes, 1);
        assert_eq!(ok_ga106.perm_bar0_enables, 1);
        assert_eq!(ok_ga106.fw_requests, 4);
        assert_eq!(
            &ok_ga106.seq[..ok_ga106.seq_len],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 9, 9, 9]
        );

        // Cross-pair (10de:2b85 with GA102 silicon) MUST fail closed!
        let mut cross_p = FakeProbe::new(
            PCI_VENDOR_NVIDIA,
            PCI_DEVICE_GB202,
            RegReadState::Valid(GA102_PMC_BOOT_0),
            RegReadState::Valid(GA102_PMC_BOOT_42),
        );
        assert_eq!(
            run_probe_admission(&mut cross_p),
            Err(ChipDetectError::UnsupportedSilicon(ChipId::Ga102))
        );
        assert_eq!(cross_p.resizes, 0);
        assert_eq!(cross_p.bus_master_enables, 0);
        assert_eq!(cross_p.fw_requests, 0);
    }
}
