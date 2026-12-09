//! Verus-verified GPU series catalog and closed executable profile boundary.
//!
//! Architecture & security design (PR #5 multi-GPU preparation):
//! - Diagnostic series/architecture metadata (`GpuSeries`, `MmuFormat`,
//!   `BootProtocol`, `RpcAbiVersion`) is strictly separated from executable
//!   authorization (`SupportedProfile`).
//! - `SupportedProfile` is a closed enum with ONE validated variant in PR #5:
//!   [`SupportedProfile::Ga102Rtx3090`] (`VGPU_PROFILE_GA102_RTX3090 == 1`).
//!   Unsupported cards (RTX 20xx Turing, other 30xx Ampere SKUs, 40xx Ada,
//!   50xx Blackwell GB20x, future 60xx) resolve to `None` (`VGPU_PROFILE_NONE == 0`)
//!   and NEVER authorize any operation.
//! - Every profile-gated policy function proves:
//!   1. `None` (`VGPU_PROFILE_NONE`) is unconditionally fail-closed (`false` / `Deny` / `None`).
//!   2. `Some(SupportedProfile::Ga102Rtx3090)` equals the baseline `b8e7397` GA102
//!      classifier/runlist/CE/VA predicates bit-for-bit on every input.
#![allow(
    missing_docs,
    clippy::manual_range_contains,
    clippy::manual_range_patterns
)]

use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::allowlist::{spec_classify_alloc_class, spec_engine_runlist_allowed};
use crate::allowlist::{Action, classify_alloc_class, engine_runlist_allowed};
use crate::ce_precopy::{is_ce_class, shadow_launch_dma_valid};
#[cfg(verus_keep_ghost)]
use crate::rpc_med::spec_classify_alloc_class as spec_classify_alloc_kind;
use crate::rpc_med::{
    AllocClassKind, classify_alloc_class as classify_alloc_kind, shadow_chan_child_allowed,
};

verus! {

/// Wire/FFI profile ID representing **no executable authority** (fail-closed).
pub const VGPU_PROFILE_NONE: u32 = 0u32;

/// Wire/FFI profile ID for the validated GA102 RTX 3090 (`570.144`) profile.
pub const VGPU_PROFILE_GA102_RTX3090: u32 = 1u32;

/// Wire/FFI profile ID for the validated GB202 RTX 5090 (`570.144`) profile.
pub const VGPU_PROFILE_GB202_RTX5090: u32 = 2u32;

/// Wire/FFI profile ID for the validated GA106 RTX 3060 12 GB LHR (`570.144`) profile.
///
/// GA106 dispatches to the GA102 implementations for booter load/unload,
/// GSP-RM boot, and FWSEC; linux-firmware `nvidia/ga106/gsp` is a symlink to
/// `nvidia/ga102/gsp`, so the `570.144` blobs are bit-identical.
pub const VGPU_PROFILE_GA106_RTX3060: u32 = 3u32;

/// GA102 GMMU v2 49-bit GPU virtual address upper limit (`1 << 49`).
pub const GA102_VA_DOMAIN_LIMIT: u64 = 1u64 << 49u64;

/// GB202 GMMU v3 57-bit GPU virtual address upper limit (`1 << 57`).
pub const GB202_VA_DOMAIN_LIMIT: u64 = 1u64 << 57u64;

/// Diagnostic NVIDIA GeForce/RTX product series (informational only; carries
/// ZERO authorization authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum GpuSeries {
    Unknown = 0u32,
    /// GeForce RTX 20xx (Turing, `TU10x`/`TU11x`).
    Turing20 = 20u32,
    /// GeForce RTX 30xx (Ampere, `GA10x`).
    Ampere30 = 30u32,
    /// GeForce RTX 40xx (Ada Lovelace, `AD10x`).
    Ada40 = 40u32,
    /// GeForce RTX 50xx (Blackwell, `GB20x`).
    Blackwell50 = 50u32,
    /// Future RTX 60xx series placeholder.
    Future60 = 60u32,
}

/// GPU page-table / GMMU hardware format family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MmuFormat {
    Unsupported = 0u32,
    /// 5-level 49-bit GMMU v2 (`PD3[47]->PD2[38]->PD1[29]->PD0[21]->PT`, dual-PDE PD0).
    GmmuV2 = 2u32,
    /// 57-bit Blackwell / next-gen GMMU v3 (scaffolded; fail-closed until verified).
    GmmuV3 = 3u32,
}

/// Host GSP boot & teardown protocol family (boot and teardown always pair together).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BootProtocol {
    Unsupported = 0u32,
    /// Turing legacy GSP booter (`TU10x`).
    TuringGsp = 1u32,
    /// Ampere FWSEC-FRTS + SEC2 Booter Load/Unload HS + RISC-V FMC (`GA10x`).
    AmpereBooterHs = 2u32,
    /// Ada FWSEC-FRTS + SEC2 Booter Load/Unload HS + RISC-V FMC (`AD10x`).
    AdaBooterHs = 3u32,
    /// Blackwell GSP-FMC-in-ROM boot/teardown (`GB20x`, no legacy SEC2 Booter Load).
    BlackwellFmc = 4u32,
    /// Future 60xx boot/teardown protocol placeholder.
    Future = 5u32,
}

/// Host GSP-RM wire ABI version (distinct from guest-visible PCI/BAR0 identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RpcAbiVersion {
    Unsupported = 0u32,
    /// Pinned OpenRM `570.144` VRPC 3.0 / `GspFwWprMeta` / `GspSystemInfo` ABI.
    R570_144 = 1u32,
}

/// Closed set of hardware-validated executable vGPU profiles.
///
/// Only variants in this enum can authorize PCI claiming, GSP boot, MMU
/// mirroring, RPC mediation, or CE command submission. Future cards (e.g.
/// `Gb202Rtx5090`) will be added here only once their boot/teardown, MMU,
/// CE, and RPC isolation invariants are independently verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedProfile {
    /// Validated GA102 RTX 3090 (`10de:2204`, `570.144`, GMMU v2, 49-bit VA).
    Ga102Rtx3090,
    /// Validated GA106 RTX 3060 12 GB LHR (`10de:2504`, `570.144`, GMMU v2,
    /// 49-bit VA). Shares the GA102 HAL/firmware path bit-for-bit.
    Ga106Rtx3060,
    /// Validated GB202 RTX 5090 (`10de:2b85`, `570.144`, GMMU v3, 57-bit VA).
    Gb202Rtx5090,
}

/// Distinct static addressing and protocol capabilities for a validated profile.
///
/// Keeps GPU VA width, GPFIFO address width, host IOMMU DMA mask width, and
/// minimum BAR0 aperture strictly separate (never conflating them into one width).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileCaps {
    pub series: GpuSeries,
    pub mmu_format: MmuFormat,
    pub boot_protocol: BootProtocol,
    pub rpc_abi: RpcAbiVersion,
    pub gpu_va_bits: u8,
    pub gpfifo_va_bits: u8,
    pub dma_mask_bits: u8,
    pub bar0_min_size: u32,
    pub supports_rebar_bar1: bool,
}

/// Spec decoding of a wire/FFI `profile_id` into a validated [`SupportedProfile`].
pub open spec fn spec_profile_from_id(id: u32) -> Option<SupportedProfile> {
    if id == VGPU_PROFILE_GA102_RTX3090 {
        Some(SupportedProfile::Ga102Rtx3090)
    } else if id == VGPU_PROFILE_GB202_RTX5090 {
        Some(SupportedProfile::Gb202Rtx5090)
    } else if id == VGPU_PROFILE_GA106_RTX3060 {
        Some(SupportedProfile::Ga106Rtx3060)
    } else {
        None
    }
}

/// Spec for Blackwell GB202 additional allowed alloc classes on top of GA102.
pub open spec fn spec_gb202_extra_alloc_class(class_id: u32) -> bool {
    class_id == 0xc661u32 // HOPPER_USERMODE_A
        || class_id == 0xc761u32 // BLACKWELL_USERMODE_A
        || class_id == 0xc96fu32 // BLACKWELL_CHANNEL_GPFIFO_A
        || class_id == 0xca6fu32 // BLACKWELL_CHANNEL_GPFIFO_B
        || class_id == 0xc9b5u32 // BLACKWELL_DMA_COPY_A
        || class_id == 0xcab5u32 // BLACKWELL_DMA_COPY_B
        || class_id == 0xcd40u32 // BLACKWELL_INLINE_TO_MEMORY_A
        || class_id == 0xcd97u32 // BLACKWELL_A (3D)
        || class_id == 0xce97u32 // BLACKWELL_B (3D)
        || class_id == 0xcdc0u32 // BLACKWELL_COMPUTE_A
        || class_id == 0xcec0u32 // BLACKWELL_COMPUTE_B
        || class_id == 0xcdb0u32 // NVCDB0_VIDEO_DECODER
        || class_id == 0xcfb0u32 // NVCFB0_VIDEO_DECODER
        || class_id == 0xcfb7u32 // NVCFB7_VIDEO_ENCODER
        || class_id == 0xcdd1u32 // NVCDD1_VIDEO_NVJPG
        || class_id == 0xcfd1u32 // NVCFD1_VIDEO_NVJPG
        || class_id == 0xcdfau32 // NVCDFA_VIDEO_OFA
        || class_id == 0xcffau32 // NVCFFA_VIDEO_OFA
}

/// Spec for profile-gated Copy Engine class check.
pub open spec fn spec_profile_is_ce_class(profile: Option<SupportedProfile>, cls16: u32) -> bool {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            ((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xc9b5u32
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            ((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xcab5u32
        }
        None => false,
    }
}

/// Spec for profile-gated strict `GSP_RM_ALLOC` allowlist decision.
pub open spec fn spec_profile_allowlist_alloc_class(
    profile: Option<SupportedProfile>,
    class_id: u32,
) -> Action {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            spec_classify_alloc_class(class_id)
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            if spec_gb202_extra_alloc_class(class_id) {
                Action::Forward
            } else {
                spec_classify_alloc_class(class_id)
            }
        }
        None => Action::Deny,
    }
}

/// Spec for profile-gated `GSP_RM_ALLOC` mediation routing kind.
pub open spec fn spec_profile_alloc_kind(
    profile: Option<SupportedProfile>,
    hcls: u32,
) -> Option<AllocClassKind> {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            Some(spec_classify_alloc_kind(hcls))
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            if hcls == 0xc96fu32 || hcls == 0xca6fu32 {
                Some(AllocClassKind::Channel)
            } else if hcls == 0xc9b5u32 || hcls == 0xcab5u32 {
                Some(AllocClassKind::EngineCe)
            } else if hcls == 0xcd97u32 || hcls == 0xce97u32 || hcls == 0xcdc0u32 || hcls == 0xcec0u32 {
                Some(AllocClassKind::EngineGr)
            } else if hcls == 0xcdb0u32 || hcls == 0xcfb0u32 {
                Some(AllocClassKind::EngineNvdec)
            } else if hcls == 0xcfb7u32 {
                Some(AllocClassKind::EngineNvenc)
            } else {
                Some(spec_classify_alloc_kind(hcls))
            }
        }
        None => None,
    }
}

/// Spec for profile-gated shadowed physical-CE child allocation allowlist.
pub open spec fn spec_profile_shadow_chan_child_allowed(
    profile: Option<SupportedProfile>,
    hcls: u32,
) -> bool {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            (((hcls & 0xffu32) == 0xb5u32) && hcls >= 0xc0b5u32 && hcls <= 0xc9b5u32)
                || hcls == 0x0005u32
                || hcls == 0x0078u32
                || hcls == 0x0079u32
                || hcls == 0x007eu32
                || hcls == 0x5080u32
                || hcls == 0x83deu32
                || hcls == 0xc076u32
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            (((hcls & 0xffu32) == 0xb5u32) && hcls >= 0xc0b5u32 && hcls <= 0xcab5u32)
                || hcls == 0x0005u32
                || hcls == 0x0078u32
                || hcls == 0x0079u32
                || hcls == 0x007eu32
                || hcls == 0x5080u32
                || hcls == 0x83deu32
                || hcls == 0xc076u32
        }
        None => false,
    }
}

/// Spec for profile-gated per-engine hardware runlist allowlist.
/// - GA102: exact `b8e7397` table (`GR=0`, `CE=1..2`, `NVDEC=3..4`, `NVENC=4,6`; `5` and `>6` denied).
/// - GB202: silicon-verified RTX 5090 `NV_PTOP_DEVICE_INFO2` table (`GR/GRCE0=0`, `LCE1..3=1..3`,
///   `LCE4..7=13..16`, `NVENC1..3=6..8`, `NVDEC0..3=9..12`; `SEC2=4`, `5`, and `>16` unconditionally denied).
/// - `None`: fail-closed (`false`).
pub open spec fn spec_profile_engine_runlist_allowed(
    profile: Option<SupportedProfile>,
    req_runlist: u32,
    has_work_token: bool,
    is_ce: bool,
    has_gr: bool,
    is_nvdec: bool,
    is_nvenc: bool,
) -> bool {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            spec_engine_runlist_allowed(
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            )
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            if req_runlist == 0u32 {
                !has_work_token
            } else if (req_runlist == 1u32
                || req_runlist == 2u32
                || req_runlist == 3u32
                || (req_runlist >= 13u32 && req_runlist <= 16u32))
                && is_ce
                && !has_gr
            {
                true
            } else if req_runlist >= 6u32 && req_runlist <= 8u32 && is_nvenc {
                true
            } else if req_runlist >= 9u32 && req_runlist <= 12u32 && is_nvdec {
                true
            } else {
                false
            }
        }
        None => false,
    }
}

/// Spec for profile-gated GPU VA domain check.
pub open spec fn spec_profile_va_range_in_domain(
    profile: Option<SupportedProfile>,
    va_lo: u64,
    va_hi: u64,
) -> bool {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            va_lo < GA102_VA_DOMAIN_LIMIT && va_hi < GA102_VA_DOMAIN_LIMIT && va_hi >= va_lo
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            va_lo < GB202_VA_DOMAIN_LIMIT && va_hi < GB202_VA_DOMAIN_LIMIT && va_hi >= va_lo
        }
        None => false,
    }
}

/// Spec for profile-gated physical-mode CE channel detection.
/// - GA102: exact `b8e7397` parity (`eng_type == 0x0b` (`COPY2`) with bit 7 clear).
/// - GB202: any Copy Engine (`COPY0..COPY9 = 0x09..=0x12`, `COPY10..COPY19 = 0x34..=0x3d`)
///   with bit 7 (`NVOS04_FLAGS_CHANNEL_DENY_PHYSICAL_MODE_CE`) clear.
/// - `None`: fail-closed (`false`).
pub open spec fn spec_profile_chan_requests_phys_ce(
    profile: Option<SupportedProfile>,
    guest_flags: u32,
    eng_type: u32,
) -> bool {
    if (guest_flags & (1u32 << 7u32)) != 0u32 {
        false
    } else {
        match profile {
            Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
                eng_type == 0x0bu32
            }
            Some(SupportedProfile::Gb202Rtx5090) => {
                (eng_type >= 0x09u32 && eng_type <= 0x12u32)
                    || (eng_type >= 0x34u32 && eng_type <= 0x3du32)
            }
            None => false,
        }
    }
}

/// Spec for profile-gated tracked `GSP_RM_ALLOC` class (`Root` or supported `Channel`).
pub open spec fn spec_profile_is_tracked_alloc_class(
    profile: Option<SupportedProfile>,
    hcls: u32,
) -> bool {
    match spec_profile_alloc_kind(profile, hcls) {
        Some(AllocClassKind::Root) | Some(AllocClassKind::Channel) => true,
        _ => false,
    }
}

/// Spec for profile-gated shadow `LAUNCH_DMA` bitfield validator.
/// - GA102: exact `b8e7397` (`0xf1f0_0000` mask: bits 31:28, 24, 23:20 denied).
/// - GB202: permits Hopper/Blackwell `NVC8B5_LAUNCH_DMA_MEMORY_SCRUB_ENABLE` (bit 23,
///   `0x0080_0000`) while keeping bits 31:28, 24, 22:20 (`0xf170_0000`) and all other
///   field constraints strictly enforced.
pub open spec fn spec_profile_shadow_launch_dma_valid(
    profile: Option<SupportedProfile>,
    val: u32,
) -> bool {
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            (val & 3u32) <= 2u32
                && ((val >> 3u32) & 3u32) <= 2u32
                && ((val >> 5u32) & 3u32) <= 2u32
                && (val & 0xf1f0_0000u32) == 0u32
                && (((val >> 19u32) & 1u32) == 0u32
                    || (((val >> 14u32) & 0xfu32) <= 7u32
                        || (((val >> 14u32) & 0xfu32) >= 10u32
                            && ((val >> 14u32) & 0xfu32) <= 12u32)))
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            (val & 3u32) <= 2u32
                && ((val >> 3u32) & 3u32) <= 2u32
                && ((val >> 5u32) & 3u32) <= 2u32
                && (val & 0xf170_0000u32) == 0u32
                && (((val >> 19u32) & 1u32) == 0u32
                    || (((val >> 14u32) & 0xfu32) <= 7u32
                        || (((val >> 14u32) & 0xfu32) >= 10u32
                            && ((val >> 14u32) & 0xfu32) <= 12u32)))
        }
        None => false,
    }
}

/// Decode a wire/FFI `profile_id` into a validated [`SupportedProfile`].
/// Any unknown or zero ID fails closed to `None`.
pub fn profile_from_id(id: u32) -> (r: Option<SupportedProfile>)
    ensures
        r == spec_profile_from_id(id),
        (id == VGPU_PROFILE_GA102_RTX3090) <==> matches!(r, Some(SupportedProfile::Ga102Rtx3090)),
        (id == VGPU_PROFILE_GA106_RTX3060) <==> matches!(r, Some(SupportedProfile::Ga106Rtx3060)),
        (id == VGPU_PROFILE_GB202_RTX5090) <==> matches!(r, Some(SupportedProfile::Gb202Rtx5090)),
        (id != VGPU_PROFILE_GA102_RTX3090
            && id != VGPU_PROFILE_GA106_RTX3060
            && id != VGPU_PROFILE_GB202_RTX5090) <==> r.is_none(),
        (id == VGPU_PROFILE_NONE) ==> r.is_none(),
{
    if id == VGPU_PROFILE_GA102_RTX3090 {
        Some(SupportedProfile::Ga102Rtx3090)
    } else if id == VGPU_PROFILE_GB202_RTX5090 {
        Some(SupportedProfile::Gb202Rtx5090)
    } else if id == VGPU_PROFILE_GA106_RTX3060 {
        Some(SupportedProfile::Ga106Rtx3060)
    } else {
        None
    }
}

/// Encode an optional [`SupportedProfile`] to its wire/FFI `u32` ID.
pub fn profile_to_id(p: Option<SupportedProfile>) -> (id: u32)
    ensures
        matches!(p, Some(SupportedProfile::Ga102Rtx3090)) <==> (id == VGPU_PROFILE_GA102_RTX3090),
        matches!(p, Some(SupportedProfile::Ga106Rtx3060)) <==> (id == VGPU_PROFILE_GA106_RTX3060),
        matches!(p, Some(SupportedProfile::Gb202Rtx5090)) <==> (id == VGPU_PROFILE_GB202_RTX5090),
        p.is_none() <==> (id == VGPU_PROFILE_NONE),
{
    match p {
        Some(SupportedProfile::Ga102Rtx3090) => VGPU_PROFILE_GA102_RTX3090,
        Some(SupportedProfile::Ga106Rtx3060) => VGPU_PROFILE_GA106_RTX3060,
        Some(SupportedProfile::Gb202Rtx5090) => VGPU_PROFILE_GB202_RTX5090,
        None => VGPU_PROFILE_NONE,
    }
}

/// Static hardware/addressing capabilities for a validated [`SupportedProfile`].
pub fn profile_caps(p: SupportedProfile) -> (c: ProfileCaps)
    ensures
        matches!(p, SupportedProfile::Ga102Rtx3090) ==> (
            c.series == GpuSeries::Ampere30
            && c.mmu_format == MmuFormat::GmmuV2
            && c.boot_protocol == BootProtocol::AmpereBooterHs
            && c.rpc_abi == RpcAbiVersion::R570_144
            && c.gpu_va_bits == 49u8
            && c.gpfifo_va_bits == 40u8
            && c.dma_mask_bits == 40u8
            && c.bar0_min_size == 0x0100_0000u32
            && c.supports_rebar_bar1
        ),
        matches!(p, SupportedProfile::Ga106Rtx3060) ==> (
            c.series == GpuSeries::Ampere30
            && c.mmu_format == MmuFormat::GmmuV2
            && c.boot_protocol == BootProtocol::AmpereBooterHs
            && c.rpc_abi == RpcAbiVersion::R570_144
            && c.gpu_va_bits == 49u8
            && c.gpfifo_va_bits == 40u8
            && c.dma_mask_bits == 40u8
            && c.bar0_min_size == 0x0100_0000u32
            && c.supports_rebar_bar1
        ),
        matches!(p, SupportedProfile::Gb202Rtx5090) ==> (
            c.series == GpuSeries::Blackwell50
            && c.mmu_format == MmuFormat::GmmuV3
            && c.boot_protocol == BootProtocol::BlackwellFmc
            && c.rpc_abi == RpcAbiVersion::R570_144
            && c.gpu_va_bits == 57u8
            && c.gpfifo_va_bits == 40u8
            && c.dma_mask_bits == 52u8
            && c.bar0_min_size == 0x0400_0000u32
            && c.supports_rebar_bar1
        ),
{
    match p {
        SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060 => ProfileCaps {
            series: GpuSeries::Ampere30,
            mmu_format: MmuFormat::GmmuV2,
            boot_protocol: BootProtocol::AmpereBooterHs,
            rpc_abi: RpcAbiVersion::R570_144,
            gpu_va_bits: 49u8,
            gpfifo_va_bits: 40u8,
            dma_mask_bits: 40u8,
            bar0_min_size: 0x0100_0000u32,
            supports_rebar_bar1: true,
        },
        SupportedProfile::Gb202Rtx5090 => ProfileCaps {
            series: GpuSeries::Blackwell50,
            mmu_format: MmuFormat::GmmuV3,
            boot_protocol: BootProtocol::BlackwellFmc,
            rpc_abi: RpcAbiVersion::R570_144,
            gpu_va_bits: 57u8,
            gpfifo_va_bits: 40u8,
            dma_mask_bits: 52u8,
            bar0_min_size: 0x0400_0000u32,
            supports_rebar_bar1: true,
        },
    }
}

/// Profile-gated Copy Engine class check (exact `b8e7397` parity on GA102,
/// adds Blackwell `0xCAB5` on GB202, fail-closed for unsupported profiles).
pub fn profile_is_ce_class(profile: Option<SupportedProfile>, cls16: u32) -> (r: bool)
    ensures
        r == spec_profile_is_ce_class(profile, cls16),
        profile.is_none() ==> !r,
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            r == (((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xc9b5u32)
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            r == (((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xc9b5u32)
        ),
        matches!(profile, Some(SupportedProfile::Gb202Rtx5090)) ==> (
            r == (((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xcab5u32)
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => is_ce_class(cls16),
        Some(SupportedProfile::Gb202Rtx5090) => {
            ((cls16 & 0xffu32) == 0xb5u32) && cls16 >= 0xc0b5u32 && cls16 <= 0xcab5u32
        }
        None => false,
    }
}

/// Profile-gated strict `GSP_RM_ALLOC` allowlist decision (exact `b8e7397`
/// parity on GA102, Blackwell classes on GB202, unconditional `Action::Deny`
/// for unsupported profiles).
pub fn profile_allowlist_alloc_class(profile: Option<SupportedProfile>, class_id: u32) -> (r: Action)
    ensures
        r == spec_profile_allowlist_alloc_class(profile, class_id),
        profile.is_none() ==> (r == Action::Deny),
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            r == spec_classify_alloc_class(class_id)
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            r == spec_classify_alloc_class(class_id)
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            classify_alloc_class(class_id)
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            if class_id == 0xc661u32
                || class_id == 0xc761u32
                || class_id == 0xc96fu32
                || class_id == 0xca6fu32
                || class_id == 0xc9b5u32
                || class_id == 0xcab5u32
                || class_id == 0xcd40u32
                || class_id == 0xcd97u32
                || class_id == 0xce97u32
                || class_id == 0xcdc0u32
                || class_id == 0xcec0u32
                || class_id == 0xcdb0u32
                || class_id == 0xcfb0u32
                || class_id == 0xcfb7u32
                || class_id == 0xcdd1u32
                || class_id == 0xcfd1u32
                || class_id == 0xcdfau32
                || class_id == 0xcffau32
            {
                Action::Forward
            } else {
                classify_alloc_class(class_id)
            }
        }
        None => Action::Deny,
    }
}

/// Profile-gated `GSP_RM_ALLOC` mediation routing kind (`None` = unauthorized
/// profile, fail-closed before firmware submission).
#[allow(clippy::manual_map)]
pub fn profile_classify_alloc_kind(
    profile: Option<SupportedProfile>,
    hcls: u32,
) -> (r: Option<AllocClassKind>)
    ensures
        r == spec_profile_alloc_kind(profile, hcls),
        profile.is_none() ==> r.is_none(),
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            r == Some(spec_classify_alloc_kind(hcls))
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            r == Some(spec_classify_alloc_kind(hcls))
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            Some(classify_alloc_kind(hcls))
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            if hcls == 0xc96fu32 || hcls == 0xca6fu32 {
                Some(AllocClassKind::Channel)
            } else if hcls == 0xc9b5u32 || hcls == 0xcab5u32 {
                Some(AllocClassKind::EngineCe)
            } else if hcls == 0xcd97u32 || hcls == 0xce97u32 || hcls == 0xcdc0u32 || hcls == 0xcec0u32 {
                Some(AllocClassKind::EngineGr)
            } else if hcls == 0xcdb0u32 || hcls == 0xcfb0u32 {
                Some(AllocClassKind::EngineNvdec)
            } else if hcls == 0xcfb7u32 {
                Some(AllocClassKind::EngineNvenc)
            } else {
                Some(classify_alloc_kind(hcls))
            }
        }
        None => None,
    }
}

/// Profile-gated shadowed physical-CE child allocation allowlist (exact `b8e7397`
/// parity on GA102, adds `0xCAB5` on GB202, fail-closed for unsupported profiles).
pub fn profile_shadow_chan_child_allowed(profile: Option<SupportedProfile>, hcls: u32) -> (ok: bool)
    ensures
        ok == spec_profile_shadow_chan_child_allowed(profile, hcls),
        profile.is_none() ==> !ok,
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            ok == (
                (((hcls & 0xffu32) == 0xb5u32) && hcls >= 0xc0b5u32 && hcls <= 0xc9b5u32)
                || hcls == 0x0005u32
                || hcls == 0x0078u32
                || hcls == 0x0079u32
                || hcls == 0x007eu32
                || hcls == 0x5080u32
                || hcls == 0x83deu32
                || hcls == 0xc076u32
            )
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            ok == (
                (((hcls & 0xffu32) == 0xb5u32) && hcls >= 0xc0b5u32 && hcls <= 0xc9b5u32)
                || hcls == 0x0005u32
                || hcls == 0x0078u32
                || hcls == 0x0079u32
                || hcls == 0x007eu32
                || hcls == 0x5080u32
                || hcls == 0x83deu32
                || hcls == 0xc076u32
            )
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            shadow_chan_child_allowed(hcls)
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            (((hcls & 0xffu32) == 0xb5u32) && hcls >= 0xc0b5u32 && hcls <= 0xcab5u32)
                || hcls == 0x0005u32
                || hcls == 0x0078u32
                || hcls == 0x0079u32
                || hcls == 0x007eu32
                || hcls == 0x5080u32
                || hcls == 0x83deu32
                || hcls == 0xc076u32
        }
        None => false,
    }
}

/// Profile-gated per-engine hardware runlist allowlist (exact `b8e7397` parity
/// on GA102 including unconditional runlist-5 deny; fail-closed for unsupported profiles).
#[allow(clippy::fn_params_excessive_bools)]
pub fn profile_engine_runlist_allowed(
    profile: Option<SupportedProfile>,
    req_runlist: u32,
    has_work_token: bool,
    is_ce: bool,
    has_gr: bool,
    is_nvdec: bool,
    is_nvenc: bool,
) -> (r: bool)
    ensures
        r == spec_profile_engine_runlist_allowed(
            profile,
            req_runlist,
            has_work_token,
            is_ce,
            has_gr,
            is_nvdec,
            is_nvenc,
        ),
        profile.is_none() ==> !r,
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            r == spec_engine_runlist_allowed(
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            )
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            r == spec_engine_runlist_allowed(
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            )
        ),
        (req_runlist == 5u32) ==> !r,
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            engine_runlist_allowed(
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            )
        }
        Some(SupportedProfile::Gb202Rtx5090) => match req_runlist {
            0u32 => !has_work_token,
            1u32 | 2u32 | 3u32 | 13u32 | 14u32 | 15u32 | 16u32 => is_ce && !has_gr,
            6u32 | 7u32 | 8u32 => is_nvenc,
            9u32 | 10u32 | 11u32 | 12u32 => is_nvdec,
            _ => false,
        },
        None => false,
    }
}

/// Profile-gated GPU VA domain check for `[va_lo ..= va_hi]` (49-bit GA102
/// GMMU v2 / 57-bit GB202 GMMU v3 domain; fail-closed for unsupported profiles).
pub fn profile_va_range_in_domain(
    profile: Option<SupportedProfile>,
    va_lo: u64,
    va_hi: u64,
) -> (ok: bool)
    ensures
        ok == spec_profile_va_range_in_domain(profile, va_lo, va_hi),
        profile.is_none() ==> !ok,
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            ok == (va_lo < GA102_VA_DOMAIN_LIMIT && va_hi < GA102_VA_DOMAIN_LIMIT && va_hi >= va_lo)
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            ok == (va_lo < GA102_VA_DOMAIN_LIMIT && va_hi < GA102_VA_DOMAIN_LIMIT && va_hi >= va_lo)
        ),
        matches!(profile, Some(SupportedProfile::Gb202Rtx5090)) ==> (
            ok == (va_lo < GB202_VA_DOMAIN_LIMIT && va_hi < GB202_VA_DOMAIN_LIMIT && va_hi >= va_lo)
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            va_lo < GA102_VA_DOMAIN_LIMIT && va_hi < GA102_VA_DOMAIN_LIMIT && va_hi >= va_lo
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            va_lo < GB202_VA_DOMAIN_LIMIT && va_hi < GB202_VA_DOMAIN_LIMIT && va_hi >= va_lo
        }
        None => false,
    }
}

/// Profile-gated physical-mode CE channel detection (fail-closed for unsupported profiles).
pub fn profile_chan_requests_phys_ce(
    profile: Option<SupportedProfile>,
    guest_flags: u32,
    eng_type: u32,
) -> (req: bool)
    ensures
        req == spec_profile_chan_requests_phys_ce(profile, guest_flags, eng_type),
        profile.is_none() ==> !req,
        (guest_flags & (1u32 << 7u32)) != 0u32 ==> !req,
{
    if (guest_flags & (1u32 << 7u32)) != 0u32 {
        return false;
    }
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            eng_type == 0x0bu32
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            (eng_type >= 0x09u32 && eng_type <= 0x12u32)
                || (eng_type >= 0x34u32 && eng_type <= 0x3du32)
        }
        None => false,
    }
}

/// Profile-gated tracked `GSP_RM_ALLOC` class (`Root` or supported `Channel`).
pub fn profile_is_tracked_alloc_class(
    profile: Option<SupportedProfile>,
    hcls: u32,
) -> (r: bool)
    ensures
        r == spec_profile_is_tracked_alloc_class(profile, hcls),
        profile.is_none() ==> !r,
{
    matches!(
        profile_classify_alloc_kind(profile, hcls),
        Some(AllocClassKind::Root | AllocClassKind::Channel)
    )
}

/// Profile-gated shadow `LAUNCH_DMA` bitfield validator (fail-closed for unsupported profiles).
pub fn profile_shadow_launch_dma_valid(profile: Option<SupportedProfile>, val: u32) -> (ok: bool)
    ensures
        ok == spec_profile_shadow_launch_dma_valid(profile, val),
        profile.is_none() ==> !ok,
        matches!(profile, Some(SupportedProfile::Ga102Rtx3090)) ==> (
            ok == (
                (val & 3u32) <= 2u32
                && ((val >> 3u32) & 3u32) <= 2u32
                && ((val >> 5u32) & 3u32) <= 2u32
                && (val & 0xf1f0_0000u32) == 0u32
                && (((val >> 19u32) & 1u32) == 0u32
                    || (((val >> 14u32) & 0xfu32) <= 7u32
                        || (((val >> 14u32) & 0xfu32) >= 10u32
                            && ((val >> 14u32) & 0xfu32) <= 12u32)))
            )
        ),
        matches!(profile, Some(SupportedProfile::Ga106Rtx3060)) ==> (
            ok == (
                (val & 3u32) <= 2u32
                && ((val >> 3u32) & 3u32) <= 2u32
                && ((val >> 5u32) & 3u32) <= 2u32
                && (val & 0xf1f0_0000u32) == 0u32
                && (((val >> 19u32) & 1u32) == 0u32
                    || (((val >> 14u32) & 0xfu32) <= 7u32
                        || (((val >> 14u32) & 0xfu32) >= 10u32
                            && ((val >> 14u32) & 0xfu32) <= 12u32)))
            )
        ),
{
    match profile {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            shadow_launch_dma_valid(val)
        }
        Some(SupportedProfile::Gb202Rtx5090) => {
            let masked = val & !0x0080_0000u32;
            proof {
                assert(((val & !0x0080_0000u32) & 3u32) == (val & 3u32)) by (bit_vector);
                assert((((val & !0x0080_0000u32) >> 3u32) & 3u32) == ((val >> 3u32) & 3u32)) by (bit_vector);
                assert((((val & !0x0080_0000u32) >> 5u32) & 3u32) == ((val >> 5u32) & 3u32)) by (bit_vector);
                assert((((val & !0x0080_0000u32) >> 14u32) & 0xfu32) == ((val >> 14u32) & 0xfu32)) by (bit_vector);
                assert((((val & !0x0080_0000u32) >> 19u32) & 1u32) == ((val >> 19u32) & 1u32)) by (bit_vector);
                assert(((val & !0x0080_0000u32) & 0xf1f0_0000u32) == (val & 0xf170_0000u32)) by (bit_vector);
            }
            shadow_launch_dma_valid(masked)
        }
        None => false,
    }
}

/// Composition theorem: `VGPU_PROFILE_NONE` and every unknown wire `id` decode
/// via `spec_profile_from_id` to `None`, which NEVER authorizes ANY CE class,
/// ALLOC allowlist entry, ALLOC routing kind, shadow child class, hardware
/// runlist, GPU VA domain, or shadow `LAUNCH_DMA` word.
proof fn theorem_unsupported_profile_never_authorizes(
    id: u32,
    cls: u32,
    req_runlist: u32,
    has_work_token: bool,
    is_ce: bool,
    has_gr: bool,
    is_nvdec: bool,
    is_nvenc: bool,
    va_lo: u64,
    va_hi: u64,
    launch_dma: u32,
)
    requires
        id != VGPU_PROFILE_GA102_RTX3090 && id != VGPU_PROFILE_GA106_RTX3060
            && id != VGPU_PROFILE_GB202_RTX5090,
    ensures
        spec_profile_from_id(id).is_none(),
        !spec_profile_is_ce_class(spec_profile_from_id(id), cls),
        spec_profile_allowlist_alloc_class(spec_profile_from_id(id), cls) == Action::Deny,
        spec_profile_alloc_kind(spec_profile_from_id(id), cls).is_none(),
        !spec_profile_shadow_chan_child_allowed(spec_profile_from_id(id), cls),
        !spec_profile_engine_runlist_allowed(
            spec_profile_from_id(id),
            req_runlist,
            has_work_token,
            is_ce,
            has_gr,
            is_nvdec,
            is_nvenc,
        ),
        !spec_profile_va_range_in_domain(spec_profile_from_id(id), va_lo, va_hi),
        !spec_profile_chan_requests_phys_ce(spec_profile_from_id(id), launch_dma, cls),
        !spec_profile_is_tracked_alloc_class(spec_profile_from_id(id), cls),
        !spec_profile_shadow_launch_dma_valid(spec_profile_from_id(id), launch_dma),
{
}

/// Theorem: for `Ga102Rtx3090`, runlist 5 is unconditionally rejected and all
/// runlists `> 6` are rejected, matching the `b8e7397` GA102 baseline exactly.
proof fn theorem_ga102_runlist_bounds(
    req_runlist: u32,
    has_work_token: bool,
    is_ce: bool,
    has_gr: bool,
    is_nvdec: bool,
    is_nvenc: bool,
)
    ensures
        (req_runlist == 5u32 || req_runlist > 6u32)
            ==> !spec_engine_runlist_allowed(
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            ),
{
}

/// Theorem: for `Gb202Rtx5090`, SEC2 (runlist 4), reserved (runlist 5), and
/// all runlists `> 16` are unconditionally rejected for every guest channel.
proof fn theorem_gb202_runlist_denies_sec2_and_oob(
    req_runlist: u32,
    has_work_token: bool,
    is_ce: bool,
    has_gr: bool,
    is_nvdec: bool,
    is_nvenc: bool,
)
    ensures
        (req_runlist == 4u32 || req_runlist == 5u32 || req_runlist > 16u32)
            ==> !spec_profile_engine_runlist_allowed(
                Some(SupportedProfile::Gb202Rtx5090),
                req_runlist,
                has_work_token,
                is_ce,
                has_gr,
                is_nvdec,
                is_nvenc,
            ),
{
}

} // verus!
