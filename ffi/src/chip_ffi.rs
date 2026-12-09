//! Audited `#![no_std]` C ABI for early PCI candidate admission, silicon
//! identity detection (`BOOT_0` + `BOOT_42`), static chip descriptors, and
//! fixed firmware manifests (PR #5).
//!
//! All `unsafe` operations are confined to explicit pointer-validated blocks.
//! Every unsupported or contradictory input fails closed with `profile_id == 0`
//! (`VGPU_PROFILE_NONE`) and `VGPU_ERR_UNSUPPORTED` (`-EOPNOTSUPP`) or
//! `VGPU_ERR_PRI` (`-EIO`).

#![allow(unsafe_code, missing_docs, clippy::doc_markdown, clippy::as_conversions)]

use core::ptr;

use vgpu_core::arch::{
    VGPU_PROFILE_GA102_RTX3090, VGPU_PROFILE_GA106_RTX3060, VGPU_PROFILE_GB202_RTX5090,
    VGPU_PROFILE_NONE, profile_to_id,
};
use vgpu_hw::chip::{
    ChipDetectError, ChipProbeInput, RegReadState, detect_chip, firmware_manifest_for_id,
    pci_is_supported_candidate,
};

use crate::{VGPU_ERR_INVAL, VGPU_ERR_PRI, VGPU_ERR_UNSUPPORTED, VGPU_OK};

/// Register-read state tag: register was not read.
pub const VGPU_REG_STATE_UNREAD: u32 = 0;
/// Register-read state tag: read failed or bus error.
pub const VGPU_REG_STATE_FAILED: u32 = 1;
/// Register-read state tag: raw 32-bit value is present in `*_raw`.
pub const VGPU_REG_STATE_VALID: u32 = 2;

/// Wire/FFI `profile_id` representing zero executable authority.
pub const VGPU_CHIP_PROFILE_NONE: u32 = VGPU_PROFILE_NONE;
/// Wire/FFI `profile_id` for the validated GA102 RTX 3090 (`570.144`) profile.
pub const VGPU_CHIP_PROFILE_GA102_RTX3090: u32 = VGPU_PROFILE_GA102_RTX3090;
/// Wire/FFI `profile_id` for the validated GB202 RTX 5090 (`570.144`) profile.
pub const VGPU_CHIP_PROFILE_GB202_RTX5090: u32 = VGPU_PROFILE_GB202_RTX5090;
/// Wire/FFI `profile_id` for the validated GA106 RTX 3060 12 GB LHR (`570.144`) profile.
pub const VGPU_CHIP_PROFILE_GA106_RTX3060: u32 = VGPU_PROFILE_GA106_RTX3060;

/// Wire/FFI firmware manifest ID: no manifest (unsupported chip).
pub const VGPU_FW_MANIFEST_NONE: u32 = 0;
/// Wire/FFI firmware manifest ID: GA102 `570.144`.
pub const VGPU_FW_MANIFEST_GA102_570_144: u32 = 1;
/// Wire/FFI firmware manifest ID: GB202 `570.144`.
pub const VGPU_FW_MANIFEST_GB202_570_144: u32 = 2;

/// Fixed-width probe input passed by C after BAR0 is mapped read-only.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VgpuChipProbeV1 {
    pub pci_vendor: u16,
    pub pci_device: u16,
    /// `VGPU_REG_STATE_*` for `NV_PMC_BOOT_0` (`0x0000`).
    pub boot0_state: u32,
    pub boot0_raw: u32,
    /// `VGPU_REG_STATE_*` for `NV_PMC_BOOT_42` (`0x0a00`).
    pub boot42_state: u32,
    pub boot42_raw: u32,
}

/// Fixed-width validated chip descriptor returned to C upon admission.
///
/// `profile_id == VGPU_CHIP_PROFILE_NONE (0)` unconditionally denotes zero
/// executable authority. Only registers actively consumed by C are exported.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VgpuChipInfoV1 {
    pub profile_id: u32,
    pub chip_id: u32,
    pub series: u32,
    pub mmu_format: u32,
    pub boot_protocol: u32,
    pub rpc_abi: u32,
    pub fw_manifest_id: u32,
    pub bar0_min_size: u32,
    pub gpu_va_bits: u8,
    pub gpfifo_va_bits: u8,
    pub dma_mask_bits: u8,
    pub supports_rebar_bar1: u8,
    pub reg_pmc_boot_0: u32,
    pub reg_pmc_boot_42: u32,
    pub reg_pbus_bar0_window: u32,
    pub reg_pramin_base: u32,
    pub pramin_size: u32,
    pub reg_local_memory_range: u32,
    pub reg_usable_fb_size_mb: u32,
    pub reg_wpr2_addr_lo: u32,
    pub reg_wpr2_addr_hi: u32,
    pub reg_gfw_boot_progress: u32,
    pub reg_fuse_gsp_debug_dis: u32,
    pub reg_gsp_ucode_fuse0: u32,
    pub reg_sec2_ucode_fuse0: u32,
    pub reg_gsp_riscv_cpuctl: u32,
    pub reg_vf_doorbell: u32,
    pub reg_mmu_inv_lo: u32,
    pub reg_mmu_inv_hi: u32,
    pub reg_mmu_inv_trigger: u32,
    pub mmu_inv_trigger_val: u32,
    pub guest_pci_vendor: u16,
    pub guest_pci_device: u16,
    pub guest_pci_subsys_vendor: u16,
    pub guest_pci_subsys_device: u16,
    pub guest_pci_rev: u8,
    pub pad0: [u8; 3],
}

/// Fixed-width NUL-terminated firmware filenames resolved from a validated
/// `fw_manifest_id` (eliminating hardcoded GA102 firmware strings in C).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuChipFwPathsV1 {
    pub gsp: [u8; 64],
    pub bootloader: [u8; 64],
    pub booter_load: [u8; 64],
    pub booter_unload: [u8; 64],
    pub fmc: [u8; 64],
    pub has_booter_load: u32,
    pub has_booter_unload: u32,
    pub has_fmc: u32,
}

impl Default for VgpuChipFwPathsV1 {
    fn default() -> Self {
        Self {
            gsp: [0u8; 64],
            bootloader: [0u8; 64],
            booter_load: [0u8; 64],
            booter_unload: [0u8; 64],
            fmc: [0u8; 64],
            has_booter_load: 0,
            has_booter_unload: 0,
            has_fmc: 0,
        }
    }
}

fn decode_reg_state(state_tag: u32, raw: u32) -> Option<RegReadState> {
    match state_tag {
        VGPU_REG_STATE_UNREAD => Some(RegReadState::Unread),
        VGPU_REG_STATE_FAILED => Some(RegReadState::ReadFailed),
        VGPU_REG_STATE_VALID => Some(RegReadState::Valid(raw)),
        _ => None,
    }
}

fn copy_cstr_64(dst: &mut [u8; 64], src: &str) -> bool {
    let bytes = src.as_bytes();
    if bytes.len() >= dst.len() {
        return false;
    }
    *dst = [0u8; 64];
    let Some(head) = dst.get_mut(..bytes.len()) else {
        return false;
    };
    head.copy_from_slice(bytes);
    true
}

/// Pure early PCI prefilter called immediately after BDF lookup and BEFORE
/// power management, driver unbind, BAR1 resize, or MMIO access.
///
/// Returns `VGPU_OK` iff `(pci_vendor, pci_device)` is an enabled candidate in
/// this build (`10de:2204` in PR #5); otherwise returns `VGPU_ERR_UNSUPPORTED`
/// (`-EOPNOTSUPP`).
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_pci_candidate_v1(pci_vendor: u16, pci_device: u16) -> i32 {
    if pci_is_supported_candidate(pci_vendor, pci_device) {
        VGPU_OK
    } else {
        VGPU_ERR_UNSUPPORTED
    }
}

/// Validate PCI candidate and `NV_PMC_BOOT_0` + `NV_PMC_BOOT_42` silicon
/// identity, populating `*out` on success or zeroing `*out` (`profile_id == 0`)
/// on any failure.
///
/// # Safety
/// Non-null `in_probe` must point to a readable aligned `VgpuChipProbeV1`;
/// non-null `out_info` must point to a writable aligned `VgpuChipInfoV1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chip_detect_v1(
    in_probe: *const VgpuChipProbeV1,
    out_info: *mut VgpuChipInfoV1,
) -> i32 {
    if !out_info.is_null() && out_info.is_aligned() {
        // SAFETY: Validated non-null and aligned; zero-init guarantees profile_id == 0 on error.
        unsafe { ptr::write(out_info, VgpuChipInfoV1::default()) };
    }
    if in_probe.is_null() || !in_probe.is_aligned() || out_info.is_null() || !out_info.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Non-null and aligned `in_probe` validated above.
    let raw_in = unsafe { ptr::read(in_probe) };
    let (Some(boot0), Some(boot42)) = (
        decode_reg_state(raw_in.boot0_state, raw_in.boot0_raw),
        decode_reg_state(raw_in.boot42_state, raw_in.boot42_raw),
    ) else {
        return VGPU_ERR_INVAL;
    };

    let det = match detect_chip(&ChipProbeInput {
        pci_vendor: raw_in.pci_vendor,
        pci_device: raw_in.pci_device,
        boot0,
        boot42,
    }) {
        Ok(d) => d,
        Err(ChipDetectError::InvalidRegisterRead) => return VGPU_ERR_PRI,
        Err(
            ChipDetectError::UnsupportedPciId
            | ChipDetectError::MissingIdentity
            | ChipDetectError::ContradictoryIdentity
            | ChipDetectError::UnsupportedSilicon(_),
        ) => return VGPU_ERR_UNSUPPORTED,
    };

    let info = VgpuChipInfoV1 {
        profile_id: profile_to_id(Some(det.profile)),
        chip_id: det.descriptor.chip_id as u32,
        series: det.descriptor.series as u32,
        mmu_format: det.caps.mmu_format as u32,
        boot_protocol: det.caps.boot_protocol as u32,
        rpc_abi: det.caps.rpc_abi as u32,
        fw_manifest_id: det.descriptor.fw_manifest as u32,
        bar0_min_size: det.caps.bar0_min_size,
        gpu_va_bits: det.caps.gpu_va_bits,
        gpfifo_va_bits: det.caps.gpfifo_va_bits,
        dma_mask_bits: det.caps.dma_mask_bits,
        supports_rebar_bar1: u8::from(det.caps.supports_rebar_bar1),
        reg_pmc_boot_0: det.regs.pmc_boot_0,
        reg_pmc_boot_42: det.regs.pmc_boot_42,
        reg_pbus_bar0_window: det.regs.pbus_bar0_window,
        reg_pramin_base: det.regs.pramin_base,
        pramin_size: det.regs.pramin_size,
        reg_local_memory_range: det.regs.local_memory_range,
        reg_usable_fb_size_mb: det.regs.usable_fb_size_mb,
        reg_wpr2_addr_lo: det.regs.wpr2_addr_lo,
        reg_wpr2_addr_hi: det.regs.wpr2_addr_hi,
        reg_gfw_boot_progress: det.regs.gfw_boot_progress,
        reg_fuse_gsp_debug_dis: det.regs.fuse_gsp_debug_dis,
        reg_gsp_ucode_fuse0: det.regs.gsp_ucode_fuse0,
        reg_sec2_ucode_fuse0: det.regs.sec2_ucode_fuse0,
        reg_gsp_riscv_cpuctl: det.regs.gsp_riscv_cpuctl,
        reg_vf_doorbell: det.regs.vf_doorbell,
        reg_mmu_inv_lo: det.regs.mmu_inv_lo,
        reg_mmu_inv_hi: det.regs.mmu_inv_hi,
        reg_mmu_inv_trigger: det.regs.mmu_inv_trigger,
        mmu_inv_trigger_val: det.regs.mmu_inv_trigger_val,
        guest_pci_vendor: det.guest_id.pci_vendor,
        guest_pci_device: det.guest_id.pci_device,
        guest_pci_subsys_vendor: det.guest_id.pci_subsys_vendor,
        guest_pci_subsys_device: det.guest_id.pci_subsys_device,
        guest_pci_rev: det.guest_id.pci_rev,
        pad0: [0u8; 3],
    };
    // SAFETY: `out_info` validated non-null and aligned above.
    unsafe { ptr::write(out_info, info) };
    VGPU_OK
}

/// Populate fixed NUL-terminated firmware paths for a validated
/// `fw_manifest_id`. Fails closed with `VGPU_ERR_UNSUPPORTED` and zeroed `*out`
/// for `VGPU_FW_MANIFEST_NONE` or any unknown ID.
///
/// # Safety
/// Non-null `out_paths` must point to a writable aligned `VgpuChipFwPathsV1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_chip_fw_paths_v1(
    fw_manifest_id: u32,
    out_paths: *mut VgpuChipFwPathsV1,
) -> i32 {
    if !out_paths.is_null() && out_paths.is_aligned() {
        // SAFETY: Validated non-null and aligned.
        unsafe { ptr::write(out_paths, VgpuChipFwPathsV1::default()) };
    }
    if out_paths.is_null() || !out_paths.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Some(mf) = firmware_manifest_for_id(fw_manifest_id) else {
        return VGPU_ERR_UNSUPPORTED;
    };
    let mut paths = VgpuChipFwPathsV1::default();
    if !copy_cstr_64(&mut paths.gsp, mf.gsp) || !copy_cstr_64(&mut paths.bootloader, mf.bootloader) {
        return VGPU_ERR_INVAL;
    }
    if let Some(load) = mf.booter_load {
        if !copy_cstr_64(&mut paths.booter_load, load) {
            return VGPU_ERR_INVAL;
        }
        paths.has_booter_load = 1;
    }
    if let Some(unload) = mf.booter_unload {
        if !copy_cstr_64(&mut paths.booter_unload, unload) {
            return VGPU_ERR_INVAL;
        }
        paths.has_booter_unload = 1;
    }
    if let Some(fmc) = mf.fmc {
        if !copy_cstr_64(&mut paths.fmc, fmc) {
            return VGPU_ERR_INVAL;
        }
        paths.has_fmc = 1;
    }
    // SAFETY: `out_paths` validated non-null and aligned above.
    unsafe { ptr::write(out_paths, paths) };
    VGPU_OK
}
