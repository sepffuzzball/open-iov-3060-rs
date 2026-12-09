//! C ABI exports for GA102 (`570.144`) firmware/VBIOS parsing, WPR/system-info
//! ABI encoding, real-silicon BROM DMA boot/teardown, and raw host RPC framing.

use core::ptr;

use vgpu_core::arch::{SupportedProfile, profile_from_id};
use vgpu_hw::fw::{
    BromParams, FwsecV3Desc, build_nvfw_booter_image, encode_frts_cmd, encode_sb_cmd,
    parse_elf_gsp_sections, parse_elf_gsp_sections_for_sig, parse_nvfw_booter,
    parse_riscv_bootloader, parse_vbios_fwsec_v3, patch_fwsec_dmem_cmd, read_vbios_from_prom,
    stage_fwsec_v3_image,
};
use vgpu_hw::ga102::{FWSEC_CMD_FRTS, FWSEC_CMD_SB, WprLayout, decode_hsfw_fuse_version};
use vgpu_hw::gb202::{
    GB202_GSP_SIG_SECTION, encode_gb202_wpr_meta, encode_gsp_fmc_boot_params, parse_fmc_elf,
};
use vgpu_hw::rpc_codec::decode_record;
use vgpu_hw::wpr::{
    BootloaderOffsets, Gb202SystemInfoExt, GspSystemInfoParams, WPR_META_SIZE, WprSysmemAddrs,
    encode_default_registry, encode_gb202_registry, encode_gb202_system_info, encode_gsp_args,
    encode_gsp_fw_wpr_meta, encode_gsp_system_info, encode_libos_args, encode_libos_args_v3,
};

use crate::{
    CClock, CMmio, CQueue, VGPU_ERR_BUF_TOO_SMALL, VGPU_ERR_INVAL, VGPU_ERR_PRI,
    VGPU_ERR_UNSUPPORTED, VGPU_OK, VgpuClockOps, VgpuHostBoot, VgpuMmioOps, VgpuQueueOps,
    VgpuWprLayout, fsm_mut, map_hw_error,
};

// ---------------------------------------------------------------------------
// C ABI structs for M3.1 firmware / BROM / system info
// ---------------------------------------------------------------------------

/// C-layout mirror of [`BromParams`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuBromParams {
    /// Byte offset of HS code inside the staged DMA image.
    pub code_off: u32,
    /// Size in bytes of the secure IMEM transfer.
    pub imem_size: u32,
    /// Falcon physical IMEM destination offset.
    pub imem_pa: u32,
    /// Falcon virtual IMEM base (also written to `BOOTVEC`).
    pub imem_va: u32,
    /// Byte offset of DMEM data inside the staged DMA image.
    pub data_off: u32,
    /// Size in bytes of the non-secure DMEM transfer.
    pub dmem_size: u32,
    /// Falcon physical DMEM destination offset.
    pub dmem_pa: u32,
    /// Falcon virtual DMEM tag (`0xffff_ffff` when unused).
    pub dmem_va: u32,
    /// DMEM offset of the RSA3K signature (`BROM_PARAADDR(0)`).
    pub sig_dmem_addr: u32,
    /// BROM ucode ID (`BROM_CURR_UCODE_ID`).
    pub ucode_id: u32,
    /// BROM engine ID mask (`BROM_ENGIDMASK`).
    pub engine_id_mask: u32,
}

/// C-layout mirror of [`vgpu_hw::fw::GspElfSections`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuElfSections {
    /// Offset of `.fwimage` inside `gsp-570.144.bin`.
    pub fwimage_off: u64,
    /// Size of `.fwimage` in bytes.
    pub fwimage_size: u64,
    /// Offset of `.fwsignature_ga10x` inside `gsp-570.144.bin`.
    pub sig_off: u64,
    /// Size of `.fwsignature_ga10x` (`0x1000`).
    pub sig_size: u64,
}

/// C-layout mirror of [`vgpu_hw::fw::RiscvBootDesc`] fields used by the loader.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuRiscvBootDesc {
    /// Descriptor version (`5` on GA102 `570.144`).
    pub version: u32,
    /// `app_version` written to `GSP FALCON_OS`.
    pub app_version: u32,
    /// Manifest offset in FMC image.
    pub manifest_off: u32,
    /// Monitor data offset in FMC image.
    pub monitor_data_off: u32,
    /// Monitor code offset in FMC image.
    pub monitor_code_off: u32,
    /// Offset of the raw FMC image inside `bootloader-570.144.bin`.
    pub image_off: u32,
    /// Size in bytes of the raw FMC image (`0x6000`).
    pub image_size: u32,
}

/// C-layout mirror of [`FwsecV3Desc`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuFwsecV3Desc {
    /// FWSEC application ID (`0x85` prod).
    pub app_id: u32,
    /// Target ID.
    pub target_id: u32,
    /// Offset of descriptor inside copied VBIOS ROM.
    pub desc_offset: u32,
    /// Descriptor + signature block size.
    pub desc_size: u32,
    /// Stored ucode image size.
    pub stored_size: u32,
    /// 256-byte-aligned staging size.
    pub image_size: u32,
    /// PKC RSA3K signature offset inside DMEM.
    pub pkc_data_off: u32,
    /// DMEM-mapper interface offset inside DMEM.
    pub interface_off: u32,
    /// Physical IMEM base.
    pub imem_phys_base: u32,
    /// IMEM load size.
    pub imem_load_size: u32,
    /// Virtual IMEM base (`BOOTVEC`).
    pub imem_virt_base: u32,
    /// Physical DMEM base.
    pub dmem_phys_base: u32,
    /// DMEM load size.
    pub dmem_load_size: u32,
    /// Signature block offset inside copied VBIOS ROM.
    pub sig_offset: u32,
    /// Signature block total size.
    pub sig_total: u32,
    /// BROM engine ID mask.
    pub engine_id_mask: u16,
    /// Bitmask of signed fuse versions.
    pub sig_versions: u16,
    /// BROM ucode ID.
    pub ucode_id: u8,
    /// Number of RSA3K signatures.
    pub sig_count: u8,
    /// Explicit padding.
    pub reserved: [u8; 2],
}

/// C-layout mirror of [`GspSystemInfoParams`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuSystemInfoParams {
    /// Physical BAR0 address.
    pub gpu_phys_addr: u64,
    /// Physical BAR1 address.
    pub gpu_phys_fb_addr: u64,
    /// Physical BAR3 address.
    pub gpu_phys_inst_addr: u64,
    /// Encoded `(domain << 32) | (bus << 8) | slot`.
    pub nv_domain_bus_device_func: u64,
    /// `TASK_SIZE`.
    pub max_user_va: u64,
    /// CL PDB properties mask.
    pub cl_pdb_properties: u64,
    /// Host `PAGE_SIZE`.
    pub host_page_size: u64,
    /// Raw PCI config dword at `0x00`.
    pub pci_device_id: u32,
    /// Raw PCI config dword at `0x2c`.
    pub pci_sub_device_id: u32,
    /// PCI revision ID.
    pub pci_revision_id: u32,
    /// Upstream bridge L1SS CTL1.
    pub chipset_l1ss_enable: u32,
    /// GPU `PCI_EXP_LNKCAP`.
    pub pcie_config_reg_link_cap: u32,
    /// `1` if behind upstream bridge.
    pub b_gpu_behind_bridge: u8,
    /// `1` if FLR supported.
    pub b_flr_supported: u8,
    /// `1` if upstream lacks ASPM L0s.
    pub b_upstream_l0s_unsupported: u8,
    /// `1` if upstream lacks ASPM L1.
    pub b_upstream_l1_unsupported: u8,
    /// `1` if upstream address valid.
    pub upstream_address_valid: u8,
    /// `1` if primary VGA device.
    pub b_is_primary: u8,
    /// Packed first host bridge bus info.
    pub fhb_bus_info: [u8; 10],
    /// Packed chipset ID info.
    pub chipset_id_info: [u8; 10],
    /// Explicit padding.
    pub reserved: [u8; 2],
}

const fn brom_to_c(p: BromParams) -> VgpuBromParams {
    VgpuBromParams {
        code_off: p.code_off,
        imem_size: p.imem_size,
        imem_pa: p.imem_pa,
        imem_va: p.imem_va,
        data_off: p.data_off,
        dmem_size: p.dmem_size,
        dmem_pa: p.dmem_pa,
        dmem_va: p.dmem_va,
        sig_dmem_addr: p.sig_dmem_addr,
        ucode_id: p.ucode_id,
        engine_id_mask: p.engine_id_mask,
    }
}

const fn brom_from_c(p: VgpuBromParams) -> BromParams {
    BromParams {
        code_off: p.code_off,
        imem_size: p.imem_size,
        imem_pa: p.imem_pa,
        imem_va: p.imem_va,
        data_off: p.data_off,
        dmem_size: p.dmem_size,
        dmem_pa: p.dmem_pa,
        dmem_va: p.dmem_va,
        sig_dmem_addr: p.sig_dmem_addr,
        ucode_id: p.ucode_id,
        engine_id_mask: p.engine_id_mask,
    }
}

const fn wpr_layout_from_c(l: VgpuWprLayout) -> WprLayout {
    WprLayout {
        fb_bytes: l.fb_bytes,
        non_wpr_heap_offset: l.non_wpr_heap_offset,
        non_wpr_heap_size: l.non_wpr_heap_size,
        wpr_start: l.wpr_start,
        wpr_end: l.wpr_end,
        wpr_heap_offset: l.wpr_heap_offset,
        wpr_heap_size: l.wpr_heap_size,
        fwimage_offset: l.fwimage_offset,
        fwimage_size: l.fwimage_size,
        bootloader_offset: l.bootloader_offset,
        bootloader_size: l.bootloader_size,
        frts_offset: l.frts_offset,
        frts_size: l.frts_size,
        vga_workspace_offset: l.vga_workspace_offset,
        vga_workspace_size: l.vga_workspace_size,
    }
}

const fn fwsec_to_c(d: FwsecV3Desc) -> VgpuFwsecV3Desc {
    VgpuFwsecV3Desc {
        app_id: d.app_id,
        target_id: d.target_id,
        desc_offset: d.desc_offset,
        desc_size: d.desc_size,
        stored_size: d.stored_size,
        image_size: d.image_size,
        pkc_data_off: d.pkc_data_off,
        interface_off: d.interface_off,
        imem_phys_base: d.imem_phys_base,
        imem_load_size: d.imem_load_size,
        imem_virt_base: d.imem_virt_base,
        dmem_phys_base: d.dmem_phys_base,
        dmem_load_size: d.dmem_load_size,
        sig_offset: d.sig_offset,
        sig_total: d.sig_total,
        engine_id_mask: d.engine_id_mask,
        sig_versions: d.sig_versions,
        ucode_id: d.ucode_id,
        sig_count: d.sig_count,
        reserved: [0; 2],
    }
}

const fn fwsec_from_c(d: VgpuFwsecV3Desc) -> FwsecV3Desc {
    FwsecV3Desc {
        app_id: d.app_id,
        target_id: d.target_id,
        desc_offset: d.desc_offset,
        desc_size: d.desc_size,
        stored_size: d.stored_size,
        image_size: d.image_size,
        pkc_data_off: d.pkc_data_off,
        interface_off: d.interface_off,
        imem_phys_base: d.imem_phys_base,
        imem_load_size: d.imem_load_size,
        imem_virt_base: d.imem_virt_base,
        dmem_phys_base: d.dmem_phys_base,
        dmem_load_size: d.dmem_load_size,
        engine_id_mask: d.engine_id_mask,
        ucode_id: d.ucode_id,
        sig_count: d.sig_count,
        sig_versions: d.sig_versions,
        sig_offset: d.sig_offset,
        sig_total: d.sig_total,
    }
}

// ---------------------------------------------------------------------------
// Firmware / VBIOS parsing & staging exports
// ---------------------------------------------------------------------------

/// Parses ELF64 RISC-V `gsp-570.144.bin` and returns `.fwimage` and
/// `.fwsignature_ga10x` offsets/sizes.
///
/// # Safety
/// `elf` must be readable for `elf_len` bytes; `out` must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_parse_elf(
    elf: *const u8,
    elf_len: usize,
    out: *mut VgpuElfSections,
) -> i32 {
    if elf.is_null() || elf_len == 0 || out.is_null() || !out.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `elf` is readable for `elf_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(elf, elf_len) };
    match parse_elf_gsp_sections(slice) {
        Ok(s) => {
            #[allow(unsafe_code)]
            // SAFETY: `out` checked non-null and aligned.
            unsafe {
                ptr::write(
                    out,
                    VgpuElfSections {
                        fwimage_off: s.fwimage_off,
                        fwimage_size: s.fwimage_size,
                        sig_off: s.sig_off,
                        sig_size: s.sig_size,
                    },
                );
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Parses `bootloader-570.144.bin` (`RM_RISCV_UCODE_DESC`).
///
/// # Safety
/// `blob` must be readable for `blob_len` bytes; `out` must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_parse_bootloader(
    blob: *const u8,
    blob_len: usize,
    out: *mut VgpuRiscvBootDesc,
) -> i32 {
    if blob.is_null() || blob_len == 0 || out.is_null() || !out.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `blob` is readable for `blob_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(blob, blob_len) };
    match parse_riscv_bootloader(slice) {
        Ok(d) => {
            #[allow(unsafe_code)]
            // SAFETY: `out` checked non-null and aligned.
            unsafe {
                ptr::write(
                    out,
                    VgpuRiscvBootDesc {
                        version: d.version,
                        app_version: d.app_version,
                        manifest_off: d.manifest_off,
                        monitor_data_off: d.monitor_data_off,
                        monitor_code_off: d.monitor_code_off,
                        image_off: d.image_off,
                        image_size: d.image_size,
                    },
                );
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Probes an `nvfw` booter blob (`booter_load` or `booter_unload`) and returns
/// its 256-byte-aligned staging size and `ucode_id` for SEC2 fuse lookup.
///
/// # Safety
/// `blob` must be readable for `blob_len` bytes; output pointers must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_booter_info(
    blob: *const u8,
    blob_len: usize,
    out_aligned_size: *mut u32,
    out_ucode_id: *mut u32,
) -> i32 {
    if blob.is_null()
        || blob_len == 0
        || out_aligned_size.is_null()
        || !out_aligned_size.is_aligned()
        || out_ucode_id.is_null()
        || !out_ucode_id.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `blob` is readable for `blob_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(blob, blob_len) };
    let Ok(f) = parse_nvfw_booter(slice) else {
        return VGPU_ERR_INVAL;
    };
    let Some(aligned) = f.aligned_image_size() else {
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_aligned_size` verified non-null and aligned.
    unsafe {
        ptr::write(out_aligned_size, aligned);
    }
    #[allow(unsafe_code)]
    // SAFETY: `out_ucode_id` verified non-null and aligned.
    unsafe {
        ptr::write(out_ucode_id, f.ucode_id);
    }
    VGPU_OK
}

/// Stages an `nvfw` booter (`booter_load` / `booter_unload`) into `dst[..dst_cap]`,
/// patching the RSA3K signature selected by raw SEC2 fuse register value `fuse_reg_val`.
///
/// # Safety
/// Buffers and output pointers must be valid, aligned, and non-overlapping.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_stage_booter(
    blob: *const u8,
    blob_len: usize,
    fuse_reg_val: u32,
    dst: *mut u8,
    dst_cap: usize,
    out_brom: *mut VgpuBromParams,
    out_sig_idx: *mut u32,
) -> i32 {
    if blob.is_null()
        || blob_len == 0
        || dst.is_null()
        || dst_cap == 0
        || out_brom.is_null()
        || !out_brom.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    let Some(fuse_ver) = decode_hsfw_fuse_version(fuse_reg_val) else {
        return VGPU_ERR_PRI;
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid readable slice.
    let src = unsafe { core::slice::from_raw_parts(blob, blob_len) };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid writable slice.
    let out_buf = unsafe { core::slice::from_raw_parts_mut(dst, dst_cap) };

    let booter = match parse_nvfw_booter(src) {
        Ok(b) => b,
        Err(e) => return map_hw_error(e),
    };
    match build_nvfw_booter_image(src, &booter, fuse_ver, out_buf) {
        Ok((brom, sig_idx)) => {
            #[allow(unsafe_code)]
            // SAFETY: `out_brom` checked non-null and aligned.
            unsafe {
                ptr::write(out_brom, brom_to_c(brom));
            }
            if !out_sig_idx.is_null() && out_sig_idx.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_sig_idx` checked non-null and aligned.
                unsafe {
                    ptr::write(out_sig_idx, sig_idx);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Reads the GPU VBIOS ROM via the BAR0 PROM window into `rom_buf[..rom_cap]`
/// and locates the production GA102 FWSEC V3 descriptor.
///
/// # Safety
/// `mmio` must be valid; `rom_buf` must be writable for `rom_cap` bytes;
/// output pointers must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_read_vbios_fwsec(
    mmio: *const VgpuMmioOps,
    rom_buf: *mut u8,
    rom_cap: usize,
    out_rom_len: *mut u32,
    out_desc: *mut VgpuFwsecV3Desc,
) -> i32 {
    if rom_buf.is_null()
        || rom_cap == 0
        || out_rom_len.is_null()
        || !out_rom_len.is_aligned()
        || out_desc.is_null()
        || !out_desc.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable ROM staging buffer.
    let rom = unsafe { core::slice::from_raw_parts_mut(rom_buf, rom_cap) };
    let span = match read_vbios_from_prom(&c_mmio, rom) {
        Ok(s) => s,
        Err(e) => return map_hw_error(e),
    };
    let Ok(rom_len_usize) = usize::try_from(span.size) else {
        return VGPU_ERR_INVAL;
    };
    let Some(rom_valid) = rom.get(..rom_len_usize) else {
        return VGPU_ERR_BUF_TOO_SMALL;
    };
    let desc = match parse_vbios_fwsec_v3(rom_valid, span.expansion_rom_offset, false) {
        Ok(d) => d,
        Err(e) => return map_hw_error(e),
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_rom_len` verified non-null and aligned.
    unsafe {
        ptr::write(out_rom_len, span.size);
    }
    #[allow(unsafe_code)]
    // SAFETY: `out_desc` verified non-null and aligned.
    unsafe {
        ptr::write(out_desc, fwsec_to_c(desc));
    }
    VGPU_OK
}

/// Stages an FWSEC V3 image into `dst[..dst_cap]`, patches the RSA3K signature
/// for raw GSP fuse register value `fuse_reg_val`, and patches the DMEM-mapper
/// command for either FRTS (`is_sb == 0`) or SB (`is_sb != 0`).
///
/// # Safety
/// All pointers must be valid, aligned, and non-overlapping.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_fw_stage_fwsec_v3(
    rom: *const u8,
    rom_len: usize,
    desc_ptr: *const VgpuFwsecV3Desc,
    fuse_reg_val: u32,
    frts_offset: u64,
    is_sb: u32,
    dst: *mut u8,
    dst_cap: usize,
    out_brom: *mut VgpuBromParams,
) -> i32 {
    if rom.is_null()
        || rom_len == 0
        || desc_ptr.is_null()
        || !desc_ptr.is_aligned()
        || dst.is_null()
        || dst_cap == 0
        || out_brom.is_null()
        || !out_brom.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    let Some(fuse_ver) = decode_hsfw_fuse_version(fuse_reg_val) else {
        return VGPU_ERR_PRI;
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid readable ROM slice.
    let rom_slice = unsafe { core::slice::from_raw_parts(rom, rom_len) };
    #[allow(unsafe_code)]
    // SAFETY: `desc_ptr` checked non-null and aligned.
    let desc = fwsec_from_c(unsafe { ptr::read(desc_ptr) });
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid writable destination slice.
    let out_buf = unsafe { core::slice::from_raw_parts_mut(dst, dst_cap) };

    let (brom, _sig_off) = match stage_fwsec_v3_image(rom_slice, &desc, fuse_ver, out_buf) {
        Ok(r) => r,
        Err(e) => return map_hw_error(e),
    };
    let patch_res = if is_sb != 0 {
        let cmd = encode_sb_cmd();
        patch_fwsec_dmem_cmd(out_buf, &desc, FWSEC_CMD_SB, &cmd)
    } else {
        let cmd = encode_frts_cmd(frts_offset);
        patch_fwsec_dmem_cmd(out_buf, &desc, FWSEC_CMD_FRTS, &cmd)
    };
    if let Err(e) = patch_res {
        return map_hw_error(e);
    }

    #[allow(unsafe_code)]
    // SAFETY: `out_brom` checked non-null and aligned.
    unsafe {
        ptr::write(out_brom, brom_to_c(brom));
    }
    VGPU_OK
}

// ---------------------------------------------------------------------------
// WPR meta / LibOS args / GSP args / SystemInfo / Registry encoders
// ---------------------------------------------------------------------------

/// Encodes the exact 256-byte `570.144` `GspFwWprMeta` into `out[..out_cap]`.
///
/// # Safety
/// `layout` must be valid; `out` must be writable for `out_cap >= 256` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_wpr_encode_meta(
    layout: *const VgpuWprLayout,
    radix3_dma: u64,
    radix3_size: u64,
    bl_dma: u64,
    bl_size: u64,
    sig_dma: u64,
    sig_size: u64,
    bl_code_off: u32,
    bl_data_off: u32,
    bl_manifest_off: u32,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if layout.is_null() || !layout.is_aligned() || out.is_null() || out_cap < WPR_META_SIZE {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `layout` verified non-null and aligned.
    let wpr = wpr_layout_from_c(unsafe { ptr::read(layout) });
    let bytes = match encode_gsp_fw_wpr_meta(
        &wpr,
        &WprSysmemAddrs {
            radix3_dma,
            radix3_size,
            bootloader_dma: bl_dma,
            bootloader_size: bl_size,
            signature_dma: sig_dma,
            signature_size: sig_size,
        },
        &BootloaderOffsets {
            code_off: bl_code_off,
            data_off: bl_data_off,
            manifest_off: bl_manifest_off,
        },
    ) {
        Ok(b) => b,
        Err(e) => return map_hw_error(e),
    };
    #[allow(unsafe_code)]
    // SAFETY: `out` checked non-null and `out_cap >= WPR_META_SIZE`.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    dst.fill(0);
    if let Some(head) = dst.get_mut(..WPR_META_SIZE) {
        head.copy_from_slice(&bytes);
    }
    VGPU_OK
}

/// Encodes `LibosMemoryRegionInitArgument` (`LOGINIT`, `LOGRM`, `RMARGS`) into
/// `out[..out_cap]`.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_libos_args(
    login_pa: u64,
    logrm_pa: u64,
    gsp_args_pa: u64,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_libos_args(login_pa, logrm_pa, gsp_args_pa, dst) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// Encodes `GspArgumentsCached` into `out[..out_cap]`.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_gsp_args(
    queue_pt_pa: u64,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_gsp_args(queue_pt_pa, dst) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// Encodes the 928-byte `GspSystemInfo` (`fn 72`) payload into `out[..out_cap]`.
///
/// # Safety
/// `params` must be valid and aligned; `out` writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_system_info(
    params: *const VgpuSystemInfoParams,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if params.is_null() || !params.is_aligned() || out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `params` verified non-null and aligned.
    let p = unsafe { ptr::read(params) };
    let rust_p = GspSystemInfoParams {
        gpu_phys_addr: p.gpu_phys_addr,
        gpu_phys_fb_addr: p.gpu_phys_fb_addr,
        gpu_phys_inst_addr: p.gpu_phys_inst_addr,
        nv_domain_bus_device_func: p.nv_domain_bus_device_func,
        max_user_va: p.max_user_va,
        pci_device_id: p.pci_device_id,
        pci_sub_device_id: p.pci_sub_device_id,
        pci_revision_id: p.pci_revision_id,
        cl_pdb_properties: p.cl_pdb_properties,
        b_gpu_behind_bridge: p.b_gpu_behind_bridge,
        b_flr_supported: p.b_flr_supported,
        chipset_l1ss_enable: p.chipset_l1ss_enable,
        b_upstream_l0s_unsupported: p.b_upstream_l0s_unsupported,
        b_upstream_l1_unsupported: p.b_upstream_l1_unsupported,
        upstream_address_valid: p.upstream_address_valid,
        fhb_bus_info: p.fhb_bus_info,
        chipset_id_info: p.chipset_id_info,
        b_is_primary: p.b_is_primary,
        pcie_config_reg_link_cap: p.pcie_config_reg_link_cap,
        host_page_size: p.host_page_size,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_gsp_system_info(&rust_p, dst) {
        Ok(n) => {
            if !out_len.is_null() && out_len.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_len` verified non-null and aligned.
                unsafe {
                    ptr::write(out_len, n);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Encodes the default 1344-byte `570.144` `SET_REGISTRY` (`fn 73`) table into
/// `out[..out_cap]`.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_default_registry(
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_default_registry(dst) {
        Ok(n) => {
            if !out_len.is_null() && out_len.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_len` verified non-null and aligned.
                unsafe {
                    ptr::write(out_len, n);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

// ---------------------------------------------------------------------------
// Real GA102 silicon DMA BROM HostBootFsm exports
// ---------------------------------------------------------------------------

/// **Stage 3c (real silicon):** Runs FWSEC-FRTS via GSP Falcon BROM DMA.
///
/// # Safety
/// `ctx`, `mmio`, `clock`, and `brom` must be valid pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_fwsec_frts_dma(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    image_dma: u64,
    image_size: u32,
    brom: *const VgpuBromParams,
    out_fuse_ver: *mut u32,
) -> i32 {
    if brom.is_null() || !brom.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `brom` verified non-null and aligned.
    let p = brom_from_c(unsafe { ptr::read(brom) });

    match fsm.step_fwsec_frts_dma(&mut c_mmio, &mut c_clock, image_dma, image_size, &p) {
        Ok(fv) => {
            if !out_fuse_ver.is_null() && out_fuse_ver.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_fuse_ver` verified non-null and aligned.
                unsafe {
                    ptr::write(out_fuse_ver, fv);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// **Stage 3d (real silicon):** Runs Booter Load via SEC2 Falcon BROM DMA.
///
/// # Safety
/// `ctx`, `mmio`, `clock`, and `brom` must be valid pointers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_boot_booter_load_dma(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    app_version: u32,
    libos_args_dma: u64,
    wpr_meta_dma: u64,
    image_dma: u64,
    image_size: u32,
    brom: *const VgpuBromParams,
    out_fuse_ver: *mut u32,
) -> i32 {
    if brom.is_null() || !brom.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `brom` verified non-null and aligned.
    let p = brom_from_c(unsafe { ptr::read(brom) });

    match fsm.step_booter_load_dma(
        &mut c_mmio,
        &mut c_clock,
        app_version,
        libos_args_dma,
        wpr_meta_dma,
        image_dma,
        image_size,
        &p,
    ) {
        Ok(fv) => {
            if !out_fuse_ver.is_null() && out_fuse_ver.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_fuse_ver` verified non-null and aligned.
                unsafe {
                    ptr::write(out_fuse_ver, fv);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// **Clean Teardown (real silicon):** Suspends GSP-RM via fn 47, executes
/// FWSEC-SB + Booter Unload via BROM DMA, and verifies WPR2 down.
///
/// # Safety
/// All callback and parameter pointers must be valid.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_boot_teardown_dma(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
    fwsec_sb_dma: u64,
    fwsec_sb_size: u32,
    fwsec_sb_brom: *const VgpuBromParams,
    unload_dma: u64,
    unload_size: u32,
    unload_brom: *const VgpuBromParams,
) -> i32 {
    if fwsec_sb_brom.is_null()
        || !fwsec_sb_brom.is_aligned()
        || unload_brom.is_null()
        || !unload_brom.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let sb_p = brom_from_c(unsafe { ptr::read(fwsec_sb_brom) });
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let ul_p = brom_from_c(unsafe { ptr::read(unload_brom) });

    match fsm.teardown_dma(
        &mut c_mmio,
        &mut c_clock,
        &mut c_queue,
        fwsec_sb_dma,
        fwsec_sb_size,
        &sb_p,
        unload_dma,
        unload_size,
        &ul_p,
    ) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// C-layout mirror of [`vgpu_hw::gb202::FmcElfSections`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuFmcElfSections {
    /// Offset of `image` section inside `fmc-570.144.bin`.
    pub image_off: u32,
    /// Size of `image` section in bytes.
    pub image_size: u32,
    /// Offset of `hash` (SHA-384) section.
    pub hash_off: u32,
    /// Size of `hash` section (`48`).
    pub hash_size: u32,
    /// Offset of `signature` (ECDSA P-384) section.
    pub sig_off: u32,
    /// Size of `signature` section (`96`).
    pub sig_size: u32,
    /// Offset of `publickey` (ECDSA P-384) section.
    pub pubkey_off: u32,
    /// Size of `publickey` section (`97`).
    pub pubkey_size: u32,
}

/// Parses ELF64 RISC-V `gsp-570.144.bin` for a validated `profile_id`
/// (`.fwsignature_ga10x` for GA102, `.fwsignature_gb20x` for GB202).
///
/// # Safety
/// `elf` must be readable for `elf_len` bytes; `out` must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_parse_elf_profile(
    profile_id: u32,
    elf: *const u8,
    elf_len: usize,
    out: *mut VgpuElfSections,
) -> i32 {
    if elf.is_null() || elf_len == 0 || out.is_null() || !out.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let sig_name: &[u8] = match profile_from_id(profile_id) {
        Some(SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060) => {
            b".fwsignature_ga10x"
        }
        Some(SupportedProfile::Gb202Rtx5090) => GB202_GSP_SIG_SECTION.as_bytes(),
        None => return VGPU_ERR_UNSUPPORTED,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `elf` is readable for `elf_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(elf, elf_len) };
    match parse_elf_gsp_sections_for_sig(slice, sig_name) {
        Ok(s) => {
            #[allow(unsafe_code)]
            // SAFETY: `out` checked non-null and aligned.
            unsafe {
                ptr::write(
                    out,
                    VgpuElfSections {
                        fwimage_off: s.fwimage_off,
                        fwimage_size: s.fwimage_size,
                        sig_off: s.sig_off,
                        sig_size: s.sig_size,
                    },
                );
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Parses ELF32 `nvidia/gb202/gsp/fmc-570.144.bin` sections.
///
/// # Safety
/// `blob` must be readable for `blob_len` bytes; `out` must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_fw_parse_fmc_elf(
    blob: *const u8,
    blob_len: usize,
    out: *mut VgpuFmcElfSections,
) -> i32 {
    if blob.is_null() || blob_len == 0 || out.is_null() || !out.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `blob` is readable for `blob_len` bytes.
    let slice = unsafe { core::slice::from_raw_parts(blob, blob_len) };
    match parse_fmc_elf(slice) {
        Ok(s) => {
            #[allow(unsafe_code)]
            // SAFETY: `out` checked non-null and aligned.
            unsafe {
                ptr::write(
                    out,
                    VgpuFmcElfSections {
                        image_off: s.image_off,
                        image_size: s.image_size,
                        hash_off: s.hash_off,
                        hash_size: s.hash_size,
                        sig_off: s.sig_off,
                        sig_size: s.sig_size,
                        pubkey_off: s.pubkey_off,
                        pubkey_size: s.pubkey_size,
                    },
                );
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// C-layout mirror of [`Gb202SystemInfoExt`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuGb202SystemInfoExt {
    /// Physical DMA address of the 4 KiB `NotifyOpSharedSurface`.
    pub notify_op_surf_dma: u64,
    /// SR-IOV first VF BAR0 address.
    pub vf_bar0: u64,
    /// SR-IOV first VF BAR1 address.
    pub vf_bar1: u64,
    /// SR-IOV first VF BAR2 address.
    pub vf_bar2: u64,
    /// PCIe atomics completer capability mask.
    pub pcie_atomics_cpl_cap_mask: u32,
    /// Hypervisor type (`0` baremetal, `3` KVM).
    pub hypervisor_type: u32,
    /// SR-IOV total VF count.
    pub vf_total: u32,
    /// SR-IOV first VF offset.
    pub vf_first_offset: u32,
    /// `1` if GPU is passed through to a VM.
    pub b_is_passthru: u8,
    /// `1` if FSP clock boost is enabled.
    pub b_clock_boost_supported: u8,
    /// Per-VF BAR 64-bit indicator flags.
    pub vf_bar_64bit: [u8; 3],
    /// Reserved padding (must be zero).
    pub reserved: [u8; 3],
}

/// Encodes the 256-byte GB202 `GspFwWprMeta` (`kgspCalculateFbLayout_GH100`).
///
/// # Safety
/// `out` must be writable for `out_cap >= 256` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_gb202_encode_wpr_meta(
    radix3_dma: u64,
    radix3_size: u64,
    bl_dma: u64,
    bl_size: u64,
    sig_dma: u64,
    sig_size: u64,
    bl_code_off: u32,
    bl_data_off: u32,
    bl_manifest_off: u32,
    gsp_fw_heap_size: u64,
    crash_queue_dma: u64,
    crash_queue_size: u32,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap < WPR_META_SIZE {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `out` checked non-null and `out_cap >= WPR_META_SIZE`.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    dst.fill(0);
    match encode_gb202_wpr_meta(
        &WprSysmemAddrs {
            radix3_dma,
            radix3_size,
            bootloader_dma: bl_dma,
            bootloader_size: bl_size,
            signature_dma: sig_dma,
            signature_size: sig_size,
        },
        &BootloaderOffsets {
            code_off: bl_code_off,
            data_off: bl_data_off,
            manifest_off: bl_manifest_off,
        },
        gsp_fw_heap_size,
        crash_queue_dma,
        crash_queue_size,
        dst,
    ) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// Encodes the 6 LibOS3 init-argument entries (`LOGINIT`, `LOGINTR`, `LOGRM`,
/// `LOGMNOC`, `LOGKRNL`, `RMARGS`) into `out[..out_cap]`.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_libos_args_v3(
    login_pa: u64,
    logintr_pa: u64,
    logrm_pa: u64,
    logmnoc_pa: u64,
    logkrnl_pa: u64,
    gsp_args_pa: u64,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_libos_args_v3(
        [login_pa, logintr_pa, logrm_pa, logmnoc_pa, logkrnl_pa],
        gsp_args_pa,
        dst,
    ) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// Encodes the exact 928-byte `570.144` GB202 `GspSystemInfo` (`fn 72`) payload.
///
/// # Safety
/// `params` and `ext` must be valid and aligned; `out` writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_gb202_system_info(
    params: *const VgpuSystemInfoParams,
    sys_timer_offset_ns: u64,
    ext: *const VgpuGb202SystemInfoExt,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if params.is_null()
        || !params.is_aligned()
        || ext.is_null()
        || !ext.is_aligned()
        || out.is_null()
        || out_cap == 0
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `params` verified non-null and aligned.
    let p = unsafe { ptr::read(params) };
    #[allow(unsafe_code)]
    // SAFETY: `ext` verified non-null and aligned.
    let e = unsafe { ptr::read(ext) };
    let rust_p = GspSystemInfoParams {
        gpu_phys_addr: p.gpu_phys_addr,
        gpu_phys_fb_addr: p.gpu_phys_fb_addr,
        gpu_phys_inst_addr: p.gpu_phys_inst_addr,
        nv_domain_bus_device_func: p.nv_domain_bus_device_func,
        max_user_va: p.max_user_va,
        pci_device_id: p.pci_device_id,
        pci_sub_device_id: p.pci_sub_device_id,
        pci_revision_id: p.pci_revision_id,
        cl_pdb_properties: p.cl_pdb_properties,
        b_gpu_behind_bridge: p.b_gpu_behind_bridge,
        b_flr_supported: p.b_flr_supported,
        chipset_l1ss_enable: p.chipset_l1ss_enable,
        b_upstream_l0s_unsupported: p.b_upstream_l0s_unsupported,
        b_upstream_l1_unsupported: p.b_upstream_l1_unsupported,
        upstream_address_valid: p.upstream_address_valid,
        fhb_bus_info: p.fhb_bus_info,
        chipset_id_info: p.chipset_id_info,
        b_is_primary: p.b_is_primary,
        pcie_config_reg_link_cap: p.pcie_config_reg_link_cap,
        host_page_size: p.host_page_size,
    };
    let rust_e = Gb202SystemInfoExt {
        notify_op_surf_dma: e.notify_op_surf_dma,
        pcie_atomics_cpl_cap_mask: e.pcie_atomics_cpl_cap_mask,
        hypervisor_type: e.hypervisor_type,
        b_is_passthru: e.b_is_passthru,
        b_clock_boost_supported: e.b_clock_boost_supported,
        vf_total: e.vf_total,
        vf_first_offset: e.vf_first_offset,
        vf_bar0: e.vf_bar0,
        vf_bar1: e.vf_bar1,
        vf_bar2: e.vf_bar2,
        vf_bar_64bit: e.vf_bar_64bit,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_gb202_system_info(&rust_p, sys_timer_offset_ns, &rust_e, dst) {
        Ok(n) => {
            if !out_len.is_null() && out_len.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_len` verified non-null and aligned.
                unsafe {
                    ptr::write(out_len, n);
                }
            }
            VGPU_OK
        }
        Err(err) => map_hw_error(err),
    }
}

/// Encodes the `570.144` GB202 `SET_REGISTRY` (`fn 73`, `1383` B) payload.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_wpr_encode_gb202_registry(
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_gb202_registry(dst) {
        Ok(n) => {
            if !out_len.is_null() && out_len.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_len` verified non-null and aligned.
                unsafe {
                    ptr::write(out_len, n);
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}

/// Encodes `GSP_FMC_BOOT_PARAMS` (`80` bytes) into `out[..out_cap]`.
///
/// # Safety
/// `out` must be writable for `out_cap` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_gb202_encode_fmc_boot_params(
    wpr_meta_dma: u64,
    libos_args_dma: u64,
    out: *mut u8,
    out_cap: usize,
) -> i32 {
    if out.is_null() || out_cap == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable slice.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match encode_gsp_fmc_boot_params(wpr_meta_dma, libos_args_dma, dst) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// **Stage 3d (GB202 Blackwell):** Boots GSP-FMC via FSP Chain-of-Trust EMEM channel 0.
///
/// # Safety
/// All callback pointers and crypto slice pointers must be valid.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_boot_gb202_fsp_cot(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    fmc_image_dma: u64,
    frts_sysmem_dma: u64,
    frts_sysmem_size: u32,
    boot_args_dma: u64,
    bl_app_version: u32,
    hash: *const u8,
    hash_len: usize,
    pubkey: *const u8,
    pubkey_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    if hash.is_null() || pubkey.is_null() || sig.is_null() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `hash` is valid for `hash_len` bytes.
    let hash_s = unsafe { core::slice::from_raw_parts(hash, hash_len) };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `pubkey` is valid for `pubkey_len` bytes.
    let pubkey_s = unsafe { core::slice::from_raw_parts(pubkey, pubkey_len) };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `sig` is valid for `sig_len` bytes.
    let sig_s = unsafe { core::slice::from_raw_parts(sig, sig_len) };

    match fsm.step_gb202_fsp_cot(
        &mut c_mmio,
        &mut c_clock,
        fmc_image_dma,
        frts_sysmem_dma,
        frts_sysmem_size,
        boot_args_dma,
        bl_app_version,
        hash_s,
        pubkey_s,
        sig_s,
    ) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// **Clean Teardown (GB202 Blackwell):** Sends `fn 47`, drains status queue
/// until the `fn 47` completion reply arrives, waits for GSP RISC-V halt +
/// `WPR2_HI == 0` (`kgspTeardown_GH100`), and clears FRTS sysmem scratch regs.
///
/// # Safety
/// All callback pointers and `rx_buf[..rx_buf_len]` must be valid.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_teardown_gb202(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
    rx_buf: *mut u8,
    rx_buf_len: usize,
) -> i32 {
    if rx_buf.is_null() || rx_buf_len < 4096 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `rx_buf` writable for `rx_buf_len` bytes.
    let rx = unsafe { core::slice::from_raw_parts_mut(rx_buf, rx_buf_len) };

    match fsm.teardown_gb202(&mut c_mmio, &mut c_clock, &mut c_queue, rx) {
        Ok(()) => VGPU_OK,
        Err(e) => map_hw_error(e),
    }
}

/// Validates and decodes the element + VRPC 3.0 header of a status-queue record.
///
/// # Safety
/// `raw` must be readable for `raw_len` bytes; output pointers must be aligned and writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_rpc_decode_record(
    raw: *const u8,
    raw_len: usize,
    out_func: *mut u32,
    out_result: *mut u32,
    out_payload_len: *mut usize,
) -> i32 {
    if raw.is_null() || raw_len == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees readable slice.
    let slice = unsafe { core::slice::from_raw_parts(raw, raw_len) };
    match decode_record(slice) {
        Ok((_eh, rpc, payload)) => {
            if !out_func.is_null() && out_func.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: Verified non-null and aligned.
                unsafe {
                    ptr::write(out_func, rpc.function);
                }
            }
            if !out_result.is_null() && out_result.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: Verified non-null and aligned.
                unsafe {
                    ptr::write(out_result, rpc.rpc_result);
                }
            }
            if !out_payload_len.is_null() && out_payload_len.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: Verified non-null and aligned.
                unsafe {
                    ptr::write(out_payload_len, payload.len());
                }
            }
            VGPU_OK
        }
        Err(e) => map_hw_error(e),
    }
}
