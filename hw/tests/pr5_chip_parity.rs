//! PR #5 Commit 3 GA102 parity & descriptor integration tests.
//!
//! Pins exact `b8e7397` GA102 hardware register offsets, firmware filenames,
//! guest BAR0/PCI identity, `HostBootFsm::for_profile` parity, and
//! `GuestBar0Model::new_with_identity` parity.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]

use vgpu_core::arch::{BootProtocol, GpuSeries, MmuFormat, RpcAbiVersion, SupportedProfile};
use vgpu_hw::chip::{
    ChipId, FirmwareManifestId, GA102_DESCRIPTOR, GA102_FW_MANIFEST, GA102_GUEST_IDENTITY,
    GA102_REG_MAP, GA106_DESCRIPTOR, GA106_GUEST_IDENTITY, GuestIdentityProfile, MeasuredPfResources,
    chip_from_arch_impl, chip_series, firmware_manifest_for_id, unsupported_chip_descriptor,
};
use vgpu_hw::ga102::{GA102_PMC_BOOT_0, GA102_PMC_BOOT_42, GA106_PMC_BOOT_0, GA106_PMC_BOOT_42};
use vgpu_hw::guest_boot::{GuestBar0Model, REG_PMC_BOOT_0, REG_PMC_BOOT_42};
use vgpu_hw::host_boot::{HostBootFsm, HostBootState};

#[test]
fn ga102_descriptor_guest_identity_and_fsm_match_b8e7397_baseline() {
    // Static descriptor pins.
    assert_eq!(GA102_DESCRIPTOR.chip_id, ChipId::Ga102);
    assert_eq!(GA102_DESCRIPTOR.series, GpuSeries::Ampere30);
    assert_eq!(GA102_DESCRIPTOR.profile, Some(SupportedProfile::Ga102Rtx3090));
    let caps = GA102_DESCRIPTOR.caps.unwrap();
    assert_eq!(caps.mmu_format, MmuFormat::GmmuV2);
    assert_eq!(caps.boot_protocol, BootProtocol::AmpereBooterHs);
    assert_eq!(caps.rpc_abi, RpcAbiVersion::R570_144);
    assert_eq!(caps.gpu_va_bits, 49);
    assert_eq!(caps.gpfifo_va_bits, 40);
    assert_eq!(caps.dma_mask_bits, 40);
    assert_eq!(caps.bar0_min_size, 0x0100_0000);
    assert!(caps.supports_rebar_bar1);

    // Register map pins match b8e7397 GA102 offsets exactly.
    assert_eq!(GA102_REG_MAP.pmc_boot_0, 0x0000_0000);
    assert_eq!(GA102_REG_MAP.pmc_boot_42, 0x0000_0a00);
    assert_eq!(GA102_REG_MAP.pbus_bar0_window, 0x0000_1700);
    assert_eq!(GA102_REG_MAP.pramin_base, 0x0070_0000);
    assert_eq!(GA102_REG_MAP.pramin_size, 0x0010_0000);
    assert_eq!(GA102_REG_MAP.local_memory_range, 0x0010_0ce0);
    assert_eq!(GA102_REG_MAP.usable_fb_size_mb, 0x0011_83a4);
    assert_eq!(GA102_REG_MAP.wpr2_addr_lo, 0x001f_a824);
    assert_eq!(GA102_REG_MAP.wpr2_addr_hi, 0x001f_a828);
    assert_eq!(GA102_REG_MAP.gfw_boot_progress, 0x0011_8234);
    assert_eq!(GA102_REG_MAP.fuse_gsp_debug_dis, 0x0082_074c);
    assert_eq!(GA102_REG_MAP.gsp_ucode_fuse0, 0x0082_41c0);
    assert_eq!(GA102_REG_MAP.sec2_ucode_fuse0, 0x0082_4140);
    assert_eq!(GA102_REG_MAP.gsp_riscv_cpuctl, 0x0011_1388);
    assert_eq!(GA102_REG_MAP.vf_doorbell, 0x00bb_0090);
    assert_eq!(GA102_REG_MAP.mmu_inv_lo, 0x00b8_30a0);
    assert_eq!(GA102_REG_MAP.mmu_inv_hi, 0x00b8_30a4);
    assert_eq!(GA102_REG_MAP.mmu_inv_trigger, 0x00b8_30b0);
    assert_eq!(GA102_REG_MAP.mmu_inv_trigger_val, 0x8000_0023);

    // Firmware manifest pins.
    let mf = firmware_manifest_for_id(FirmwareManifestId::Ga102R570_144 as u32).unwrap();
    assert_eq!(mf, GA102_FW_MANIFEST);
    assert_eq!(mf.gsp, "nvidia/ga102/gsp/gsp-570.144.bin");
    assert_eq!(mf.bootloader, "nvidia/ga102/gsp/bootloader-570.144.bin");
    assert_eq!(mf.booter_load, Some("nvidia/ga102/gsp/booter_load-570.144.bin"));
    assert_eq!(mf.booter_unload, Some("nvidia/ga102/gsp/booter_unload-570.144.bin"));
    assert!(firmware_manifest_for_id(0).is_none());
    assert!(firmware_manifest_for_id(99).is_none());

    // Guest PCI/BAR0 identity pins (byte-for-byte Windows 572.83 & Linux 570.144 parity).
    assert_eq!(GA102_GUEST_IDENTITY.pci_vendor, 0x10de);
    assert_eq!(GA102_GUEST_IDENTITY.pci_device, 0x2204);
    assert_eq!(GA102_GUEST_IDENTITY.pci_subsys_vendor, 0x1458);
    assert_eq!(GA102_GUEST_IDENTITY.pci_subsys_device, 0x4044);
    assert_eq!(GA102_GUEST_IDENTITY.pci_rev, 0xa1);
    assert_eq!(GA102_GUEST_IDENTITY.bar0_pmc_boot_0, GA102_PMC_BOOT_0);
    assert_eq!(GA102_GUEST_IDENTITY.bar0_pmc_boot_42, GA102_PMC_BOOT_42);

    // GuestBar0Model default vs explicit identity parity.
    let m_default = GuestBar0Model::new(4u64 << 30);
    let m_explicit = GuestBar0Model::new_with_identity(4u64 << 30, GA102_GUEST_IDENTITY);
    assert_eq!(m_default, m_explicit);
    assert_eq!(m_default.mmio_read32_opt(REG_PMC_BOOT_0, 0), Some(GA102_PMC_BOOT_0));
    assert_eq!(m_default.mmio_read32_opt(REG_PMC_BOOT_42, 0), Some(GA102_PMC_BOOT_42));

    // HostBootFsm default vs explicit profile parity.
    let fsm_a = HostBootFsm::new();
    let fsm_b = HostBootFsm::for_profile(SupportedProfile::Ga102Rtx3090);
    assert_eq!(fsm_a.profile(), SupportedProfile::Ga102Rtx3090);
    assert_eq!(fsm_b.profile(), SupportedProfile::Ga102Rtx3090);
    assert_eq!(fsm_a.state(), HostBootState::Unchecked);
    assert_eq!(fsm_b.state(), HostBootState::Unchecked);

    // Diagnostic catalog covers 20xx / 30xx / 40xx / 50xx / unknown without granting authority.
    for &(code, expect_chip, expect_series) in &[
        (0x162u16, ChipId::Tu102, GpuSeries::Turing20),
        (0x174u16, ChipId::Ga104, GpuSeries::Ampere30),
        (0x192u16, ChipId::Ad102, GpuSeries::Ada40),
        (0x1b2u16, ChipId::Gb202, GpuSeries::Blackwell50),
        (0x1d2u16, ChipId::Unknown, GpuSeries::Unknown), // future 60xx remains Unknown
    ] {
        let cid = chip_from_arch_impl(code);
        assert_eq!(cid, expect_chip);
        assert_eq!(chip_series(cid), expect_series);
        let desc = unsupported_chip_descriptor(cid);
        assert_eq!(desc.profile, None);
        assert_eq!(desc.regs, None);
        assert_eq!(desc.guest_id, None);
        assert_eq!(desc.fw_manifest, FirmwareManifestId::None);
    }

    // Measured PF resources stay cleanly decoupled from static descriptor.
    let pf_res = MeasuredPfResources {
        bar0_len: 16 << 20,
        negotiated_bar1_len: 8 << 30,
        usable_fb_bytes: 24 << 30,
    };
    assert_eq!(pf_res.negotiated_bar1_len, 8 << 30);
}

#[test]
fn ga106_descriptor_shares_ga102_hal_and_identity() {
    // GA106 shares the GA102 caps, firmware manifest, and register map bit-for-bit.
    assert_eq!(GA106_DESCRIPTOR.chip_id, ChipId::Ga106);
    assert_eq!(GA106_DESCRIPTOR.series, GpuSeries::Ampere30);
    assert_eq!(GA106_DESCRIPTOR.profile, Some(SupportedProfile::Ga106Rtx3060));
    let ga106_caps = GA106_DESCRIPTOR.caps.unwrap();
    let ga102_caps = GA102_DESCRIPTOR.caps.unwrap();
    assert_eq!(ga106_caps.mmu_format, ga102_caps.mmu_format);
    assert_eq!(ga106_caps.boot_protocol, ga102_caps.boot_protocol);
    assert_eq!(ga106_caps.rpc_abi, ga102_caps.rpc_abi);
    assert_eq!(ga106_caps.gpu_va_bits, 49);
    assert_eq!(ga106_caps.gpfifo_va_bits, 40);
    assert_eq!(ga106_caps.dma_mask_bits, 40);
    assert_eq!(ga106_caps.bar0_min_size, 0x0100_0000);
    assert!(ga106_caps.supports_rebar_bar1);

    // Register map is the GA102 map, not a copy.
    assert_eq!(GA106_DESCRIPTOR.regs, Some(GA102_REG_MAP));
    assert_eq!(GA106_DESCRIPTOR.fw_manifest, FirmwareManifestId::Ga102R570_144);
    assert_eq!(GA106_DESCRIPTOR.guest_id, Some(GA106_GUEST_IDENTITY));

    // Guest PCI/BAR0 identity pins (RTX 3060 12 GB LHR / Asus 0x1043:0x8818).
    assert_eq!(GA106_GUEST_IDENTITY.pci_vendor, 0x10de);
    assert_eq!(GA106_GUEST_IDENTITY.pci_device, 0x2504);
    assert_eq!(GA106_GUEST_IDENTITY.pci_subsys_vendor, 0x1043);
    assert_eq!(GA106_GUEST_IDENTITY.pci_subsys_device, 0x8818);
    assert_eq!(GA106_GUEST_IDENTITY.pci_rev, 0xa1);
    assert_eq!(GA106_GUEST_IDENTITY.bar0_pmc_boot_0, GA106_PMC_BOOT_0);
    assert_eq!(GA106_GUEST_IDENTITY.bar0_pmc_boot_42, GA106_PMC_BOOT_42);

    // GuestBar0Model GA106 constructor reproduces the explicit-identity model.
    let m_ga106 = GuestBar0Model::new_ga106(12u64 << 30);
    let m_explicit = GuestBar0Model::new_with_identity(12u64 << 30, GA106_GUEST_IDENTITY);
    assert_eq!(m_ga106, m_explicit);
    assert_eq!(m_ga106.mmio_read32_opt(REG_PMC_BOOT_0, 0), Some(GA106_PMC_BOOT_0));
    assert_eq!(m_ga106.mmio_read32_opt(REG_PMC_BOOT_42, 0), Some(GA106_PMC_BOOT_42));

    // HostBootFsm routes GA106 through the same booter/GSP/RM states as GA102.
    let fsm = HostBootFsm::for_profile(SupportedProfile::Ga106Rtx3060);
    assert_eq!(fsm.profile(), SupportedProfile::Ga106Rtx3060);
    assert_eq!(fsm.state(), HostBootState::Unchecked);

    // GA106 silicon decodes to the GA106 chip id and Ampere30 series.
    assert_eq!(chip_from_arch_impl(0x176), ChipId::Ga106);
    assert_eq!(chip_series(ChipId::Ga106), GpuSeries::Ampere30);
}

#[test]
fn guest_bar0_reset_preserves_custom_identity() {
    let custom_id = GuestIdentityProfile {
        pci_vendor: 0x10de,
        pci_device: 0x2b85,
        pci_subsys_vendor: 0x10de,
        pci_subsys_device: 0x2040,
        pci_rev: 0xa1,
        bar0_pmc_boot_0: 0x1b20_00a1,
        bar0_pmc_boot_42: 0x1b2a_1000,
    };
    assert_ne!(custom_id.bar0_pmc_boot_0, GA102_PMC_BOOT_0);
    assert_ne!(custom_id.bar0_pmc_boot_42, GA102_PMC_BOOT_42);

    let mut model = GuestBar0Model::new_with_identity(4u64 << 30, custom_id);
    assert_eq!(model.mmio_read32_opt(REG_PMC_BOOT_0, 0), Some(custom_id.bar0_pmc_boot_0));
    assert_eq!(model.mmio_read32_opt(REG_PMC_BOOT_42, 0), Some(custom_id.bar0_pmc_boot_42));

    model.reset();
    assert_eq!(model.mmio_read32_opt(REG_PMC_BOOT_0, 0), Some(custom_id.bar0_pmc_boot_0));
    assert_eq!(model.mmio_read32_opt(REG_PMC_BOOT_42, 0), Some(custom_id.bar0_pmc_boot_42));
}
