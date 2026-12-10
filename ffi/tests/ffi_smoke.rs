//! Integration tests for `vgpu-ffi` C ABI exports (pure isolation guards +
//! callback-driven GA102 `HostBootFsm` full bring-up and teardown).

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::too_many_lines
)]

use core::ffi::c_void;
use core::ptr;
use std::collections::{HashMap, VecDeque};

use vgpu_core::ce_guard::{LAUNCH_SRC_PHYS, M_LAUNCH_DMA};
use vgpu_core::types::{HOST_VA_HOLE_END, HOST_VA_HOLE_START, WIN_2M};
use vgpu_ffi::{
    VGPU_ACTION_DENY, VGPU_ACTION_EMULATE, VGPU_ACTION_FORWARD, VGPU_ALLOW_KIND_ALLOC_CLASS,
    VGPU_ALLOW_KIND_RPC_FN, VGPU_BOOT_STATE_BOARD_CLEAN, VGPU_BOOT_STATE_BOOTER_LOADED,
    VGPU_BOOT_STATE_FWSEC_FRTS_DONE, VGPU_BOOT_STATE_INVALID, VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED,
    VGPU_BOOT_STATE_RM_INIT_DONE, VGPU_BOOT_STATE_TORN_DOWN, VGPU_BOOT_STATE_UNCHECKED,
    VGPU_CE_VERDICT_PHYS_LAUNCH, VGPU_CHIP_PROFILE_GA102_RTX3090, VGPU_CHIP_PROFILE_GA106_RTX3060,
    VGPU_CHIP_PROFILE_NONE,
    VGPU_ERR_DENIED, VGPU_ERR_DIRTY_BOARD, VGPU_ERR_INVAL, VGPU_ERR_PRI, VGPU_ERR_UNSUPPORTED,
    VGPU_FW_MANIFEST_GA102_570_144, VGPU_OK, VGPU_POLICY_ENFORCED,
    VGPU_POLICY_PASSTHROUGH_RECORD, VGPU_POLICY_SHADOW_VERIFY, VGPU_REG_STATE_FAILED,
    VGPU_REG_STATE_UNREAD, VGPU_REG_STATE_VALID, VGPU_VOL_FORCE1, VgpuAllowlistDecision,
    VgpuRpcMedOpsC, VgpuRpcVmCfgC, VgpuFbHeap, VgpuScrubTicket, VgpuSliceHandle,
    VgpuBar1MirrorOpsC, VgpuBar1MirrorStatsC, VgpuBar1Scratch,
    VgpuCeBatchSummaryC, VgpuCeChanRegsC, VgpuCeGuard, VgpuCeHit, VgpuCeScanOpsC,
    VgpuCeShadowReservationC, VgpuCeShadowRetireC, VgpuChipFwPathsV1, VgpuChipInfoV1,
    VgpuChipProbeV1, VgpuClockOps, VgpuHostBoot, VgpuMmioOps, VgpuPhysCePlan, VgpuQueueOps,
    VgpuWprLayout, vgpu_allowlist_decide, vgpu_bar1_mirror_pd0_v1, vgpu_bar1_mirror_pd0_v3_ept,
    vgpu_bar1_scratch_size, vgpu_boot_booter_load, vgpu_boot_check_clean,
    vgpu_boot_fwsec_frts, vgpu_boot_init, vgpu_boot_preboot_rpcs, vgpu_boot_state,
    vgpu_boot_teardown, vgpu_boot_wait_init_done, vgpu_boot_wpr_layout,
    vgpu_ce_batch_finish_v1, vgpu_ce_batch_init_v1, vgpu_ce_batch_size_v1, vgpu_ce_guard_init,
    vgpu_ce_guard_step, vgpu_ce_scan_pb_v1, vgpu_fbheap_alloc_slice, vgpu_fbheap_avail_slices_v1,
    vgpu_fbheap_build, vgpu_fbheap_init, vgpu_fbheap_release_slice, vgpu_fbheap_scrub_begin,
    vgpu_fbheap_scrub_done, vgpu_fbheap_scrub_submit, vgpu_fbheap_storage_size,
    vgpu_mdev_handle_rpc_v2,
    vgpu_ce_shadow_build_comp_pb_slot_v1, vgpu_ce_shadow_build_restore_pb_v1, vgpu_ce_shadow_init_v1,
    vgpu_ce_shadow_publish_v1, vgpu_ce_shadow_rebuild_gpe_slot_v1, vgpu_ce_shadow_reserve_v1,
    vgpu_ce_shadow_retire_v1, vgpu_ce_shadow_seal_v1, vgpu_chip_detect_v1, vgpu_chip_fw_paths_v1,
    vgpu_pci_candidate_v1, vgpu_phys_ce_plan, vgpu_range_ok, vgpu_sanitize_kind, vgpu_slice_ok,
    vgpu_vid_leaf_build, vgpu_vid_leaf_in_slice, vgpu_window_in_host_va_hole,
};
use vgpu_hw::ga102::{
    FALCON_CPUCTL_HALTED, FALCON_CPUCTL_STARTCPU, FALCON_HWCFG2_RISCV_PRESENT,
    FUSE_DEBUG_DIS_PROD_BIT, GA102_PMC_BOOT_0, GA106_PMC_BOOT_0, GA106_PMC_BOOT_42,
    GFW_BOOT_PROGRESS_OK, GSP_MAILBOX0_SUSPENDED,
    PTIMER_PLM_WRITE_BIT, REG_FUSE_GSP_DEBUG_DIS, REG_GFW_BOOT_PLM, REG_GFW_BOOT_PROGRESS,
    REG_GSP_CPUCTL, REG_GSP_HWCFG2, REG_GSP_MAILBOX0, REG_GSP_RISCV_CPUCTL, REG_PMC_BOOT_0,
    REG_PTIMER_PLM, REG_SEC2_CPUCTL, REG_SEC2_HWCFG2, REG_SEC2_MAILBOX0, REG_VBIOS_SCRATCH_0E,
    REG_WPR2_ADDR_HI, REG_WPR2_ADDR_LO, RISCV_CPUCTL_ACTIVE_STAT, WPR2_ADDR_VAL_SHIFT,
    gsp_ucode_fuse_reg, sec2_ucode_fuse_reg,
};
use vgpu_hw::rpc_codec::{EV_INIT_DONE, FN_UNLOADING_GUEST_DRIVER, QUEUE_ELEM_SIZE, RpcHeader, decode_record, encode_record};

#[test]
fn pure_ffi_exports_and_null_checks() {
    assert!(vgpu_range_ok(0x1000, 0x1000, 0x2000));
    assert!(!vgpu_range_ok(u64::MAX - 0x10, 0x20, u64::MAX));
    assert!(vgpu_slice_ok(2 * WIN_2M, 4 * WIN_2M));
    assert!(!vgpu_slice_ok(0, WIN_2M));
    assert!(vgpu_window_in_host_va_hole(HOST_VA_HOLE_START));
    assert!(!vgpu_window_in_host_va_hole(HOST_VA_HOLE_END));

    // VID leaf build + in_slice
    let base = 4 * WIN_2M;
    let size = 2 * WIN_2M;
    let gpte = 1u64 | (0x2000u64 >> 12 << 8) | (0x08u64 << 56);
    let mut hpte = 0u64;
    unsafe {
        assert_eq!(
            vgpu_vid_leaf_build(base, size, gpte, VGPU_VOL_FORCE1, ptr::null_mut()),
            VGPU_ERR_INVAL
        );
        assert_eq!(
            vgpu_vid_leaf_build(base, size, gpte, VGPU_VOL_FORCE1, &raw mut hpte),
            VGPU_OK
        );
    }
    assert!(vgpu_vid_leaf_in_slice(base, size, hpte));

    // Out-of-slice VID leaf refused
    let oob_gpte = 1u64 | (size >> 12 << 8);
    unsafe {
        assert_eq!(
            vgpu_vid_leaf_build(base, size, oob_gpte, VGPU_VOL_FORCE1, &raw mut hpte),
            VGPU_ERR_DENIED
        );
    }

    // Sanitize kind (null & non-null out ptrs)
    let mut changed = 0u8;
    let mut unknown = 0u8;
    unsafe {
        assert_eq!(vgpu_sanitize_kind(0x08, ptr::null_mut(), ptr::null_mut()), 0x06);
        assert_eq!(vgpu_sanitize_kind(0x08, &raw mut changed, &raw mut unknown), 0x06);
        assert_eq!(changed, 1);
        assert_eq!(unknown, 0);
    }

    // CE guard step refuses physical LAUNCH_DMA
    let mut g = VgpuCeGuard {
        left: 0,
        addr: 0,
        subch: 0,
        mode: 0,
        maybe_ce: 0,
        seg_end: 0,
    };
    let mut hit = VgpuCeHit {
        verdict: 0,
        subch: 0,
        reserved: [0; 3],
        addr: 0,
        data: 0,
    };
    let hdr = (1u32 << 29) | (1u32 << 16) | (4u32 << 13) | (M_LAUNCH_DMA >> 2);
    unsafe {
        assert_eq!(vgpu_ce_guard_init(&raw mut g), VGPU_OK);
        assert_eq!(vgpu_ce_guard_step(&raw mut g, hdr, &raw mut hit), VGPU_OK);
        assert_eq!(
            vgpu_ce_guard_step(&raw mut g, LAUNCH_SRC_PHYS, &raw mut hit),
            VGPU_ERR_DENIED
        );
        assert_eq!(hit.verdict, VGPU_CE_VERDICT_PHYS_LAUNCH);
    }

    // Physical CE relocation planner
    let mut plan = VgpuPhysCePlan {
        host_src: 0,
        host_dst: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_phys_ce_plan(base, size, 0x1000, 0x2000, 0x4000, &raw mut plan),
            VGPU_OK
        );
        assert_eq!(plan.host_src, base + 0x1000);
        assert_eq!(plan.host_dst, base + 0x2000);
        assert_eq!(
            vgpu_phys_ce_plan(base, size, size, 0, 0x1000, &raw mut plan),
            VGPU_ERR_DENIED
        );
    }

    // Allow-list all 3 modes
    let mut dec = VgpuAllowlistDecision {
        action: 0,
        strict_action: 0,
        log: 0,
        would_deny: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_allowlist_decide(VGPU_POLICY_ENFORCED, VGPU_ALLOW_KIND_RPC_FN, 45, &raw mut dec),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_DENY);
        assert_eq!(dec.would_deny, 1);

        assert_eq!(
            vgpu_allowlist_decide(
                VGPU_POLICY_SHADOW_VERIFY,
                VGPU_ALLOW_KIND_ALLOC_CLASS,
                0xc797,
                &raw mut dec
            ),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_FORWARD);
        assert_eq!(dec.would_deny, 1);

        assert_eq!(
            vgpu_allowlist_decide(
                VGPU_POLICY_PASSTHROUGH_RECORD,
                VGPU_ALLOW_KIND_ALLOC_CLASS,
                0x0000,
                &raw mut dec
            ),
            VGPU_OK
        );
        assert_eq!(dec.action, VGPU_ACTION_FORWARD);
        assert_eq!(dec.strict_action, VGPU_ACTION_EMULATE);
        assert_eq!(dec.log, 1);
    }
}

struct MockHw {
    regs: HashMap<u32, u32>,
    wall_ns: u64,
    mono_us: u64,
    frts_offset: u64,
    unloading: bool,
    tx: Vec<Vec<u8>>,
    rx: VecDeque<Vec<u8>>,
}

impl MockHw {
    fn new(frts_offset: u64) -> Self {
        let mut regs = HashMap::new();
        regs.insert(REG_PMC_BOOT_0, GA102_PMC_BOOT_0);
        regs.insert(REG_WPR2_ADDR_HI, 0);
        regs.insert(REG_WPR2_ADDR_LO, 0);
        regs.insert(REG_GSP_RISCV_CPUCTL, 0);
        regs.insert(REG_GFW_BOOT_PLM, 1);
        regs.insert(REG_GFW_BOOT_PROGRESS, GFW_BOOT_PROGRESS_OK);
        regs.insert(REG_GSP_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_SEC2_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_FUSE_GSP_DEBUG_DIS, FUSE_DEBUG_DIS_PROD_BIT);
        regs.insert(gsp_ucode_fuse_reg(1).unwrap(), 1 << 1);
        regs.insert(sec2_ucode_fuse_reg(1).unwrap(), 1 << 0);
        regs.insert(REG_PTIMER_PLM, PTIMER_PLM_WRITE_BIT);
        regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
        regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
        Self {
            regs,
            wall_ns: 0x0001_0000_0000_0000,
            mono_us: 0,
            frts_offset,
            unloading: false,
            tx: Vec::new(),
            rx: VecDeque::new(),
        }
    }
}

unsafe extern "C" fn mock_read32(ctx: *mut c_void, off: u32) -> u32 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.regs.get(&off).copied().unwrap_or(0)
}

unsafe extern "C" fn mock_write32(ctx: *mut c_void, off: u32, val: u32) {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    hw.regs.insert(off, val);
    if (off == vgpu_hw::ga102::REG_GSP_RISCV_BCR_CTRL
        || off == vgpu_hw::ga102::REG_SEC2_RISCV_BCR_CTRL)
        && val == 0
    {
        hw.regs.insert(off, vgpu_hw::ga102::RISCV_BCR_CTRL_VALID);
    }
    if off == REG_GSP_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
        hw.regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
        if !hw.unloading {
            hw.regs.insert(REG_VBIOS_SCRATCH_0E, 0);
            let lo = ((hw.frts_offset >> 12) as u32) << WPR2_ADDR_VAL_SHIFT;
            hw.regs.insert(REG_WPR2_ADDR_LO, lo);
            hw.regs.insert(REG_WPR2_ADDR_HI, lo + (0x100 << WPR2_ADDR_VAL_SHIFT));
        }
    } else if off == REG_SEC2_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
        hw.regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
        hw.regs.insert(REG_SEC2_MAILBOX0, 0);
        if hw.unloading {
            hw.regs.insert(REG_WPR2_ADDR_HI, 0);
            hw.regs.insert(REG_WPR2_ADDR_LO, 0);
            hw.regs.insert(REG_GSP_RISCV_CPUCTL, 0);
        } else {
            hw.regs.insert(REG_GSP_RISCV_CPUCTL, RISCV_CPUCTL_ACTIVE_STAT);
        }
    }
}

unsafe extern "C" fn mock_wall_ns(ctx: *mut c_void) -> u64 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.wall_ns
}

unsafe extern "C" fn mock_mono_us(ctx: *mut c_void) -> u64 {
    let hw = unsafe { &*(ctx.cast::<MockHw>()) };
    hw.mono_us
}

unsafe extern "C" fn mock_delay_us(ctx: *mut c_void, us: u64) {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    hw.mono_us += us;
    hw.wall_ns += us * 1000;
}

unsafe extern "C" fn mock_submit(ctx: *mut c_void, data: *const u8, len: usize) -> i32 {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    let slice = unsafe { core::slice::from_raw_parts(data, len) };
    if let Ok((_, rpc, _)) = decode_record(slice)
        && rpc.function == FN_UNLOADING_GUEST_DRIVER
    {
        hw.unloading = true;
        hw.regs.insert(REG_GSP_MAILBOX0, GSP_MAILBOX0_SUSPENDED);
    }
    hw.tx.push(slice.to_vec());
    VGPU_OK
}

unsafe extern "C" fn mock_poll_status(ctx: *mut c_void, out: *mut u8, cap: usize) -> isize {
    let hw = unsafe { &mut *(ctx.cast::<MockHw>()) };
    let Some(msg) = hw.rx.pop_front() else {
        return 0;
    };
    if msg.len() > cap {
        return -28;
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(out, msg.len()) };
    dst.copy_from_slice(&msg);
    msg.len() as isize
}

#[test]
fn host_boot_ffi_full_lifecycle_via_c_callbacks() {
    let mut boot = VgpuHostBoot {
        magic: 0,
        storage: [0; 32],
    };
    unsafe {
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_INVALID);
        assert_eq!(vgpu_boot_init(&raw mut boot), VGPU_OK);
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_UNCHECKED);
    }

    let mut layout = VgpuWprLayout {
        fb_bytes: 0,
        non_wpr_heap_offset: 0,
        non_wpr_heap_size: 0,
        wpr_start: 0,
        wpr_end: 0,
        wpr_heap_offset: 0,
        wpr_heap_size: 0,
        fwimage_offset: 0,
        fwimage_size: 0,
        bootloader_offset: 0,
        bootloader_size: 0,
        frts_offset: 0,
        frts_size: 0,
        vga_workspace_offset: 0,
        vga_workspace_size: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_boot_wpr_layout(
                &raw mut boot,
                24u64 << 30,
                0x20_0000,
                0x300_0000,
                &raw mut layout,
            ),
            VGPU_OK
        );
    }

    let mut hw = MockHw::new(layout.frts_offset);
    // Queue an INIT_DONE (res=0) status record for Stage 3e.
    let mut init_done_buf = [0u8; QUEUE_ELEM_SIZE];
    let hdr = RpcHeader::new(EV_INIT_DONE, 0, 0).unwrap();
    let n = encode_record(0, &hdr, &[], &mut init_done_buf).unwrap();
    hw.rx.push_back(init_done_buf[..n].to_vec());

    let ctx_ptr = (&raw mut hw).cast::<c_void>();
    let mmio = VgpuMmioOps {
        ctx: ctx_ptr,
        read32: Some(mock_read32),
        write32: Some(mock_write32),
    };
    let clock = VgpuClockOps {
        ctx: ctx_ptr,
        wall_time_ns: Some(mock_wall_ns),
        mono_us: Some(mock_mono_us),
        delay_us: Some(mock_delay_us),
    };
    let queue = VgpuQueueOps {
        ctx: ctx_ptr,
        submit: Some(mock_submit),
        poll_status: Some(mock_poll_status),
    };

    let mut boot0 = 0u32;
    let mut gsp_sig = 0xffu8;
    let mut sec2_sig = 0xffu8;
    let sys_info = [0u8; 32];
    let registry = [0u8; 16];
    let mut rx_buf = vec![0u8; QUEUE_ELEM_SIZE * 2];

    unsafe {
        assert_eq!(
            vgpu_boot_check_clean(&raw mut boot, &raw const mmio, &raw mut boot0),
            VGPU_OK
        );
        assert_eq!(boot0, GA102_PMC_BOOT_0);
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_BOARD_CLEAN);

        assert_eq!(
            vgpu_boot_fwsec_frts(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                1,
                &raw mut gsp_sig
            ),
            VGPU_OK
        );
        assert_eq!(gsp_sig, 1);
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_FWSEC_FRTS_DONE
        );

        assert_eq!(
            vgpu_boot_preboot_rpcs(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue,
                sys_info.as_ptr(),
                sys_info.len(),
                registry.as_ptr(),
                registry.len(),
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED
        );

        assert_eq!(
            vgpu_boot_booter_load(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                0x5700_0144,
                0x1_0000_0000,
                1,
                &raw mut sec2_sig,
            ),
            VGPU_OK
        );
        assert_eq!(sec2_sig, 0);
        assert_eq!(
            vgpu_boot_state(&raw const boot),
            VGPU_BOOT_STATE_BOOTER_LOADED
        );

        assert_eq!(
            vgpu_boot_wait_init_done(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue,
                0x5700_0144,
                0x1_0000_0000,
                rx_buf.as_mut_ptr(),
                rx_buf.len(),
            ),
            VGPU_OK
        );
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_RM_INIT_DONE);

        assert_eq!(
            vgpu_boot_teardown(
                &raw mut boot,
                &raw const mmio,
                &raw const clock,
                &raw const queue
            ),
            VGPU_OK
        );
        assert_eq!(vgpu_boot_state(&raw const boot), VGPU_BOOT_STATE_TORN_DOWN);
    }

    // Dirty board refused cleanly with VGPU_ERR_DIRTY_BOARD
    let mut dirty_boot = VgpuHostBoot {
        magic: 0,
        storage: [0; 32],
    };
    hw.regs.insert(REG_WPR2_ADDR_HI, 0x1000);
    unsafe {
        assert_eq!(vgpu_boot_init(&raw mut dirty_boot), VGPU_OK);
        assert_eq!(
            vgpu_boot_check_clean(&raw mut dirty_boot, &raw const mmio, ptr::null_mut()),
            VGPU_ERR_DIRTY_BOARD
        );
    }
}

#[test]
fn ce_shadow_addr_domain_flags_persist_across_ffi_batches() {
    unsafe extern "C" fn pin_cb(_ctx: *mut c_void, gpa: u64, out: *mut u64) -> i32 {
        unsafe { *out = 0x2_0000_0000u64 + gpa };
        VGPU_OK
    }
    unsafe extern "C" fn acq_cb(_ctx: *mut c_void, _sva: u64, _want: u32) -> u32 {
        1
    }
    unsafe extern "C" fn walk_cb(
        _ctx: *mut c_void,
        _va: u64,
        _out_pa: *mut u64,
        _out_sys: *mut u32,
    ) -> i32 {
        -2 // -ENOENT
    }
    unsafe extern "C" fn bloom_cb(_ctx: *mut c_void, _gpa: u64) -> u32 {
        0
    }
    unsafe extern "C" fn zero_cb(_ctx: *mut c_void, _hpa: u64, _len: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_sys_cb(_ctx: *mut c_void, _g: u64, _h: u64, _l: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_va_cb(_ctx: *mut c_void, _v: u64, _h: u64, _l: usize) -> u32 {
        0
    }
    unsafe extern "C" fn stage_fill_cb(
        _ctx: *mut c_void,
        _k: u8,
        _ca: u32,
        _cb: u32,
        _h: u64,
        _l: usize,
    ) -> u32 {
        0
    }

    let inc_hdr = |subch: u32, meth: u32, cnt: u32| -> u32 {
        (1u32 << 29) | (cnt << 16) | (subch << 13) | ((meth >> 2) & 0xfff)
    };
    let ops = VgpuCeScanOpsC {
        ctx: ptr::null_mut(),
        pin_gpa: Some(pin_cb),
        wait_acquire_sem: Some(acq_cb),
        walk_chan_va: Some(walk_cb),
        test_bloom: Some(bloom_cb),
        is_host_vram_zero: Some(zero_cb),
        stage_precopy_sys: Some(stage_sys_cb),
        stage_precopy_va: Some(stage_va_cb),
        stage_precopy_fill: Some(stage_fill_cb),
        note_mmu_invalidate: None,
    };

    let mut storage = [0u64; 1024];
    let mut init_regs = VgpuCeChanRegsC {
        carry_non_ce_skip: 0,
        subch_mask: 1 << 4,
        addr_domain_flags: 0,
        pad: [0; 2],
        src_pm: 1,
        dst_pm: 0,
        in_hi: 0,
        in_lo: 0,
        out_hi: 0,
        out_lo: 0,
        pitch_in: 0,
        pitch_out: 0,
        line_len: 0,
        line_cnt: 1,
        remap_ca: 0,
        remap_cb: 0,
        remap_comp: 0,
        ce_sem_hi: 0,
        ce_sem_lo: 0,
        ce_sem_pay: 0,
        host_sem_hi: 0,
        host_sem_lo: 0,
        host_sem_pay: 0,
        host_sem_pay_hi: 0,
        host_sem_hi2: 0,
        host_sem_lo2: 0,
        host_sem_pay2: 0,
        dst_blk_size: 0,
        dst_width: 0,
        dst_height: 0,
        dst_depth: 0,
        dst_layer: 0,
        dst_origin: 0,
        src_blk_size: 0,
        src_width: 0,
        src_height: 0,
        src_depth: 0,
        src_layer: 0,
        src_origin: 0,
    };
    let slice_base = 0x0620_0000u64;
    let slice_size = 0x8000_0000u64;
    let mut dirty = 0u32;
    let mut sum1: VgpuCeBatchSummaryC = unsafe { core::mem::zeroed() };
    let mut pb1 = [
        inc_hdr(4, 0x0264, 1),
        0, // DST_PHYS_MODE = VID
        inc_hdr(4, 0x0400, 8),
        0x0000_0001,
        0x0000_0000,
        0x0000_0000,
        0x0010_0000,
        64,
        64,
        64,
        1,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 13) | (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3, // is_ce_chan | is_shadowed
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb1.as_mut_ptr(),
                pb1.len() as u32,
                &raw mut dirty,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_finish_v1(
                storage.as_mut_ptr().cast(),
                &raw mut sum1,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
            ),
            VGPU_OK
        );
    }
    // Batch 1 relocated OFFSET_OUT -> domain flags MUST be persisted in sum1.regs!
    assert_ne!(sum1.regs.addr_domain_flags & 0x0cu8, 0);
    init_regs = sum1.regs;

    // Batch 2a (separately initialized via FFI with persisted regs): virtual DST launch
    // refreshing ONLY OUT_LO MUST REJECT!
    let mut pb2_bad = [
        inc_hdr(4, 0x040c, 1),
        0x0000_2000,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3,
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb2_bad.as_mut_ptr(),
                pb2_bad.len() as u32,
                &raw mut dirty,
            ),
            VGPU_ERR_DENIED
        );
    }

    // Batch 2b: refreshing BOTH OUT_HI and OUT_LO clears domain flags and SUCCEEDS!
    let mut pb2_ok = [
        inc_hdr(4, 0x0408, 2),
        0x0000_0002,
        0x0000_2000,
        inc_hdr(4, 0x0300, 1),
        (1u32 << 7) | (1u32 << 8) | 2u32,
    ];
    let mut sum2: VgpuCeBatchSummaryC = unsafe { core::mem::zeroed() };
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                storage.as_mut_ptr().cast(),
                &raw const init_regs,
                3,
                0,
                slice_base,
                slice_size,
                ptr::null(),
                0,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_scan_pb_v1(
                storage.as_mut_ptr().cast(),
                &raw const ops,
                pb2_ok.as_mut_ptr(),
                pb2_ok.len() as u32,
                &raw mut dirty,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_finish_v1(
                storage.as_mut_ptr().cast(),
                &raw mut sum2,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                0,
            ),
            VGPU_OK
        );
    }
    assert_eq!(sum2.regs.addr_domain_flags, 0);
}

#[test]
fn ce_shadow_completion_ends_on_sem_execute_and_next_batch_restores_sticky_regs() {
    let mut ring_buf = [0u64; 1024];
    let ring = ring_buf.as_mut_ptr().cast::<c_void>();
    unsafe {
        assert_eq!(vgpu_ce_shadow_init_v1(ring, 64, 16, 16), VGPU_OK);
    }

    // Batch 1: guest writes 4 sticky semaphore regs, host appends 9-dword trailer
    // terminating STRICTLY on SEM_EXECUTE (zero words follow the retirement signal).
    let mut res1: VgpuCeShadowReservationC = unsafe { core::mem::zeroed() };
    let mut comp_pb = [0u32; 9];
    let mut comp_dw = 0u32;
    let mut g0 = 0u32;
    let mut g1 = 0u32;
    let mut hw_put = 0u32;
    let mut ret: VgpuCeShadowRetireC = unsafe { core::mem::zeroed() };
    unsafe {
        assert_eq!(vgpu_ce_shadow_reserve_v1(ring, 16 + 9, 2, 1, &raw mut res1), VGPU_OK);
        assert_eq!(
            vgpu_ce_shadow_build_comp_pb_slot_v1(comp_pb.as_mut_ptr(), 9, 1, 0, &raw mut comp_dw),
            VGPU_OK
        );
        assert_eq!(comp_dw, 9);
        assert_eq!(comp_pb[3], 0x2005_0017);
        assert_eq!(comp_pb[8], 0x0110_0001); // SEM_EXECUTE is the final word!
        assert_eq!(
            vgpu_ce_shadow_rebuild_gpe_slot_v1(ring, res1.res_id, 0, 0, 0, 16, comp_dw, &raw mut g0, &raw mut g1),
            VGPU_OK
        );
        assert_eq!((g1 >> 10) & 0x001f_ffff, 9); // Final GPE length == 9 dwords -> ends on SEM_EXECUTE!
        assert_eq!(vgpu_ce_shadow_seal_v1(ring), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_publish_v1(ring, 1, 1, 1, &raw mut hw_put), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_retire_v1(ring, 1, 1, 1, &raw mut ret), VGPU_OK);
        assert_eq!(ret.retired_count, 1);
    }

    // Batch 2 (immediate ring reuse): next reservation charges the 5-dword host prefix
    // restoring all 4 sticky guest semaphore registers before the batch's first guest method.
    let mut res2: VgpuCeShadowReservationC = unsafe { core::mem::zeroed() };
    let mut restore_pb = [0u32; 5];
    let mut restore_dw = 0u32;
    unsafe {
        assert_eq!(vgpu_ce_shadow_reserve_v1(ring, 5 + 8 + 9, 3, 2, &raw mut res2), VGPU_OK);
        assert_eq!(
            vgpu_ce_shadow_build_restore_pb_v1(
                restore_pb.as_mut_ptr(),
                5,
                0x1111_2220,
                0x0000_00aa,
                0xdead_beef,
                0xcafe_babe,
                &raw mut restore_dw,
            ),
            VGPU_OK
        );
        assert_eq!(restore_dw, 5);
        assert_eq!(restore_pb, [0x2004_0017, 0x1111_2220, 0x0000_00aa, 0xdead_beef, 0xcafe_babe]);
        assert_eq!(
            vgpu_ce_shadow_rebuild_gpe_slot_v1(ring, res2.res_id, 0, 0, 0, 0, restore_dw, &raw mut g0, &raw mut g1),
            VGPU_OK
        );
        assert_eq!((g1 >> 10) & 0x001f_ffff, 5);
        assert_eq!(vgpu_ce_shadow_seal_v1(ring), VGPU_OK);
        assert_eq!(vgpu_ce_shadow_publish_v1(ring, 1, 1, 2, &raw mut hw_put), VGPU_OK);
    }
}

#[test]
fn chip_detect_and_fw_paths_ffi_fail_closed_and_match_ga102() {
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2204), VGPU_OK);
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2b85), VGPU_OK); // RTX 5090 (GB202)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2504), VGPU_OK); // RTX 3060 12 GB LHR (GA106)
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2c02), VGPU_ERR_UNSUPPORTED); // RTX 5080
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2684), VGPU_ERR_UNSUPPORTED); // RTX 4090
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x2503), VGPU_ERR_UNSUPPORTED); // GA106 non-LHR
    assert_eq!(vgpu_pci_candidate_v1(0x10de, 0x1e04), VGPU_ERR_UNSUPPORTED); // RTX 2080 Ti

    let mut info = VgpuChipInfoV1::default();
    let good = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x2204,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: GA102_PMC_BOOT_0,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: 0x172a_1000,
    };
    unsafe {
        assert_eq!(vgpu_chip_detect_v1(&raw const good, &raw mut info), VGPU_OK);
    }
    assert_eq!(info.profile_id, VGPU_CHIP_PROFILE_GA102_RTX3090);
    assert_eq!(info.fw_manifest_id, VGPU_FW_MANIFEST_GA102_570_144);
    assert_eq!(info.reg_vf_doorbell, 0x00bb_0090);
    assert_eq!(info.reg_mmu_inv_lo, 0x00b8_30a0);
    assert_eq!(info.reg_mmu_inv_hi, 0x00b8_30a4);
    assert_eq!(info.reg_mmu_inv_trigger, 0x00b8_30b0);
    assert_eq!(info.mmu_inv_trigger_val, 0x8000_0023);
    assert_eq!(info.gpu_va_bits, 49);
    assert_eq!(info.gpfifo_va_bits, 40);
    assert_eq!(info.dma_mask_bits, 40);
    assert_eq!(info.guest_pci_vendor, 0x10de);
    assert_eq!(info.guest_pci_device, 0x2204);
    assert_eq!(info.guest_pci_subsys_vendor, 0x1458);
    assert_eq!(info.guest_pci_subsys_device, 0x4044);
    assert_eq!(info.guest_pci_rev, 0xa1);

    // Valid GA106 RTX 3060 12 GB LHR (0x2504 + 0x176 chip-id) runs the same
    // decode and reports the GA106 profile with the GA106 guest identity.
    let mut info_ga106 = VgpuChipInfoV1::default();
    let ga106 = VgpuChipProbeV1 {
        pci_vendor: 0x10de,
        pci_device: 0x2504,
        boot0_state: VGPU_REG_STATE_VALID,
        boot0_raw: GA106_PMC_BOOT_0,
        boot42_state: VGPU_REG_STATE_VALID,
        boot42_raw: GA106_PMC_BOOT_42,
    };
    unsafe {
        assert_eq!(vgpu_chip_detect_v1(&raw const ga106, &raw mut info_ga106), VGPU_OK);
    }
    assert_eq!(info_ga106.profile_id, VGPU_CHIP_PROFILE_GA106_RTX3060);
    assert_eq!(info_ga106.fw_manifest_id, VGPU_FW_MANIFEST_GA102_570_144);
    assert_eq!(info_ga106.gpu_va_bits, 49);
    assert_eq!(info_ga106.gpfifo_va_bits, 40);
    assert_eq!(info_ga106.dma_mask_bits, 40);
    assert_eq!(info_ga106.guest_pci_vendor, 0x10de);
    assert_eq!(info_ga106.guest_pci_device, 0x2504);
    assert_eq!(info_ga106.guest_pci_subsys_vendor, 0x1043);
    assert_eq!(info_ga106.guest_pci_subsys_device, 0x8818);
    assert_eq!(info_ga106.guest_pci_rev, 0xa1);

    // Bit-8 difference in BOOT_0, bit-29 difference in BOOT_42, unread, failed/PRI,
    // and GB202 mismatch MUST fail closed with profile_id == 0!
    for &(probe, expect_rc) in &[
        (
            VgpuChipProbeV1 {
                boot0_raw: GA102_PMC_BOOT_0 | (1u32 << 8),
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot42_raw: 0x172a_1000 | (1u32 << 29),
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot42_state: VGPU_REG_STATE_UNREAD,
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
        (
            VgpuChipProbeV1 {
                boot0_state: VGPU_REG_STATE_FAILED,
                ..good
            },
            VGPU_ERR_PRI,
        ),
        (
            VgpuChipProbeV1 {
                boot0_raw: 0xbadf_0000,
                ..good
            },
            VGPU_ERR_PRI,
        ),
        (
            VgpuChipProbeV1 {
                boot0_raw: 0xbb20_00a1,
                boot42_raw: 0x1b2a_1000,
                ..good
            },
            VGPU_ERR_UNSUPPORTED,
        ),
    ] {
        unsafe {
            assert_eq!(vgpu_chip_detect_v1(&raw const probe, &raw mut info), expect_rc);
        }
        assert_eq!(info.profile_id, VGPU_CHIP_PROFILE_NONE);
    }

    let mut fw = VgpuChipFwPathsV1::default();
    unsafe {
        assert_eq!(vgpu_chip_fw_paths_v1(0, &raw mut fw), VGPU_ERR_UNSUPPORTED);
        assert_eq!(fw.has_booter_load, 0);
        assert_eq!(
            vgpu_chip_fw_paths_v1(VGPU_FW_MANIFEST_GA102_570_144, &raw mut fw),
            VGPU_OK
        );
    }
    assert_eq!(fw.has_booter_load, 1);
    assert_eq!(fw.has_booter_unload, 1);
    assert!(fw.gsp.starts_with(b"nvidia/ga102/gsp/gsp-570.144.bin\0"));
    assert!(fw.bootloader.starts_with(b"nvidia/ga102/gsp/bootloader-570.144.bin\0"));
    assert!(fw.booter_load.starts_with(b"nvidia/ga102/gsp/booter_load-570.144.bin\0"));
    assert!(fw.booter_unload.starts_with(b"nvidia/ga102/gsp/booter_unload-570.144.bin\0"));
}

#[test]
fn ffi_inst_cnt_cap_256_and_bar1_v3_ept_abi() {
    extern "C" fn dummy_read(_ctx: *mut c_void, _pa: u64, _is_sys: u32, dst: *mut u8, len: usize) -> i32 {
        unsafe { ptr::write_bytes(dst, 0, len) };
        0
    }
    extern "C" fn dummy_write(_ctx: *mut c_void, _pa: u64, _src: *const u8, _len: usize) -> i32 {
        0
    }
    extern "C" fn dummy_note(_ctx: *mut c_void, _addr: u64) {}

    // VgpuBar1MirrorStatsC MUST remain ABI-stable at 16 bytes.
    assert_eq!(core::mem::size_of::<VgpuBar1MirrorStatsC>(), 16);

    let insts: Vec<u64> = (0u64..257u64).map(|i| 0x0010_0000u64 + i * 0x1000u64).collect();

    // 1. CE batch init: accept 129 and 256, fail closed on 257 (no silent clipping).
    let ce_sz = vgpu_ce_batch_size_v1();
    let mut ce_buf = vec![0u128; ce_sz.div_ceil(16)];
    let regs = VgpuCeChanRegsC {
        carry_non_ce_skip: 0,
        subch_mask: 0,
        addr_domain_flags: 0,
        pad: [0; 2],
        src_pm: 0,
        dst_pm: 0,
        in_hi: 0,
        in_lo: 0,
        out_hi: 0,
        out_lo: 0,
        pitch_in: 0,
        pitch_out: 0,
        line_len: 0,
        line_cnt: 1,
        remap_ca: 0,
        remap_cb: 0,
        remap_comp: 0,
        ce_sem_hi: 0,
        ce_sem_lo: 0,
        ce_sem_pay: 0,
        host_sem_hi: 0,
        host_sem_lo: 0,
        host_sem_pay: 0,
        host_sem_pay_hi: 0,
        host_sem_hi2: 0,
        host_sem_lo2: 0,
        host_sem_pay2: 0,
        dst_blk_size: 0,
        dst_width: 0,
        dst_height: 0,
        dst_depth: 0,
        dst_layer: 0,
        dst_origin: 0,
        src_blk_size: 0,
        src_width: 0,
        src_height: 0,
        src_depth: 0,
        src_layer: 0,
        src_origin: 0,
    };
    unsafe {
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                129,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                256,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_ce_batch_init_v1(
                ce_buf.as_mut_ptr().cast::<c_void>(),
                &raw const regs,
                1,
                0,
                0x1_0000_0000,
                0x4000_0000,
                insts.as_ptr(),
                257,
            ),
            VGPU_ERR_INVAL
        );
    }

    // 2. BAR1 v1 and v3_ept: accept 129 and 256, reject 257; reject inverted ept_slot_lo > ept_slot_hi.
    let ops = VgpuBar1MirrorOpsC {
        ctx: ptr::null_mut(),
        read_guest: Some(dummy_read),
        write_vram: Some(dummy_write),
        note_pt_bloom: Some(dummy_note),
        note_mapped_4k: Some(dummy_note),
        note_mapped_2m: Some(dummy_note),
    };
    let g_pd0 = [0u64; 4];
    let mut pd0_cache = [0u64; 4];
    let mut pt_hash = [0u64; 4];
    let mut scratch_buf = vec![0u64; vgpu_bar1_scratch_size().div_ceil(8)];
    let mut stats = VgpuBar1MirrorStatsC {
        changed: 0,
        has_mapped_vram: 0,
        vid_cnt: 0,
        sys_cnt: 0,
    };
    unsafe {
        for &(cnt, want) in &[(129u32, VGPU_OK), (256u32, VGPU_OK), (257u32, VGPU_ERR_INVAL)] {
            assert_eq!(
                vgpu_bar1_mirror_pd0_v1(
                    &raw const ops,
                    0x1_0000_0000,
                    0x4000_0000,
                    g_pd0.as_ptr(),
                    2,
                    0x2_0000_0000,
                    0x2_0100_0000,
                    0x100,
                    insts.as_ptr(),
                    cnt,
                    pd0_cache.as_mut_ptr(),
                    pt_hash.as_mut_ptr(),
                    scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                    &raw mut stats,
                ),
                want
            );
            assert_eq!(
                vgpu_bar1_mirror_pd0_v3_ept(
                    &raw const ops,
                    0x1_0000_0000,
                    0x4000_0000,
                    g_pd0.as_ptr(),
                    2,
                    0,
                    2,
                    0x2_0000_0000,
                    0x2_0100_0000,
                    0x100,
                    insts.as_ptr(),
                    cnt,
                    pd0_cache.as_mut_ptr(),
                    pt_hash.as_mut_ptr(),
                    scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                    &raw mut stats,
                ),
                want
            );
        }
        // Inverted EPT slot bounds MUST fail closed with VGPU_ERR_INVAL.
        assert_eq!(
            vgpu_bar1_mirror_pd0_v3_ept(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0.as_ptr(),
                2,
                2,
                1,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache.as_mut_ptr(),
                pt_hash.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_ERR_INVAL
        );
        // BAR1 v1 preserves 129..=256 slot support; staged v3_ept rejects >128 slots.
        let g_pd0_129 = vec![0u64; 129 * 2];
        let mut pd0_cache_129 = vec![0u64; 129 * 2];
        let mut pt_hash_129 = vec![0u64; 129 * 2];
        assert_eq!(
            vgpu_bar1_mirror_pd0_v1(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0_129.as_ptr(),
                129,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache_129.as_mut_ptr(),
                pt_hash_129.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_OK
        );
        assert_eq!(
            vgpu_bar1_mirror_pd0_v3_ept(
                &raw const ops,
                0x1_0000_0000,
                0x4000_0000,
                g_pd0_129.as_ptr(),
                129,
                0,
                128,
                0x2_0000_0000,
                0x2_0100_0000,
                0x100,
                insts.as_ptr(),
                1,
                pd0_cache_129.as_mut_ptr(),
                pt_hash_129.as_mut_ptr(),
                scratch_buf.as_mut_ptr().cast::<VgpuBar1Scratch>(),
                &raw mut stats,
            ),
            VGPU_ERR_INVAL
        );
    }

    // 3. vgpu_mdev_handle_rpc_v2 requires exact inst_cap == 256 with valid non-null cfg/ops.
    {
        extern "C" fn rpc_post(_: *mut c_void, _: u32, _: u32, _: u32, _: *const u8, _: usize) {}
        extern "C" fn rpc_raw(
            _: *mut c_void, _: u32, _: *const u8, _: usize, _: *mut u8, _: usize, _: *mut u32, _: *mut usize,
        ) -> i32 { -5 }
        extern "C" fn rpc_snap(_: *mut c_void, _: *mut u8, _: usize, _: *mut usize) -> i32 { -5 }
        extern "C" fn rpc_u32_id(_: *mut c_void, v: u32) -> u32 { v }
        extern "C" fn rpc_u32_zero(_: *mut c_void, _: u32) -> u32 { 0 }
        extern "C" fn rpc_pin(_: *mut c_void, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_pin_c(_: *mut c_void, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_insts(_: *mut c_void, _: *mut u64, _: u32) -> u32 { 0 }
        extern "C" fn rpc_bar(_: *mut c_void, _: u32, _: u64, _: u64) {}
        extern "C" fn rpc_bool0(_: *mut c_void) -> u32 { 0 }
        extern "C" fn rpc_void0(_: *mut c_void) {}
        extern "C" fn rpc_root_c(_: *mut c_void, _: u32, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_chan_c(_: *mut c_void, _: *const vgpu_ffi::VgpuChanAllocCommitC) {}
        extern "C" fn rpc_quad(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) {}
        extern "C" fn rpc_eng_pre(_: *mut c_void, _: u32, _: u32, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_sgl_fin(_: *mut c_void, _: u32, _: u32, _: u32) {}
        extern "C" fn rpc_vas(_: *mut c_void, _: u64, _: *mut vgpu_ffi::VgpuVasReserveLevelC, _: u32) -> u32 { 0 }
        extern "C" fn rpc_gtry(_: *mut c_void, _: u32, _: *const vgpu_ffi::VgpuPromoteEntryMetaC, _: u32) -> u32 { 0 }
        extern "C" fn rpc_grec(_: *mut c_void, _: u16, _: u32, _: u64, _: u64, _: u64, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_void1(_: *mut c_void, _: u32) {}
        extern "C" fn rpc_bind(_: *mut c_void, _: u32, _: u32, _: u32, _: *mut u32) -> u32 { 0 }
        extern "C" fn rpc_pair_b(_: *mut c_void, _: u32, _: u32) -> u32 { 0 }
        extern "C" fn rpc_pair_v(_: *mut c_void, _: u32, _: u32) {}
        extern "C" fn rpc_pd_p(_: *mut c_void, _: u32, _: u32, _: u64, _: u32, _: *mut i32, _: *mut u64) -> i32 { -5 }
        extern "C" fn rpc_pd_c(_: *mut c_void, _: i32, _: u32, _: u32, _: u32, _: u64, _: u32, _: u64) {}

        let rpc_cfg = VgpuRpcVmCfgC {
            vm_id: 1,
            handle_prefix: 0xc1a1_0000,
            slice_base: 0x1_0000_0000,
            slice_size: 0x4000_0000,
            guest_bar1_bytes: 0x1000_0000,
            rusd_dma: 0,
            has_rusd: 0,
            profile_id: VGPU_CHIP_PROFILE_NONE, // returns VGPU_ERR_DENIED once inst_cap & ops pass!
        };
        let rpc_ops = VgpuRpcMedOpsC {
            ctx: ptr::null_mut(),
            post_reply: Some(rpc_post),
            host_raw_rpc: Some(rpc_raw),
            copy_static_info_snapshot: Some(rpc_snap),
            remap_handle_in: Some(rpc_u32_id),
            is_internal_handle: Some(rpc_u32_zero),
            pin_gpa: Some(rpc_pin),
            pin_contig_or_dma: Some(rpc_pin_c),
            snapshot_insts: Some(rpc_insts),
            on_update_bar_pde: Some(rpc_bar),
            on_unload_guest: Some(rpc_bool0),
            alloc_root_has_slot: Some(rpc_bool0),
            alloc_root_commit: Some(rpc_root_c),
            alloc_chan_has_slot: Some(rpc_bool0),
            alloc_chan_commit: Some(rpc_chan_c),
            alloc_tsg_commit: Some(rpc_quad),
            alloc_engine_pre: Some(rpc_eng_pre),
            alloc_engine_post: Some(rpc_quad),
            ctrl_singleton_acquire: Some(rpc_u32_zero),
            ctrl_singleton_finish: Some(rpc_sgl_fin),
            ctrl_vas_copy_reserved_pdes: Some(rpc_vas),
            ctrl_golden_promote_try: Some(rpc_gtry),
            ctrl_golden_promote_record: Some(rpc_grec),
            ctrl_golden_promote_abort: Some(rpc_void1),
            ctrl_sync_vas: Some(rpc_void1),
            ctrl_query_unbound_tokens: Some(rpc_void0),
            ctrl_bind_work_token: Some(rpc_bind),
            free_check_emul_golden: Some(rpc_pair_b),
            free_commit: Some(rpc_quad),
            set_pd_prepare_and_mirror: Some(rpc_pd_p),
            set_pd_commit: Some(rpc_pd_c),
            unset_pd_commit: Some(rpc_pair_v),
            alloc_chan_prep_shadow: None,
            alloc_chan_abort_shadow: None,
            is_shadowed_chan: None,
            lookup_tsg_eng_type: None,
            alloc_tsg_has_slot: None,
        };
        let mut rpc_insts_buf = [0u64; 256];
        let mut tx = [0u8; 64];
        let mut rsp = [0u8; 64];
        unsafe {
            for bad_cap in [0u32, 128u32, 255u32, 257u32] {
                assert_eq!(
                    vgpu_mdev_handle_rpc_v2(
                        &raw const rpc_cfg,
                        &raw const rpc_ops,
                        None,
                        rpc_insts_buf.as_mut_ptr(),
                        bad_cap,
                        0,
                        0,
                        ptr::null(),
                        0,
                        tx.as_mut_ptr(),
                        tx.len(),
                        rsp.as_mut_ptr(),
                        rsp.len(),
                    ),
                    VGPU_ERR_INVAL,
                    "v2 MUST reject inst_cap={bad_cap}"
                );
            }
            // inst_cap == 256 passes capacity & pointer checks and reaches profile check -> VGPU_ERR_DENIED.
            assert_eq!(
                vgpu_mdev_handle_rpc_v2(
                    &raw const rpc_cfg,
                    &raw const rpc_ops,
                    None,
                    rpc_insts_buf.as_mut_ptr(),
                    256,
                    0,
                    0,
                    ptr::null(),
                    0,
                    tx.as_mut_ptr(),
                    tx.len(),
                    rsp.as_mut_ptr(),
                    rsp.len(),
                ),
                VGPU_ERR_DENIED
            );
        }
    }
}

#[test]
fn ffi_fbheap_avail_slices_respects_fragmentation_and_quarantine() {
    let sz = vgpu_fbheap_storage_size();
    let mut buf = vec![0u64; sz.div_ceil(8)];
    let h = buf.as_mut_ptr().cast::<VgpuFbHeap>();
    let one_gib = 1u64 << 30;
    let four_gib = 4u64 << 30;
    let eight_gib = 8u64 << 30;
    // Build a 10 GiB usable heap: [2 MiB .. 10 GiB + 2 MiB) inside 12 GiB FB.
    unsafe {
        assert_eq!(vgpu_fbheap_init(h), VGPU_OK);
        assert_eq!(vgpu_fbheap_build(h, 12u64 << 30, WIN_2M, 10u64 << 30), VGPU_OK);
        // Scrub all 5120 blocks cleanly.
        let mut tick = VgpuScrubTicket {
            slot: 0,
            first_block: 0,
            block_count: 0,
            reserved: 0,
            ticket: 0,
            epoch: 0,
        };
        let mut fence = 0u64;
        assert_eq!(vgpu_fbheap_scrub_begin(h, 1, 5120, &raw mut tick), VGPU_OK);
        assert_eq!(vgpu_fbheap_scrub_submit(h, &raw const tick, &raw mut fence), VGPU_OK);
        assert_eq!(vgpu_fbheap_scrub_done(h, &raw const tick, fence, 1, 1), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 1);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);

        // Allocate 4G, 2G (middle), 4G -> then release first 4G cleanly + scrub, and last 4G cleanly + scrub.
        let mut s1 = VgpuSliceHandle { slot: 0, vm_id: 0, generation: 0, epoch: 0, base: 0, size: 0 };
        let mut s2 = s1;
        let mut s3 = s1;
        assert_eq!(vgpu_fbheap_alloc_slice(h, 1, 1, four_gib, &raw mut s1), VGPU_OK);
        assert_eq!(vgpu_fbheap_alloc_slice(h, 2, 1, 2 * one_gib, &raw mut s2), VGPU_OK);
        assert_eq!(vgpu_fbheap_alloc_slice(h, 3, 1, four_gib, &raw mut s3), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, one_gib), 0);

        // Release s1 & s3 cleanly and re-scrub -> two separated 4 GiB FreeClean holes!
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s1, 1), VGPU_OK);
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s3, 1), VGPU_OK);
        for s in [s1, s3] {
            assert_eq!(
                vgpu_fbheap_scrub_begin(h, (s.base >> 21) as u32, (s.size >> 21) as u32, &raw mut tick),
                VGPU_OK
            );
            assert_eq!(vgpu_fbheap_scrub_submit(h, &raw const tick, &raw mut fence), VGPU_OK);
            assert_eq!(vgpu_fbheap_scrub_done(h, &raw const tick, fence, 1, 1), VGPU_OK);
        }
        // Total free = 8 GiB, but fragmented into two 4 GiB runs -> MUST report 0 for 8 GiB, 2 for 4 GiB!
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 0);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);

        // Quarantine s2 (clean=0) -> stays unavailable permanently!
        assert_eq!(vgpu_fbheap_release_slice(h, &raw const s2, 0), VGPU_OK);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, eight_gib), 0);
        assert_eq!(vgpu_fbheap_avail_slices_v1(h, four_gib), 2);
    }
}
