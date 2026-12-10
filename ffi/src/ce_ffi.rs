//! Audited `#![no_std]` C ABI exports for Phase 4 Copy Engine pushbuffer
//! scanning, physical VID/SYS validation & relocation, whole-batch pre-copy
//! safety (Astra Finding #2), and DST_VIRT bloom/miss tracking.

#![allow(unsafe_code, missing_docs)]

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use core::slice;

use vgpu_core::arch::{VGPU_PROFILE_GA102_RTX3090, profile_from_id};
use vgpu_core::ce_precopy::precopy_monotonic_valid;
use vgpu_core::ce_shadow::{CeShadowRing, ReserveStatus};
use vgpu_core::types::VramSlice;
use vgpu_hw::mdev_ce::{
    CE_BATCH_MAX_DIRTY_PAGES, CE_BATCH_MAX_MISS_VAS, CE_COMPLETION_PB_DW, CE_MAX_CHAN_INSTS,
    CE_RESTORE_PB_DW, CeBatchState, CeChanRegs, CeFailReason, CeScanOps, CeWalkResult,
    ce_build_completion_pb_slot, ce_build_sem_restore_pb, ce_scan_pb_v1,
    ce_validate_and_rebuild_gpe_reserved_slot,
};

use crate::{VGPU_ERR_AGAIN, VGPU_ERR_BUF_TOO_SMALL, VGPU_ERR_DENIED, VGPU_ERR_INVAL, VGPU_OK};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeChanRegsC {
    pub carry_non_ce_skip: u32,
    pub subch_mask: u8,
    pub addr_domain_flags: u8,
    pub pad: [u8; 2],
    pub src_pm: u32,
    pub dst_pm: u32,
    pub in_hi: u32,
    pub in_lo: u32,
    pub out_hi: u32,
    pub out_lo: u32,
    pub pitch_in: u32,
    pub pitch_out: u32,
    pub line_len: u32,
    pub line_cnt: u32,
    pub remap_ca: u32,
    pub remap_cb: u32,
    pub remap_comp: u32,
    pub ce_sem_hi: u32,
    pub ce_sem_lo: u32,
    pub ce_sem_pay: u32,
    pub host_sem_hi: u32,
    pub host_sem_lo: u32,
    pub host_sem_pay: u32,
    pub host_sem_pay_hi: u32,
    pub host_sem_hi2: u32,
    pub host_sem_lo2: u32,
    pub host_sem_pay2: u32,
    pub dst_blk_size: u32,
    pub dst_width: u32,
    pub dst_height: u32,
    pub dst_depth: u32,
    pub dst_layer: u32,
    pub dst_origin: u32,
    pub src_blk_size: u32,
    pub src_width: u32,
    pub src_height: u32,
    pub src_depth: u32,
    pub src_layer: u32,
    pub src_origin: u32,
}

impl From<VgpuCeChanRegsC> for CeChanRegs {
    fn from(c: VgpuCeChanRegsC) -> Self {
        Self {
            carry_non_ce_skip: c.carry_non_ce_skip,
            subch_mask: c.subch_mask,
            addr_domain_flags: c.addr_domain_flags,
            src_pm: c.src_pm,
            dst_pm: c.dst_pm,
            in_hi: c.in_hi,
            in_lo: c.in_lo,
            out_hi: c.out_hi,
            out_lo: c.out_lo,
            pitch_in: c.pitch_in,
            pitch_out: c.pitch_out,
            line_len: c.line_len,
            line_cnt: c.line_cnt,
            remap_ca: c.remap_ca,
            remap_cb: c.remap_cb,
            remap_comp: c.remap_comp,
            ce_sem_hi: c.ce_sem_hi,
            ce_sem_lo: c.ce_sem_lo,
            ce_sem_pay: c.ce_sem_pay,
            host_sem_hi: c.host_sem_hi,
            host_sem_lo: c.host_sem_lo,
            host_sem_pay: c.host_sem_pay,
            host_sem_pay_hi: c.host_sem_pay_hi,
            host_sem_hi2: c.host_sem_hi2,
            host_sem_lo2: c.host_sem_lo2,
            host_sem_pay2: c.host_sem_pay2,
            dst_blk_size: c.dst_blk_size,
            dst_width: c.dst_width,
            dst_height: c.dst_height,
            dst_depth: c.dst_depth,
            dst_layer: c.dst_layer,
            dst_origin: c.dst_origin,
            src_blk_size: c.src_blk_size,
            src_width: c.src_width,
            src_height: c.src_height,
            src_depth: c.src_depth,
            src_layer: c.src_layer,
            src_origin: c.src_origin,
        }
    }
}

impl From<CeChanRegs> for VgpuCeChanRegsC {
    fn from(r: CeChanRegs) -> Self {
        Self {
            carry_non_ce_skip: r.carry_non_ce_skip,
            subch_mask: r.subch_mask,
            addr_domain_flags: r.addr_domain_flags,
            pad: [0; 2],
            src_pm: r.src_pm,
            dst_pm: r.dst_pm,
            in_hi: r.in_hi,
            in_lo: r.in_lo,
            out_hi: r.out_hi,
            out_lo: r.out_lo,
            pitch_in: r.pitch_in,
            pitch_out: r.pitch_out,
            line_len: r.line_len,
            line_cnt: r.line_cnt,
            remap_ca: r.remap_ca,
            remap_cb: r.remap_cb,
            remap_comp: r.remap_comp,
            ce_sem_hi: r.ce_sem_hi,
            ce_sem_lo: r.ce_sem_lo,
            ce_sem_pay: r.ce_sem_pay,
            host_sem_hi: r.host_sem_hi,
            host_sem_lo: r.host_sem_lo,
            host_sem_pay: r.host_sem_pay,
            host_sem_pay_hi: r.host_sem_pay_hi,
            host_sem_hi2: r.host_sem_hi2,
            host_sem_lo2: r.host_sem_lo2,
            host_sem_pay2: r.host_sem_pay2,
            dst_blk_size: r.dst_blk_size,
            dst_width: r.dst_width,
            dst_height: r.dst_height,
            dst_depth: r.dst_depth,
            dst_layer: r.dst_layer,
            dst_origin: r.dst_origin,
            src_blk_size: r.src_blk_size,
            src_width: r.src_width,
            src_height: r.src_height,
            src_depth: r.src_depth,
            src_layer: r.src_layer,
            src_origin: r.src_origin,
        }
    }
}

pub type VgpuCePinGpaFn =
    unsafe extern "C" fn(ctx: *mut c_void, gpa: u64, out_hdma: *mut u64) -> i32;
pub type VgpuCeWaitAcqFn = unsafe extern "C" fn(ctx: *mut c_void, sva: u64, want: u32) -> u32;
pub type VgpuCeWalkVaFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    va: u64,
    out_pa: *mut u64,
    out_is_sys: *mut u32,
) -> i32;
pub type VgpuCeTestBloomFn = unsafe extern "C" fn(ctx: *mut c_void, gpa: u64) -> u32;
pub type VgpuCeVramZeroFn = unsafe extern "C" fn(ctx: *mut c_void, h_pa: u64, len: usize) -> u32;
pub type VgpuCeStageSysFn =
    unsafe extern "C" fn(ctx: *mut c_void, g_src_pa: u64, h_pa: u64, len: usize) -> u32;
pub type VgpuCeStageVaFn =
    unsafe extern "C" fn(ctx: *mut c_void, src_va: u64, h_pa: u64, len: usize) -> u32;
pub type VgpuCeStageFillFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    kind: u8,
    ca: u32,
    cb: u32,
    h_pa: u64,
    len: usize,
) -> u32;

/// Observe a guest MMU TLB invalidation emitted through a shadowed CE pushbuffer
/// (NVC56F MEM_OP `MMU_TLB_INVALIDATE` / `TARGETED`).  Optional: when NULL the
/// trait default no-op applies (used by the FFI test impls).
pub type VgpuCeNoteMmuInvalidateFn = unsafe extern "C" fn(ctx: *mut c_void) -> u32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgpuCeScanOpsC {
    pub ctx: *mut c_void,
    pub pin_gpa: Option<VgpuCePinGpaFn>,
    pub wait_acquire_sem: Option<VgpuCeWaitAcqFn>,
    pub walk_chan_va: Option<VgpuCeWalkVaFn>,
    pub test_bloom: Option<VgpuCeTestBloomFn>,
    pub is_host_vram_zero: Option<VgpuCeVramZeroFn>,
    pub stage_precopy_sys: Option<VgpuCeStageSysFn>,
    pub stage_precopy_va: Option<VgpuCeStageVaFn>,
    pub stage_precopy_fill: Option<VgpuCeStageFillFn>,
    pub note_mmu_invalidate: Option<VgpuCeNoteMmuInvalidateFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeBatchSummaryC {
    pub regs: VgpuCeChanRegsC,
    pub batch_sem_valid: u32,
    pub batch_sem_val: u32,
    pub batch_sem_va: u64,
    pub batch_unsat_acq: u32,
    pub unsat_want: u32,
    pub unsat_sva: u64,
    pub batch_pre_copied: u32,
    pub batch_unapplied_pt: u32,
    pub batch_touched_pt: u32,
    pub batch_did_phys: u32,
    pub batch_dirty_bar: u32,
    pub batch_dirty_full: u32,
    pub dirty_cnt: u32,
    pub miss_va_cnt: u32,
    pub fail_reason: u32,
    pub pad: u32,
    pub fail_word0: u64,
    pub fail_word1: u64,
}

fn fail_reason_to_u32(r: CeFailReason) -> u32 {
    match r {
        CeFailReason::None => 0,
        CeFailReason::InvalidHeader => 1,
        CeFailReason::TruncatedPb => 2,
        CeFailReason::ImmdAddrBlocked => 3,
        CeFailReason::ImmdPhysLaunchBlocked => 4,
        CeFailReason::SetObjectNonCeChan => 5,
        CeFailReason::StrideOverflow => 6,
        CeFailReason::PhysSrcBlocked => 7,
        CeFailReason::PhysDstBlocked => 8,
        CeFailReason::WalkFailed => 9,
        CeFailReason::ShadowHoleBlocked => 10,
        CeFailReason::IllegalMethod => 11,
    }
}

struct CCeOps {
    ctx: *mut c_void,
    pin_gpa: VgpuCePinGpaFn,
    wait_acquire_sem: VgpuCeWaitAcqFn,
    walk_chan_va: VgpuCeWalkVaFn,
    test_bloom: VgpuCeTestBloomFn,
    is_host_vram_zero: VgpuCeVramZeroFn,
    stage_precopy_sys: VgpuCeStageSysFn,
    stage_precopy_va: VgpuCeStageVaFn,
    stage_precopy_fill: VgpuCeStageFillFn,
    note_mmu_invalidate: Option<VgpuCeNoteMmuInvalidateFn>,
}

impl CeScanOps for CCeOps {
    fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
        let mut hdma: u64 = 0;
        // SAFETY: Caller guarantees `pin_gpa` and `ctx` remain valid for the duration of the scan.
        let rc = unsafe { (self.pin_gpa)(self.ctx, gpa, &raw mut hdma) };
        if rc == 0 { Some(hdma) } else { None }
    }
    fn wait_acquire_sem(&mut self, sva: u64, want: u32) -> bool {
        // SAFETY: Caller guarantees `wait_acquire_sem` and `ctx` remain valid during the scan.
        unsafe { (self.wait_acquire_sem)(self.ctx, sva, want) != 0 }
    }
    fn walk_chan_va(&mut self, va: u64) -> CeWalkResult {
        let mut pa: u64 = 0;
        let mut is_sys: u32 = 0;
        // SAFETY: Caller guarantees `walk_chan_va` and `ctx` remain valid during the scan.
        let rc = unsafe { (self.walk_chan_va)(self.ctx, va, &raw mut pa, &raw mut is_sys) };
        if rc == 0 {
            CeWalkResult::Found(pa, is_sys != 0)
        } else if rc == -2 {
            // -ENOENT: confirmed absent mapping (eligible for VA-miss handling).
            CeWalkResult::Absent
        } else {
            // -EAGAIN / -EIO / other error: fail-closed (Astra R5 #3).
            CeWalkResult::Error
        }
    }
    fn test_bloom(&mut self, gpa: u64) -> u32 {
        // SAFETY: Caller guarantees `test_bloom` and `ctx` remain valid during the scan.
        unsafe { (self.test_bloom)(self.ctx, gpa) }
    }
    fn is_host_vram_zero(&mut self, h_pa: u64, len: usize) -> bool {
        // SAFETY: Caller guarantees `is_host_vram_zero` and `ctx` remain valid during the scan.
        unsafe { (self.is_host_vram_zero)(self.ctx, h_pa, len) != 0 }
    }
    fn stage_precopy_sys(&mut self, g_src_pa: u64, h_pa: u64, len: usize) -> bool {
        // SAFETY: Caller guarantees `stage_precopy_sys` and `ctx` remain valid during the scan.
        unsafe { (self.stage_precopy_sys)(self.ctx, g_src_pa, h_pa, len) != 0 }
    }
    fn stage_precopy_va(&mut self, src_va: u64, h_pa: u64, len: usize) -> bool {
        // SAFETY: Caller guarantees `stage_precopy_va` and `ctx` remain valid during the scan.
        unsafe { (self.stage_precopy_va)(self.ctx, src_va, h_pa, len) != 0 }
    }
    fn stage_precopy_fill(&mut self, kind: u8, ca: u32, cb: u32, h_pa: u64, len: usize) -> bool {
        // SAFETY: Caller guarantees `stage_precopy_fill` and `ctx` remain valid during the scan.
        unsafe { (self.stage_precopy_fill)(self.ctx, kind, ca, cb, h_pa, len) != 0 }
    }
    fn note_mmu_invalidate(&mut self) {
        if let Some(note) = self.note_mmu_invalidate {
            // SAFETY: Caller guarantees `note_mmu_invalidate` and `ctx` remain valid during the scan.
            let _ = unsafe { (note)(self.ctx) };
        }
    }
}

/// Verus-proved monotonic pre-copy safety check (Astra Finding #2 + GA102 16-byte
/// PD0 pairs): returns `1` iff `new_data` installs at least one valid PTE/PDE and
/// every `0x0` word only overwrites an already-`0x0` word in `old_data` (never
/// pre-copies `0x8` sparse and never clears a non-zero slot).
///
/// # Safety
/// If `len > 0`, `old_data` and `new_data` must each point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_precopy_monotonic_valid_v1(
    old_data: *const u8,
    new_data: *const u8,
    len: usize,
) -> u32 {
    if old_data.is_null() || new_data.is_null() || len == 0 {
        return 0;
    }
    // SAFETY: Caller guarantees `old_data` points to `len` readable bytes.
    let old_bytes = unsafe { slice::from_raw_parts(old_data, len) };
    // SAFETY: Caller guarantees `new_data` points to `len` readable bytes.
    let new_bytes = unsafe { slice::from_raw_parts(new_data, len) };
    u32::from(precopy_monotonic_valid(old_bytes, new_bytes))
}

/// Required byte size for a caller-allocated `struct vgpu_ce_batch_state`.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_ce_batch_size_v1() -> usize {
    size_of::<CeBatchState>()
}

/// Initialize a caller-allocated `CeBatchState` in place (tiny stack frame).
///
/// # Safety
/// `storage` must point to at least `vgpu_ce_batch_size_v1()` writable aligned bytes.
/// `regs` must be non-null and aligned.
/// If `inst_cnt > 0`, `insts` must point to `inst_cnt` readable `u64`s.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_ce_batch_init_v1(
    storage: *mut c_void,
    regs: *const VgpuCeChanRegsC,
    is_ce_chan: u32,
    fence_pending: u32,
    slice_base: u64,
    slice_size: u64,
    insts: *const u64,
    inst_cnt: u32,
) -> i32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null() || !st_ptr.is_aligned() || regs.is_null() || !regs.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Ok(ic) = usize::try_from(inst_cnt) else {
        return VGPU_ERR_INVAL;
    };
    if ic > CE_MAX_CHAN_INSTS {
        return VGPU_ERR_INVAL;
    }
    if ic > 0 && (insts.is_null() || !insts.is_aligned()) {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `st_ptr` is non-null, aligned, and points to `size_of::<CeBatchState>()` writable
    // bytes. All-zero bit pattern is valid for `CeBatchState` (enums have `0` discriminant).
    unsafe {
        ptr::write_bytes(st_ptr, 0, 1);
    }
    // SAFETY: `st_ptr` was just initialized in place and is exclusively owned for this call.
    let st = unsafe { &mut *st_ptr };
    // SAFETY: `regs` validated non-null and aligned.
    let mut r: CeChanRegs = unsafe { ptr::read(regs) }.into();
    if r.line_cnt == 0 {
        r.line_cnt = 1;
    }
    st.regs = r;
    st.profile_id = VGPU_PROFILE_GA102_RTX3090;
    st.is_ce_chan = (is_ce_chan & 1u32) != 0;
    st.is_shadowed = (is_ce_chan & 2u32) != 0;
    st.fence_pending = fence_pending != 0;
    st.slice = VramSlice {
        base: slice_base,
        size: slice_size,
    };
    st.inst_cnt = ic;
    if ic > 0 {
        // SAFETY: Caller guarantees `insts` points to `ic` readable `u64`s.
        let src = unsafe { slice::from_raw_parts(insts, ic) };
        let mut idx = 0usize;
        while idx < ic {
            if let (Some(d), Some(&s)) = (st.insts.get_mut(idx), src.get(idx)) {
                *d = s;
            }
            idx = idx.saturating_add(1);
        }
    }
    st.fail_reason = CeFailReason::None;
    VGPU_OK
}

/// Set the validated GPU profile on an initialized `CeBatchState` (fail-closed on unknown ID).
///
/// # Safety
/// `storage` must be initialized by `vgpu_ce_batch_init_v1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_batch_set_profile_v1(
    storage: *mut c_void,
    profile_id: u32,
) -> i32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null() || !st_ptr.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    if profile_from_id(profile_id).is_none() {
        return VGPU_ERR_DENIED;
    }
    // SAFETY: `st_ptr` is non-null, aligned, and caller-initialized.
    unsafe {
        (*st_ptr).profile_id = profile_id;
    }
    VGPU_OK
}

/// Query `carry_non_ce_skip` from an initialized `CeBatchState`.
///
/// # Safety
/// `storage` must point to an initialized `CeBatchState`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_batch_carry_skip_v1(storage: *const c_void) -> u32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null() || !st_ptr.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees `storage` points to an initialized `CeBatchState`.
    unsafe { (*st_ptr).regs.carry_non_ce_skip }
}

/// Consume `dw` words of `carry_non_ce_skip` when `carry_non_ce_skip >= dw`.
/// Returns `1` if the entire GPE was skipped (caller should skip reading the PB),
/// `0` otherwise.
///
/// # Safety
/// `storage` must point to an initialized `CeBatchState`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_batch_try_skip_dw_v1(storage: *mut c_void, dw: u32) -> u32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null() || !st_ptr.is_aligned() {
        return 0;
    }
    // SAFETY: Caller guarantees `storage` points to an exclusively held initialized `CeBatchState`.
    let st = unsafe { &mut *st_ptr };
    if st.regs.carry_non_ce_skip >= dw {
        st.regs.carry_non_ce_skip = st.regs.carry_non_ce_skip.saturating_sub(dw);
        1
    } else {
        0
    }
}

/// Scan and validate one pushbuffer `pb[0..dw]` in place.
/// Returns `VGPU_OK` on pass (setting `*out_dirty` to `0` or `1`), or
/// `VGPU_ERR_DENIED` on policy/bounds rejection, or `VGPU_ERR_INVAL` on bad args.
///
/// # Safety
/// `storage` must point to an initialized `CeBatchState`. `ops` must be non-null
/// with all callbacks non-null. `pb` must point to `dw` writable `u32`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_scan_pb_v1(
    storage: *mut c_void,
    ops: *const VgpuCeScanOpsC,
    pb: *mut u32,
    dw: u32,
    out_dirty: *mut u32,
) -> i32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null()
        || !st_ptr.is_aligned()
        || ops.is_null()
        || !ops.is_aligned()
        || out_dirty.is_null()
        || !out_dirty.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: `ops` validated non-null and aligned.
    let c_ops = unsafe { ptr::read(ops) };
    let (
        Some(pin_gpa),
        Some(wait_acquire_sem),
        Some(walk_chan_va),
        Some(test_bloom),
        Some(is_host_vram_zero),
        Some(stage_precopy_sys),
        Some(stage_precopy_va),
        Some(stage_precopy_fill),
    ) = (
        c_ops.pin_gpa,
        c_ops.wait_acquire_sem,
        c_ops.walk_chan_va,
        c_ops.test_bloom,
        c_ops.is_host_vram_zero,
        c_ops.stage_precopy_sys,
        c_ops.stage_precopy_va,
        c_ops.stage_precopy_fill,
    )
    else {
        return VGPU_ERR_INVAL;
    };
    let Ok(dw_usize) = usize::try_from(dw) else {
        return VGPU_ERR_INVAL;
    };
    let pb_slice: &mut [u32] = if dw_usize == 0 {
        &mut []
    } else if pb.is_null() || !pb.is_aligned() {
        return VGPU_ERR_INVAL;
    } else {
        // SAFETY: Caller guarantees `pb` points to `dw_usize` writable `u32`s.
        unsafe { slice::from_raw_parts_mut(pb, dw_usize) }
    };

    // SAFETY: Caller guarantees `storage` points to an exclusively held initialized `CeBatchState`.
    let st = unsafe { &mut *st_ptr };
    let mut rust_ops = CCeOps {
        ctx: c_ops.ctx,
        pin_gpa,
        wait_acquire_sem,
        walk_chan_va,
        test_bloom,
        is_host_vram_zero,
        stage_precopy_sys,
        stage_precopy_va,
        stage_precopy_fill,
        note_mmu_invalidate: c_ops.note_mmu_invalidate,
    };
    let res = ce_scan_pb_v1(st, &mut rust_ops, pb_slice);
    // SAFETY: `out_dirty` validated non-null and aligned.
    unsafe {
        ptr::write(out_dirty, u32::from(res.dirty));
    }
    if res.ok { VGPU_OK } else { VGPU_ERR_DENIED }
}

/// Extract final batch summary, dirty page list, and miss VA list from `CeBatchState`.
///
/// # Safety
/// `storage` must point to an initialized `CeBatchState`. `out_summary` must be
/// non-null and aligned. If `out_dirty_pages` is non-null it must hold at least
/// `dirty_cap` `u64`s; same for `out_miss_vas` / `miss_cap`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_batch_finish_v1(
    storage: *const c_void,
    out_summary: *mut VgpuCeBatchSummaryC,
    out_dirty_pages: *mut u64,
    dirty_cap: u32,
    out_miss_vas: *mut u64,
    miss_cap: u32,
) -> i32 {
    let st_ptr = storage.cast::<CeBatchState>();
    if st_ptr.is_null()
        || !st_ptr.is_aligned()
        || out_summary.is_null()
        || !out_summary.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    // Validate output buffers up front (Astra Review Finding #14):
    // if a non-zero capacity is supplied, the corresponding output pointer must
    // be non-null and aligned; never report copied counts for uncopied entries.
    if dirty_cap > 0 && (out_dirty_pages.is_null() || !out_dirty_pages.is_aligned()) {
        return VGPU_ERR_INVAL;
    }
    if miss_cap > 0 && (out_miss_vas.is_null() || !out_miss_vas.is_aligned()) {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `storage` points to an initialized `CeBatchState`.
    let st = unsafe { &*st_ptr };
    let d_avail = st.dirty_cnt.min(CE_BATCH_MAX_DIRTY_PAGES);
    let d_cap = usize::try_from(dirty_cap).unwrap_or(CE_BATCH_MAX_DIRTY_PAGES);
    let d_copy = d_avail.min(d_cap);
    let d_trunc = d_avail > d_copy;
    if d_copy > 0 {
        // SAFETY: Validated non-null, aligned, and caller-sized for `dirty_cap` `u64`s.
        let dst = unsafe { slice::from_raw_parts_mut(out_dirty_pages, d_copy) };
        let mut idx = 0usize;
        while idx < d_copy {
            if let (Some(d), Some(&s)) = (dst.get_mut(idx), st.dirty_pages.get(idx)) {
                *d = s;
            }
            idx = idx.saturating_add(1);
        }
    }
    let m_avail = st.miss_va_cnt.min(CE_BATCH_MAX_MISS_VAS);
    let m_cap = usize::try_from(miss_cap).unwrap_or(CE_BATCH_MAX_MISS_VAS);
    let m_copy = m_avail.min(m_cap);
    let m_trunc = m_avail > m_copy;
    if m_copy > 0 {
        // SAFETY: Validated non-null, aligned, and caller-sized for `miss_cap` `u64`s.
        let dst = unsafe { slice::from_raw_parts_mut(out_miss_vas, m_copy) };
        let mut idx = 0usize;
        while idx < m_copy {
            if let (Some(d), Some(&s)) = (dst.get_mut(idx), st.miss_vas.get(idx)) {
                *d = s;
            }
            idx = idx.saturating_add(1);
        }
    }
    let summary = VgpuCeBatchSummaryC {
        regs: st.regs.into(),
        batch_sem_valid: u32::from(st.batch_sem_valid),
        batch_sem_val: st.batch_sem_val,
        batch_sem_va: st.batch_sem_va,
        batch_unsat_acq: u32::from(st.batch_unsat_acq),
        unsat_want: st.unsat_want,
        unsat_sva: st.unsat_sva,
        batch_pre_copied: u32::from(st.batch_pre_copied),
        batch_unapplied_pt: u32::from(st.batch_unapplied_pt),
        batch_touched_pt: u32::from(st.batch_touched_pt),
        batch_did_phys: u32::from(st.batch_did_phys),
        batch_dirty_bar: u32::from(st.batch_dirty_bar),
        batch_dirty_full: u32::from(st.batch_dirty_full || d_trunc || m_trunc),
        dirty_cnt: u32::try_from(d_copy).unwrap_or(0),
        miss_va_cnt: u32::try_from(m_copy).unwrap_or(0),
        fail_reason: fail_reason_to_u32(st.fail_reason),
        pad: 0,
        fail_word0: st.fail_word0,
        fail_word1: st.fail_word1,
    };
    // SAFETY: `out_summary` validated non-null and aligned.
    unsafe {
        ptr::write(out_summary, summary);
    }
    VGPU_OK
}

// ---------------------------------------------------------------------------
// PR #4: Host-owned immutable physical-CE shadow command ring FFI
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeShadowReservationC {
    pub res_id: u64,
    pub pb_start_dw: u32,
    pub pb_len_dw: u32,
    pub pb_consumed_dw: u32,
    pub gpe_start: u32,
    pub gpe_cnt: u32,
    pub guest_put_after: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeShadowRetireC {
    pub retired_count: u32,
    pub new_guest_gp_get: u32,
    pub remaining_leases: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeShadowStatsC {
    pub pb_used_dw: u32,
    pub gpe_used: u32,
    pub lease_count: u32,
    pub peak_pb_used_dw: u32,
    pub peak_gpe_used: u32,
    pub guest_gp_get: u32,
    pub total_stalls: u64,
    pub total_copied_bytes: u64,
}

/// Size in bytes of opaque [`CeShadowRing`] storage.
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_ce_shadow_size_v1() -> usize {
    size_of::<CeShadowRing>()
}

/// Initialize opaque [`CeShadowRing`] storage in place.
///
/// # Safety
/// `storage` must point to writable, aligned memory of at least `vgpu_ce_shadow_size_v1()` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_init_v1(
    storage: *mut c_void,
    pb_cap_dw: u32,
    gpe_cap: u32,
    guest_gpe_cap: u32,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Some(ring) = CeShadowRing::init(pb_cap_dw, gpe_cap, guest_gpe_cap) else {
        return VGPU_ERR_INVAL;
    };
    // SAFETY: Caller guarantees `storage` is valid for `CeShadowRing`.
    unsafe {
        ptr::write(ptr, ring);
    }
    VGPU_OK
}

/// Reserve contiguous unpublished PB dwords and GPE slots for one shadowed CE batch.
///
/// Returns `VGPU_OK` on success, `VGPU_ERR_AGAIN` (`-11`) on temporary full,
/// `VGPU_ERR_BUF_TOO_SMALL` (`-28`) if batch can never fit, or `VGPU_ERR_INVAL`.
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`; `out_res` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_reserve_v1(
    storage: *mut c_void,
    need_dw: u32,
    need_gpes: u32,
    guest_put_after: u32,
    out_res: *mut VgpuCeShadowReservationC,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() || out_res.is_null() || !out_res.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    let (st, res) = ring.reserve(need_dw, need_gpes, guest_put_after);
    match st {
        ReserveStatus::Ok => {
            // SAFETY: `out_res` validated non-null and aligned.
            unsafe {
                ptr::write(
                    out_res,
                    VgpuCeShadowReservationC {
                        res_id: res.res_id,
                        pb_start_dw: res.pb_start_dw,
                        pb_len_dw: res.pb_len_dw,
                        pb_consumed_dw: res.pb_consumed_dw,
                        gpe_start: res.gpe_start,
                        gpe_cnt: res.gpe_cnt,
                        guest_put_after: res.guest_put_after,
                    },
                );
            }
            VGPU_OK
        },
        ReserveStatus::RetryFull => VGPU_ERR_AGAIN,
        ReserveStatus::TooLarge => VGPU_ERR_BUF_TOO_SMALL,
        ReserveStatus::InvalidState => VGPU_ERR_INVAL,
    }
}

/// Seal the active reserved span after copying/validating/relocating every dword.
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_seal_v1(storage: *mut c_void) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    if ring.seal() {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

/// Abort an unpublished (`Reserved` or `Sealed`) transaction without affecting live leases.
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_abort_unpublished_v1(storage: *mut c_void) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    if ring.abort_unpublished() {
        VGPU_OK
    } else {
        VGPU_ERR_INVAL
    }
}

/// Atomically publish the active `Sealed` reservation as an irrevocable lease.
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`; `out_hw_put` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_publish_v1(
    storage: *mut c_void,
    vm_gen: u64,
    chan_inc: u64,
    submit_seq: u64,
    out_hw_put: *mut u32,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() || out_hw_put.is_null() || !out_hw_put.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    if let Some(hw_put) = ring.publish(vm_gen, chan_inc, submit_seq) {
        // SAFETY: `out_hw_put` validated non-null and aligned.
        unsafe {
            ptr::write(out_hw_put, hw_put);
        }
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Retire all oldest leases matching `(vm_gen, chan_inc)` with `submit_seq <= completed_seq`.
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`; `out_summary` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_retire_v1(
    storage: *mut c_void,
    vm_gen: u64,
    chan_inc: u64,
    completed_seq: u64,
    out_summary: *mut VgpuCeShadowRetireC,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() || out_summary.is_null() || !out_summary.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    let sum = ring.retire_up_to(vm_gen, chan_inc, completed_seq);
    // SAFETY: `out_summary` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_summary,
            VgpuCeShadowRetireC {
                retired_count: sum.retired_count,
                new_guest_gp_get: sum.new_guest_gp_get,
                remaining_leases: sum.remaining_leases,
                pad: 0,
            },
        );
    }
    VGPU_OK
}

/// Reclaim all in-flight leases ONLY after confirmed hardware isolation (`hw_isolated != 0`).
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_reset_isolated_v1(
    storage: *mut c_void,
    hw_isolated: u32,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees exclusive access to an initialized `CeShadowRing`.
    let ring = unsafe { &mut *ptr };
    if ring.reset_after_confirmed_isolation(hw_isolated != 0) {
        VGPU_OK
    } else {
        VGPU_ERR_DENIED
    }
}

/// Snapshot telemetry and occupancy counters of a [`CeShadowRing`].
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing`; `out_stats` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_stats_v1(
    storage: *const c_void,
    out_stats: *mut VgpuCeShadowStatsC,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null() || !ptr.is_aligned() || out_stats.is_null() || !out_stats.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `storage` points to an initialized `CeShadowRing`.
    let ring = unsafe { &*ptr };
    // SAFETY: `out_stats` validated non-null and aligned.
    unsafe {
        ptr::write(
            out_stats,
            VgpuCeShadowStatsC {
                pb_used_dw: ring.pb_used_dw,
                gpe_used: ring.gpe_used,
                lease_count: ring.in_flight_count(),
                peak_pb_used_dw: ring.peak_pb_used_dw,
                peak_gpe_used: ring.peak_gpe_used,
                guest_gp_get: ring.guest_gp_get,
                total_stalls: ring.total_stalls,
                total_copied_bytes: ring.total_copied_bytes,
            },
        );
    }
    VGPU_OK
}

/// Slot-aware reservation-bound GPFIFO entry rebuild (`slot < 256` inside `SHADOW_VA_HOLE`).
///
/// # Safety
/// `storage` must point to an initialized `CeShadowRing` and `out_gpe0`/`out_gpe1` must be valid,
/// aligned writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_rebuild_gpe_slot_v1(
    storage: *const c_void,
    res_id: u64,
    slot: u32,
    guest_gpe0: u32,
    guest_gpe1: u32,
    rel_off_dw: u32,
    host_dw: u32,
    out_gpe0: *mut u32,
    out_gpe1: *mut u32,
) -> i32 {
    let ptr = storage.cast::<CeShadowRing>();
    if ptr.is_null()
        || !ptr.is_aligned()
        || out_gpe0.is_null()
        || !out_gpe0.is_aligned()
        || out_gpe1.is_null()
        || !out_gpe1.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `storage` points to an initialized `CeShadowRing`.
    let ring = unsafe { &*ptr };
    let Some((g0, g1)) = ce_validate_and_rebuild_gpe_reserved_slot(
        ring, res_id, slot, guest_gpe0, guest_gpe1, rel_off_dw, host_dw,
    ) else {
        return VGPU_ERR_DENIED;
    };
    // SAFETY: `out_gpe0` validated non-null and aligned.
    unsafe { ptr::write(out_gpe0, g0) };
    // SAFETY: `out_gpe1` validated non-null and aligned.
    unsafe { ptr::write(out_gpe1, g1) };
    VGPU_OK
}

/// Slot-aware 9-dword host completion trailer (`slot < 256` inside `SHADOW_VA_HOLE`).
///
/// # Safety
/// `out_pb` must point to at least `out_cap_dw` writable aligned `u32` words.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_shadow_build_comp_pb_slot_v1(
    out_pb: *mut u32,
    out_cap_dw: u32,
    submit_seq: u64,
    slot: u32,
    out_written_dw: *mut u32,
) -> i32 {
    let Ok(cap) = usize::try_from(out_cap_dw) else {
        return VGPU_ERR_INVAL;
    };
    if out_pb.is_null()
        || !out_pb.is_aligned()
        || out_written_dw.is_null()
        || !out_written_dw.is_aligned()
        || cap < CE_COMPLETION_PB_DW
    {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `out_pb` points to `out_cap_dw` writable aligned `u32` words.
    let buf = unsafe { slice::from_raw_parts_mut(out_pb, cap) };
    let Some(n) = ce_build_completion_pb_slot(buf, submit_seq, slot) else {
        return VGPU_ERR_DENIED;
    };
    let Ok(n_u32) = u32::try_from(n) else {
        return VGPU_ERR_INVAL;
    };
    // SAFETY: `out_written_dw` validated non-null and aligned.
    unsafe { ptr::write(out_written_dw, n_u32) };
    VGPU_OK
}

/// Emit the 5-dword host-generated `NVC56F` next-batch prefix that restores the
/// guest's 4 sticky semaphore registers (`SEM_ADDR_LO..SEM_PAYLOAD_HI`) before
/// the next batch's first guest method (charged to that next reservation).
///
/// # Safety
/// `out_pb` must point to at least `out_cap_dw` writable aligned `u32` words.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_ce_shadow_build_restore_pb_v1(
    out_pb: *mut u32,
    out_cap_dw: u32,
    restore_sem_lo: u32,
    restore_sem_hi: u32,
    restore_sem_pay_lo: u32,
    restore_sem_pay_hi: u32,
    out_written_dw: *mut u32,
) -> i32 {
    let Ok(cap) = usize::try_from(out_cap_dw) else {
        return VGPU_ERR_INVAL;
    };
    if out_pb.is_null()
        || !out_pb.is_aligned()
        || out_written_dw.is_null()
        || !out_written_dw.is_aligned()
        || cap < CE_RESTORE_PB_DW
    {
        return VGPU_ERR_INVAL;
    }
    // SAFETY: Caller guarantees `out_pb` points to `out_cap_dw` writable aligned `u32` words.
    let buf = unsafe { slice::from_raw_parts_mut(out_pb, cap) };
    let Some(n) = ce_build_sem_restore_pb(
        buf,
        restore_sem_lo,
        restore_sem_hi,
        restore_sem_pay_lo,
        restore_sem_pay_hi,
    ) else {
        return VGPU_ERR_DENIED;
    };
    let Ok(n_u32) = u32::try_from(n) else {
        return VGPU_ERR_INVAL;
    };
    // SAFETY: `out_written_dw` validated non-null and aligned.
    unsafe { ptr::write(out_written_dw, n_u32) };
    VGPU_OK
}
