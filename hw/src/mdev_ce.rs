//! Safe, `#![no_std]`, `#![forbid(unsafe_code)]` Copy Engine pushbuffer
//! scanner, physical SRC/DST validator & relocator, whole-batch pre-copy
//! coordinator, and DST_VIRT bloom/miss tracker (Phase 4).
//!
//! All pure security decisions delegate to Verus-verified primitives in
//! `vgpu_core::ce_precopy`:
//! - [`decode_pb_header`] for GA102 PBDMA header decoding (12-bit method addr)
//! - [`ce_launch_spans`] for overflow-checked 2D / REMAP span computation
//! - [`ce_plan_phys_vid`] for VRAM slice containment + Astra C1 `inst_base`
//!   exclusion
//! - [`precopy_remap_fill_kind`] + [`PreCopyRangeLog`] for whole-batch
//!   disjointness across BOTH sysmem/VA copies and REMAP constant fills
//!   (closing Astra Finding #2).
//!
//! Panic-never: zero direct slice indexing (`[]`); all accesses use `.get()` /
//! `.get_mut()` and checked arithmetic.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::struct_excessive_bools,
    clippy::verbose_bit_mask
)]

use vgpu_core::arch::{
    VGPU_PROFILE_GA102_RTX3090, VGPU_PROFILE_GB202_RTX5090, profile_from_id, profile_is_ce_class,
    profile_shadow_launch_dma_valid,
};
use vgpu_core::ce_precopy::{
    PbHeader, PreCopyRangeLog, ce_blocklinear_surface_bytes, ce_launch_spans, ce_plan_phys_vid,
    decode_pb_header, decode_pb_header_shadow, precopy_remap_fill_kind,
    shadow_ce_sem_va_check, shadow_host_sem_va_check,
    shadow_remap_comp_valid, shadow_remap_is_const_only,
};
use vgpu_core::ce_shadow::{CE_SHADOW_MAX_PB_DW, CeShadowRing};
use vgpu_core::gmmu_ga102::{
    SHADOW_VA_HOLE_END, shadow_slot_vas, va_overlaps_shadow_hole,
};
use vgpu_core::types::VramSlice;

/// Maximum dirty PT pages recorded per GPFIFO batch (matches `m->ce_batch_dirty_pages`).
pub const CE_BATCH_MAX_DIRTY_PAGES: usize = 256;

/// Maximum miss 2 MiB VA slots recorded per GPFIFO batch (matches `m->ce_batch_miss_vas`).
pub const CE_BATCH_MAX_MISS_VAS: usize = 64;

/// Maximum channel `inst_base` entries checked for Astra C1 exclusion.
pub const CE_MAX_CHAN_INSTS: usize = 256;

/// Bloom filter hit flags returned by [`CeScanOps::test_bloom`].
pub const CE_BLOOM_PT: u32 = 1 << 0;
pub const CE_BLOOM_BAR: u32 = 1 << 1;

/// Failure reason codes for diagnostics when `ce_scan_pb_v1` rejects a PB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CeFailReason {
    None = 0,
    InvalidHeader = 1,
    TruncatedPb = 2,
    ImmdAddrBlocked = 3,
    ImmdPhysLaunchBlocked = 4,
    SetObjectNonCeChan = 5,
    StrideOverflow = 6,
    PhysSrcBlocked = 7,
    PhysDstBlocked = 8,
    WalkFailed = 9,
    ShadowHoleBlocked = 10,
    IllegalMethod = 11,
}

/// Number of 32-bit dwords in a host-generated `NVC56F` completion PB segment
/// (`SYS_MEMBAR` + 64-bit WFI semaphore release). `SEM_EXECUTE` is strictly the
/// final word of the final GPE in every lease so observing the sequence in host
/// `comp_cpu` guarantees the GPU has finished fetching the entire lease before
/// ring reuse (Astra PR #4 Round-5 #1).
pub const CE_COMPLETION_PB_DW: usize = 9;

/// Number of 32-bit dwords in a host-generated `NVC56F` prefix PB segment that
/// restores the guest's 4 sticky semaphore registers (`SEM_ADDR_LO`,
/// `SEM_ADDR_HI`, `SEM_PAYLOAD_LO`, `SEM_PAYLOAD_HI`) at the start of the NEXT
/// shadow batch (charged to that next reservation).
pub const CE_RESTORE_PB_DW: usize = 5;

/// Canonical `NVC56F_SEM_EXECUTE` word (`OPERATION_RELEASE | RELEASE_WFI_EN | 64BIT`).
pub const CE_COMPLETION_SEM_EXECUTE_WORD: u32 = 0x0110_0001u32;

/// Validate a guest `NVC56F` GPFIFO entry and rebuild it pointing exclusively at
/// the reservation-relative host shadow pushbuffer span
/// `[SHADOW_PB_VA + pb_off_dw * 4, SHADOW_PB_VA + (pb_off_dw + host_dw) * 4)`.
///
/// Address confinement is enforced inside this checked boundary: callers pass a
/// relative dword offset and ring capacity (`<= CE_SHADOW_MAX_PB_DW`), NEVER an
/// arbitrary GPU VA.
///
/// Rejects conditional (`GP_ENTRY0[0]`), priv/reserved (`GP_ENTRY0[1]`),
/// reserved `GP_ENTRY1[8]`, zero/oversized `host_dw`, and out-of-bounds spans.
/// Preserves `GP_ENTRY1_LEVEL` (`bit 9`, linear `MAIN`/`SUBROUTINE` segment
/// marker used by Windows WDDM) and `GP_ENTRY1_SYNC` (`bit 31`).
#[must_use]
pub fn ce_validate_and_rebuild_gpe_slot(
    slot: u32,
    guest_gpe0: u32,
    guest_gpe1: u32,
    pb_off_dw: u32,
    pb_cap_dw: u32,
    host_dw: u32,
) -> Option<(u32, u32)> {
    if (guest_gpe0 & 3u32) != 0u32 {
        return None;
    }
    if (guest_gpe1 & (1u32 << 8)) != 0u32 {
        return None;
    }
    if pb_cap_dw == 0u32 || pb_cap_dw > 262_144u32 || pb_cap_dw > CE_SHADOW_MAX_PB_DW {
        return None;
    }
    if host_dw == 0u32 || host_dw > 65536u32 {
        return None;
    }
    let end_dw = pb_off_dw.checked_add(host_dw)?;
    if end_dw > pb_cap_dw {
        return None;
    }
    let (_gp_va, pb_base_va, comp_va) = shadow_slot_vas(slot)?;
    let byte_off = u64::from(pb_off_dw).checked_mul(4u64)?;
    let byte_len = u64::from(host_dw).checked_mul(4u64)?;
    let host_pb_va = pb_base_va.checked_add(byte_off)?;
    let host_pb_end = host_pb_va.checked_add(byte_len)?;
    if host_pb_end > comp_va || host_pb_end > SHADOW_VA_HOLE_END {
        return None;
    }
    let ctrl_bits = guest_gpe1 & ((1u32 << 31) | (1u32 << 9));
    let gpe0 = u32::try_from(host_pb_va & 0xffff_fffcu64).ok()?;
    let hi8 = u32::try_from((host_pb_va >> 32) & 0xffu64).ok()?;
    let gpe1 = hi8 | ((host_dw & 0x1f_ffffu32) << 10) | ctrl_bits;
    Some((gpe0, gpe1))
}

#[must_use]
pub fn ce_validate_and_rebuild_gpe(
    guest_gpe0: u32,
    guest_gpe1: u32,
    pb_off_dw: u32,
    pb_cap_dw: u32,
    host_dw: u32,
) -> Option<(u32, u32)> {
    ce_validate_and_rebuild_gpe_slot(0, guest_gpe0, guest_gpe1, pb_off_dw, pb_cap_dw, host_dw)
}

/// Reservation-bound GPFIFO entry builder for shadow slot `slot < 256`.
#[must_use]
pub fn ce_validate_and_rebuild_gpe_reserved_slot(
    ring: &CeShadowRing,
    res_id: u64,
    slot: u32,
    guest_gpe0: u32,
    guest_gpe1: u32,
    rel_off_dw: u32,
    host_dw: u32,
) -> Option<(u32, u32)> {
    let abs_off_dw = ring.resolve_reserved_subspan(res_id, rel_off_dw, host_dw)?;
    ce_validate_and_rebuild_gpe_slot(slot, guest_gpe0, guest_gpe1, abs_off_dw, ring.pb_cap_dw, host_dw)
}

/// Reservation-bound GPFIFO entry builder: resolves `(rel_off_dw, host_dw)`
/// strictly against the active `Reserved` transaction `res_id` in `ring` before
/// delegating to [`ce_validate_and_rebuild_gpe`].
///
/// Rejects stale/mismatched `res_id`, non-`Reserved` phases, and any subspan
/// escaping `[pending.pb_start_dw, pending.pb_start_dw + pending.pb_len_dw)`
/// even if it would otherwise fall inside the ring pool (Astra PR #4 Round-2 #11).
#[must_use]
pub fn ce_validate_and_rebuild_gpe_reserved(
    ring: &CeShadowRing,
    res_id: u64,
    guest_gpe0: u32,
    guest_gpe1: u32,
    rel_off_dw: u32,
    host_dw: u32,
) -> Option<(u32, u32)> {
    ce_validate_and_rebuild_gpe_reserved_slot(ring, res_id, 0, guest_gpe0, guest_gpe1, rel_off_dw, host_dw)
}

/// Build the 9-dword host-generated `NVC56F` completion trailer into `out`
/// targeting canonical slot `slot < 256` inside `SHADOW_VA_HOLE`.
#[must_use]
pub fn ce_build_completion_pb_slot(out: &mut [u32], submit_seq: u64, slot: u32) -> Option<usize> {
    if out.len() < CE_COMPLETION_PB_DW || submit_seq == 0u64 {
        return None;
    }
    let (_gp_va, _pb_va, comp_va) = shadow_slot_vas(slot)?;
    let lo = u32::try_from(comp_va & 0xffff_fffcu64).ok()?;
    let hi = u32::try_from((comp_va >> 32) & 0xffu64).ok()?;
    let seq_lo = u32::try_from(submit_seq & 0xffff_ffffu64).ok()?;
    let seq_hi = u32::try_from(submit_seq >> 32).ok()?;

    let words: [u32; CE_COMPLETION_PB_DW] = [
        // INC_METHOD, subch 0, count 2, addr = 0x0030 >> 2 = 0x00c (MEM_OP_C, MEM_OP_D)
        0x2002_000cu32,
        0x0000_0000u32, // NVC56F_MEM_OP_C_MEMBAR_TYPE_SYS_MEMBAR
        5u32 << 27,     // NVC56F_MEM_OP_D_OPERATION_MEMBAR
        // INC_METHOD, subch 0, count 5, addr = 0x005c >> 2 = 0x017 (SEM_ADDR_LO..SEM_EXECUTE)
        0x2005_0017u32,
        lo,
        hi,
        seq_lo,
        seq_hi,
        CE_COMPLETION_SEM_EXECUTE_WORD, // FINAL word of the final GPE in every lease!
    ];
    let dst = out.get_mut(..CE_COMPLETION_PB_DW)?;
    dst.copy_from_slice(&words);
    Some(CE_COMPLETION_PB_DW)
}

#[must_use]
pub fn ce_build_completion_pb(out: &mut [u32], submit_seq: u64) -> Option<usize> {
    ce_build_completion_pb_slot(out, submit_seq, 0)
}

/// Build the 5-dword host-generated `NVC56F` prefix that restores the guest's
/// 4 sticky semaphore registers (`SEM_ADDR_LO`, `SEM_ADDR_HI`,
/// `SEM_PAYLOAD_LO`, `SEM_PAYLOAD_HI`) before the next shadow batch executes
/// its first guest method (charged to that next reservation).
#[must_use]
pub fn ce_build_sem_restore_pb(
    out: &mut [u32],
    restore_sem_lo: u32,
    restore_sem_hi: u32,
    restore_sem_pay_lo: u32,
    restore_sem_pay_hi: u32,
) -> Option<usize> {
    if out.len() < CE_RESTORE_PB_DW {
        return None;
    }
    let words: [u32; CE_RESTORE_PB_DW] = [
        // INC_METHOD, subch 0, count 4, addr = 0x005c >> 2 = 0x017 (SEM_ADDR_LO..SEM_PAYLOAD_HI)
        0x2004_0017u32,
        restore_sem_lo,
        restore_sem_hi,
        restore_sem_pay_lo,
        restore_sem_pay_hi,
    ];
    let dst = out.get_mut(..CE_RESTORE_PB_DW)?;
    dst.copy_from_slice(&words);
    Some(CE_RESTORE_PB_DW)
}

/// Tri-state channel VA walk outcome so the CE scanner distinguishes confirmed
/// absent mappings (`-ENOENT`) from transient retry (`-EAGAIN`) or table-read
/// I/O errors (`-EIO`) instead of collapsing errors into VA-miss handling (Astra R5 #3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeWalkResult {
    Found(u64, bool),
    Absent,
    Error,
}

/// Per-operand address-domain relocation flags (`CeChanRegs::addr_domain_flags`).
///
/// When physical relocation rewrites `OFFSET_IN` or `OFFSET_OUT` in place to a
/// host physical address, both corresponding bits are set so any subsequent
/// virtual launch MUST write a fresh `(UPPER, LOWER)` pair before switching
/// address domains (Astra PR #4 Round-3 #1).
pub const CE_ADDR_DOM_IN_HI_RELOC: u8 = 1u8 << 0;
pub const CE_ADDR_DOM_IN_LO_RELOC: u8 = 1u8 << 1;
pub const CE_ADDR_DOM_OUT_HI_RELOC: u8 = 1u8 << 2;
pub const CE_ADDR_DOM_OUT_LO_RELOC: u8 = 1u8 << 3;

/// Persistent CE channel register state mirrored across GPFIFO submissions
/// (committed back to `struct vgpu_guest_chan` ONLY when the entire batch passes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeChanRegs {
    pub carry_non_ce_skip: u32,
    pub subch_mask: u8,
    pub addr_domain_flags: u8,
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

/// Mutable per-GPFIFO-batch state shared across all pushbuffers in one doorbell
/// validation pass.
#[derive(Debug, Clone, Copy)]
pub struct CeBatchState {
    pub regs: CeChanRegs,
    pub profile_id: u32,
    pub is_ce_chan: bool,
    pub is_shadowed: bool,
    pub fence_pending: bool,
    pub slice: VramSlice,
    pub insts: [u64; CE_MAX_CHAN_INSTS],
    pub inst_cnt: usize,

    pub precopy_log: PreCopyRangeLog,

    pub batch_sem_valid: bool,
    pub batch_sem_va: u64,
    pub batch_sem_val: u32,
    pub batch_unsat_acq: bool,
    pub unsat_sva: u64,
    pub unsat_want: u32,

    pub batch_pre_copied: bool,
    pub batch_unapplied_pt: bool,
    pub batch_touched_pt: bool,
    pub batch_did_phys: bool,
    pub batch_dirty_bar: bool,
    pub batch_dirty_full: bool,

    pub dirty_cnt: usize,
    pub dirty_pages: [u64; CE_BATCH_MAX_DIRTY_PAGES],
    pub miss_va_cnt: usize,
    pub miss_vas: [u64; CE_BATCH_MAX_MISS_VAS],

    pub fail_reason: CeFailReason,
    pub fail_word0: u64,
    pub fail_word1: u64,
}

impl CeBatchState {
    /// Create a fresh batch state from a channel's committed registers and slice.
    #[must_use]
    pub fn new(
        regs: CeChanRegs,
        is_ce_chan: bool,
        fence_pending: bool,
        slice: VramSlice,
        insts: [u64; CE_MAX_CHAN_INSTS],
        inst_cnt: usize,
    ) -> Self {
        let mut r = regs;
        if r.line_cnt == 0 {
            r.line_cnt = 1;
        }
        let ic = if inst_cnt <= CE_MAX_CHAN_INSTS {
            inst_cnt
        } else {
            CE_MAX_CHAN_INSTS
        };
        Self {
            regs: r,
            profile_id: VGPU_PROFILE_GA102_RTX3090,
            is_ce_chan,
            is_shadowed: false,
            fence_pending,
            slice,
            insts,
            inst_cnt: ic,
            precopy_log: PreCopyRangeLog::new(),
            batch_sem_valid: false,
            batch_sem_va: 0,
            batch_sem_val: 0,
            batch_unsat_acq: false,
            unsat_sva: 0,
            unsat_want: 0,
            batch_pre_copied: false,
            batch_unapplied_pt: false,
            batch_touched_pt: false,
            batch_did_phys: false,
            batch_dirty_bar: false,
            batch_dirty_full: false,
            dirty_cnt: 0,
            dirty_pages: [0; CE_BATCH_MAX_DIRTY_PAGES],
            miss_va_cnt: 0,
            miss_vas: [0; CE_BATCH_MAX_MISS_VAS],
            fail_reason: CeFailReason::None,
            fail_word0: 0,
            fail_word1: 0,
        }
    }

    fn record_dirty_page(&mut self, pg: u64) {
        if let Some(slot) = self.dirty_pages.get_mut(self.dirty_cnt) {
            *slot = pg;
            self.dirty_cnt = self.dirty_cnt.saturating_add(1);
        } else {
            self.batch_dirty_full = true;
        }
    }

    fn record_miss_va(&mut self, sv: u64) -> bool {
        if let Some(slot) = self.miss_vas.get_mut(self.miss_va_cnt) {
            *slot = sv;
            self.miss_va_cnt = self.miss_va_cnt.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn fail(&mut self, reason: CeFailReason, w0: u64, w1: u64) -> bool {
        self.fail_reason = reason;
        self.fail_word0 = w0;
        self.fail_word1 = w1;
        false
    }
}

/// Result of scanning one pushbuffer segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CePbScanResult {
    pub ok: bool,
    pub dirty: bool,
}

/// Host kernel I/O callbacks supplied by `vgpu_rs_mdev.c`.
pub trait CeScanOps {
    /// Pin guest sysmem GPA `gpa` and return host DMA address (with page offset).
    fn pin_gpa(&mut self, gpa: u64) -> Option<u64>;

    /// Check/wait for a host semaphore ACQUIRE at guest VA `sva` reaching `want`.
    fn wait_acquire_sem(&mut self, sva: u64, want: u32) -> bool;

    /// Walk current channel GMMU for `va`, distinguishing absent (`-ENOENT`) from walk error.
    fn walk_chan_va(&mut self, va: u64) -> CeWalkResult;

    /// Test `pt_page_bloom` (`CE_BLOOM_PT`) and `bar_pt_bloom | bar1_pt_bloom`
    /// (`CE_BLOOM_BAR`) for guest VRAM physical address `gpa`.
    fn test_bloom(&mut self, gpa: u64) -> u32;

    /// Return `true` iff host VRAM `[h_pa, h_pa + len)` is currently all zeroes.
    fn is_host_vram_zero(&mut self, h_pa: u64, len: usize) -> bool;

    /// Stage a sysmem-GPA copy pre-copy (`g_src_pa -> h_pa`, `len` bytes).
    /// Implementations must validate `precopy_entries_all_valid` on the read
    /// bytes and only enqueue & return `true` if ALL 8-byte words are valid.
    fn stage_precopy_sys(&mut self, g_src_pa: u64, h_pa: u64, len: usize) -> bool;

    /// Stage a guest-VA copy pre-copy (`src_va -> h_pa`, `len` bytes).
    /// Implementations must validate `precopy_entries_all_valid` on the read
    /// bytes and only enqueue & return `true` if ALL 8-byte words are valid.
    fn stage_precopy_va(&mut self, src_va: u64, h_pa: u64, len: usize) -> bool;

    /// Stage a REMAP constant-fill pre-copy (`kind`: 1 = 4-byte `ca`, 2 = 8-byte `ca,cb`).
    fn stage_precopy_fill(
        &mut self,
        kind: u8,
        ca: u32,
        cb: u32,
        h_pa: u64,
        len: usize,
    ) -> bool;

    /// Observe a guest MMU TLB invalidation (NVC56F MEM_OP `MMU_TLB_INVALIDATE`
    /// 0x09 / `TARGETED` 0x0a) emitted through a shadowed CE pushbuffer.  The
    /// default is a no-op; the C shim (`CCeOps`) overrides this to latch the
    /// event for the BAR1 PT dirty-marking policy.  Test/mock `CeScanOps`
    /// impls are unaffected by the default.
    fn note_mmu_invalidate(&mut self) {}
}

/// Pin a contiguous guest sysmem range `[g_pa, g_pa + span)`, requiring every
/// 4 KiB page to pin contiguously in host DMA space.
fn pin_contiguous_sys<O: CeScanOps>(ops: &mut O, g_pa: u64, span: u64) -> Option<u64> {
    let end = g_pa.checked_add(span)?;
    let last_byte = end.checked_sub(1)?;
    let h_pa = ops.pin_gpa(g_pa)?;
    let first_pg = g_pa & !0xfffu64;
    let last_pg = last_byte & !0xfffu64;
    let h_base_pg = h_pa & !0xfffu64;

    let mut off: u64 = 0x1000;
    while first_pg <= last_pg && off <= last_pg.saturating_sub(first_pg) {
        let gp = first_pg.checked_add(off)?;
        let hp = ops.pin_gpa(gp)?;
        let expected = h_base_pg.checked_add(off)?;
        if hp != expected {
            return None;
        }
        off = match off.checked_add(0x1000) {
            Some(n) => n,
            None => break,
        };
    }
    Some(h_pa)
}

fn record_2m_miss_slots(st: &mut CeBatchState, dst_va: u64, dst_span: u64, mark_full_on_ovf: bool) {
    let Some(end) = dst_va.checked_add(dst_span) else {
        st.batch_dirty_full = true;
        return;
    };
    let Some(last) = end.checked_sub(1) else {
        return;
    };
    let slot_lo = dst_va & !0x1f_ffffu64;
    let slot_hi = last & !0x1f_ffffu64;
    let mut sv = slot_lo;
    while sv <= slot_hi {
        if !st.record_miss_va(sv) && mark_full_on_ovf {
            st.batch_dirty_full = true;
        }
        if sv > slot_hi.saturating_sub(0x20_0000u64) {
            break;
        }
        sv = sv.saturating_add(0x20_0000u64);
    }
}

fn handle_immd_virt_launch<O: CeScanOps>(st: &mut CeBatchState, ops: &mut O, val: u32) -> bool {
    let dst_va = ((u64::from(st.regs.out_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.out_lo);
    let dspan = match ce_launch_spans(
        val,
        st.regs.line_len,
        st.regs.line_cnt,
        st.regs.pitch_in,
        st.regs.pitch_out,
        st.regs.remap_comp,
    ) {
        Some((_, d)) => d,
        None => u64::MAX,
    };
    if dst_va != 0 && va_overlaps_shadow_hole(dst_va, dspan) {
        return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, dspan);
    }
    if dst_va != 0 && dspan <= 0x1_0000u64 {
        let Some(end) = dst_va.checked_add(dspan) else {
            st.precopy_log.mark_barrier();
            st.batch_dirty_full = true;
            st.batch_sem_valid = false;
            st.batch_touched_pt = true;
            st.batch_unapplied_pt = true;
            return true;
        };
        let vp0 = dst_va & !0xfffu64;
        let ve = end.saturating_sub(1) & !0xfffu64;
        let mut vp = vp0;
        while vp <= ve {
            match ops.walk_chan_va(vp) {
                CeWalkResult::Found(phys_pa, dst_sys) => {
                    if !dst_sys {
                        let b = ops.test_bloom(phys_pa);
                        if (b & CE_BLOOM_PT) != 0 {
                            st.precopy_log.mark_barrier();
                            st.record_dirty_page(phys_pa & !0xfffu64);
                            st.batch_sem_valid = false;
                            st.batch_touched_pt = true;
                            st.batch_unapplied_pt = true;
                        }
                        if (b & CE_BLOOM_BAR) != 0 {
                            st.precopy_log.mark_barrier();
                            st.batch_dirty_bar = true;
                            st.batch_sem_valid = false;
                            st.batch_touched_pt = true;
                            st.batch_unapplied_pt = true;
                        }
                    }
                }
                CeWalkResult::Absent => {
                    st.precopy_log.mark_barrier();
                    st.batch_dirty_full = true;
                    st.batch_sem_valid = false;
                    st.batch_touched_pt = true;
                    st.batch_unapplied_pt = true;
                    break;
                }
                CeWalkResult::Error => {
                    return st.fail(CeFailReason::WalkFailed, vp, dspan);
                }
            }
            if vp > ve.saturating_sub(0x1000u64) {
                break;
            }
            vp = vp.saturating_add(0x1000u64);
        }
    } else if dst_va != 0 {
        st.precopy_log.mark_barrier();
        st.batch_dirty_full = true;
        st.batch_sem_valid = false;
        st.batch_touched_pt = true;
        st.batch_unapplied_pt = true;
    }
    true
}

fn handle_run_virt_launch<O: CeScanOps>(
    st: &mut CeBatchState,
    ops: &mut O,
    dst_span: u64,
) -> bool {
    let dst_va = ((u64::from(st.regs.out_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.out_lo);
    if dst_va == 0 {
        return true;
    }
    if va_overlaps_shadow_hole(dst_va, dst_span) {
        return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, dst_span);
    }
    if dst_span <= 0x1_0000u64 {
        let Some(end) = dst_va.checked_add(dst_span) else {
            st.precopy_log.mark_barrier();
            record_2m_miss_slots(st, dst_va, dst_span, true);
            st.batch_pre_copied = true;
            return true;
        };
        let va_end = end.saturating_sub(1) & !0xfffu64;
        let mut va_pg = dst_va & !0xfffu64;
        while va_pg <= va_end {
            match ops.walk_chan_va(va_pg) {
                CeWalkResult::Found(phys_pa, dst_sys) => {
                    if !dst_sys {
                        // Record EVERY resolved VRAM virtual destination page (even outside the
                        // current PT bloom!) so no later pre-copy in the same batch can leapfrog
                        // it (Astra Round-2 #8).
                        if phys_pa < st.slice.size
                            && let Some(h_pa) = st.slice.base.checked_add(phys_pa & !0xfffu64)
                        {
                            st.precopy_log.record_deferred(h_pa, 0x1000u64);
                        } else {
                            st.precopy_log.mark_barrier();
                        }
                        let b = ops.test_bloom(phys_pa);
                        if (b & CE_BLOOM_PT) != 0 {
                            st.precopy_log.mark_barrier();
                            st.record_dirty_page(phys_pa & !0xfffu64);
                            st.batch_sem_valid = false;
                            st.batch_touched_pt = true;
                            st.batch_unapplied_pt = true;
                        }
                        if (b & CE_BLOOM_BAR) != 0 {
                            st.precopy_log.mark_barrier();
                            st.batch_dirty_bar = true;
                            st.batch_sem_valid = false;
                            st.batch_touched_pt = true;
                            st.batch_unapplied_pt = true;
                        }
                    }
                    if st.fence_pending {
                        let _ = st.record_miss_va(va_pg & !0x1f_ffffu64);
                        st.batch_pre_copied = true;
                    }
                }
                CeWalkResult::Absent => {
                    st.precopy_log.mark_barrier();
                    record_2m_miss_slots(st, dst_va, dst_span, true);
                    st.batch_pre_copied = true;
                    break;
                }
                CeWalkResult::Error => {
                    return st.fail(CeFailReason::WalkFailed, va_pg, dst_span);
                }
            }
            if va_pg > va_end.saturating_sub(0x1000u64) {
                break;
            }
            va_pg = va_pg.saturating_add(0x1000u64);
        }
    } else {
        // Large virtual destination span (> 64 KiB): cannot enumerate every target
        // page cheaply, so mark the pre-copy barrier unconditionally to prevent any
        // subsequent pre-copy in this batch from leapfrogging it (Astra Round-2 #8).
        st.precopy_log.mark_barrier();
        match ops.walk_chan_va(dst_va) {
            CeWalkResult::Found(phys_pa, dst_sys) => {
                if !dst_sys && (ops.test_bloom(phys_pa) & CE_BLOOM_PT) != 0 {
                    st.batch_dirty_full = true;
                    st.batch_sem_valid = false;
                    st.batch_touched_pt = true;
                    st.batch_unapplied_pt = true;
                } else if st.fence_pending {
                    record_2m_miss_slots(st, dst_va, dst_span, false);
                    st.batch_pre_copied = true;
                }
            }
            CeWalkResult::Absent => {
                record_2m_miss_slots(st, dst_va, dst_span, false);
                st.batch_dirty_full = true;
                st.batch_pre_copied = true;
            }
            CeWalkResult::Error => {
                return st.fail(CeFailReason::WalkFailed, dst_va, dst_span);
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn handle_phys_dst_precopy_and_dirty<O: CeScanOps>(
    st: &mut CeBatchState,
    ops: &mut O,
    val: u32,
    lc: u64,
    orig_src_gpa: u64,
    g_pa: u64,
    h_pa: u64,
    dst_span: u64,
) -> bool {
    let small_phys_dst = dst_span <= 0x4_0000u64;
    let mut this_pre_copied = false;
    let mut can_pre_copy = !st.batch_unsat_acq;

    if !can_pre_copy
        && small_phys_dst
        && lc == 1
        && (val & 3u32) != 0
        && dst_span <= 4096u64
        && usize::try_from(dst_span).is_ok_and(|n| ops.is_host_vram_zero(h_pa, n))
    {
        can_pre_copy = true;
    }

    // Stage CPU-written sysmem/VA/REMAP->VRAM PT updates for commit AFTER full batch passes.
    if small_phys_dst
        && can_pre_copy
        && lc == 1
        && (val & 3u32) != 0
        && let Ok(len_usize) = usize::try_from(dst_span)
    {
        let is_remap = (val & (1u32 << 10)) != 0;
        let is_src_phys = (val & (1u32 << 12)) != 0;
        let is_mem_scrub = is_gb202_mem_scrub_launch(st.profile_id, val);

        if !is_remap && !is_mem_scrub && is_src_phys && (st.regs.src_pm == 1 || st.regs.src_pm == 2) {
            // Use the original guest IOVA captured BEFORE physical SRC relocation
            // overwrote `st.regs.in_hi/in_lo` with the host DMA address (Astra PR #4 R4 #1).
            let g_src_pa = orig_src_gpa;
            if g_src_pa.checked_add(dst_span).is_some()
                && st.precopy_log.can_record(h_pa, dst_span)
                && ops.stage_precopy_sys(g_src_pa, h_pa, len_usize)
                && st.precopy_log.check_and_record(h_pa, dst_span)
            {
                this_pre_copied = true;
                st.batch_pre_copied = true;
            }
        } else if !is_remap && !is_mem_scrub && !is_src_phys {
            let src_va =
                ((u64::from(st.regs.in_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.in_lo);
            if src_va != 0 {
                match ops.walk_chan_va(src_va) {
                    CeWalkResult::Found(_, true) => {
                        if st.precopy_log.can_record(h_pa, dst_span)
                            && ops.stage_precopy_va(src_va, h_pa, len_usize)
                            && st.precopy_log.check_and_record(h_pa, dst_span)
                        {
                            this_pre_copied = true;
                            st.batch_pre_copied = true;
                        }
                    }
                    CeWalkResult::Found(_, false) | CeWalkResult::Absent => {}
                    CeWalkResult::Error => {
                        return st.fail(CeFailReason::WalkFailed, src_va, dst_span);
                    }
                }
            }
        } else if is_remap && !is_src_phys {
            if let Some(kind) =
                precopy_remap_fill_kind(st.regs.remap_comp, st.regs.remap_ca, dst_span)
            {
                if st.precopy_log.can_record(h_pa, dst_span)
                    && ops.stage_precopy_fill(
                        kind,
                        st.regs.remap_ca,
                        st.regs.remap_cb,
                        h_pa,
                        len_usize,
                    )
                    && st.precopy_log.check_and_record(h_pa, dst_span)
                {
                    this_pre_copied = true;
                    st.batch_pre_copied = true;
                }
            }
        }
    }

    // Track EVERY deferred (non-pre-copied) physical DST write so no later
    // pre-copy in the same batch can leapfrog it (Astra Review Finding #8).
    if !this_pre_copied {
        st.precopy_log.record_deferred(h_pa, dst_span);
    }

    if let Some(end) = g_pa.checked_add(dst_span) {
        let last_pg = end.saturating_sub(1) & !0xfffu64;
        let mut pg = g_pa & !0xfffu64;
        while pg <= last_pg {
            let b = ops.test_bloom(pg);
            if small_phys_dst || (b & CE_BLOOM_PT) != 0 {
                st.record_dirty_page(pg);
                st.batch_sem_valid = false;
                st.batch_touched_pt = true;
                if !this_pre_copied {
                    st.batch_unapplied_pt = true;
                }
            }
            if (b & CE_BLOOM_BAR) != 0 {
                st.batch_dirty_bar = true;
                st.batch_sem_valid = false;
                st.batch_touched_pt = true;
                if !this_pre_copied {
                    st.batch_unapplied_pt = true;
                }
            }
            if pg > last_pg.saturating_sub(0x1000u64) {
                break;
            }
            pg = pg.saturating_add(0x1000u64);
        }
    }
    true
}

fn remap_comp_multipliers(val: u32, remap_comp: u32) -> (u64, u64) {
    if (val & (1u32 << 10)) == 0 {
        return (1, 1);
    }
    let csz = u64::from(((remap_comp >> 16) & 3u32).saturating_add(1u32));
    let src_comp = u64::from(((remap_comp >> 20) & 3u32).saturating_add(1u32));
    let dst_comp = u64::from(((remap_comp >> 24) & 3u32).saturating_add(1u32));
    (csz.saturating_mul(src_comp), csz.saturating_mul(dst_comp))
}

/// True when `LAUNCH_DMA` invokes Hopper/Blackwell fast memory scrub
/// (`NVC8B5_LAUNCH_DMA_MEMORY_SCRUB_ENABLE_TRUE`, bit 23) with `REMAP_ENABLE == 0`
/// on GB202. Hardware zero-fills `OFFSET_OUT` without reading `OFFSET_IN`
/// (OpenRM `mem_utils_gm107.c` still sets `SRC_TYPE_PHYSICAL` without pushing
/// `OFFSET_IN`).
#[inline]
fn is_gb202_mem_scrub_launch(profile_id: u32, val: u32) -> bool {
    profile_id == vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090
        && (val & (1u32 << 23)) != 0
        && (val & (1u32 << 10)) == 0
}

/// Compute the exact byte span a physical block-linear SRC or DST operand
/// touches, mirroring the block-linear geometry used by
/// [`shadow_check_virt_footprint`] for the virtual case.
///
/// Returns `None` when the destination/source surface geometry is invalid or
/// unmodeled (reserved `blk_size` bits, zero `width`/`height`/`comp_mult`,
/// `origin`/`layer` out of range, or origin+line overflow), in which case the
/// launch MUST be rejected (unlike the virtual path, there is no shadow-hole
/// interest, but the aperture / pin planning still needs a span).  The returned
/// `Some(surf_bytes)` is the full aligned block-linear surface footprint, which
/// upper-bounds every byte the hardware touches and is therefore a safe span
/// for slice containment (`ce_plan_phys_vid`), Astra C1 `inst_base` exclusion,
/// and sysmem pinning.
#[allow(clippy::too_many_arguments)]
fn phys_blocklinear_span(st: &CeBatchState, val: u32, lc: u64, is_src: bool) -> Option<u64> {
    let (cm, blk_size, width, height, depth, layer, origin) = if is_src {
        let (scm, _) = remap_comp_multipliers(val, st.regs.remap_comp);
        (
            scm,
            st.regs.src_blk_size,
            st.regs.src_width,
            st.regs.src_height,
            st.regs.src_depth,
            st.regs.src_layer,
            st.regs.src_origin,
        )
    } else {
        let (_, dcm) = remap_comp_multipliers(val, st.regs.remap_comp);
        (
            dcm,
            st.regs.dst_blk_size,
            st.regs.dst_width,
            st.regs.dst_height,
            st.regs.dst_depth,
            st.regs.dst_layer,
            st.regs.dst_origin,
        )
    };
    let lc_u32 = u32::try_from(lc).unwrap_or(u32::MAX);
    let ox = origin & 0xffffu32;
    let oy = (origin >> 16) & 0xffffu32;
    ce_blocklinear_surface_bytes(
        blk_size,
        width,
        height,
        depth,
        layer,
        ox,
        oy,
        st.regs.line_len,
        lc_u32,
        cm,
    )
}

/// Hardware-accurate virtual SRC (read) & virtual DST (write) footprint check
/// for shadowed physical-CE channels (`clc6b5.h` / `clc7b5.h`).
///
/// Certifies that NEITHER guest-directed reads NOR guest-directed writes can
/// overlap the host-only shadow window `[SHADOW_VA_HOLE_BASE, SHADOW_VA_HOLE_END)`
/// (which contains both the GPU-readable relocated PB and GPU-writable completion page).
fn shadow_check_virt_footprint(
    st: &mut CeBatchState,
    val: u32,
    lc: u64,
    src_span: u64,
    dst_span: u64,
) -> bool {
    if !st.is_shadowed || (val & 3u32) == 0 {
        return true;
    }
    // When REMAP_ENABLE == 1 on a shadowed channel, reject undocumented/invalid
    // selector bits in NVC7B5_SET_REMAP_COMPONENTS (clc7b5.h).
    if (val & (1u32 << 10)) != 0 && !shadow_remap_comp_valid(st.regs.remap_comp) {
        return st.fail(CeFailReason::IllegalMethod, 0x0708u64, u64::from(st.regs.remap_comp));
    }
    let (src_cm, dst_cm) = remap_comp_multipliers(val, st.regs.remap_comp);
    let lc_u32 = u32::try_from(lc).unwrap_or(u32::MAX);

    // 1. Virtual SRC (when SRC_TYPE == VIRTUAL and copy is NOT proven source-independent)
    if (val & (1u32 << 12)) == 0
        && !shadow_remap_is_const_only(val, st.regs.remap_comp)
        && !is_gb202_mem_scrub_launch(st.profile_id, val)
    {
        if (st.regs.addr_domain_flags & (CE_ADDR_DOM_IN_HI_RELOC | CE_ADDR_DOM_IN_LO_RELOC)) != 0 {
            return st.fail(
                CeFailReason::ShadowHoleBlocked,
                u64::from(st.regs.in_hi),
                u64::from(st.regs.in_lo),
            );
        }
        if (st.regs.in_hi & !0x1_ffffu32) != 0 {
            return st.fail(CeFailReason::ShadowHoleBlocked, u64::from(st.regs.in_hi), src_span);
        }
        let src_va = ((u64::from(st.regs.in_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.in_lo);
        let src_is_pitch = (val & (1u32 << 7)) != 0;
        if src_is_pitch {
            if lc > 1 && (st.regs.pitch_in & 0x8000_0000u32) != 0 {
                return st.fail(CeFailReason::ShadowHoleBlocked, src_va, u64::from(st.regs.pitch_in));
            }
            if va_overlaps_shadow_hole(src_va, src_span) {
                return st.fail(CeFailReason::ShadowHoleBlocked, src_va, src_span);
            }
        } else {
            let ox = st.regs.src_origin & 0xffffu32;
            let oy = (st.regs.src_origin >> 16) & 0xffffu32;
            let Some(surf_bytes) = ce_blocklinear_surface_bytes(
                st.regs.src_blk_size,
                st.regs.src_width,
                st.regs.src_height,
                st.regs.src_depth,
                st.regs.src_layer,
                ox,
                oy,
                st.regs.line_len,
                lc_u32,
                src_cm,
            ) else {
                return st.fail(CeFailReason::ShadowHoleBlocked, src_va, u64::from(st.regs.src_blk_size));
            };
            if va_overlaps_shadow_hole(src_va, surf_bytes) {
                return st.fail(CeFailReason::ShadowHoleBlocked, src_va, surf_bytes);
            }
        }
    }

    // 2. Virtual DST (when DST_TYPE == VIRTUAL)
    if (val & (1u32 << 13)) == 0 {
        if (st.regs.addr_domain_flags & (CE_ADDR_DOM_OUT_HI_RELOC | CE_ADDR_DOM_OUT_LO_RELOC)) != 0
        {
            return st.fail(
                CeFailReason::ShadowHoleBlocked,
                u64::from(st.regs.out_hi),
                u64::from(st.regs.out_lo),
            );
        }
        if (st.regs.out_hi & !0x1_ffffu32) != 0 {
            return st.fail(CeFailReason::ShadowHoleBlocked, u64::from(st.regs.out_hi), dst_span);
        }
        let dst_va = ((u64::from(st.regs.out_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.out_lo);
        let dst_is_pitch = (val & (1u32 << 8)) != 0;
        if dst_is_pitch {
            if lc > 1 && (st.regs.pitch_out & 0x8000_0000u32) != 0 {
                return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, u64::from(st.regs.pitch_out));
            }
            if va_overlaps_shadow_hole(dst_va, dst_span) {
                return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, dst_span);
            }
        } else {
            let ox = st.regs.dst_origin & 0xffffu32;
            let oy = (st.regs.dst_origin >> 16) & 0xffffu32;
            let Some(surf_bytes) = ce_blocklinear_surface_bytes(
                st.regs.dst_blk_size,
                st.regs.dst_width,
                st.regs.dst_height,
                st.regs.dst_depth,
                st.regs.dst_layer,
                ox,
                oy,
                st.regs.line_len,
                lc_u32,
                dst_cm,
            ) else {
                return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, u64::from(st.regs.dst_blk_size));
            };
            if va_overlaps_shadow_hole(dst_va, surf_bytes) {
                return st.fail(CeFailReason::ShadowHoleBlocked, dst_va, surf_bytes);
            }
        }
    }

    true
}

/// Unified per-method validator & relocator invoked identically for BOTH
/// `PbHeader::Immd` (`pos_opt == None`) and `PbHeader::Run` (`pos_opt == Some(pos)`).
#[allow(clippy::too_many_arguments)]
fn ce_handle_one_method<O: CeScanOps>(
    st: &mut CeBatchState,
    ops: &mut O,
    pb: &mut [u32],
    subch: u8,
    mcur: u32,
    val: u32,
    pos_opt: Option<usize>,
    in_hi_p: &mut Option<usize>,
    in_lo_p: &mut Option<usize>,
    out_hi_p: &mut Option<usize>,
    out_lo_p: &mut Option<usize>,
    mem_op_c: &mut u32,
    mem_op_c_p: &mut Option<usize>,
    dirty: &mut bool,
) -> bool {
    if mcur == 0x0000 {
        let cls16 = val & 0xffffu32;
        if profile_is_ce_class(profile_from_id(st.profile_id), cls16) {
            if !st.is_ce_chan {
                return st.fail(CeFailReason::SetObjectNonCeChan, u64::from(cls16), 0);
            }
            st.regs.subch_mask |= 1u8 << (subch & 7u8);
        } else if st.is_shadowed {
            // On shadowed physical-CE channels, shadow_chan_child_allowed permits ONLY
            // CE, Event, and mediated NV50_DEFERRED_API (0x5080, bound by Windows WDDM
            // via SET_OBJECT(subch=5, val=1)); Linux nvidia-uvm also emits
            // SET_OBJECT(subch=5, 0xc076) (GP100_UVM_SW) during UVM channel init.
            // Allow val <= 1 or val == 0xc076 WITHOUT clearing CE scanning, while
            // rejecting all NVC076 privileged methods (0x0104..=0x01ff) below and
            // rejecting binding any other non-CE/SW class in PB.
            if val <= 1u32 || val == 0xc076u32 {
                st.regs.subch_mask |= 1u8 << (subch & 7u8);
            } else {
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
        } else if cls16 == 0xc797 || cls16 == 0xc7c0 || cls16 == 0xc597 || cls16 == 0xc5c0 {
            st.regs.subch_mask &= !(1u8 << (subch & 7u8));
        }
        return true;
    }

    // Host channel methods (< 0x0100, subchannel-independent in NVC56F).
    if mcur < 0x0100 {
        match mcur {
            0x0008 | 0x0020 | 0x0024 | 0x0028 | 0x002c | 0x0050 | 0x0078 | 0x0080 => {
                // Safe host methods in clc56f.h:
                // NOP (0x08), NON_STALL_INTERRUPT (0x20), FB_FLUSH (0x24),
                // MEM_OP_A/B (0x28/0x2c), SET_REFERENCE (0x50), WFI (0x78), YIELD (0x80).
                return true;
            }
            0x0010 => {
                st.regs.host_sem_hi2 = val;
                return true;
            }
            0x0014 => {
                st.regs.host_sem_lo2 = val;
                return true;
            }
            0x0018 => {
                st.regs.host_sem_pay2 = val;
                return true;
            }
            0x001c => {
                let sop = val & 0xfu32;
                let sva = if st.is_shadowed {
                    let Some(v) = shadow_host_sem_va_check(st.regs.host_sem_hi2, st.regs.host_sem_lo2, 16u64) else {
                        return st.fail(
                            CeFailReason::ShadowHoleBlocked,
                            u64::from(st.regs.host_sem_hi2),
                            u64::from(st.regs.host_sem_lo2),
                        );
                    };
                    v
                } else {
                    let v = ((u64::from(st.regs.host_sem_hi2 & 0xffu32)) << 32)
                        | u64::from(st.regs.host_sem_lo2 & 0xffff_fffcu32);
                    if v != 0 && va_overlaps_shadow_hole(v, 16u64) {
                        return st.fail(CeFailReason::ShadowHoleBlocked, v, 16u64);
                    }
                    v
                };
                if sop == 2 {
                    // Only trust as post-CE fence when RELEASE_WFI is enabled (bit 20 == 0).
                    if ((val >> 20) & 1u32) == 0 {
                        st.batch_sem_va = sva;
                        st.batch_sem_val = st.regs.host_sem_pay2;
                        st.batch_sem_valid = sva != 0;
                    }
                } else if (sop == 1 || sop == 4)
                    && (sva == 0 || !ops.wait_acquire_sem(sva, st.regs.host_sem_pay2))
                {
                    st.batch_unsat_acq = true;
                    if st.unsat_sva == 0 && sva != 0 {
                        st.unsat_sva = sva;
                        st.unsat_want = st.regs.host_sem_pay2;
                    }
                }
                return true;
            }
            0x005c => {
                st.regs.host_sem_lo = val;
                return true;
            }
            0x0060 => {
                st.regs.host_sem_hi = val;
                return true;
            }
            0x0064 => {
                st.regs.host_sem_pay = val;
                return true;
            }
            0x0068 => {
                st.regs.host_sem_pay_hi = val;
                return true;
            }
            0x006c => {
                let sop = val & 0x7u32;
                let sva = if st.is_shadowed {
                    let Some(v) = shadow_host_sem_va_check(st.regs.host_sem_hi, st.regs.host_sem_lo, 16u64) else {
                        return st.fail(
                            CeFailReason::ShadowHoleBlocked,
                            u64::from(st.regs.host_sem_hi),
                            u64::from(st.regs.host_sem_lo),
                        );
                    };
                    v
                } else {
                    let v = ((u64::from(st.regs.host_sem_hi & 0xffu32)) << 32)
                        | u64::from(st.regs.host_sem_lo & 0xffff_fffcu32);
                    if v != 0 && va_overlaps_shadow_hole(v, 16u64) {
                        return st.fail(CeFailReason::ShadowHoleBlocked, v, 16u64);
                    }
                    v
                };
                if sop == 1 {
                    // NVC56F_SEM_EXECUTE_RELEASE_WFI is bit 20 (1 = EN).
                    if ((val >> 20) & 1u32) == 1 {
                        st.batch_sem_va = sva;
                        st.batch_sem_val = st.regs.host_sem_pay;
                        st.batch_sem_valid = sva != 0;
                    }
                } else if (sop == 0 || sop == 2 || sop == 3)
                    && (sva == 0 || !ops.wait_acquire_sem(sva, st.regs.host_sem_pay))
                {
                    st.batch_unsat_acq = true;
                    if st.unsat_sva == 0 && sva != 0 {
                        st.unsat_sva = sva;
                        st.unsat_want = st.regs.host_sem_pay;
                    }
                }
                return true;
            }
            0x0030 => {
                *mem_op_c = val;
                *mem_op_c_p = pos_opt;
                return true;
            }
            0x0034 => {
                let mop = (val >> 27) & 0x1fu32;
                match mop {
                    // Safe unprivileged MEMBAR & L2 cache maintenance operations.
                    0x05 | 0x0d | 0x0e | 0x0f | 0x10 | 0x15 => return true,
                    // Privileged MMU_TLB_INVALIDATE (0x09) & TARGETED (0x0a):
                    // require Run-encoded MEM_OP_C & MEM_OP_D in the same PB,
                    // force PDB_ALL=1 and canonicalize TARGETED -> INVALIDATE.
                    0x09 | 0x0a => {
                        ops.note_mmu_invalidate();
                        if st.is_shadowed {
                            let replay = (*mem_op_c >> 2) & 0x7u32;
                            let (Some(mp), Some(dp)) = (*mem_op_c_p, pos_opt) else {
                                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
                            };
                            if replay > 2 {
                                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(*mem_op_c));
                            }
                            if (*mem_op_c & 1u32) == 0 {
                                if let Some(slot) = pb.get_mut(mp) {
                                    *slot = *mem_op_c | 1u32; // PDB_ALL
                                    *mem_op_c |= 1u32;
                                    *dirty = true;
                                }
                            }
                            if mop == 0x0a {
                                if let Some(slot) = pb.get_mut(dp) {
                                    *slot = (val & 0x07ff_ffffu32) | (0x09u32 << 27);
                                    *dirty = true;
                                }
                            }
                        }
                        return true;
                    }
                    _ if st.is_shadowed => {
                        return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
                    }
                    _ => return true,
                }
            }
            _ => {
                if st.is_shadowed {
                    // Default-deny ALL unlisted host methods < 0x0100 (incl. 0x0004 ILLEGAL,
                    // 0x0084 CLEAR_FAULTED, unknown privileged methods) on shadowed channels.
                    return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
                }
                return true;
            }
        }
    }

    if !st.is_shadowed && (st.regs.subch_mask & (1u8 << (subch & 7u8))) == 0 {
        return true;
    }

    match mcur {
        // Harmless NVC7B5_NOP (0x0100), NV5080_DEFERRED_API (0x0200, gated by
        // classify_deferred_icmd), and NVC7B5_SET_SEMAPHORE_PAYLOAD_UPPER (0x024c).
        0x0100 | 0x0200 | 0x024c => {}
        0x0240 => st.regs.ce_sem_hi = val,
        0x0244 => st.regs.ce_sem_lo = val,
        0x0248 => st.regs.ce_sem_pay = val,
        0x0260 => {
            if st.is_shadowed && ((val & 3u32) == 3u32 || (val & !0x3fu32) != 0u32) {
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
            st.regs.src_pm = val & 3u32;
        }
        0x0264 => {
            if st.is_shadowed && ((val & 3u32) == 3u32 || (val & !0x3fu32) != 0u32) {
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
            st.regs.dst_pm = val & 3u32;
        }
        0x0400 | 0x0404 | 0x0408 | 0x040c => {
            let Some(pos) = pos_opt else {
                return st.fail(CeFailReason::ImmdAddrBlocked, u64::from(mcur), u64::from(val));
            };
            match mcur {
                0x0400 => {
                    st.regs.in_hi = val;
                    st.regs.addr_domain_flags &= !CE_ADDR_DOM_IN_HI_RELOC;
                    *in_hi_p = Some(pos);
                }
                0x0404 => {
                    st.regs.in_lo = val;
                    st.regs.addr_domain_flags &= !CE_ADDR_DOM_IN_LO_RELOC;
                    *in_lo_p = Some(pos);
                }
                0x0408 => {
                    st.regs.out_hi = val;
                    st.regs.addr_domain_flags &= !CE_ADDR_DOM_OUT_HI_RELOC;
                    *out_hi_p = Some(pos);
                }
                _ => {
                    st.regs.out_lo = val;
                    st.regs.addr_domain_flags &= !CE_ADDR_DOM_OUT_LO_RELOC;
                    *out_lo_p = Some(pos);
                }
            }
        }
        0x0410 => st.regs.pitch_in = val,
        0x0414 => st.regs.pitch_out = val,
        0x0418 => st.regs.line_len = val,
        0x041c => st.regs.line_cnt = if val != 0 { val } else { 1 },
        // Hopper/Blackwell NVC8B5_SET_MEMORY_SCRUB_PARAMETERS (0x06fc): bit 0 DISCARDABLE only, GB202 only.
        0x06fc => {
            if st.is_shadowed
                && (st.profile_id != VGPU_PROFILE_GB202_RTX5090 || (val & !1u32) != 0u32)
            {
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
        }
        0x0700 => st.regs.remap_ca = val,
        0x0704 => st.regs.remap_cb = val,
        0x0708 => st.regs.remap_comp = val,
        // clc7b5.h block-linear surface geometry registers: DST (0x070c..0x0720), SRC (0x0728..0x073c)
        0x070c => st.regs.dst_blk_size = val,
        0x0710 => st.regs.dst_width = val,
        0x0714 => st.regs.dst_height = val,
        0x0718 => st.regs.dst_depth = val,
        0x071c => st.regs.dst_layer = val,
        0x0720 => st.regs.dst_origin = val,
        0x0728 => st.regs.src_blk_size = val,
        0x072c => st.regs.src_width = val,
        0x0730 => st.regs.src_height = val,
        0x0734 => st.regs.src_depth = val,
        0x0738 => st.regs.src_layer = val,
        0x073c => st.regs.src_origin = val,
        0x0300 => {
            if pos_opt.is_none() && (val & ((1u32 << 12) | (1u32 << 13))) != 0 {
                return st.fail(CeFailReason::ImmdPhysLaunchBlocked, u64::from(val), 0);
            }
            if st.is_shadowed
                && !profile_shadow_launch_dma_valid(profile_from_id(st.profile_id), val)
            {
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
            let lc: u64 = if (val & (1u32 << 9)) != 0 && st.regs.line_cnt > 1 {
                u64::from(st.regs.line_cnt)
            } else {
                1
            };
            let Some((src_span, dst_span)) = ce_launch_spans(
                val,
                st.regs.line_len,
                st.regs.line_cnt,
                st.regs.pitch_in,
                st.regs.pitch_out,
                st.regs.remap_comp,
            ) else {
                return st.fail(CeFailReason::StrideOverflow, lc, u64::from(val));
            };

            // Hardware-accurate virtual SRC & DST shadow-hole exclusion (pitch & block-linear).
            if !shadow_check_virt_footprint(st, val, lc, src_span, dst_span) {
                return false;
            }

            // Capture the original guest SRC address BEFORE physical SRC relocation
            // updates `st.regs.in_hi/in_lo` to the emitted host DMA words so SYS->VID
            // pre-copy staging passes the guest IOVA to `vfio_dma_rw` (Astra PR #4 R4 #1).
            let orig_src_gpa =
                ((u64::from(st.regs.in_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.in_lo);

            // Physical SRC validation & relocation (skipped for GB202 fast memory scrub,
            // which zero-fills OFFSET_OUT without reading OFFSET_IN).
            if (val & (1u32 << 12)) != 0 && !is_gb202_mem_scrub_launch(st.profile_id, val) {
                let g_pa = ((u64::from(st.regs.in_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.in_lo);
                let (Some(hp_idx), Some(lp_idx)) = (*in_hi_p, *in_lo_p) else {
                    return st.fail(CeFailReason::PhysSrcBlocked, g_pa, src_span);
                };
                // Pitch SRC uses the linear `ce_launch_spans` span and rejects a
                // negative multiline pitch. Block-linear SRC uses the exact
                // surface footprint (no pitch register) and rejects ONLY when the
                // geometry is invalid/unmodeled (isolation-preserving: no false
                // rejects for valid block-linear physical SRC).
                let src_is_pitch = (val & (1u32 << 7)) != 0;
                let phys_src_span = if src_is_pitch {
                    if lc > 1 && (st.regs.pitch_in & 0x8000_0000u32) != 0 {
                        return st.fail(CeFailReason::PhysSrcBlocked, g_pa, src_span);
                    }
                    src_span
                } else {
                    match phys_blocklinear_span(st, val, lc, true) {
                        Some(s) => s,
                        None => {
                            return st.fail(CeFailReason::PhysSrcBlocked, g_pa, src_span);
                        }
                    }
                };
                let h_pa = if st.regs.src_pm == 0 {
                    ce_plan_phys_vid(st.slice, g_pa, phys_src_span, false, &[], 0)
                } else if st.regs.src_pm == 1 || st.regs.src_pm == 2 {
                    pin_contiguous_sys(ops, g_pa, phys_src_span)
                } else {
                    None
                };
                let Some(h_pa) = h_pa else {
                    return st.fail(CeFailReason::PhysSrcBlocked, g_pa, phys_src_span);
                };
                let h_hi = u32::try_from((h_pa >> 32) & 0xffff_ffffu64).unwrap_or(0);
                let h_lo = u32::try_from(h_pa & 0xffff_ffffu64).unwrap_or(0);
                if let Some(s) = pb.get_mut(hp_idx) {
                    *s = h_hi;
                }
                if let Some(s) = pb.get_mut(lp_idx) {
                    *s = h_lo;
                }
                // Keep persistent scanner state equal to the exact emitted hardware
                // words and require a fresh pair before switching back to virtual.
                st.regs.in_hi = h_hi;
                st.regs.in_lo = h_lo;
                st.regs.addr_domain_flags |= CE_ADDR_DOM_IN_HI_RELOC | CE_ADDR_DOM_IN_LO_RELOC;
                *dirty = true;
                st.batch_did_phys = true;
            }

            // Physical DST validation & relocation (with Astra C1 inst_base guard).
            if (val & (1u32 << 13)) != 0 {
                let g_pa = ((u64::from(st.regs.out_hi & 0x1_ffffu32)) << 32) | u64::from(st.regs.out_lo);
                let (Some(hp_idx), Some(lp_idx)) = (*out_hi_p, *out_lo_p) else {
                    return st.fail(CeFailReason::PhysDstBlocked, g_pa, dst_span);
                };
                // Pitch DST uses the linear `ce_launch_spans` span and rejects a
                // negative multiline pitch. Block-linear DST uses the exact
                // surface footprint (no pitch register) and rejects ONLY when the
                // geometry is invalid/unmodeled, out of slice, overlapping an
                // inst_base, or unpinnable (isolation-preserving: no false rejects
                // for valid block-linear physical DST).
                let dst_is_pitch = (val & (1u32 << 8)) != 0;
                let phys_dst_span = if dst_is_pitch {
                    if lc > 1 && (st.regs.pitch_out & 0x8000_0000u32) != 0 {
                        return st.fail(CeFailReason::PhysDstBlocked, g_pa, dst_span);
                    }
                    dst_span
                } else {
                    match phys_blocklinear_span(st, val, lc, false) {
                        Some(s) => s,
                        None => {
                            return st.fail(CeFailReason::PhysDstBlocked, g_pa, dst_span);
                        }
                    }
                };
                let h_pa = if st.regs.dst_pm == 0 {
                    ce_plan_phys_vid(st.slice, g_pa, phys_dst_span, true, &st.insts, st.inst_cnt)
                } else if st.regs.dst_pm == 1 || st.regs.dst_pm == 2 {
                    pin_contiguous_sys(ops, g_pa, phys_dst_span)
                } else {
                    None
                };
                let Some(h_pa) = h_pa else {
                    return st.fail(CeFailReason::PhysDstBlocked, g_pa, phys_dst_span);
                };
                let h_hi = u32::try_from((h_pa >> 32) & 0xffff_ffffu64).unwrap_or(0);
                let h_lo = u32::try_from(h_pa & 0xffff_ffffu64).unwrap_or(0);
                if let Some(s) = pb.get_mut(hp_idx) {
                    *s = h_hi;
                }
                if let Some(s) = pb.get_mut(lp_idx) {
                    *s = h_lo;
                }
                // Keep persistent scanner state equal to the exact emitted hardware
                // words and require a fresh pair before switching back to virtual.
                st.regs.out_hi = h_hi;
                st.regs.out_lo = h_lo;
                st.regs.addr_domain_flags |= CE_ADDR_DOM_OUT_HI_RELOC | CE_ADDR_DOM_OUT_LO_RELOC;
                *dirty = true;
                st.batch_did_phys = true;
                if st.regs.dst_pm == 0
                    && !handle_phys_dst_precopy_and_dirty(
                        st,
                        ops,
                        val,
                        lc,
                        orig_src_gpa,
                        g_pa,
                        h_pa,
                        phys_dst_span,
                    )
                {
                    return false;
                }
            } else if (val & 3u32) != 0 {
                if pos_opt.is_none() {
                    if !handle_immd_virt_launch(st, ops, val) {
                        return false;
                    }
                } else if !handle_run_virt_launch(st, ops, dst_span) {
                    return false;
                }
            }

            if ((val >> 3) & 3u32) != 0 {
                let sva = if st.is_shadowed {
                    let Some(v) = shadow_ce_sem_va_check(st.regs.ce_sem_hi, st.regs.ce_sem_lo) else {
                        return st.fail(
                            CeFailReason::ShadowHoleBlocked,
                            u64::from(st.regs.ce_sem_hi),
                            u64::from(st.regs.ce_sem_lo),
                        );
                    };
                    v
                } else {
                    let v = ((u64::from(st.regs.ce_sem_hi & 0x1_ffffu32)) << 32)
                        | u64::from(st.regs.ce_sem_lo);
                    if v != 0 && va_overlaps_shadow_hole(v, 16u64) {
                        return st.fail(CeFailReason::ShadowHoleBlocked, v, 16u64);
                    }
                    v
                };
                if sva != 0 {
                    st.batch_sem_va = sva;
                    st.batch_sem_val = st.regs.ce_sem_pay;
                    st.batch_sem_valid = true;
                }
            }
            // End setter rewriting eligibility at EVERY consuming launch (including
            // immediate launches) so earlier address setters can never be rewritten
            // in place by a subsequent launch (Astra PR #4 Round-3 #1).
            *in_hi_p = None;
            *in_lo_p = None;
            *out_hi_p = None;
            *out_lo_p = None;
        }
        _ => {
            if st.is_shadowed {
                // Default-deny ALL unmodeled engine methods >= 0x0100 on shadowed
                // physical-CE channels (including alternate 32-bit origins 0x0744..0x0750,
                // SET_MONITORED_FENCE_* 0x021c..0x0224, SET_RENDER_ENABLE_* 0x0254..0x025c,
                // NVC076 0x0104..0x01ff, and undocumented methods; Astra PR #4 Round-2 #2-#3).
                return st.fail(CeFailReason::IllegalMethod, u64::from(mcur), u64::from(val));
            }
        }
    }
    true
}

/// Scan and validate one pushbuffer `pb` in place, rewriting physical SRC/DST
/// addresses and `MEM_OP_C` `PDB_ALL` when allowed.
pub fn ce_scan_pb_v1<O: CeScanOps>(
    st: &mut CeBatchState,
    ops: &mut O,
    pb: &mut [u32],
) -> CePbScanResult {
    let dw = pb.len();
    let skip = usize::try_from(st.regs.carry_non_ce_skip).unwrap_or(usize::MAX);
    if skip >= dw {
        st.regs.carry_non_ce_skip = u32::try_from(skip.saturating_sub(dw)).unwrap_or(0);
        return CePbScanResult {
            ok: true,
            dirty: false,
        };
    }
    let mut i: usize = skip;
    st.regs.carry_non_ce_skip = 0;

    let mut in_hi_p: Option<usize> = None;
    let mut in_lo_p: Option<usize> = None;
    let mut out_hi_p: Option<usize> = None;
    let mut out_lo_p: Option<usize> = None;
    let mut mem_op_c: u32 = 0;
    let mut mem_op_c_p: Option<usize> = None;
    let mut dirty = false;

    while i < dw {
        let hdr_idx = i;
        let Some(&hdr) = pb.get(hdr_idx) else {
            break;
        };
        i = i.saturating_add(1);

        // NVIDIA Vulkan/OpenGL UMD emits 1-dword `GRP0_SET_SUB_DEV_MASK(0xfff)`
        // (`0x0001_fff0` = all subdevices enabled) on shadowed CE transfer channels
        // on both GA102 and GB202. On a single-GPU host, enabling all subdevices is
        // semantically identical to `NOP`; rewrite exact `0x0001_fff0` in place to
        // `0x0000_0000` in the host shadow PB so hardware executes only `NOP`, while
        // continuing to reject every other `op == 0` / `SET/STORE/USE_SUB_DEV_MASK`.
        if st.is_shadowed && hdr == 0x0001_fff0u32 {
            if let Some(slot) = pb.get_mut(hdr_idx) {
                *slot = 0u32;
                dirty = true;
            }
            continue;
        }

        let decoded = if st.is_shadowed {
            decode_pb_header_shadow(hdr)
        } else {
            decode_pb_header(hdr)
        };

        match decoded {
            PbHeader::EndSegment => break,
            PbHeader::Nop => {}
            PbHeader::SubdevMask => {
                if st.is_shadowed {
                    st.fail(
                        CeFailReason::InvalidHeader,
                        u64::from(hdr),
                        u64::try_from(i).unwrap_or(u64::MAX),
                    );
                    return CePbScanResult { ok: false, dirty };
                }
            }
            PbHeader::Invalid => {
                st.fail(
                    CeFailReason::InvalidHeader,
                    u64::from(hdr),
                    u64::try_from(i).unwrap_or(u64::MAX),
                );
                return CePbScanResult { ok: false, dirty };
            }
            PbHeader::Immd { subch, meth, val } => {
                if !ce_handle_one_method(
                    st,
                    ops,
                    pb,
                    subch,
                    meth,
                    val,
                    None,
                    &mut in_hi_p,
                    &mut in_lo_p,
                    &mut out_hi_p,
                    &mut out_lo_p,
                    &mut mem_op_c,
                    &mut mem_op_c_p,
                    &mut dirty,
                ) {
                    return CePbScanResult { ok: false, dirty };
                }
            }
            PbHeader::Run {
                op,
                subch,
                meth,
                count,
            } => {
                let cnt = usize::try_from(count).unwrap_or(usize::MAX);
                let dw_u64 = u64::try_from(dw).unwrap_or(u64::MAX);
                let Some(end_i) = i.checked_add(cnt) else {
                    st.fail(CeFailReason::TruncatedPb, u64::from(hdr), dw_u64);
                    return CePbScanResult { ok: false, dirty };
                };
                if end_i > dw {
                    if !st.is_shadowed
                        && (st.regs.subch_mask & (1u8 << (subch & 7u8))) == 0
                        && meth >= 0x0080
                    {
                        st.regs.carry_non_ce_skip = u32::try_from(end_i.saturating_sub(dw)).unwrap_or(u32::MAX);
                        break;
                    }
                    st.fail(CeFailReason::TruncatedPb, u64::from(hdr), dw_u64);
                    return CePbScanResult { ok: false, dirty };
                }

                let mut k: usize = 0;
                while k < cnt {
                    let pos = i.saturating_add(k);
                    let Some(&val) = pb.get(pos) else {
                        st.fail(
                            CeFailReason::TruncatedPb,
                            u64::from(hdr),
                            u64::try_from(pos).unwrap_or(u64::MAX),
                        );
                        return CePbScanResult { ok: false, dirty };
                    };
                    let k_u32 = u32::try_from(k).unwrap_or(u32::MAX);
                    let mcur = match op {
                        0 | 1 => meth.wrapping_add(k_u32.wrapping_mul(4)) & 0x3ffc,
                        5 => (if k == 0 { meth } else { meth.wrapping_add(4) }) & 0x3ffc,
                        _ => meth & 0x3ffc,
                    };
                    if !ce_handle_one_method(
                        st,
                        ops,
                        pb,
                        subch,
                        mcur,
                        val,
                        Some(pos),
                        &mut in_hi_p,
                        &mut in_lo_p,
                        &mut out_hi_p,
                        &mut out_lo_p,
                        &mut mem_op_c,
                        &mut mem_op_c_p,
                        &mut dirty,
                    ) {
                        return CePbScanResult { ok: false, dirty };
                    }
                    k = k.saturating_add(1);
                }
                i = end_i;
            }
        }
    }

    CePbScanResult { ok: true, dirty }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vgpu_core::ce_precopy::precopy_entries_all_valid;

    #[derive(Default)]
    struct MockOps {
        fill_calls: usize,
        sys_calls: usize,
        last_sys_src_gpa: u64,
        sys_bytes: [u8; 16],
        vram_zero: bool,
    }

    impl CeScanOps for MockOps {
        fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
            0x2_0000_0000u64.checked_add(gpa)
        }
        fn wait_acquire_sem(&mut self, _sva: u64, _want: u32) -> bool {
            true
        }
        fn walk_chan_va(&mut self, _va: u64) -> CeWalkResult {
            CeWalkResult::Absent
        }
        fn test_bloom(&mut self, _gpa: u64) -> u32 {
            CE_BLOOM_PT
        }
        fn is_host_vram_zero(&mut self, _h_pa: u64, _len: usize) -> bool {
            self.vram_zero
        }
        fn stage_precopy_sys(&mut self, g_src_pa: u64, _h_pa: u64, len: usize) -> bool {
            let Some(slice) = self.sys_bytes.get(..len) else {
                return false;
            };
            if !precopy_entries_all_valid(slice) {
                return false;
            }
            self.last_sys_src_gpa = g_src_pa;
            self.sys_calls = self.sys_calls.saturating_add(1);
            true
        }
        fn stage_precopy_va(&mut self, _src_va: u64, _h_pa: u64, _len: usize) -> bool {
            false
        }
        fn stage_precopy_fill(
            &mut self,
            _kind: u8,
            _ca: u32,
            _cb: u32,
            _h_pa: u64,
            _len: usize,
        ) -> bool {
            self.fill_calls = self.fill_calls.saturating_add(1);
            true
        }
    }

    fn inc_hdr(subch: u32, meth: u32, cnt: u32) -> u32 {
        (1u32 << 29) | (cnt << 16) | (subch << 13) | ((meth >> 2) & 0xfff)
    }

    fn default_regs() -> CeChanRegs {
        CeChanRegs {
            carry_non_ce_skip: 0,
            subch_mask: 1 << 4,
            addr_domain_flags: 0,
            src_pm: 1,
            dst_pm: 0,
            in_hi: 0,
            in_lo: 0,
            out_hi: 0,
            out_lo: 0,
            pitch_in: 0,
            pitch_out: 0,
            line_len: 16,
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
        }
    }

    #[test]
    fn blocks_phys_dst_overlapping_inst_base() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut insts = [0u64; CE_MAX_CHAN_INSTS];
        insts[0] = 0x0020_0000;
        let mut st = CeBatchState::new(default_regs(), true, false, sl, insts, 1);
        let mut ops = MockOps::default();
        // SRC phys SYS 0x1000 -> DST phys VID 0x20_0000 (overlaps inst_base!)
        let mut pb = [
            inc_hdr(4, 0x0400, 4),
            0,
            0x1000,
            0,
            0x0020_0000,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 12) | (1 << 8) | (1 << 7) | 2,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(!r.ok);
        assert_eq!(st.fail_reason, CeFailReason::PhysDstBlocked);
    }

    #[test]
    fn phys_blocklinear_dst_inslice_allowed_and_relocated() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0264, 1),
            0, // DST_PHYS_MODE = VID (0)
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000, // virtual SRC
            0x0000_0000, 0x0010_0000, // physical block-linear DST g_pa = 0x10_0000
            64, 64, 64, 64,           // pitch_in, pitch_out, line_len, line_cnt
            inc_hdr(4, 0x070c, 6),    // DST block-linear geometry
            0, 64, 64, 1, 0, 0,       // blk_size=0, width=64, height=64, depth=1, layer=0, origin=0
            inc_hdr(4, 0x0300, 1),
            (1u32 << 13) | (1u32 << 7) | 2u32, // DST phys block-linear (bit8 clear), SRC virtual pitch
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(r.ok, "valid block-linear physical DST must not be falsely rejected");
        assert!(r.dirty);
        let expected = sl.base + 0x0010_0000u64;
        // out_hi (0x0408) is pb[5], out_lo (0x040c) is pb[6].
        assert_eq!(pb[5], u32::try_from(expected >> 32).unwrap_or(0));
        assert_eq!(pb[6], u32::try_from(expected & 0xffff_ffffu64).unwrap_or(0));
        assert_eq!(st.regs.out_hi, pb[5]);
        assert_eq!(st.regs.out_lo, pb[6]);
        assert_ne!(
            st.regs.addr_domain_flags & (CE_ADDR_DOM_OUT_HI_RELOC | CE_ADDR_DOM_OUT_LO_RELOC),
            0
        );
    }

    #[test]
    fn phys_blocklinear_dst_oob_rejected() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000,
            0x0000_0000, 0x0fff_f800, // DST g_pa so that g_pa + 4096 overflows the slice
            64, 64, 64, 64,
            inc_hdr(4, 0x070c, 6),
            0, 64, 64, 1, 0, 0,
            inc_hdr(4, 0x0300, 1),
            (1u32 << 13) | (1u32 << 7) | 2u32,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(!r.ok);
        assert_eq!(st.fail_reason, CeFailReason::PhysDstBlocked);
    }

    #[test]
    fn phys_blocklinear_dst_invalid_geometry_rejected() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000,
            0x0000_0000, 0x0010_0000,
            64, 64, 64, 64,
            // Invalid geometry: width = 0 (ce_blocklinear_surface_bytes returns None).
            inc_hdr(4, 0x070c, 6),
            0, 0, 64, 1, 0, 0,
            inc_hdr(4, 0x0300, 1),
            (1u32 << 13) | (1u32 << 7) | 2u32,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(!r.ok);
        assert_eq!(st.fail_reason, CeFailReason::PhysDstBlocked);
    }

    #[test]
    fn phys_blocklinear_dst_overlapping_inst_base_rejected() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut insts = [0u64; CE_MAX_CHAN_INSTS];
        insts[0] = 0x0020_0000;
        let mut st = CeBatchState::new(default_regs(), true, false, sl, insts, 1);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000,
            0x0000_0000, 0x0020_0000, // DST starts at the Astra C1 inst_base
            64, 64, 64, 64,
            inc_hdr(4, 0x070c, 6),
            0, 64, 64, 1, 0, 0,
            inc_hdr(4, 0x0300, 1),
            (1u32 << 13) | (1u32 << 7) | 2u32,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(!r.ok);
        assert_eq!(st.fail_reason, CeFailReason::PhysDstBlocked);
    }

    #[test]
    fn phys_blocklinear_src_inslice_allowed_and_relocated() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0260, 1),
            0, // SRC_PHYS_MODE = VID (0)
            inc_hdr(4, 0x0400, 8),
            0x0000_0000, 0x0020_0000, // physical block-linear SRC g_pa = 0x20_0000
            0x0000_0000, 0x0010_0000, // physical pitch DST g_pa = 0x10_0000
            64, 64, 64, 1,            // pitch_in, pitch_out, line_len, line_cnt
            inc_hdr(4, 0x0728, 6),    // SRC block-linear geometry
            0, 64, 64, 1, 0, 0,       // blk_size, width, height, depth, layer, origin
            inc_hdr(4, 0x0300, 1),
            (1u32 << 12) | (1u32 << 13) | (1u32 << 8) | 2u32, // SRC phys block-linear, DST phys pitch
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(r.ok, "valid block-linear physical SRC must not be falsely rejected");
        assert!(r.dirty);
        let exp_src = sl.base + 0x0020_0000u64;
        let exp_dst = sl.base + 0x0010_0000u64;
        assert_eq!(pb[3], u32::try_from(exp_src >> 32).unwrap_or(0));
        assert_eq!(pb[4], u32::try_from(exp_src & 0xffff_ffffu64).unwrap_or(0));
        assert_eq!(pb[5], u32::try_from(exp_dst >> 32).unwrap_or(0));
        assert_eq!(pb[6], u32::try_from(exp_dst & 0xffff_ffffu64).unwrap_or(0));
        assert_eq!(st.regs.in_hi, pb[3]);
        assert_eq!(st.regs.in_lo, pb[4]);
    }

    #[test]
    fn phys_blocklinear_src_oob_rejected() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        let mut pb = [
            inc_hdr(4, 0x0260, 1),
            0, // SRC_PHYS_MODE = VID (0)
            inc_hdr(4, 0x0400, 8),
            0x0000_0000, 0x0fff_f800, // SRC g_pa near slice end; +4096 overflows
            0x0000_0000, 0x0010_0000,
            64, 64, 64, 1,
            inc_hdr(4, 0x0728, 6),
            0, 64, 64, 1, 0, 0,
            inc_hdr(4, 0x0300, 1),
            (1u32 << 12) | (1u32 << 13) | (1u32 << 8) | 2u32,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(!r.ok);
        assert_eq!(st.fail_reason, CeFailReason::PhysSrcBlocked);
    }

    #[test]
    fn precopy_rejects_mixed_unmap_and_blocks_copy_vs_fill_overlap() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut ops = MockOps::default();
        // Word 0 valid (low byte 0x01), Word 1 invalid 0x00 -> Astra #2 MUST reject pre-copy!
        ops.sys_bytes[0] = 0x01;
        ops.sys_bytes[8] = 0x00;
        let mut pb = [
            inc_hdr(4, 0x0400, 4),
            0,
            0x1000,
            0,
            0x0001_0000,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 12) | (1 << 8) | (1 << 7) | 2,
        ];
        let r = ce_scan_pb_v1(&mut st, &mut ops, &mut pb);
        assert!(r.ok && r.dirty);
        assert_eq!(ops.sys_calls, 0);
        assert!(st.batch_unapplied_pt);

        // Now make BOTH words valid -> copy pre-copy succeeds at 0x1_0001_0000..+16,
        // and a subsequent REMAP constant fill to overlapping 0x1_0001_0008..+16 MUST be blocked!
        ops.sys_bytes[8] = 0x01;
        let mut st2 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        // REMAP_COMP: dst_x=4, dst_y=5, csz=4 (3<<16), ndst=2 (1<<24)
        let remap_comp = 4u32 | (5u32 << 4) | (3u32 << 16) | (1u32 << 24);
        let mut pb2 = [
            inc_hdr(4, 0x0400, 4),
            0,
            0x1000,
            0,
            0x0001_0000,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 12) | (1 << 8) | (1 << 7) | 2,
            // Overlapping REMAP fill to 0x1_0001_0008 (line_len=2 * 8 = 16 bytes)
            inc_hdr(4, 0x0700, 3),
            0x0000_0001,
            0x0000_0000,
            remap_comp,
            inc_hdr(4, 0x0418, 1),
            2,
            inc_hdr(4, 0x0408, 2),
            0,
            0x0001_0008,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 10) | (1 << 8) | 2,
        ];
        let r2 = ce_scan_pb_v1(&mut st2, &mut ops, &mut pb2);
        assert!(r2.ok);
        assert_eq!(ops.sys_calls, 1);
        assert_eq!(ops.fill_calls, 0); // Overlap blocked by shared PreCopyRangeLog!
    }

    #[test]
    fn precopy_blocks_unaligned_dst_and_deferred_overlap_and_validates_monotonic_pd0() {
        use vgpu_core::ce_precopy::precopy_monotonic_valid;

        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x1000_0000,
        };
        let mut ops = MockOps::default();
        ops.sys_bytes[0] = 0x01;
        ops.sys_bytes[8] = 0x01;

        // 1. Unaligned copy destination (0x0001_0004) MUST NOT pre-copy (Astra #8).
        let mut st_unaligned = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut pb_unaligned = [
            inc_hdr(4, 0x0400, 4),
            0,
            0x1000,
            0,
            0x0001_0004,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 12) | (1 << 8) | (1 << 7) | 2,
        ];
        let ru = ce_scan_pb_v1(&mut st_unaligned, &mut ops, &mut pb_unaligned);
        assert!(ru.ok);
        assert_eq!(ops.sys_calls, 0);
        assert!(st_unaligned.batch_unapplied_pt);

        // 2. Earlier deferred write (rejected unmap) to 0x0001_0000..+16 MUST block a later
        //    REMAP constant fill pre-copy to overlapping 0x0001_0000..+16 (Astra #8)!
        ops.sys_bytes[0] = 0x00;
        ops.sys_bytes[8] = 0x00;
        let mut st_def = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let remap_comp = 4u32 | (5u32 << 4) | (3u32 << 16) | (1u32 << 24);
        let mut pb_def = [
            // Deferred unmap write to 0x0001_0000..+16
            inc_hdr(4, 0x0400, 4),
            0,
            0x1000,
            0,
            0x0001_0000,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 12) | (1 << 8) | (1 << 7) | 2,
            // Later REMAP fill to same 0x0001_0000..+16 — MUST NOT leapfrog deferred write!
            inc_hdr(4, 0x0700, 3),
            0x0000_0001,
            0x0000_0000,
            remap_comp,
            inc_hdr(4, 0x0418, 1),
            2,
            inc_hdr(4, 0x0408, 2),
            0,
            0x0001_0000,
            inc_hdr(4, 0x0300, 1),
            (1 << 13) | (1 << 10) | (1 << 8) | 2,
        ];
        let rd = ce_scan_pb_v1(&mut st_def, &mut ops, &mut pb_def);
        assert!(rd.ok);
        assert_eq!(ops.sys_calls, 0);
        assert_eq!(ops.fill_calls, 0);

        // 3. Monotonic GA102 16-byte PD0 safety:
        //    - [0x0, valid_PDE] over [0x0, 0x0] => ALLOWED (zero-over-zero + valid install)
        //    - [0x0, valid_PDE] over [old_PDE, 0x0] => REJECTED (would unmap old_PDE!)
        //    - [0x8_sparse, valid_PDE] over [0x0, 0x0] => REJECTED (never pre-copy sparse!)
        let old_zero = [0u8; 16];
        let mut new_pd0 = [0u8; 16];
        new_pd0[8] = 0x02; // valid VID PDE in small half
        assert!(precopy_monotonic_valid(&old_zero, &new_pd0));

        let mut old_nz = [0u8; 16];
        old_nz[0] = 0x02; // previously valid big PDE
        assert!(!precopy_monotonic_valid(&old_nz, &new_pd0));

        let mut new_sparse = [0u8; 16];
        new_sparse[0] = 0x08; // sparse
        new_sparse[8] = 0x02;
        assert!(!precopy_monotonic_valid(&old_zero, &new_sparse));

        // 4. Astra R2 #8: replacing an existing valid word with a DIFFERENT valid word MUST
        //    be rejected (deferred to hardware CE), while identical valid word + new valid word
        //    over zero is allowed.
        let mut old_valid = [0u8; 16];
        old_valid[0] = 0x01;
        old_valid[1] = 0x10;
        let mut new_diff_valid = [0u8; 16];
        new_diff_valid[0] = 0x01;
        new_diff_valid[1] = 0x20; // different target PA!
        new_diff_valid[8] = 0x01;
        assert!(!precopy_monotonic_valid(&old_valid, &new_diff_valid));
        let mut new_same_plus_fresh = old_valid;
        new_same_plus_fresh[8] = 0x01;
        assert!(precopy_monotonic_valid(&old_valid, &new_same_plus_fresh));

        // 5. Astra R2 #8: virtual destination outside PT bloom MUST block a later pre-copy to
        //    the same VRAM page, and a large-span (> 64 KiB) virtual destination MUST raise a
        //    pre-copy barrier for all later ops in the batch.
        {
            struct VirtDstOps {
                walk_pa: u64,
                fill_calls: usize,
            }
            impl CeScanOps for VirtDstOps {
                fn walk_chan_va(&mut self, _va: u64) -> CeWalkResult {
                    CeWalkResult::Found(self.walk_pa, false) // VRAM page, NOT in bloom
                }
                fn test_bloom(&mut self, _gpa: u64) -> u32 {
                    0
                }
                fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
                    Some(gpa)
                }
                fn wait_acquire_sem(&mut self, _sva: u64, _want: u32) -> bool {
                    true
                }
                fn is_host_vram_zero(&mut self, _h_pa: u64, _len: usize) -> bool {
                    true
                }
                fn stage_precopy_sys(&mut self, _g_src_pa: u64, _h_pa: u64, _len: usize) -> bool {
                    false
                }
                fn stage_precopy_va(&mut self, _src_va: u64, _h_pa: u64, _len: usize) -> bool {
                    false
                }
                fn stage_precopy_fill(
                    &mut self,
                    _kind: u8,
                    _ca: u32,
                    _cb: u32,
                    _h_pa: u64,
                    _len: usize,
                ) -> bool {
                    self.fill_calls += 1;
                    true
                }
            }
            let mut vops = VirtDstOps {
                walk_pa: 0x0002_0000,
                fill_calls: 0,
            };
            let mut st_v =
                CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            let mut pb_v = [
                // Virtual DST write (not in bloom!) resolving to VRAM 0x0002_0000
                inc_hdr(4, 0x0408, 2),
                0,
                0x0010_0000,
                inc_hdr(4, 0x0418, 2),
                16,
                1,
                inc_hdr(4, 0x0300, 1),
                (1 << 8) | 2, // SRC_VIRT, DST_VIRT
                // Later physical REMAP fill to same VRAM 0x0002_0000 — MUST NOT pre-copy!
                inc_hdr(4, 0x0700, 3),
                0x0000_0001,
                0x0000_0000,
                remap_comp,
                inc_hdr(4, 0x0418, 1),
                2,
                inc_hdr(4, 0x0408, 2),
                0,
                0x0002_0000,
                inc_hdr(4, 0x0300, 1),
                (1 << 13) | (1 << 10) | (1 << 8) | 2,
            ];
            assert!(ce_scan_pb_v1(&mut st_v, &mut vops, &mut pb_v).ok);
            assert_eq!(vops.fill_calls, 0);

            // Large-span (> 64 KiB) virtual destination -> barrier blocks later pre-copy even to other page!
            let mut vops_lg = VirtDstOps {
                walk_pa: 0x0003_0000,
                fill_calls: 0,
            };
            let mut st_lg =
                CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            let mut pb_lg = [
                inc_hdr(4, 0x0408, 2),
                0,
                0x0020_0000,
                inc_hdr(4, 0x0418, 2),
                0x0002_0000, // 128 KiB > 64 KiB
                1,
                inc_hdr(4, 0x0300, 1),
                (1 << 8) | 2,
                // Later physical REMAP fill to DIFFERENT VRAM page 0x0005_0000 — blocked by large-span barrier!
                inc_hdr(4, 0x0700, 3),
                0x0000_0001,
                0x0000_0000,
                remap_comp,
                inc_hdr(4, 0x0418, 1),
                2,
                inc_hdr(4, 0x0408, 2),
                0,
                0x0005_0000,
                inc_hdr(4, 0x0300, 1),
                (1 << 13) | (1 << 10) | (1 << 8) | 2,
            ];
            assert!(ce_scan_pb_v1(&mut st_lg, &mut vops_lg, &mut pb_lg).ok);
            assert_eq!(vops_lg.fill_calls, 0);
        }

        // 6. Astra R5 #3: walk error (-EAGAIN / -EIO) MUST fail-closed (WalkFailed) rather than
        //    collapsing into VA-miss handling!
        {
            struct WalkErrOps;
            impl CeScanOps for WalkErrOps {
                fn walk_chan_va(&mut self, _va: u64) -> CeWalkResult {
                    CeWalkResult::Error
                }
                fn test_bloom(&mut self, _gpa: u64) -> u32 {
                    0
                }
                fn pin_gpa(&mut self, gpa: u64) -> Option<u64> {
                    Some(gpa)
                }
                fn wait_acquire_sem(&mut self, _sva: u64, _want: u32) -> bool {
                    true
                }
                fn is_host_vram_zero(&mut self, _h_pa: u64, _len: usize) -> bool {
                    true
                }
                fn stage_precopy_sys(&mut self, _g_src_pa: u64, _h_pa: u64, _len: usize) -> bool {
                    false
                }
                fn stage_precopy_va(&mut self, _src_va: u64, _h_pa: u64, _len: usize) -> bool {
                    false
                }
                fn stage_precopy_fill(
                    &mut self,
                    _kind: u8,
                    _ca: u32,
                    _cb: u32,
                    _h_pa: u64,
                    _len: usize,
                ) -> bool {
                    false
                }
            }
            let mut st_err =
                CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            let mut pb_err = [
                inc_hdr(4, 0x0408, 2),
                0,
                0x0010_0000,
                inc_hdr(4, 0x0418, 2),
                0x1000,
                1,
                inc_hdr(4, 0x0300, 1),
                (1 << 8) | 2,
            ];
            let res = ce_scan_pb_v1(&mut st_err, &mut WalkErrOps, &mut pb_err);
            assert!(!res.ok, "walk error must fail-closed instead of treating as VA miss");
            assert_eq!(st_err.fail_reason, CeFailReason::WalkFailed);

            // Also verify virtual-source pre-copy probe fails closed on CeWalkResult::Error (Astra R6 #3).
            let mut st_src_err =
                CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            let mut pb_src_err = [
                inc_hdr(4, 0x0400, 2),
                0,
                0x0010_0000, // virtual SRC VA
                inc_hdr(4, 0x0408, 2),
                0,
                0x0002_0000, // physical VID DST
                inc_hdr(4, 0x0418, 2),
                0x1000,
                1,
                inc_hdr(4, 0x0300, 1),
                (1 << 13) | (1 << 8) | 2, // DST_PHYS, SRC_VIRT
            ];
            let res_src = ce_scan_pb_v1(&mut st_src_err, &mut WalkErrOps, &mut pb_src_err);
            assert!(!res_src.ok, "virtual-source walk error must fail-closed");
            assert_eq!(st_src_err.fail_reason, CeFailReason::WalkFailed);
        }
    }

    #[test]
    fn shadow_hole_illegal_method_carry_skip_and_gpe_comp_builders() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x2000_0000,
        };
        let mut ops = MockOps::default();

        // 1. Virtual DST targeting reserved shadow VA hole [0x00FF_E000_0000..0x0100_0000_0000) MUST fail.
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut pb = [
            inc_hdr(4, 0x0408, 2),
            0x0000_00ff, // out_hi -> 0x00FF_E01F_F000 (SHADOW_COMP_VA!)
            0xe01f_f000,
            inc_hdr(4, 0x0418, 2),
            0x10,
            1,
            inc_hdr(4, 0x0300, 1),
            (1 << 8) | 2, // DST_VIRT
        ];
        assert!(!ce_scan_pb_v1(&mut st, &mut ops, &mut pb).ok);
        assert_eq!(st.fail_reason, CeFailReason::ShadowHoleBlocked);

        // 2. Host semaphore (0x006c) targeting SHADOW_COMP_VA MUST fail.
        let mut st2 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        let mut pb2 = [
            inc_hdr(0, 0x005c, 5),
            0xe01f_f000,
            0x0000_00ff,
            1,
            0,
            0x0110_0001, // RELEASE | WFI | 64BIT
        ];
        assert!(!ce_scan_pb_v1(&mut st2, &mut ops, &mut pb2).ok);
        assert_eq!(st2.fail_reason, CeFailReason::ShadowHoleBlocked);

        // 3. NVC56F_ILLEGAL (0x0004) / CLEAR_FAULTED (0x0084) MUST fail on shadowed CE channels.
        let mut st3 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st3.is_shadowed = true;
        let mut pb3 = [inc_hdr(0, 0x0084, 1), 0];
        assert!(!ce_scan_pb_v1(&mut st3, &mut ops, &mut pb3).ok);
        assert_eq!(st3.fail_reason, CeFailReason::IllegalMethod);

        // 4. Truncated non-CE header on shadowed CE channel MUST fail (no carry_non_ce_skip allowed).
        let mut st4 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st4.is_shadowed = true;
        let mut pb4 = [inc_hdr(1, 0x0200, 10), 0x1111_2222];
        assert!(!ce_scan_pb_v1(&mut st4, &mut ops, &mut pb4).ok);
        assert_eq!(st4.fail_reason, CeFailReason::TruncatedPb);

        // 5. GPE validation/rebuild enforces relative-offset confinement, rejects conditional/reserved/oob.
        assert!(ce_validate_and_rebuild_gpe(1, 0, 0, 262_144, 16).is_none()); // conditional
        assert!(ce_validate_and_rebuild_gpe(0, 1 << 8, 0, 262_144, 16).is_none()); // reserved
        assert!(ce_validate_and_rebuild_gpe(0, 0, 262_140, 262_144, 16).is_none()); // wraps past pb_cap
        assert!(ce_validate_and_rebuild_gpe(0, 0, 0, 262_145, 16).is_none()); // pb_cap > CE_SHADOW_MAX_PB_DW
        assert_eq!(
            ce_validate_and_rebuild_gpe(0, (1u32 << 31) | (1u32 << 9), 0, 262_144, 16),
            Some((0xe001_0000, 0x8000_02ff | (16u32 << 10)))
        );

        // 6. Completion PB builder fixes SHADOW_COMP_VA internally and terminates
        //    STRICTLY on SEM_EXECUTE (zero trailing words); next-batch prefix restores
        //    all 4 sticky semaphore registers.
        let mut cpb = [0u32; CE_COMPLETION_PB_DW];
        let n = ce_build_completion_pb(&mut cpb, 0x1234_5678_9abc_def0);
        assert_eq!(n, Some(CE_COMPLETION_PB_DW));
        assert_eq!(cpb.len(), 9);
        assert_eq!(cpb[0], 0x2002_000c);
        assert_eq!(cpb[3], 0x2005_0017);
        assert_eq!(cpb[4], 0xe01f_f000);
        assert_eq!(cpb[5], 0x0000_00ff);
        assert_eq!(cpb[6], 0x9abc_def0);
        assert_eq!(cpb[7], 0x1234_5678);
        assert_eq!(cpb[CE_COMPLETION_PB_DW - 1], CE_COMPLETION_SEM_EXECUTE_WORD);

        let mut rpb = [0u32; CE_RESTORE_PB_DW];
        assert_eq!(
            ce_build_sem_restore_pb(&mut rpb, 0x100, 0x2, 0x42, 0x8765_4321),
            Some(CE_RESTORE_PB_DW)
        );
        assert_eq!(rpb, [0x2004_0017, 0x100, 0x2, 0x42, 0x8765_4321]);

        // 7. MEM_OP_D (0x0034) allowlist: TARGETED (0x0a) -> INVALIDATE (0x09) + PDB_ALL=1;
        //    ACCESS_COUNTER_CLR (0x16) and missing MEM_OP_C are rejected on shadowed CE channels.
        let mut st7 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st7.is_shadowed = true;
        let mut pb7 = [inc_hdr(0, 0x0030, 2), 0x0000_0000, 0x0au32 << 27];
        let r7 = ce_scan_pb_v1(&mut st7, &mut ops, &mut pb7);
        assert!(r7.ok && r7.dirty);
        assert_eq!(pb7[1], 1); // PDB_ALL forced
        assert_eq!((pb7[2] >> 27) & 0x1f, 0x09); // canonicalized to MMU_TLB_INVALIDATE

        let mut st8 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st8.is_shadowed = true;
        let mut pb8 = [inc_hdr(0, 0x0034, 1), 0x16u32 << 27]; // ACCESS_COUNTER_CLR
        assert!(!ce_scan_pb_v1(&mut st8, &mut ops, &mut pb8).ok);
        assert_eq!(st8.fail_reason, CeFailReason::IllegalMethod);

        let mut st9 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st9.is_shadowed = true;
        let mut pb9 = [inc_hdr(0, 0x0034, 1), 0x09u32 << 27]; // TLB_INVALIDATE without MEM_OP_C
        assert!(!ce_scan_pb_v1(&mut st9, &mut ops, &mut pb9).ok);
        assert_eq!(st9.fail_reason, CeFailReason::IllegalMethod);
    }

    #[test]
    fn shadow_scanner_matches_ga102_semantics_and_blocks_bypasses() {
        let sl = VramSlice {
            base: 0x1_0000_0000,
            size: 0x2000_0000,
        };
        let mut ops = MockOps::default();
        let immd_hdr = |subch: u32, meth: u32, val: u32| -> u32 {
            (4u32 << 29) | ((val & 0x1fff) << 16) | ((subch & 7) << 13) | ((meth >> 2) & 0xfff)
        };

        // 1. Immediate packet (SEC_OP=4) CANNOT bypass host-method allowlist (ILLEGAL / CLEAR_FAULTED / SEM_EXECUTE).
        let mut st = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st.is_shadowed = true;
        let mut pb_immd_illegal = [immd_hdr(0, 0x0004, 1)];
        assert!(!ce_scan_pb_v1(&mut st, &mut ops, &mut pb_immd_illegal).ok);
        assert_eq!(st.fail_reason, CeFailReason::IllegalMethod);

        let mut st_immd_cf = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_immd_cf.is_shadowed = true;
        let mut pb_immd_cf = [immd_hdr(0, 0x0084, 0)];
        assert!(!ce_scan_pb_v1(&mut st_immd_cf, &mut ops, &mut pb_immd_cf).ok);
        assert_eq!(st_immd_cf.fail_reason, CeFailReason::IllegalMethod);

        // Immediate SEM_EXECUTE targeting SHADOW_COMP_VA after sticky SEM_ADDR_LO/HI MUST be rejected!
        let mut st_immd_sem = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_immd_sem.is_shadowed = true;
        let mut pb_immd_sem = [
            inc_hdr(0, 0x005c, 2),
            0xe01f_f000,
            0x0000_00ff,
            immd_hdr(0, 0x006c, 1), // IMMD SEM_EXECUTE RELEASE
        ];
        assert!(!ce_scan_pb_v1(&mut st_immd_sem, &mut ops, &mut pb_immd_sem).ok);
        assert_eq!(st_immd_sem.fail_reason, CeFailReason::ShadowHoleBlocked);

        // 2. Legacy packet headers (op=0 nonzero, op=2, and GRP0_SET_SUB_DEV_MASK) MUST be rejected on shadowed channels!
        let mut st_leg0 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_leg0.is_shadowed = true;
        let mut pb_subdev = [(1u32 << 16) | 0x10]; // op=0, tert=1 (GRP0_SET_SUB_DEV_MASK)
        assert!(!ce_scan_pb_v1(&mut st_leg0, &mut ops, &mut pb_subdev).ok);
        assert_eq!(st_leg0.fail_reason, CeFailReason::InvalidHeader);

        let mut st_leg2 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_leg2.is_shadowed = true;
        let mut pb_leg2 = [(2u32 << 29) | (1u32 << 18) | 0x0008, 0];
        assert!(!ce_scan_pb_v1(&mut st_leg2, &mut ops, &mut pb_leg2).ok);
        assert_eq!(st_leg2.fail_reason, CeFailReason::InvalidHeader);

        // 3. 8-bit upper semaphore aliasing attack: hi = 0x0001_00ff (hardware truncates to 8-bit 0xff -> SHADOW_COMP_VA!)
        for &is_legacy in &[false, true] {
            let mut st_alias = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_alias.is_shadowed = true;
            let mut pb_alias = if is_legacy {
                [inc_hdr(0, 0x0010, 4), 0x0001_00ff, 0xe01f_f000, 1, 2]
            } else {
                [inc_hdr(0, 0x005c, 5), 0xe01f_f000, 0x0001_00ff, 1, 0, 1][0..5]
                    .try_into()
                    .unwrap_or([0; 5])
            };
            let _ = &mut pb_alias;
            if is_legacy {
                let mut pb_l = [inc_hdr(0, 0x0010, 4), 0x0001_00ff, 0xe01f_f000, 1, 2];
                assert!(!ce_scan_pb_v1(&mut st_alias, &mut ops, &mut pb_l).ok);
                assert_eq!(st_alias.fail_reason, CeFailReason::ShadowHoleBlocked);
            } else {
                let mut pb_m = [inc_hdr(0, 0x005c, 5), 0xe01f_f000, 0x0001_00ff, 1, 0, 0x0110_0001];
                assert!(!ce_scan_pb_v1(&mut st_alias, &mut ops, &mut pb_m).ok);
                assert_eq!(st_alias.fail_reason, CeFailReason::ShadowHoleBlocked);
            }
        }

        // 4. Virtual CE SRC read from SHADOW_PB_VA MUST be rejected on shadowed channels!
        let mut st_vsrc = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_vsrc.is_shadowed = true;
        let mut pb_vsrc = [
            inc_hdr(4, 0x0400, 8),
            0x0000_00ff, // in_hi -> SHADOW_PB_VA!
            0xe001_0000, // in_lo
            0x0000_0001, // out_hi (safe guest VA)
            0x0000_1000, // out_lo
            64,
            64,
            64,
            1,
            inc_hdr(4, 0x0300, 1),
            (1 << 7) | (1 << 8) | 2, // SRC_PITCH | DST_PITCH | NON_PIPELINED (both VIRTUAL)
        ];
        assert!(!ce_scan_pb_v1(&mut st_vsrc, &mut ops, &mut pb_vsrc).ok);
        assert_eq!(st_vsrc.fail_reason, CeFailReason::ShadowHoleBlocked);

        // 5. Negative multiline virtual pitch reaching backwards into shadow hole MUST be rejected!
        let mut st_negp = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_negp.is_shadowed = true;
        let mut pb_negp = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001,
            0x0000_1000,
            0x0000_0100, // just above SHADOW_VA_HOLE_END
            0x0000_0000,
            64,
            u32::from_ne_bytes((-4096i32).to_ne_bytes()), // negative multiline dst pitch!
            64,
            4,
            inc_hdr(4, 0x0300, 1),
            (1 << 7) | (1 << 8) | (1 << 9) | 2, // MULTI_LINE
        ];
        assert!(!ce_scan_pb_v1(&mut st_negp, &mut ops, &mut pb_negp).ok);
        assert_eq!(st_negp.fail_reason, CeFailReason::ShadowHoleBlocked);

        // 6. Block-linear virtual DST: invalid/unmodeled geometry rejected, overlapping surface rejected, valid disjoint surface passes!
        let mut st_bl_bad = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_bl_bad.is_shadowed = true;
        let mut pb_bl_bad = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000,
            0x0000_0002, 0x0000_1000,
            256, 256, 256, 16,
            inc_hdr(4, 0x0300, 1),
            (1 << 7) | (1 << 9) | 2, // SRC=PITCH, DST=BLOCKLINEAR (bit 8=0) with dst_width=0 -> REJECT!
        ];
        assert!(!ce_scan_pb_v1(&mut st_bl_bad, &mut ops, &mut pb_bl_bad).ok);
        assert_eq!(st_bl_bad.fail_reason, CeFailReason::ShadowHoleBlocked);

        let mut st_bl_ok = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_bl_ok.is_shadowed = true;
        let mut pb_bl_ok = [
            inc_hdr(4, 0x0400, 8),
            0x0000_0001, 0x0000_1000,
            0x0000_0002, 0x0000_0000,
            256, 256, 256, 16,
            inc_hdr(4, 0x070c, 6), // DST block-linear geometry (width=256, height=16, depth=1, layer=0, origin=0)
            0x1010, // GOB_HEIGHT=1, bh=1 (2 GOBs), bw=0
            256,
            16,
            1,
            0,
            0,
            inc_hdr(4, 0x0300, 1),
            (1 << 7) | (1 << 9) | 2, // SRC=PITCH, DST=BLOCKLINEAR
        ];
        assert!(ce_scan_pb_v1(&mut st_bl_ok, &mut ops, &mut pb_bl_ok).ok);

        // 7. Two-submission preservation of sticky SEM_PAYLOAD_HI across completion epilogue!
        let mut st_sub1 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_sub1.is_shadowed = true;
        let mut pb_sub1 = [
            inc_hdr(0, 0x005c, 4),
            0x0000_4000, // SEM_ADDR_LO
            0x0000_0001, // SEM_ADDR_HI
            0xaaaa_bbbb, // SEM_PAYLOAD_LO
            0xcccc_dddd, // SEM_PAYLOAD_HI
        ];
        assert!(ce_scan_pb_v1(&mut st_sub1, &mut ops, &mut pb_sub1).ok);
        assert_eq!(st_sub1.regs.host_sem_pay, 0xaaaa_bbbb);
        assert_eq!(st_sub1.regs.host_sem_pay_hi, 0xcccc_dddd);
        let mut cpb = [0u32; CE_COMPLETION_PB_DW];
        assert_eq!(ce_build_completion_pb(&mut cpb, 1), Some(CE_COMPLETION_PB_DW));
        assert_eq!(cpb[CE_COMPLETION_PB_DW - 1], CE_COMPLETION_SEM_EXECUTE_WORD);
        let mut rpb = [0u32; CE_RESTORE_PB_DW];
        assert_eq!(
            ce_build_sem_restore_pb(
                &mut rpb,
                st_sub1.regs.host_sem_lo,
                st_sub1.regs.host_sem_hi,
                st_sub1.regs.host_sem_pay,
                st_sub1.regs.host_sem_pay_hi,
            ),
            Some(CE_RESTORE_PB_DW)
        );
        assert_eq!(rpb[1], 0x0000_4000);
        assert_eq!(rpb[2], 0x0000_0001);
        assert_eq!(rpb[3], 0xaaaa_bbbb);
        assert_eq!(rpb[4], 0xcccc_dddd);
        // Second submission inherits exact sticky regs and executes without re-writing PAYLOAD_HI:
        let mut st_sub2 = CeBatchState::new(st_sub1.regs, true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_sub2.is_shadowed = true;
        let mut pb_sub2 = [inc_hdr(0, 0x006c, 1), 0x0110_0001];
        assert!(ce_scan_pb_v1(&mut st_sub2, &mut ops, &mut pb_sub2).ok);
        assert_eq!(st_sub2.regs.host_sem_pay_hi, 0xcccc_dddd);

        // 8. Windows WDDM SET_OBJECT(val=1) and arbitrary subchannels on shadowed CE-only
        //    channels MUST NEVER blind CE relocation or physical bounds enforcement!
        let mut regs_wddm = default_regs();
        regs_wddm.subch_mask = 0; // start with zero mask to prove shadowed scans ALL subch
        let mut st_wddm = CeBatchState::new(regs_wddm, true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_wddm.is_shadowed = true;
        let mut pb_wddm_ok = [
            inc_hdr(4, 0x0000, 1),
            1, // WDDM SET_OBJECT(subch=4, val=1)
            inc_hdr(4, 0x0400, 4),
            0x0000_0000,
            0x0000_1000, // phys sysmem SRC
            0x0000_0000,
            0x0000_2000, // guest phys VRAM DST (relocates to sl.base + 0x2000)
            inc_hdr(4, 0x0300, 1),
            (1 << 12) | (1 << 13) | (1 << 7) | (1 << 8) | 2,
        ];
        let scan_out = ce_scan_pb_v1(&mut st_wddm, &mut ops, &mut pb_wddm_ok);
        assert!(scan_out.ok);
        assert!(scan_out.dirty);
        assert_eq!(pb_wddm_ok[5], 1); // sl.base >> 32
        assert_eq!(pb_wddm_ok[6], 0x2000);

        let mut st_wddm_oob = CeBatchState::new(regs_wddm, true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_wddm_oob.is_shadowed = true;
        let mut pb_wddm_oob = [
            inc_hdr(3, 0x0400, 4), // subch=3 with subch_mask=0!
            0x0000_0000,
            0x0000_1000,
            0x0000_0000,
            0x2000_0000, // out of slice (size=0x1000_0000) -> MUST REJECT!
            inc_hdr(3, 0x0300, 1),
            (1 << 12) | (1 << 13) | (1 << 7) | (1 << 8) | 2,
        ];
        assert!(!ce_scan_pb_v1(&mut st_wddm_oob, &mut ops, &mut pb_wddm_oob).ok);
        assert_eq!(st_wddm_oob.fail_reason, CeFailReason::PhysDstBlocked);

        // 9. Linux nvidia-uvm SET_OBJECT(0xc076) init is permitted without blinding CE,
        //    while privileged NVC076 methods (0x0104..=0x01ff) are rejected!
        let mut st_uvm = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_uvm.is_shadowed = true;
        let mut pb_uvm_ok = [inc_hdr(5, 0x0000, 1), 0xc076];
        assert!(ce_scan_pb_v1(&mut st_uvm, &mut ops, &mut pb_uvm_ok).ok);
        let mut pb_uvm_bad = [inc_hdr(5, 0x0110, 1), 0x1234]; // NVC076_CLEAR_FAULTED_A
        assert!(!ce_scan_pb_v1(&mut st_uvm, &mut ops, &mut pb_uvm_bad).ok);
        assert_eq!(st_uvm.fail_reason, CeFailReason::IllegalMethod);

        // 10. Default-deny unmodeled engine methods on shadowed channels (alternate 32-bit
        //     origins 0x0744..0x0750, SET_MONITORED_FENCE_* 0x021c..0x0224, SET_RENDER_ENABLE
        //     0x0254..0x025c, PEERMEM/FLA phys mode, invalid REMAP bit 3 / selector 7).
        for &(bad_meth, bad_val) in &[
            (0x021cu32, 0u32),     // SET_MONITORED_FENCE_TYPE
            (0x0220u32, 0xffu32),  // SET_MONITORED_FENCE_SIGNAL_ADDR_BASE_UPPER
            (0x0254u32, 0xffu32),  // SET_RENDER_ENABLE_A
            (0x0260u32, 3u32),     // SET_SRC_PHYS_MODE = PEERMEM
            (0x0264u32, 1u32 << 9), // SET_DST_PHYS_MODE = FLA
            (0x0744u32, 64u32),    // NVC7B5_SRC_ORIGIN_X (alternate origin)
            (0x074cu32, 64u32),    // NVC7B5_DST_ORIGIN_X (alternate origin)
            (0x0900u32, 0u32),     // Unknown engine method
        ] {
            let mut st_bad = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_bad.is_shadowed = true;
            let mut pb_bad = [inc_hdr(4, bad_meth, 1), bad_val];
            assert!(!ce_scan_pb_v1(&mut st_bad, &mut ops, &mut pb_bad).ok, "method 0x{bad_meth:x} val=0x{bad_val:x} must reject");
            assert_eq!(st_bad.fail_reason, CeFailReason::IllegalMethod);
        }

        // 11. REMAP 3-bit selector bit-3 spoof (0x8888): bit 3 set with low 3 bits = 0 (SRC_X)
        //     MUST NOT be misclassified as const-only and MUST reject!
        let mut st_rem = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
        st_rem.is_shadowed = true;
        let mut pb_rem = [
            inc_hdr(4, 0x0400, 8),
            0x0000_00ff, 0xe01f_f000, // SRC pointing at SHADOW_COMP_VA!
            0x0000_0001, 0x0000_0000,
            64, 64, 64, 1,
            inc_hdr(4, 0x0708, 1),
            0x0000_8888, // bit 3 set in 4-bit nibble -> low 3 bits are 0 (SRC_X)!
            inc_hdr(4, 0x0300, 1),
            (1 << 7) | (1 << 8) | (1 << 10) | 2, // REMAP_ENABLE
        ];
        assert!(!ce_scan_pb_v1(&mut st_rem, &mut ops, &mut pb_rem).ok);
        assert_eq!(st_rem.fail_reason, CeFailReason::IllegalMethod);

        // 12. Reservation-bound GPE builder rejects stale res_id and out-of-reservation spans
        //     even when inside the ring pool!
        let mut ring_checked = false;
        if let Some(mut ring) = CeShadowRing::init(1024, 64, 64) {
            let (st1, res1) = ring.reserve(32, 2, 1);
            assert_eq!(st1, vgpu_core::ce_shadow::ReserveStatus::Ok);
            // Valid subspan inside res1 passes:
            assert!(ce_validate_and_rebuild_gpe_reserved(&ring, res1.res_id, 0, 0, 0, 16).is_some());
            // Subspan escaping res1 (off=24, len=16 -> end=40 > 32, even though 40 < pool cap 1024) REJECTS:
            assert!(ce_validate_and_rebuild_gpe_reserved(&ring, res1.res_id, 0, 0, 24, 16).is_none());
            // Stale/mismatched res_id REJECTS:
            assert!(ce_validate_and_rebuild_gpe_reserved(&ring, res1.res_id + 1, 0, 0, 0, 16).is_none());
            // Sealed phase REJECTS further GPE rebuilds:
            assert!(ring.seal());
            assert!(ce_validate_and_rebuild_gpe_reserved(&ring, res1.res_id, 0, 0, 0, 16).is_none());
            ring_checked = true;
        }
        assert!(ring_checked);

        // 13. LAUNCH_DMA bitfield decoding per NVIDIA 570.144 clc7b5.h (Astra PR #4 R3 #1):
        //     - SEMAPHORE_TYPE[4:3]=3 (CONDITIONAL_INTR) -> REJECT
        //     - INTERRUPT_TYPE[6:5]=3 (invalid) -> REJECT
        //     - VPRMODE[23:22]=1 -> REJECT
        //     - Valid FLUSH_TYPE[25] | DISABLE_PLC[26] | SEMAPHORE_PAYLOAD_SIZE[27] -> ACCEPT
        for &bad_launch in &[
            (3u32 << 3) | (1u32 << 7) | (1u32 << 8) | 2u32,  // SEMAPHORE_TYPE = 3
            (3u32 << 5) | (1u32 << 7) | (1u32 << 8) | 2u32,  // INTERRUPT_TYPE = 3
            (1u32 << 22) | (1u32 << 7) | (1u32 << 8) | 2u32, // VPRMODE = VPR_VID2VID
            (1u32 << 24) | (1u32 << 7) | (1u32 << 8) | 2u32, // RESERVED_START_OF_COPY
        ] {
            let mut st_l = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_l.is_shadowed = true;
            let mut pb_l = [
                inc_hdr(4, 0x0400, 8),
                0x0000_0001, 0x0000_0000,
                0x0000_0002, 0x0000_0000,
                64, 64, 64, 1,
                inc_hdr(4, 0x0300, 1),
                bad_launch,
            ];
            assert!(!ce_scan_pb_v1(&mut st_l, &mut ops, &mut pb_l).ok, "bad launch 0x{bad_launch:x} must reject");
            assert_eq!(st_l.fail_reason, CeFailReason::IllegalMethod);
        }
        {
            let mut st_ok = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_ok.is_shadowed = true;
            let valid_launch = (1u32 << 25) | (1u32 << 26) | (1u32 << 27) | (1u32 << 7) | (1u32 << 8) | 2u32;
            let mut pb_ok = [
                inc_hdr(4, 0x0400, 8),
                0x0000_0001, 0x0000_0000,
                0x0000_0002, 0x0000_0000,
                64, 64, 64, 1,
                inc_hdr(4, 0x0300, 1),
                valid_launch,
            ];
            assert!(ce_scan_pb_v1(&mut st_ok, &mut ops, &mut pb_ok).ok);
        }

        // 14. Physical relocation updates persistent scanner regs to exact emitted
        //     hardware words AND rejects switching to a virtual launch without writing
        //     a fresh (UPPER, LOWER) address pair (both same-PB and cross-PB boundaries).
        {
            let mut st_dom = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_dom.is_shadowed = true;
            // PB 1: Physical DST VID copy (g_pa = 0x10_0000 -> relocated to slice.base + 0x10_0000)
            let mut pb1 = [
                inc_hdr(4, 0x0264, 1), 0, // DST_PHYS_MODE = VID
                inc_hdr(4, 0x0400, 8),
                0x0000_0001, 0x0000_0000, // virtual SRC
                0x0000_0000, 0x0010_0000, // guest phys DST
                64, 64, 64, 1,
                inc_hdr(4, 0x0300, 1),
                (1u32 << 13) | (1u32 << 7) | (1u32 << 8) | 2u32, // DST_TYPE=PHYS, SRC_TYPE=VIRT
            ];
            let r1 = ce_scan_pb_v1(&mut st_dom, &mut ops, &mut pb1);
            assert!(r1.ok && r1.dirty);
            let expected_h_pa = sl.base + 0x0010_0000u64;
            // Verify emitted PB words AND persistent scanner registers match exact host PA:
            assert_eq!(pb1[5], u32::try_from(expected_h_pa >> 32).unwrap_or(0));
            assert_eq!(pb1[6], u32::try_from(expected_h_pa & 0xffff_ffffu64).unwrap_or(0));
            assert_eq!(st_dom.regs.out_hi, pb1[5]);
            assert_eq!(st_dom.regs.out_lo, pb1[6]);
            assert_ne!(st_dom.regs.addr_domain_flags & (CE_ADDR_DOM_OUT_HI_RELOC | CE_ADDR_DOM_OUT_LO_RELOC), 0);

            // PB 2 (across PB boundary, persisting st_dom.regs): virtual DST launch
            // reusing relocated OFFSET_OUT (or rewriting only LO) MUST REJECT!
            let mut st_dom2 = CeBatchState::new(st_dom.regs, true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_dom2.is_shadowed = true;
            let mut pb2_bad = [
                inc_hdr(4, 0x040c, 1), 0x0000_1000, // only OUT_LO written, OUT_HI still relocated!
                inc_hdr(4, 0x0300, 1),
                (1u32 << 7) | (1u32 << 8) | 2u32, // virtual DST launch
            ];
            assert!(!ce_scan_pb_v1(&mut st_dom2, &mut ops, &mut pb2_bad).ok);
            assert_eq!(st_dom2.fail_reason, CeFailReason::ShadowHoleBlocked);

            // PB 2b: writing a fresh (OUT_HI, OUT_LO) pair clears the domain flag & SUCCEEDS!
            let mut st_dom3 = CeBatchState::new(st_dom.regs, true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_dom3.is_shadowed = true;
            let mut pb2_ok = [
                inc_hdr(4, 0x0408, 2), 0x0000_0002, 0x0000_1000,
                inc_hdr(4, 0x0300, 1),
                (1u32 << 7) | (1u32 << 8) | 2u32,
            ];
            assert!(ce_scan_pb_v1(&mut st_dom3, &mut ops, &mut pb2_ok).ok);
            assert_eq!(st_dom3.regs.addr_domain_flags, 0);
        }

        // 15. Immediate launch ends earlier address-setter rewrite eligibility so a
        //     subsequent physical launch cannot rewrite a pre-immediate setter in place!
        {
            let mut st_im = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st_im.is_shadowed = true;
            let immd_launch = (4u32 << 29) | (((1u32 << 7) | (1u32 << 8) | 2u32) << 16) | (4u32 << 13) | (0x0300u32 >> 2);
            let mut pb_im = [
                inc_hdr(4, 0x0400, 8),
                0x0000_0001, 0x0000_0000,
                0x0000_0000, 0x0010_0000,
                64, 64, 64, 1,
                immd_launch, // immediate virtual launch consumes earlier setters!
                inc_hdr(4, 0x0300, 1),
                (1u32 << 13) | (1u32 << 7) | (1u32 << 8) | 2u32, // phys DST without fresh setters -> MUST REJECT!
            ];
            assert!(!ce_scan_pb_v1(&mut st_im, &mut ops, &mut pb_im).ok);
            assert_eq!(st_im.fail_reason, CeFailReason::PhysDstBlocked);
            // Verify earlier OUT_HI/OUT_LO setters were NEVER rewritten in place!
            assert_eq!(pb_im[3], 0x0000_0000);
            assert_eq!(pb_im[4], 0x0010_0000);
        }

        // 16. SYS->VID physical pre-copy passes the ORIGINAL guest IOVA to `stage_precopy_sys`
        //     while the emitted PB words AND sticky `st.regs.in_hi/in_lo` hold the non-identity
        //     relocated host DMA address (`guest_iova + 0x2_0000_0000`) (Astra PR #4 R4 #1).
        {
            let mut ops16 = MockOps {
                vram_zero: true,
                ..Default::default()
            };
            ops16.sys_bytes[..8].copy_from_slice(&0x0000_0000_0000_1001u64.to_le_bytes());
            let mut st16 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st16.is_shadowed = true;
            let guest_iova: u64 = 0x0000_0000_1234_0000u64;
            let expected_hdma: u64 = 0x0000_0002_1234_0000u64; // MockOps::pin_gpa adds 0x2_0000_0000
            let mut pb16 = [
                inc_hdr(4, 0x0260, 2), 1, 0, // SRC_PHYS_MODE=SYS_COH, DST_PHYS_MODE=VID
                inc_hdr(4, 0x0400, 8),
                0x0000_0000, 0x1234_0000, // guest SYS IOVA
                0x0000_0000, 0x0010_0000, // guest VID PT offset
                8, 8, 8, 1,
                inc_hdr(4, 0x0300, 1),
                (1u32 << 12) | (1u32 << 13) | (1u32 << 7) | (1u32 << 8) | 2u32,
            ];
            let r16 = ce_scan_pb_v1(&mut st16, &mut ops16, &mut pb16);
            assert!(r16.ok && r16.dirty);
            assert_eq!(ops16.sys_calls, 1);
            assert_eq!(ops16.last_sys_src_gpa, guest_iova, "pre-copy MUST read guest IOVA, not host DMA!");
            let emitted_in = (u64::from(pb16[4]) << 32) | u64::from(pb16[5]);
            assert_eq!(emitted_in, expected_hdma, "emitted PB OFFSET_IN MUST contain host DMA!");
            assert_eq!(st16.regs.in_hi, pb16[4]);
            assert_eq!(st16.regs.in_lo, pb16[5]);
        }

        // 17. GB202 256-slot shadow GPE & completion PB builders + fast memory scrub (0x06fc + bit 23).
        {
            let gpe_opt = ce_validate_and_rebuild_gpe_slot(1, 0, 0, 16, 1024, 8);
            let vas_opt = shadow_slot_vas(1);
            assert!(gpe_opt.is_some() && vas_opt.is_some());
            if let (Some(gpe_s1), Some((_, expected_pb_s1, expected_comp_s1))) = (gpe_opt, vas_opt) {
                let pb_va_s1 = ((u64::from(gpe_s1.1 & 0xff)) << 32) | u64::from(gpe_s1.0 & !3u32);
                assert_eq!(pb_va_s1, expected_pb_s1 + 16 * 4);
                let mut comp_buf = [0u32; CE_COMPLETION_PB_DW];
                assert_eq!(ce_build_completion_pb_slot(&mut comp_buf, 0x1122_3344_5566_7788, 1), Some(CE_COMPLETION_PB_DW));
                let comp_va = (u64::from(comp_buf[5]) << 32) | u64::from(comp_buf[4]);
                assert_eq!(comp_va, expected_comp_s1);
                assert!(ce_build_completion_pb_slot(&mut comp_buf, 1, 256).is_none());
            }
            assert!(ce_validate_and_rebuild_gpe_slot(256, 0, 0, 0, 1024, 8).is_none());

            // GB202 fast memory scrub: 0x06fc + LAUNCH_DMA bit 23 with SRC_TYPE_PHYSICAL
            // and NO OFFSET_IN relocates OFFSET_OUT into slice without copying from stale SRC.
            let mut ops17 = MockOps::default();
            let mut st17 = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st17.is_shadowed = true;
            st17.profile_id = vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090;
            let mut pb17 = [
                inc_hdr(4, 0x0260, 2), 1, 0, // stale SYS src_pm, VID dst_pm
                inc_hdr(4, 0x0408, 2), 0x0000_0000, 0x0020_0000, // OFFSET_OUT only (no OFFSET_IN)
                inc_hdr(4, 0x0418, 2), 0x0000_1000, 1, // LINE_LENGTH_IN=4K, LINE_COUNT=1
                inc_hdr(4, 0x06fc, 1), 0, // NVC8B5_SET_MEMORY_SCRUB_PARAMETERS_DISCARDABLE_FALSE
                inc_hdr(4, 0x0300, 1),
                (1u32 << 23) | (1u32 << 13) | (1u32 << 12) | (1u32 << 8) | (1u32 << 7) | 2u32,
            ];
            let r17 = ce_scan_pb_v1(&mut st17, &mut ops17, &mut pb17);
            assert!(r17.ok && r17.dirty);
            assert_eq!(ops17.sys_calls, 0, "fast memory scrub must NOT pre-copy from stale SRC!");
            let emitted_out = (u64::from(pb17[4]) << 32) | u64::from(pb17[5]);
            assert_eq!(emitted_out, sl.base + 0x0020_0000);

            // Non-bit-0 0x06fc rejected on GB202, and 0x06fc rejected unconditionally on GA102.
            let mut st17_bad_val = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st17_bad_val.is_shadowed = true;
            st17_bad_val.profile_id = vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090;
            let mut pb17_bad_val = [inc_hdr(4, 0x06fc, 1), 2];
            assert!(!ce_scan_pb_v1(&mut st17_bad_val, &mut ops17, &mut pb17_bad_val).ok);

            let mut st17_ga = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
            st17_ga.is_shadowed = true;
            st17_ga.profile_id = vgpu_core::arch::VGPU_PROFILE_GA102_RTX3090;
            let mut pb17_ga = [inc_hdr(4, 0x06fc, 1), 0];
            assert!(!ce_scan_pb_v1(&mut st17_ga, &mut ops17, &mut pb17_ga).ok);

            // Vulkan/OpenGL UMD `GRP0_SET_SUB_DEV_MASK(0xfff)` (`0x0001_fff0`) is
            // sanitized in place to hardware NOP (`0`) on both GB202 and GA102. Every
            // other subdev mask (`0x0001_0010`, `0x0001_0000`, `0x0001_ffe0`) and
            // STORE/USE header MUST still be rejected!
            for prof in [
                vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090,
                vgpu_core::arch::VGPU_PROFILE_GA102_RTX3090,
            ] {
                let mut st17_sd = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
                st17_sd.is_shadowed = true;
                st17_sd.profile_id = prof;
                let mut pb17_sd = [0x0001_fff0u32, 0x0000_0000u32];
                let r17_sd = ce_scan_pb_v1(&mut st17_sd, &mut ops17, &mut pb17_sd);
                assert!(r17_sd.ok && r17_sd.dirty);
                assert_eq!(pb17_sd, [0u32, 0u32]);
            }

            for bad_sd in [0x0001_0010u32, 0x0001_0000u32, 0x0001_ffe0u32, 0x0002_fff0u32, 0x0003_fff0u32, 0x0001_fff1u32] {
                let mut st_bad = CeBatchState::new(default_regs(), true, false, sl, [0; CE_MAX_CHAN_INSTS], 0);
                st_bad.is_shadowed = true;
                st_bad.profile_id = vgpu_core::arch::VGPU_PROFILE_GB202_RTX5090;
                let mut pb_bad = [bad_sd];
                assert!(!ce_scan_pb_v1(&mut st_bad, &mut ops17, &mut pb_bad).ok, "must reject 0x{bad_sd:08x}");
                assert_eq!(st_bad.fail_reason, CeFailReason::InvalidHeader);
            }
        }
    }
}
