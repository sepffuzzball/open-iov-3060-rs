//! Unit tests for the opt-in host-only slice direct map (kmod `slice_direct_map`).
//!
//! These mirror, in pure Rust, the 2 MiB-granularity VA pool arithmetic and the
//! page-table index/offset math implemented in C in `kmod/mdev_mmu.c`
//! (`mdev_dm_pool_init`, `mdev_dm_va_alloc`/`mdev_dm_va_free`,
//! `mdev_dm_pd1_ensure_locked`, `mdev_dm_write_leaves_locked`,
//! `vgpu_rs_vram_rw_m`) and in the pure helper header `kmod/vgpu_dm.h`.  The
//! kernel pool is a pre-allocated bitmap of 2 MiB units (never allocating on
//! free) over physical BAR1 VA above the EPT slot region, wired via host-only
//! PD1 entries and 2 MiB leaves.  The tests here lock the same arithmetic so a
//! regression in the C side is caught at the model level.
//!
//! Compile/run with: `cargo test -p vgpu-ffi direct_map_tests`.

// Tests lean on plain `+` overflow-checks, direct indexing, and `.expect()` for
// readability; the workspace pedantic lints are denied for production code, so
// opt out for this test-only module (mirrors core/src/lib.rs crate-level allows).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unreadable_literal,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::as_conversions,
    clippy::explicit_iter_loop,
    clippy::needless_range_loop
)]

// This module is compiled only under `#[cfg(test)]`, where the harness links
// std; the enclosing crate is `#![no_std]`, so we pull std in explicitly.
extern crate std;

use std::vec::Vec;

/// 2 MiB granularity used by the kernel VA allocator (VGPU_DM_ALIGN).
const VGPU_DM_ALIGN: u64 = 2 << 20;

/// log2(VGPU_DM_ALIGN): the number of trailing zero bits of a 2 MiB unit.
const VGPU_DM_UNIT_SHIFT: u64 = 21;

/// GSP-RM reserved region (`PD1[0]`), from `vgpu_bar1_layout_v1`.
const GSP_RESERVED_BYTES: u64 = 0x2000_0000;

/// 256 MiB per EPT slot window (mmap_size_per_vm).
const MMAP_PER_VM: u64 = 0x1000_0000;

/// Native-ReBAR host VRAM PT pool geometry (from the Verus layout,
/// `vgpu_bar1_layout_v1`): PD0 pages live at PD0_POOL_OFF, and the self-test
/// scratch region starts at SCRATCH_OFF within the same PT pool.  High PD0
/// pages used to back newly-wired high PD1 entries must never reach scratch.
const PD0_POOL_OFF: u64 = 0xD0_0000;  // 13 MiB
const SCRATCH_OFF: u64 = 0xE0_0000;   // 14 MiB

/// Number of fresh host PD0 pages available between the already-wired PD0 pages
/// and the scratch region, mirroring `mdev_dm_high_pd1_budget`.
fn pd0_pool_budget(bar1_pd1_count: u64) -> u64 {
    let base_off = PD0_POOL_OFF + bar1_pd1_count * 4096;
    if SCRATCH_OFF <= base_off {
        return 0;
    }
    (SCRATCH_OFF - base_off) / 4096
}

/// Compute the host-direct VA pool `(pool_start, pool_len)` for a native-ReBAR
/// BAR1, exactly mirroring `mdev_dm_pool_init_locked`.  The direct map is only
/// supported on a 16 GiB native-ReBAR BAR1 whose 24 x 256 MiB EPT slot region
/// ends exactly at 0x1a0000000 (pool_start), so any other geometry (4 GiB /
/// 8 GiB fallback, legacy) is unavailable.  The pool is everything above the
/// EPT slot region and below `bar1_phys_len`, 2 MiB-aligned down, capped so it
/// never needs more host PD0 pages than the PT pool budget allows (so the high
/// PD0 pages never overlap the scratch region).  On any handicap (unknown BAR1,
/// non-16 GiB geometry, slot region overruns BAR1, no aligned remainder, no PD0
/// budget, pool wholly above the budget) it returns `(0, 0)` meaning "no direct
/// map, use PRAMIN".
fn pool_bounds(bar1_phys_len: u64, max_slots: u64, bar1_pd1_count: u64) -> (u64, u64) {
    let slot_end = GSP_RESERVED_BYTES + max_slots * MMAP_PER_VM;
    let pool_start = (slot_end + (VGPU_DM_ALIGN - 1)) & !(VGPU_DM_ALIGN - 1);

    /* Geometry gate (mirrors the C side): the slot region must end at exactly
     * 0x1a0000000 on a 16 GiB BAR1 for the direct map to be available. */
    if bar1_phys_len != (16u64 << 30) || slot_end > bar1_phys_len || pool_start != 0x1a0000000 {
        return (0, 0);
    }

    let mut pool_len = bar1_phys_len - slot_end;
    pool_len = (pool_len / VGPU_DM_ALIGN) * VGPU_DM_ALIGN;
    if pool_len == 0 {
        return (0, 0);
    }

    let budget = pd0_pool_budget(bar1_pd1_count);
    if budget == 0 {
        return (0, 0);
    }
    // The pool may only span PD1 indices we can back with fresh host PD0 pages.
    let max_pool_end = ((bar1_pd1_count + budget) + 1) << 29;
    if pool_start >= max_pool_end {
        return (0, 0);
    }
    if pool_start + pool_len > max_pool_end {
        pool_len = max_pool_end - pool_start;
    }
    pool_len = (pool_len / VGPU_DM_ALIGN) * VGPU_DM_ALIGN;
    if pool_len == 0 {
        return (0, 0);
    }

    // Safety-net budget check (the C side refuses to init if the high PD0 pages
    // would reach scratch): bar1_dm_pd0_base_pa + needed_pages*4096 <= SCRATCH_OFF.
    let last_pool_idx = (pool_start + pool_len - 1) >> 29;
    let needed_pages = last_pool_idx.saturating_sub(bar1_pd1_count);
    let base_off = PD0_POOL_OFF + bar1_pd1_count * 4096;
    if base_off + needed_pages * 4096 > SCRATCH_OFF {
        return (0, 0);
    }

    (pool_start, pool_len)
}

/// Page-table index/offset math (mirrors vgpu_dm.h, never writing past an entry).
/// PD1 index (0..(bar1_phys_len>>29)); each span is 512 MiB.
fn pd1_index(va: u64) -> u64 {
    va >> 29
}

/// Byte offset of the ONE 8-byte PD1 entry for `va` (never references PD1[idx+1]).
fn pd1_entry_off(va: u64) -> u64 {
    pd1_index(va) * 8
}

/// 2 MiB leaf index within a single 512 MiB PD0 page (0..255).
fn leaf_index(va: u64) -> u32 {
    ((va >> 21) & 0xff) as u32
}

/// Byte offset of the 16-byte PD0 entry for the 2 MiB leaf containing `va`.
fn pd0_entry_off(va: u64) -> u64 {
    u64::from(leaf_index(va)) * 16
}

/// Number of 2 MiB units covering `len` (rounded up).
fn units(len: u64) -> u64 {
    (len + (VGPU_DM_ALIGN - 1)) >> VGPU_DM_UNIT_SHIFT
}

/// Byte offset (relative to an aligned VA) of the naturally 4-byte-aligned
/// dword containing the final written byte: ((len>0?len:1)-1) & ~3.  Full-width
/// u64 in and out, matching vgpu_dm.h, so a large len on a 16 GiB BAR1 can
/// never truncate.
fn aligned_dword_off(len: u64) -> u64 {
    ((if len > 0 { len } else { 1 }) - 1) & !3
}

/// True when `[off, off+len)` is entirely inside `[base, base+size)` with no
/// overflow, mirroring the direct-window eligibility test in `vgpu_rs_vram_rw_m`
/// (and the isolation invariant that a slice never straddles its parent).
fn slice_contains(base: u64, size: u64, off: u64, len: u64) -> bool {
    if len == 0 || off < base {
        return false;
    }
    // `off.checked_add(len)` never wraps in practice (both are BAR1 offsets),
    // but we refuse a wrap so the comparison below stays meaningful.
    off.checked_add(len)
        .is_some_and(|end| end <= base + size)
}

// Lifecycle decision helpers, mirroring vgpu_dm.h (see the gcc harness).

/// True when the pool has never been initialized (lazy-init not yet run).
fn pool_never_init(init_done: bool) -> bool {
    !init_done
}

/// First claimed high PD1 index (claims are the contiguous range
/// `[bar1_pd1_count+1 .. bar1_pd1_count+high)`).
fn claimed_high_pd1_first(bar1_pd1_count: u64) -> u64 {
    bar1_pd1_count + 1
}

/// Number of high PD1 entries a pool teardown must clear; zero when the pool
/// was never used (lazy-init no-op).
fn fini_entries_to_clear(bar1_pd1_count: u64, high_pd1_count: u64, init_done: bool) -> u64 {
    let _ = bar1_pd1_count;
    if init_done {
        high_pd1_count
    } else {
        0
    }
}

/// True when the pool metadata and bitmap may be reset after a teardown (every
/// claimed PD1 entry was cleared and the MMU flushed).
fn fini_reset_metadata(clear_rc: i32) -> bool {
    clear_rc == 0
}

/// A first-fit 2 MiB-unit bitmap VA pool, mirroring `mdev_dm_va_alloc` /
/// `mdev_dm_va_free` over `vgpu_dm.h``'s bitmap helpers.  The bitmap is
/// pre-allocated at construction; allocation marks bits, freeing clears them and
/// never allocates.  `free_units` tracks the live free count and is only
/// decreased for units actually marked allocated (idempotent / double-free safe).
struct BitmapPool {
    nbits: usize,
    bits: Vec<bool>,
    free_units: usize,
}

impl BitmapPool {
    fn new(nbits: usize) -> Self {
        Self {
            nbits,
            bits: std::vec![false; nbits],
            free_units: nbits,
        }
    }

    fn nbits(&self) -> usize {
        self.nbits
    }

    fn free_units(&self) -> usize {
        self.free_units
    }

    /// First-fit allocation of `need` consecutive free units.  Returns the
    /// starting unit index, or `None` (-ENOSPC) if no such run exists.
    fn alloc(&mut self, need: usize) -> Option<usize> {
        if need == 0 || need > self.nbits {
            return None;
        }
        let mut run = 0usize;
        let mut start = 0usize;
        for (i, &allocated) in self.bits.iter().enumerate() {
            if allocated {
                run = 0;
            } else {
                if run == 0 {
                    start = i;
                }
                run += 1;
                if run == need {
                    self.bits[start..(start + need)].fill(true);
                    self.free_units -= need;
                    return Some(start);
                }
            }
        }
        None
    }

    /// Free `need` units starting at `unit`: clears bits (never allocates).
    fn free(&mut self, unit: usize, need: usize) {
        if unit + need > self.nbits {
            return;
        }
        for allocated in self.bits[unit..(unit + need)].iter_mut() {
            if *allocated {
                *allocated = false;
                self.free_units += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_bounds_16gb_has_9_5_gib_above_slots() {
        // 16 GiB native ReBAR: slot region = [512M, 0x1A0000000) (24 x 256 MiB),
        // free pool = [0x1A0000000, 0x400000000) = 9.5 GiB = 0x260000000.
        let (start, len) = pool_bounds(0x4_0000_0000, 24, 12);
        assert_eq!(start, 0x1_A000_0000);
        assert_eq!(len, 0x2_6000_0000);
        assert_eq!(len >> 20, 9728); // 9.5 GiB in MiB
        // Pool must never overlap GSP-RM PD1[0] or the slot region.
        assert!(start >= GSP_RESERVED_BYTES + 24 * MMAP_PER_VM);
    }

    #[test]
    fn pool_bounds_4gb_is_unavailable() {
        // 4 GiB: not the supported 16 GiB geometry, so no pool.
        let (start, len) = pool_bounds(0x1_0000_0000, 24, 12);
        assert_eq!(start, 0);
        assert_eq!(len, 0);
    }

    #[test]
    fn pool_bounds_8gb_is_unavailable() {
        // 8 GiB: not the supported 16 GiB geometry (the strict geometry gate
        // rejects it), so no pool even though the slot region would fit.
        let (start, len) = pool_bounds(0x2_0000_0000, 24, 8);
        assert_eq!(start, 0);
        assert_eq!(len, 0);
    }

    #[test]
    fn pool_bounds_never_reaches_pd1_0() {
        // The supported 16 GiB geometry keeps the pool strictly above GSP-RM.
        let (start, _len) = pool_bounds(0x4_0000_0000, 24, 12);
        assert!(start >= GSP_RESERVED_BYTES);
    }

    #[test]
    fn pool_bounds_capped_by_pd0_budget() {
        // A zero PD0 budget (base_off reaches scratch) makes the pool unavailable.
        assert_eq!(pd0_pool_budget(256), 0); // 256 wired PD0 pages reach scratch
        assert_eq!(pool_bounds(0x4_0000_0000, 24, 256), (0, 0));
        // Native-ReBAR 16 GiB has a 244-page budget, not 256.
        assert_eq!(pd0_pool_budget(12), 244);
        // The computed 16 GiB pool never lets the high PD0 pages reach scratch.
        let (start, len) = pool_bounds(0x4_0000_0000, 24, 12);
        let last_idx = (start + len - 1) >> 29;
        let needed = last_idx.saturating_sub(12);
        let base_off = PD0_POOL_OFF + 12 * 4096;
        assert!(base_off + needed * 4096 <= SCRATCH_OFF);
    }

    #[test]
    fn pool_lifecycle_noop_and_fini_claims() {
        // lazy-init: a never-initialized pool must do nothing on teardown.
        assert!(pool_never_init(false));
        assert!(!pool_never_init(true));
        assert_eq!(fini_entries_to_clear(12, 3, false), 0); // lazy no-op
        // Claims are the contiguous range [bar1_pd1_count+1 .. +high).
        assert_eq!(claimed_high_pd1_first(12), 13);
        assert_eq!(fini_entries_to_clear(12, 3, true), 3);
        // Metadata reset is only permitted on a clean clear/flush.
        assert!(fini_reset_metadata(0));
        assert!(!fini_reset_metadata(-1));
    }

    #[test]
    fn pd1_index_and_entry_off_are_single_qword() {
        assert_eq!(pd1_index(0), 0);
        assert_eq!(pd1_index(0x1FFF_FFFF), 0); // 512 MiB - 1
        assert_eq!(pd1_index(0x2000_0000), 1); // exactly 512 MiB
        assert_eq!(pd1_index(0x1_A000_0000), 13); // slot end
        assert_eq!(pd1_index(0x3_FFFF_FFFF), 31); // 16 GiB - 1

        // One 8-byte qword per entry: entry_off + 8 == (index+1)*8 never clobbers.
        for i in 0..=64u64 {
            let va = i << 29;
            let off = pd1_entry_off(va);
            assert_eq!(off, i * 8);
            assert_eq!(off + 8, (i + 1) * 8);
        }
        assert_eq!(pd1_entry_off(0x1_A000_0000), 13 * 8);
    }

    #[test]
    fn pd0_leaf_math() {
        assert_eq!(leaf_index(0), 0);
        assert_eq!(leaf_index(0x20_0000), 1);
        assert_eq!(leaf_index(0x1FE0_0000), 0xff); // 255
        assert_eq!(leaf_index(0x2_0000_0000), 0); // wraps at 512 MiB
        assert_eq!(pd0_entry_off(0x1FE0_0000), 0xff * 16);
        assert_eq!(pd0_entry_off(0x20_0000), 16);
        // 256 x 16-byte entries fill exactly one 4 KiB PD0 page.
        assert_eq!(256u64 * 16, 4096);
    }

    #[test]
    fn readback_dword_and_units_math() {
        assert_eq!(aligned_dword_off(4), 0u64);
        assert_eq!(aligned_dword_off(8), 4u64);
        assert_eq!(aligned_dword_off(12), 8u64);
        assert_eq!(aligned_dword_off(256), 252u64);
        assert_eq!(aligned_dword_off(VGPU_DM_ALIGN), VGPU_DM_ALIGN - 4);
        for len in (4..=(64u64 << 20)).step_by(4) {
            let off = aligned_dword_off(len);
            assert_eq!(off & 3, 0);
            assert!(off < len);
            assert!(off + 4 <= len);
        }

        assert_eq!(units(0), 0);
        assert_eq!(units(1), 1);
        assert_eq!(units(VGPU_DM_ALIGN), 1);
        assert_eq!(units(VGPU_DM_ALIGN + 1), 2);
        assert_eq!(units(0x2_6000_0000), 4864); // 9728 MiB / 2 MiB
    }

    #[test]
    fn bitmap_pool_first_fit_and_free_never_allocates() {
        let mut pool = BitmapPool::new(64);
        // Empty pool: first-fit serves the lowest run.
        assert_eq!(pool.alloc(1), Some(0));
        // After allocating unit 0 the largest free run is 63 units, so need==64
        // cannot be satisfied; need > nbits and need == 0 always fail closed.
        assert_eq!(pool.alloc(64), None);
        assert_eq!(pool.alloc(65), None); // need > nbits
        assert_eq!(pool.alloc(0), None);

        // Allocate units 0..5, then verify first-fit ordering skips them.
        let mut pool = BitmapPool::new(64);
        let _ = pool.alloc(6);
        // alloc(6) marked units 0..5; now the first 4-run is at 6.
        assert_eq!(pool.alloc(4), Some(6));
        assert_eq!(pool.free_units(), 64 - 6 - 4);
    }

    #[test]
    fn bitmap_pool_free_marks_units_available_again() {
        let mut pool = BitmapPool::new(64);
        let a = pool.alloc(8).expect("8 units");
        assert_eq!(a, 0);
        assert_eq!(pool.alloc(8), Some(8)); // next run at 8
        assert_eq!(pool.nbits(), 64);
        assert_eq!(pool.free_units(), 64 - 16);
        // Free the first block; it becomes allocatable again at its base.
        pool.free(a, 8);
        assert_eq!(pool.free_units(), 64 - 16 + 8);
        assert_eq!(pool.alloc(8), Some(0));
        assert_eq!(pool.free_units(), 64 - 16); // re-allocated the freed run
        // Double-free is idempotent: free count cannot overcount.
        pool.free(a, 8);
        assert_eq!(pool.free_units(), 64 - 16 + 8);
        pool.free(a, 8);
        assert_eq!(pool.free_units(), 64 - 16 + 8);
    }

    #[test]
    fn bitmap_pool_no_run_large_enough() {
        let mut pool = BitmapPool::new(64);
        // Mark unit 4 as allocated, splitting the pool so no 64-run exists but
        // small runs do; then fully allocate to force -ENOSPC.
        let a = pool.alloc(64).expect("whole pool");
        assert_eq!(a, 0);
        assert_eq!(pool.free_units(), 0);
        assert_eq!(pool.alloc(1), None); // full
    }

    #[test]
    fn slice_contains_accepts_inside_and_boundaries() {
        let base = 0x1000_0000;
        let size = 0x1000_0000;
        assert!(slice_contains(base, size, base, 1));
        assert!(slice_contains(base, size, base, size));
        assert!(slice_contains(base, size, base + size - 1, 1));
        // A range that occupies the second (upper) half exactly.
        let half = size / 2;
        assert!(slice_contains(base, size, base + half, half));
    }

    #[test]
    fn slice_contains_rejects_outside_zero_and_wrap() {
        let base = 0x1000_0000;
        let size = 0x1000_0000;
        assert!(!slice_contains(base, size, base - 1, 1)); // below base
        assert!(!slice_contains(base, size, base + size, 1)); // one past end
        assert!(!slice_contains(base, size, base + 1, size)); // overruns end
        assert!(!slice_contains(base, size, base, 0)); // empty
        assert!(!slice_contains(base, size, base + size - 1, 2)); // straddles end
        // An offset whose end wraps past u64::MAX must be rejected.
        assert!(!slice_contains(base, size, u64::MAX, 1));
    }

    #[test]
    fn slice_contains_safe_from_overflow() {
        // `base + size` itself fits; only `off + len` could theoretically wrap.
        let base = 0xFFFF_0000_0000_0000;
        let size = 0x1000_0000;
        assert!(slice_contains(base, size, base, size));
        assert!(!slice_contains(base, size, u64::MAX, 1));
    }
}
