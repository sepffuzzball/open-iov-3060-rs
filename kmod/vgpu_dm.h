/* SPDX-License-Identifier: MIT */
/*
 * vgpu_dm.h - Pure, kernel-agnostic helpers for the opt-in host-only slice
 * direct map (kmod `slice_direct_map`).
 *
 * Everything here is plain C with no kernel types so the same code can be
 * compiled by gcc in user space (see scratchpad/test_dm_core.c) and by the
 * kernel.  It captures the page-table index/offset math (with the invariant
 * that a PD1 entry is exactly 8 bytes, so we never write past it), the
 * naturally-aligned-dword readback offset for the fast-path write flush, and a
 * first-fit 2 MiB-unit bitmap VA allocator.
 *
 * BAR1 GMMU geometry (native ReBAR, Verus-proved vgpu_bar1_layout_v1):
 *   - PD1 index        = va >> 29  (each PD1 entry spans 512 MiB)
 *   - PD1 entry offset = pd1_index * 8  (ONE 8-byte qword per entry)
 *   - PD0 page covers exactly one 512 MiB PD1 span; 256 leaves per page,
 *     leaf i maps [i*2MiB .. (i+1)*2MiB) within that span.
 *   - PD0 leaf index   = (va >> 21) & 0xff  (0..255)
 *   - PD0 entry offset = leaf_index * 16    (leaf2m at +0, 0 at +8)
 */

#ifndef VGPU_DM_H
#define VGPU_DM_H

#ifdef __KERNEL__
#include <linux/errno.h> /* -EIO used by the lifecycle helpers below */
#include <linux/types.h> /* bool, uint8_t..uint64_t, size_t (kernel has no libc headers) */
#else
#include <errno.h> /* -EIO used by the lifecycle helpers below */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

/* 2 MiB granularity for VA allocation and the host VA pool units. */
#define VGPU_DM_ALIGN        (2ULL << 20)
#define VGPU_DM_UNIT_SHIFT   21u /* log2(VGPU_DM_ALIGN) */
#define VGPU_DM_UNIT_SIZE    (1ULL << VGPU_DM_UNIT_SHIFT)

static inline uint32_t vgpu_dm_pd1_index(uint64_t va)
{
	return (uint32_t)(va >> 29); /* 0..(bar1_phys_len>>29) */
}

/* Byte offset of the 8-byte PD1 entry for `va` within the live PD1 page.
 * Never references PD1[idx+1]: each entry is exactly 8 bytes. */
static inline uint64_t vgpu_dm_pd1_entry_off(uint64_t va)
{
	return (uint64_t)vgpu_dm_pd1_index(va) * 8ULL;
}

/* 2 MiB leaf index within a single 512 MiB PD0 page (0..255). */
static inline uint32_t vgpu_dm_pd0_leaf_index(uint64_t va)
{
	return (uint32_t)((va >> 21) & 0xffu);
}

/* Byte offset of the 16-byte PD0 entry for the 2 MiB leaf containing `va`. */
static inline uint64_t vgpu_dm_pd0_entry_off(uint64_t va)
{
	return (uint64_t)vgpu_dm_pd0_leaf_index(va) * 16ULL;
}

/* Number of 2 MiB units covering `len` (rounded up). */
static inline uint64_t vgpu_dm_units(uint64_t len)
{
	return (len + (VGPU_DM_ALIGN - 1)) >> VGPU_DM_UNIT_SHIFT;
}

/* BAR1 VA at the start of 2 MiB unit `unit` within a pool rooted at pool_start. */
static inline uint64_t vgpu_dm_unit_va(uint64_t pool_start, uint64_t unit)
{
	return pool_start + (unit << VGPU_DM_UNIT_SHIFT);
}

/* Offset (relative to an aligned VA) of the naturally 4-byte-aligned dword
 * containing the final written byte, i.e. (addr & ~3) with addr = va+len-1.
 * Full-width u64 in and out so a large len/offset (>= 4 GiB on a 16 GiB BAR1)
 * can never truncate; pointer arithmetic on the __iomem VA is u64-safe.
 * Caller must ensure va is 4-byte aligned and len > 0 (len % 4 == 0 on the
 * fast path), so this is exactly the last dword of the access. */
static inline uint64_t vgpu_dm_aligned_dword_off(uint64_t len)
{
	return (((len > 0 ? len : 1ULL) - 1ULL) & ~3ULL);
}

/* -------------------------------------------------------------------------
 * First-fit bitmap VA allocator over 2 MiB units.
 *
 * The host VA pool is tracked as a bitmap of `nbits` units.  A single unit bit
 * is 1 = allocated, 0 = free.  Allocation finds the first run of `need`
 * consecutive free units; freeing just clears bits, so it never allocates.
 * The bitmap is pre-allocated once at pool init, sized from the pool length.
 * ------------------------------------------------------------------------- */

#define VGPU_DM_BITS_PER_WORD (8UL * sizeof(unsigned long))

static inline bool vgpu_dm_bit_test(const unsigned long *map, unsigned long i)
{
	return (map[i / VGPU_DM_BITS_PER_WORD] >>
		(i % VGPU_DM_BITS_PER_WORD)) & 1UL;
}

static inline void vgpu_dm_bit_set(unsigned long *map, unsigned long i)
{
	map[i / VGPU_DM_BITS_PER_WORD] |= (1UL << (i % VGPU_DM_BITS_PER_WORD));
}

static inline void vgpu_dm_bit_clear(unsigned long *map, unsigned long i)
{
	map[i / VGPU_DM_BITS_PER_WORD] &= ~(1UL << (i % VGPU_DM_BITS_PER_WORD));
}

static inline unsigned long vgpu_dm_bitmap_words(unsigned long nbits)
{
	return (nbits + VGPU_DM_BITS_PER_WORD - 1) / VGPU_DM_BITS_PER_WORD;
}

/* First-fit: allocate `need` consecutive free units.  Returns the starting
 * unit index, or (unsigned long)-1 if no run is large enough. */
static inline unsigned long vgpu_dm_bitmap_alloc(const unsigned long *map,
						 unsigned long nbits,
						 unsigned long need)
{
	unsigned long run = 0, start = 0, i;

	if (need == 0 || need > nbits)
		return (unsigned long)-1;
	for (i = 0; i < nbits; i++) {
		if (!vgpu_dm_bit_test(map, i)) {
			if (run == 0)
				start = i;
			run++;
			if (run == need)
				return start;
		} else {
			run = 0;
		}
	}
	return (unsigned long)-1;
}

/* Free `need` units starting at `unit` (clear bits; never allocates). */
static inline void vgpu_dm_bitmap_free(unsigned long *map, unsigned long unit,
				       unsigned long need)
{
	unsigned long i;

	for (i = 0; i < need; i++)
		vgpu_dm_bit_clear(map, unit + i);
}

/* -------------------------------------------------------------------------
 * Slice direct-map pool lifecycle (pure decision logic shared with the gcc
 * harness in scratchpad/test_dm_core.c).
 *
 * The kernel embeds the pool state in struct vgpu_rs_dev and calls these
 * helpers for the ordering/decision parts; the harness drives the same pure
 * helpers against a mock PD1 table so the tests exercise the exact logic the
 * kernel runs.  All indices are PD1 indices (each spans 512 MiB).  The helpers
 * intentionally contain no kernel types and no I/O of their own.
 * ------------------------------------------------------------------------- */

/* True when the pool has never been initialized.  The lazy-init path must call
 * mdev_dm_pool_init_locked on the first use (and nothing else in the dm code
 * may run at load or mdev create), and pool fini must be a no-op. */
static inline bool vgpu_dm_pool_never_init(bool init_done)
{
	return !init_done;
}

/* First claimed high PD1 index: the pool claims the contiguous range
 * [bar1_pd1_count+1 .. bar1_pd1_count+high_pd1_count). */
static inline uint32_t vgpu_dm_claimed_high_pd1_first(uint32_t bar1_pd1_count)
{
	return bar1_pd1_count + 1u;
}

/* Number of high PD1 entries that a pool teardown must clear.  When the pool
 * was never initialized there is nothing to clear (lazy-init no-op). */
static inline uint32_t vgpu_dm_fini_entries_to_clear(uint32_t bar1_pd1_count,
						     uint32_t high_pd1_count,
						     bool init_done)
{
	(void)bar1_pd1_count;
	if (!init_done)
		return 0;
	return high_pd1_count;
}

/* True when the pool metadata (and the pre-allocated bitmap) may be reset after
 * a teardown, i.e. every claimed PD1 entry was cleared and the MMU flushed.
 * On a failure the metadata is kept as-is and bar1_dm_fini_failed is latched. */
static inline bool vgpu_dm_fini_reset_metadata(int clear_rc)
{
	return clear_rc == 0;
}

/* Per-entry PD1 write and MMU flush callbacks (both return 0 on success).
 * The kernel supplies vgpu_rs_phys_vram_rw / mdev_flush_phys_mmu wrappers; the
 * harness supplies a mock PD1 table and a flush model. */
typedef int (*vgpu_dm_pd1_write_fn)(void *ctx, uint32_t pd1_idx, uint64_t val,
				    uint32_t bar1_pd1_count);
typedef int (*vgpu_dm_flush_fn)(void *ctx);

/* Clear every claimed high PD1 entry, ONE 8-byte qword each (never a burst
 * that could clobber PD1[idx+1]), in increasing index order, THEN flush the
 * MMU.  This enforces the teardown ordering: clear the entries while the PD1
 * base/count metadata is still valid, then invalidate.  Returns 0 on success;
 * on the first failed clear or a failed flush it returns -EIO and, if fail_idx
 * is non-NULL, records the first PD1 index whose write failed (a flush failure
 * is reported as fail_idx == 0).  No metadata is touched here, so on failure
 * the caller must keep the pool state as-is and latch bar1_dm_fini_failed. */
static inline int vgpu_dm_fini_clear_high(uint32_t bar1_pd1_count,
					  uint32_t high_pd1_count,
					  vgpu_dm_pd1_write_fn write,
					  vgpu_dm_flush_fn flush,
					  void *ctx,
					  uint32_t *fail_idx)
{
	uint32_t first = vgpu_dm_claimed_high_pd1_first(bar1_pd1_count);
	uint32_t i;

	for (i = 0; i < high_pd1_count; i++) {
		uint32_t idx = first + i;
		if (write(ctx, idx, 0ULL, bar1_pd1_count) != 0) {
			if (fail_idx)
				*fail_idx = idx;
			return -EIO;
		}
	}
	if (flush(ctx) != 0) {
		if (fail_idx)
			*fail_idx = 0;
		return -EIO;
	}
	if (fail_idx)
		*fail_idx = 0;
	return 0;
}

#endif /* VGPU_DM_H */
