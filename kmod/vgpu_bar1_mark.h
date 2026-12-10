/* SPDX-License-Identifier: MIT */
/*
 * vgpu_bar1_mark.h - Pure, dependency-free BAR1 page-table dirty-marking
 * decision policy.
 *
 * This header is intentionally free of any kernel or project includes so it can
 * be unit-tested standalone from the scratchpad (see scripts/tests or the
 * scratchpad C test built from this same file) and included by the kmod for the
 * actual doorbell hot path.  Only ISO-C types are used.
 *
 * Background: guest CPU writes that land in the directly-mapped (EPT) BAR1
 * aperture are not trapped by the hypervisor, so our mirrored BAR1 page tables
 * (and any guest page-table leaf that itself lives inside the BAR1 aperture)
 * can go stale silently.  The historical fix was to re-mark every
 * BAR1-overlapping PT node dirty on *every* doorbell, which serializes on
 * pt_lock and forces a full VAS walk under chan_lock when multiple CUDA
 * contexts are live.  With `bar1_pt_dirty_mode=1` we instead mark only when an
 * event indicates the mapping may have changed, plus a periodic safety net.
 */
#ifndef VGPU_RS_BAR1_MARK_H
#define VGPU_RS_BAR1_MARK_H

enum {
    VGPU_BAR1_MARK_REASON_NONE       = 0u,
    VGPU_BAR1_MARK_REASON_CHANGE     = (1u << 0),  /* BAR1 hw mirror changed (mstats.changed) */
    VGPU_BAR1_MARK_REASON_INVALIDATE = (1u << 1),  /* guest TLB/MMU invalidate observed */
    VGPU_BAR1_MARK_REASON_PERIOD     = (1u << 2),  /* periodic safety-net window elapsed */
    VGPU_BAR1_MARK_REASON_ALWAYS     = (1u << 3),  /* legacy mode-2: mark on every doorbell */
};

#define VGPU_BAR1_MARK_MODE_NEVER   0u  /* never mark (diagnostic only; unsafe for correctness) */
#define VGPU_BAR1_MARK_MODE_EVENT   1u  /* event-driven (change/invalidate/period) */
#define VGPU_BAR1_MARK_MODE_ALWAYS  2u  /* current behavior: mark on every doorbell (default) */

/*
 * Pure decision routine.  Given the active mode and three boolean facts already
 * resolved by the caller, return the bitmask of VGPU_BAR1_MARK_REASON_* reasons
 * that justify a BAR1 PT mark, or VGPU_BAR1_MARK_REASON_NONE to skip.
 *
 *  - bar1_changed:  the result of mdev_sync_bar1_hw() reported a mapping change.
 *  - invalidate_seen: a guest TLB/MMU invalidate was observed since the last mark.
 *  - period_elapsed: more than bar1_pt_dirty_period_us elapsed since the last mark.
 *
 * mode_NEVER returns NONE (diagnostic / unsafe for correctness: silent CPU EPT
 * writes to BAR1 can leave PTs stale, but this isolates the cost of marking).
 */
static inline unsigned int vgpu_bar1_mark_decide(unsigned int mode,
                                                 int bar1_changed,
                                                 int invalidate_seen,
                                                 int period_elapsed)
{
    if (mode == VGPU_BAR1_MARK_MODE_NEVER)
        return VGPU_BAR1_MARK_REASON_NONE;
    if (mode == VGPU_BAR1_MARK_MODE_ALWAYS)
        return VGPU_BAR1_MARK_REASON_ALWAYS;
    {
        unsigned int reasons = VGPU_BAR1_MARK_REASON_NONE;
        if (bar1_changed)
            reasons |= VGPU_BAR1_MARK_REASON_CHANGE;
        if (invalidate_seen)
            reasons |= VGPU_BAR1_MARK_REASON_INVALIDATE;
        if (period_elapsed)
            reasons |= VGPU_BAR1_MARK_REASON_PERIOD;
        return reasons;
    }
}

/*
 * Pure periodic-safety-net predicate.  Returns 1 if the periodic mark window has
 * elapsed: either we have never marked yet (`last_ns == 0`), or more than
 * `period_ns` nanoseconds have passed since `last_ns`.  `now_ns`, `last_ns` and
 * `period_ns` must be monotonic-consistent (never a future `last_ns`); callers
 * use ktime_get_ns() which is monotonic.  Kept pure so it can be unit-tested.
 */
static inline int vgpu_bar1_period_elapsed(unsigned long long last_ns,
                                           unsigned long long now_ns,
                                           unsigned long long period_ns)
{
    if (last_ns == 0ull || (now_ns - last_ns) > period_ns)
        return 1;
    return 0;
}

#endif /* VGPU_RS_BAR1_MARK_H */
