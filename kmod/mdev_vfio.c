// SPDX-License-Identifier: MIT
/*
 * mdev_vfio.c - VFIO device ops, GPA pinning, DMA quarantine, local isolation, PF-stop, and mdev sysfs/probe/remove.
 */

#include "vgpu_rs_mdev_internal.h"
#include "vgpu_rs_mdev_profiles.h"
#include "vgpu_bar1_mark.h"

static bool mdev_wait_or_run_pf_stop(struct vgpu_rs_dev *d);

bool vgpu_gb202_bar1_ept = true;
module_param_named(gb202_bar1_ept, vgpu_gb202_bar1_ept, bool, 0444);
MODULE_PARM_DESC(gb202_bar1_ept, "Expose sparse [8M..248M) native ReBAR EPT BAR1 on GB202 (set 0 for fully trapped BAR1 fallback; default 1)");

/* BAR1 PT dirty-marking policy.  Read with READ_ONCE everywhere so it can be
 * switched at runtime (0644).  See vgpu_bar1_mark.h for the reason encoding. */
int vgpu_bar1_pt_dirty_mode = VGPU_BAR1_MARK_MODE_ALWAYS; /* 2 */
module_param_named(bar1_pt_dirty_mode, vgpu_bar1_pt_dirty_mode, int, 0644);
MODULE_PARM_DESC(bar1_pt_dirty_mode,
		 "BAR1 PT dirty-marking policy: 2=mark on every doorbell (current/default), "
		 "1=event-driven (mark only on BAR1 mapping change / guest TLB-MMU invalidate / "
		 "periodic safety net), 0=never mark on doorbell (diagnostic only, unsafe for correctness). "
		 "Writable at runtime.");

int vgpu_bar1_pt_dirty_period_us = 2000;
module_param_named(bar1_pt_dirty_period_us, vgpu_bar1_pt_dirty_period_us, int, 0644);
MODULE_PARM_DESC(bar1_pt_dirty_period_us,
		 "Periodic safety-net window (microseconds) for bar1_pt_dirty_mode=1: if more than this "
		 "elapsed since the last BAR1 PT mark, the next doorbell marks anyway. Default 2000.");

static bool vgpu_slice_direct_map = false;
module_param_named(slice_direct_map, vgpu_slice_direct_map, bool, 0644);
MODULE_PARM_DESC(slice_direct_map,
		 "Opt-in host-only linear BAR1 direct map of each VM's VRAM slice for slice-internal "
		 "host VRAM accesses, bypassing the GPU-wide PRAMIN window moves in vgpu_rs_phys_vram_rw "
		 "(trapped guest BAR3 semaphore polling bottleneck). Read at mdev create; affects only "
		 "newly created mdevs. Default 0 (off).");

static struct vgpu_rs_dev *g_mdev_parent_dev;
/* -------------------------------------------------------------------------
 * mdev type definitions (1/2/4/8 GiB real VRAM slices, bounded by FbHeap)
 * ------------------------------------------------------------------------- */

#define VGPU_MDEV_MAX_VMS VGPU_FBHEAP_MAX_SLICES
#define VGPU_MDEV_BUILTIN_TYPES 4u

/* Built-in default type table (1g/2g/4g/8g).  This is the source of truth only
 * when no `profiles` module parameter is supplied: a copy is made at init and
 * the per-chip max_instances / pretty_name overrides are applied to that copy,
 * so the static table itself is never mutated at runtime. */
static struct vgpu_mdev_type_desc g_mdev_builtin_types[VGPU_MDEV_BUILTIN_TYPES] = {
	{
		.mtype = {
			.sysfs_name = "1g",
			.pretty_name = "RTX 3090 1GiB VRAM Slice (Verus-verified)",
		},
		.vram_bytes = 1ULL << 30,
		.max_instances = VGPU_FBHEAP_MAX_SLICES,
	},
	{
		.mtype = {
			.sysfs_name = "2g",
			.pretty_name = "RTX 3090 2GiB VRAM Slice (Verus-verified)",
		},
		.vram_bytes = 2ULL << 30,
		.max_instances = 10,
	},
	{
		.mtype = {
			.sysfs_name = "4g",
			.pretty_name = "RTX 3090 4GiB VRAM Slice (Verus-verified)",
		},
		.vram_bytes = 4ULL << 30,
		.max_instances = 5,
	},
	{
		.mtype = {
			.sysfs_name = "8g",
			.pretty_name = "RTX 3090 8GiB VRAM Slice (Verus-verified)",
		},
		.vram_bytes = 8ULL << 30,
		.max_instances = 2,
	},
};

/* Dynamically-built mdev type table and pointer array.  Both are kcalloc'd at
 * init and freed at exit; g_mdev_type_ptrs[i] always aliases
 * &g_mdev_types[i].mtype so find_type_desc()'s container_of() keeps working. */
static struct vgpu_mdev_type_desc *g_mdev_types;
static struct mdev_type **g_mdev_type_ptrs;
static u32 g_mdev_type_count;

/* -------------------------------------------------------------------------
 * mdev type construction helpers
 * ------------------------------------------------------------------------- */

/* Human chip model used in per-type pretty_name (must stay in sync with the
 * chip string emitted by vgpu_mdev_show_description()). */
static const char *vgpu_mdev_chip_model(u32 profile_id)
{
	switch (profile_id) {
	case VGPU_PROFILE_GB202_RTX5090:
		return "RTX 5090";
	case VGPU_PROFILE_GA106_RTX3060:
		return "RTX 3060";
	default:
		return "RTX 3090";
	}
}

/* Form the mdev sysfs_name suffix ("7g" or "7168m") and the pretty_name for a
 * single custom slice size.  On success returns 0 and fills *sysfs_name /
 * *pretty_name with freshly kstrdup'd strings that the caller must kfree. */
static int vgpu_mdev_make_custom_names(u64 vram_bytes, u32 profile_id,
				       const char **sysfs_name,
				       const char **pretty_name)
{
	const char *desc;
	unsigned long long n;

	if (vram_bytes == 0)
		return -EINVAL;

	if ((vram_bytes % (1ULL << 30)) == 0ULL) {
		n = vram_bytes >> 30;
		desc = kasprintf(GFP_KERNEL, "%llug", n);
	} else {
		n = vram_bytes >> 20;
		desc = kasprintf(GFP_KERNEL, "%llum", n);
	}
	if (!desc)
		return -ENOMEM;

	*sysfs_name = desc;
	*pretty_name = kasprintf(GFP_KERNEL, "%s vGPU %s Slice (Verus-verified)",
				 vgpu_mdev_chip_model(profile_id), desc);
	if (!*pretty_name) {
		kfree(desc);
		return -ENOMEM;
	}
	return 0;
}

/* Free the dynamically-built type table and pointer array (idempotent). */
static void vgpu_mdev_free_types(void)
{
	u32 i;

	if (g_mdev_types) {
		for (i = 0; i < g_mdev_type_count; i++) {
			kfree(g_mdev_types[i].mtype.sysfs_name);
			kfree(g_mdev_types[i].mtype.pretty_name);
		}
		kfree(g_mdev_types);
		g_mdev_types = NULL;
	}
	kfree(g_mdev_type_ptrs);
	g_mdev_type_ptrs = NULL;
	g_mdev_type_count = 0;
}

/* -------------------------------------------------------------------------
 * IRQ injection helpers
 * ------------------------------------------------------------------------- */

void mdev_inject_irq(struct vgpu_rs_mdev *m, u32 vector)
{
	unsigned long flags;
	struct eventfd_ctx *efd = NULL;

	spin_lock_irqsave(&m->irq_lock, flags);
	if (m->msix_enabled && vector < VGPU_MDEV_MAX_IRQS && m->msix_efds[vector])
		efd = m->msix_efds[vector];
	else if (m->msix_enabled && m->msix_efds[0])
		efd = m->msix_efds[0];
	else if (m->msi_enabled && m->msi_efd)
		efd = m->msi_efd;
	else if (m->intx_efd)
		efd = m->intx_efd;
	if (efd)
		eventfd_signal(efd);
	spin_unlock_irqrestore(&m->irq_lock, flags);
}

static void mdev_clear_irqs(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	struct eventfd_ctx *old_intx, *old_msi;
	struct eventfd_ctx *old_msix[VGPU_MDEV_MAX_IRQS];
	u32 i;

	spin_lock_irqsave(&m->irq_lock, flags);
	old_intx = m->intx_efd;
	m->intx_efd = NULL;
	old_msi = m->msi_efd;
	m->msi_efd = NULL;
	for (i = 0; i < VGPU_MDEV_MAX_IRQS; i++) {
		old_msix[i] = m->msix_efds[i];
		m->msix_efds[i] = NULL;
	}
	m->msix_enabled = false;
	m->msi_enabled = false;
	spin_unlock_irqrestore(&m->irq_lock, flags);

	if (old_intx)
		eventfd_ctx_put(old_intx);
	if (old_msi)
		eventfd_ctx_put(old_msi);
	for (i = 0; i < VGPU_MDEV_MAX_IRQS; i++) {
		if (old_msix[i])
			eventfd_ctx_put(old_msix[i]);
	}
}

static DEFINE_SPINLOCK(g_dma_quarantine_lock);
static LIST_HEAD(g_dma_quarantined_pins);
static LIST_HEAD(g_dma_quarantined_runs);
static LIST_HEAD(g_dma_quarantined_pts);
static LIST_HEAD(g_dma_quarantined_contigs);
static struct pci_dev *g_dma_quarantine_pdev;
static bool g_dma_quarantine_mod_pinned;

/* Acquire and verify the single persistent module + pci_dev reference BEFORE
 * publishing any entry to the global quarantine lists (called from VFIO close
 * or dma_unmap while VFIO holds a live module reference, Astra R12 #10). */
static bool mdev_quarantine_ensure_owner(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	bool have_pin;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	have_pin = g_dma_quarantine_mod_pinned;
	if (!g_dma_quarantine_pdev && d && d->pdev)
		g_dma_quarantine_pdev = pci_dev_get(d->pdev);
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
	if (have_pin)
		return true;

	if (!try_module_get(THIS_MODULE)) {
		pr_err("vgpu_rs: failed to acquire module reference for DMA quarantine\n");
		return false;
	}
	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	if (g_dma_quarantine_mod_pinned) {
		spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
		module_put(THIS_MODULE);
		return true;
	}
	g_dma_quarantine_mod_pinned = true;
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
	return true;
}

bool mdev_hw_admitted_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m ? m->parent : NULL;

	if (!m || !d)
		return false;
	if (m->teardown_quarantined)
		return false;
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return false;
	if (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)
		return false;
	return true;
}

/* Acquire a real driver-owned FOLL_PIN via Linux >= 6.13 folio_add_pins() BEFORE
 * installing any DMA mapping, rejecting reserved/zone-device/zero/unpinned
 * pages upfront so catastrophic PF-stop failure can discharge VFIO's external
 * pin without losing Linux DMA-pin semantics (Astra R11/R12 #10).
 * Kernels < 6.13 lack an exported FOLL_PIN acquisition API for an arbitrary
 * struct page; fail closed instead of downgrading to an ordinary refcount. */
static int mdev_acquire_drv_dma_pin(struct page *page)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	struct folio *folio;

	if (!page || PageReserved(page) || is_zone_device_page(page))
		return -EOPNOTSUPP;
	folio = page_folio(page);
	if (is_zero_folio(folio) || !folio_maybe_dma_pinned(folio))
		return -EOPNOTSUPP;
	return folio_add_pins(folio, 1);
#else
	(void)page;
	return -EOPNOTSUPP;
#endif
}

static void mdev_release_drv_dma_pin(struct page *page)
{
	if (!page)
		return;
	unpin_user_page(page);
}

static void mdev_release_drv_dma_pins(struct page **pages, unsigned long npages)
{
	if (!pages || !npages)
		return;
	unpin_user_pages(pages, npages);
}

static void mdev_quarantine_pin_entry(struct vgpu_pin_entry *pe)
{
	unsigned long flags;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	list_add_tail(&pe->lnode, &g_dma_quarantined_pins);
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
}

static void mdev_quarantine_run_entry(struct vgpu_run_entry *re)
{
	unsigned long flags;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	list_add_tail(&re->lnode, &g_dma_quarantined_runs);
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
}

static void mdev_quarantine_pt_entry(struct vgpu_pt_node *pt)
{
	unsigned long flags;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	list_add_tail(&pt->lnode, &g_dma_quarantined_pts);
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
}

static void mdev_quarantine_contig_entry(struct vgpu_contig_entry *ce)
{
	unsigned long flags;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	list_add_tail(&ce->lnode, &g_dma_quarantined_contigs);
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);
}

/* Expects m->chan_lock held (strict lock order: chan_lock -> pt_lock -> pin_lock,
 * Astra Round-2 #4). Drives ReleaseMachine from PreemptConfirmed through SysUnpinned,
 * checking every return code and never repeating already-completed transitions. */
static void mdev_unpin_all_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_meta_pin_entry *me, *me_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;

	lockdep_assert_held(&m->chan_lock);

	{
		unsigned long pflags;
		u32 ci;
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].shadow)
				mdev_detach_chan_shadow_locked(m, &m->chans[ci], true);
		}
		spin_lock_irqsave(&m->pdb_lock, pflags);
		memset(m->chans, 0, sizeof(m->chans));
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
		memset(m->tsgs, 0, sizeof(m->tsgs));
		memset(m->set_pd3, 0, sizeof(m->set_pd3));
		if (m->fence_q)
			(void)vgpu_fence_queue_reset(m->fence_q);
		memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
		memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
		m->mmu_flush_pending = false;
	}

	/* Revoke all host mirror PTEs (including BAR1 sub-aperture and shadow fetch
	 * tables) and flush physical GPU TLB before freeing DMA pages (Astra #9, PR #4). */
	mutex_lock(&m->pt_lock);
	mdev_revoke_shadows_locked(m, true);
	{
		struct vgpu_bar1_slot bslot;
		bool bar1_wr_ok = true;
		if (mdev_bar1_slot_info(d, m->bar1_slot, &bslot)) {
			memset(m->bar1_pd0_cache, 0, (size_t)bslot.pd0_bytes);
			memset(m->bar1_pt_hash, 0, (size_t)bslot.pd0_bytes);
			if (vgpu_rs_phys_vram_rw(d, bslot.pd0_pa, m->bar1_pd0_cache,
						 (size_t)bslot.pd0_bytes, true) != 0)
				bar1_wr_ok = false;
		}
		if (!bar1_wr_ok)
			WRITE_ONCE(m->teardown_quarantined, true);
	}
	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	list_for_each_entry(pt, &m->pt_list, lnode) {
		if (pt->cpu)
			memset(pt->cpu, 0, 4096);
	}
	wmb();
	if (m->rel_fsm) {
		u32 st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_PREEMPT_CONFIRMED) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_MARK_LEAVES_CLEARED, 1) != VGPU_OK) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				WRITE_ONCE(m->teardown_quarantined, true);
			}
		} else if (st < VGPU_REL_STATE_LEAVES_CLEARED || st == VGPU_REL_STATE_QUARANTINED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
		}
	}
	{
		bool inv_ok = (!m->teardown_quarantined &&
			       !READ_ONCE(d->pf_fatal_reset) &&
			       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			       mdev_flush_phys_mmu(d) == 0);
		unsigned long bflags;

		spin_lock_irqsave(&m->bar1_sync_lock, bflags);
		(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, inv_ok ? 1u : 0u);
		spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
		if (!inv_ok)
			WRITE_ONCE(m->teardown_quarantined, true);
		if (m->rel_fsm) {
			if (vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_LEAVES_CLEARED) {
				if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_INVALIDATE,
						      inv_ok ? 1u : 0u) != VGPU_OK)
					WRITE_ONCE(m->teardown_quarantined, true);
			}
			if (vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_TLB_INVALIDATED) {
				if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_VAS_FREED,
						      (!m->teardown_quarantined && inv_ok) ? 1u : 0u) != VGPU_OK)
					WRITE_ONCE(m->teardown_quarantined, true);
			}
		}
	}

	if (m->teardown_quarantined ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm))) {
		pr_err("vgpu_rs[vm%u]: teardown quarantined (unconfirmed GPU drain/TLB flush or PF stop) — retaining DMA mappings to prevent UAF\n",
		       m->vm_id);
		mutex_unlock(&m->pt_lock);
		return;
	}

	list_for_each_entry_safe(pt, pt_tmp, &m->pt_list, lnode) {
		hlist_del(&pt->hnode);
		list_del(&pt->lnode);
		mdev_pt_free_shadow_root(d, pt);
		if (pt->cpu)
			dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
		kfree(pt->gcopy);
		kfree(pt);
	}
	/* Dispose all active/confirmed/unresolved shadow channels BEFORE freeing
	 * the shared shadow_pd0 page so no shadow detach ever touches freed memory. */
	mdev_dispose_all_shadows_locked(m, true, true);
	if (m->shadow_pd0_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, m->shadow_pd0_cpu, m->shadow_pd0_dma);
		m->shadow_pd0_cpu = NULL;
		m->shadow_pd0_dma = 0;
		kfree(m->shadow_pd0_qnode);
		m->shadow_pd0_qnode = NULL;
		bitmap_zero(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
	}
	{
		struct vgpu_ce_staged_pre *spre, *spre_tmp;
		list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
			list_del(&spre->lnode);
			kfree(spre->old_data);
			kfree(spre->data);
			kfree(spre);
		}
	}
	m->pt_node_count = 0;
	m->has_sys_pt = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	{
		unsigned long dflags;
		spin_lock_irqsave(&m->dirty_pt_lock, dflags);
		m->dirty_pt_cnt = 0;
		m->pt_full_resync = true;
		spin_unlock_irqrestore(&m->dirty_pt_lock, dflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
	mutex_unlock(&m->pt_lock);

	mutex_lock(&m->pin_lock);
	list_for_each_entry_safe(pe, pe_tmp, &m->pin_list, lnode) {
		hlist_del(&pe->hnode);
		list_del(&pe->lnode);
		dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pe->page);
		vfio_unpin_pages(&m->vdev, pe->iova, 1);
		kfree(pe);
	}
	m->pin_count = 0;
	list_for_each_entry_safe(re, re_tmp, &m->run_list, lnode) {
		u32 off = 0;
		hlist_del(&re->hnode);
		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		while (off < re->npages) {
			u32 step = min_t(u32, re->npages - off, 512u);
			vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
			off += step;
		}
		kfree(re->pages);
		kfree(re);
	}
	m->run_count = 0;
	list_for_each_entry_safe(ce, ce_tmp, &m->contig_list, lnode) {
		list_del(&ce->lnode);
		if (ce->cpu)
			dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
		kfree(ce);
	}
	m->contig_buf_count = 0;
	list_for_each_entry_safe(me, me_tmp, &m->meta_pin_list, lnode) {
		hlist_del(&me->hnode);
		list_del(&me->lnode);
		vfio_unpin_pages(&m->vdev, me->iova, 1);
		kfree(me);
	}
	m->meta_pin_count = 0;
	mutex_unlock(&m->pin_lock);
	if (m->rel_fsm && vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_VAS_FREED) {
		if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_MARK_SYS_UNPINNED, 1) != VGPU_OK) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
		}
	}
}

int mdev_pin_gpa_ex(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma,
			   bool *out_in_2m_run, bool record_alloc)
{
	struct vgpu_rs_dev *d = m->parent;
	u64 iova = gpa & ~0xfffULL;
	u64 pg_off = gpa & 0xfffULL;
	u64 base2m = iova & ~0x1fffffULL;
	u32 rbkt = (u32)(((base2m >> 21) ^ (base2m >> 29)) & 255ULL);
	u32 bkt = (u32)((iova >> 12) & 1023u);
	struct vgpu_run_entry *re;
	struct vgpu_pin_entry *pe;
	struct page *pg = NULL;
	dma_addr_t dma;
	int rc;

	if (atomic_read(&m->open_count) <= 0 ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return -ENODEV;

	mutex_lock(&m->pin_lock);
	/* Reject new pins overlapping an active VFIO unmap invalidation window (Astra R8 #10). */
	if (m->unmap_inval_active &&
	    mdev_interval_overlaps(iova, iova + PAGE_SIZE,
				   m->unmap_inval_lo, m->unmap_inval_hi)) {
		mutex_unlock(&m->pin_lock);
		return -EBUSY;
	}
	/* Fast path 1: O(1) hit in aligned 2 MiB coalesced IOMMU run cache */
	hlist_for_each_entry(re, &m->run_ht[rbkt], hnode) {
		if (re->iova == base2m && re->npages == 512u) {
			if (record_alloc && m->rpc_alloc_inflight)
				mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
			*out_dma = (u64)re->dma + (gpa - base2m);
			if (out_in_2m_run)
				*out_in_2m_run = true;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}
	/* Fast path 2: O(1) hit in 4 KiB fallback page cache */
	hlist_for_each_entry(pe, &m->pin_ht[bkt], hnode) {
		if (pe->iova == iova) {
			if (record_alloc && m->rpc_alloc_inflight)
				mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
			*out_dma = (u64)pe->dma + pg_off;
			if (out_in_2m_run)
				*out_in_2m_run = false;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}

	/* Slow path A: lazily pin and IOMMU-coalesce the enclosing aligned 2 MiB
	 * guest RAM block via dma_map_sgtable so AMD-Vi/VT-d installs a single
	 * contiguous ascending 2 MiB IOVA (and 2 MiB IOMMU hugepage on THP RAM).
	 * Skip 2 MiB coalescing if the enclosing 2 MiB block overlaps an active
	 * VFIO unmap invalidation window (fall through to 4 KiB pin, Astra R8 #10). */
	if (!(m->unmap_inval_active &&
	      mdev_interval_overlaps(base2m, base2m + (2ULL << 20),
				     m->unmap_inval_lo, m->unmap_inval_hi))) {
		struct page **pages = kmalloc_array(512u, sizeof(struct page *), GFP_KERNEL);
		u32 pinned = 0;

		if (pages) {
			while (pinned < 512u) {
				rc = vfio_pin_pages(&m->vdev, base2m + ((u64)pinned << 12),
						    512u - pinned,
						    IOMMU_READ | IOMMU_WRITE,
						    pages + pinned);
				if (rc <= 0)
					break;
				pinned += (u32)rc;
			}
			if (pinned == 512u) {
				u32 drv_pinned = 0;

				while (drv_pinned < 512u) {
					if (mdev_acquire_drv_dma_pin(pages[drv_pinned]) != 0)
						break;
					drv_pinned++;
				}
				if (drv_pinned == 512u) {
					re = kzalloc(sizeof(*re), GFP_KERNEL);
					if (re) {
						rc = sg_alloc_table_from_pages(&re->sgt, pages, 512u, 0,
									       2UL << 20, GFP_KERNEL);
						if (!rc) {
							rc = dma_map_sgtable(&d->pdev->dev, &re->sgt,
									     DMA_BIDIRECTIONAL, 0);
							if (!rc) {
								dma = sg_dma_address(re->sgt.sgl);
								if (re->sgt.nents == 1 &&
								    sg_dma_len(re->sgt.sgl) == (2u << 20) &&
								    ((u64)dma & 0xfffULL) == 0ULL &&
								    ((u64)dma >> 56) == 0ULL) {
									re->iova = base2m;
									re->npages = 512u;
									re->pages = pages;
									re->dma = dma;
									hlist_add_head(&re->hnode, &m->run_ht[rbkt]);
									list_add_tail(&re->lnode, &m->run_list);
									m->run_count++;
									if (record_alloc && m->rpc_alloc_inflight)
										mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
									*out_dma = (u64)dma + (gpa - base2m);
									if (out_in_2m_run)
										*out_in_2m_run = true;
									mutex_unlock(&m->pin_lock);
									atomic64_inc(&m->prof_large_sys_ok);
									return 0;
								}
								dma_unmap_sgtable(&d->pdev->dev, &re->sgt,
										  DMA_BIDIRECTIONAL, 0);
							}
							sg_free_table(&re->sgt);
						}
						kfree(re);
					}
				}
				if (drv_pinned > 0u)
					mdev_release_drv_dma_pins(pages, drv_pinned);
			}
			if (pinned > 0)
				vfio_unpin_pages(&m->vdev, base2m, pinned);
			kfree(pages);
			atomic64_inc(&m->prof_large_sys_fallback);
		}
	}

	/* Slow path B: 4 KiB single-page fallback (e.g. near guest MMIO holes) */
	rc = vfio_pin_pages(&m->vdev, iova, 1, IOMMU_READ | IOMMU_WRITE, &pg);
	if (rc != 1 || !pg) {
		mutex_unlock(&m->pin_lock);
		return rc < 0 ? rc : -EFAULT;
	}
	rc = mdev_acquire_drv_dma_pin(pg);
	if (rc) {
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return rc;
	}
	dma = dma_map_page(&d->pdev->dev, pg, 0, PAGE_SIZE, DMA_BIDIRECTIONAL);
	if (dma_mapping_error(&d->pdev->dev, dma)) {
		mdev_release_drv_dma_pin(pg);
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return -EIO;
	}
	pe = kzalloc(sizeof(*pe), GFP_KERNEL);
	if (!pe) {
		dma_unmap_page(&d->pdev->dev, dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pg);
		vfio_unpin_pages(&m->vdev, iova, 1);
		mutex_unlock(&m->pin_lock);
		return -ENOMEM;
	}
	pe->iova = iova;
	pe->page = pg;
	pe->dma = dma;
	hlist_add_head(&pe->hnode, &m->pin_ht[bkt]);
	list_add_tail(&pe->lnode, &m->pin_list);
	m->pin_count++;
	if (record_alloc && m->rpc_alloc_inflight)
		mdev_rpc_note_alloc_sys_range_locked(m, iova, PAGE_SIZE);
	*out_dma = (u64)dma + pg_off;
	if (out_in_2m_run)
		*out_in_2m_run = false;
	mutex_unlock(&m->pin_lock);
	return 0;
}

int mdev_pin_gpa(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma)
{
	return mdev_pin_gpa_ex(m, gpa, out_dma, NULL, false);
}

int mdev_pin_gpa_alloc(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma)
{
	return mdev_pin_gpa_ex(m, gpa, out_dma, NULL, true);
}

static struct vgpu_contig_entry *mdev_alloc_contig_dma_entry(struct vgpu_rs_mdev *m, size_t size)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_contig_entry *ce;
	size_t alen;
	dma_addr_t dma = 0;
	void *cpu;

	if (size == 0 || size > (64u << 20))
		return NULL;
	alen = PAGE_ALIGN(size);
	if (alen < size)
		return NULL;

	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce)
		return NULL;
	cpu = dma_alloc_coherent(&d->pdev->dev, alen, &dma, GFP_KERNEL);
	if (!cpu) {
		kfree(ce);
		return NULL;
	}
	memset(cpu, 0, alen);
	ce->cpu = cpu;
	ce->dma = dma;
	ce->size = alen;
	mutex_lock(&m->pin_lock);
	if (m->contig_buf_count >= 512u) {
		mutex_unlock(&m->pin_lock);
		dma_free_coherent(&d->pdev->dev, alen, cpu, dma);
		kfree(ce);
		return NULL;
	}
	list_add_tail(&ce->lnode, &m->contig_list);
	m->contig_buf_count++;
	mutex_unlock(&m->pin_lock);
	return ce;
}

int mdev_pin_contig_or_dma(struct vgpu_rs_mdev *m, u64 gpa, u64 size,
				  const char *tag, bool record_alloc, u64 *out_dma)
{
	uint64_t first_pg = 0, npages = 0;
	u64 p;
	u64 pg_off = gpa & 0xfffULL;
	u64 hpa0 = 0;
	bool contig = true;
	int rc;

	/* Verified Rust/Kani page-span calculation (covers unaligned final page & overflow, Astra #10). */
	if (vgpu_page_span_count(gpa, size, &first_pg, &npages) != VGPU_OK ||
	    npages == 0 || npages > 65536ULL)
		return -EINVAL;

	/* Pin every page in the exact [first_pg .. last_pg] interval (Astra #10). */
	rc = mdev_pin_gpa_ex(m, first_pg, &hpa0, NULL, record_alloc);
	if (rc)
		return rc;
	for (p = 1ULL; p < npages; p++) {
		u64 hpa = 0;
		rc = mdev_pin_gpa_ex(m, first_pg + (p << 12), &hpa, NULL, record_alloc);
		if (rc)
			return rc;
		if (hpa != hpa0 + (p << 12))
			contig = false;
	}
	if (!contig) {
		struct vgpu_contig_entry *ce;
		if (size > (64ULL << 20))
			return -ENOMEM;
		ce = mdev_alloc_contig_dma_entry(m, (size_t)size);
		if (!ce) {
			/* Never fall back to non-contiguous hpa0 on allocation failure (Astra #10). */
			pr_warn("vgpu_rs[vm%u]: %s non-contig SYSMEM sz=0x%llx coherent alloc FAILED\n",
				m->vm_id, tag, size);
			return -ENOMEM;
		}
		/* Copy existing guest bytes into coherent bounce buffer */
		if (atomic_read(&m->open_count) > 0)
			(void)vfio_dma_rw(&m->vdev, gpa, ce->cpu, (size_t)size, false);
		*out_dma = (u64)ce->dma;
		return 0;
	}
	*out_dma = hpa0 + pg_off;
	return 0;
}

/* Unified checked drain & teardown sequence shared by reset, implicit driver
 * reload, VFIO close, and final mdev remove (Astra Round-2 #4 & R6 #4):
 * Returns true iff admission closed, active hw ops drained, root clients freed,
 * and unpin completed cleanly without quarantine; returns false on drain timeout
 * or quarantine so callers (reset/reload) do NOT perform destructive cleanup. */
bool mdev_quiesce_and_unpin(struct vgpu_rs_mdev *m, bool restart_session)
{
	bool freed_ok = true;
	bool clean_ok = false;
	u32 st;

	mutex_lock(&m->chan_lock);
	if (m->rel_fsm) {
		st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_QUARANTINED || m->teardown_quarantined) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
			mutex_unlock(&m->chan_lock);
			return false;
		}
		if (st == VGPU_REL_STATE_SYS_UNPINNED) {
			if (restart_session &&
			    vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
				(void)vgpu_release_init(m->rel_fsm, m->vm_id, m->generation,
							m->slice.base, m->slice.size);
			}
			mutex_unlock(&m->chan_lock);
			return true;
		}
		if (st == VGPU_REL_STATE_ACTIVE) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CLOSE_ADMISSION, 1u) != VGPU_OK) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				WRITE_ONCE(m->teardown_quarantined, true);
			}
		} else if (st != VGPU_REL_STATE_ADMISSION_CLOSED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
		}
	}
	mutex_unlock(&m->chan_lock);

	/* Drain any doorbell or MMU-invalidate/BAR1 op that entered before admission closed;
	 * on timeout, quarantine and RETURN false IMMEDIATELY with NO destructive root FREE,
	 * channel clearing, BAR1 revocation, or pin release (Astra R5 #4 & R6 #4). */
	if (wait_event_timeout(m->doorbell_wq, READ_ONCE(m->active_doorbells) == 0u,
			       msecs_to_jiffies(5000)) == 0) {
		bool still_active = false;
		mutex_lock(&m->chan_lock);
		if (m->active_doorbells != 0u) {
			still_active = true;
			pr_err("vgpu_rs[vm%u]: teardown timed out waiting for %u active hw ops — quarantining without destructive cleanup\n",
			       m->vm_id, m->active_doorbells);
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
		}
		mutex_unlock(&m->chan_lock);
		if (still_active)
			return false;
	}

	/* Drop chan_lock while GSP-RM frees host root clients (admission is already
	 * closed and all in-flight doorbells drained). */
	freed_ok = guest_free_all_root_clients(m);

	mutex_lock(&m->chan_lock);
	if (m->rel_fsm) {
		st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_ADMISSION_CLOSED) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_PREEMPT,
					      freed_ok ? 1u : 0u) != VGPU_OK || !freed_ok) {
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				WRITE_ONCE(m->teardown_quarantined, true);
			}
		} else if (st < VGPU_REL_STATE_PREEMPT_CONFIRMED ||
			   st == VGPU_REL_STATE_QUARANTINED) {
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
		}
		if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
			WRITE_ONCE(m->teardown_quarantined, true);
	}
	mdev_unpin_all_locked(m);
	if (restart_session && !m->teardown_quarantined && m->rel_fsm &&
	    vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
		(void)vgpu_release_init(m->rel_fsm, m->vm_id, m->generation,
					m->slice.base, m->slice.size);
	}
	clean_ok = !m->teardown_quarantined &&
		   (!m->rel_fsm || vgpu_release_is_quarantined(m->rel_fsm) == 0u);
	mutex_unlock(&m->chan_lock);
	return clean_ok;
}

/* Reopen admission ONLY AFTER caller finishes BAR1/TSG/queue cleanup, and report
 * whether admission actually reopened cleanly (Astra R7/R9 #4). */
bool mdev_restart_admission_after_reset(struct vgpu_rs_mdev *m)
{
	bool reopened;

	mutex_lock(&m->chan_lock);
	if (!m->teardown_quarantined && !READ_ONCE(m->parent->pf_fatal_reset) &&
	    m->rel_fsm && vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
		(void)vgpu_release_init(m->rel_fsm, m->vm_id, m->generation,
					m->slice.base, m->slice.size);
	}
	reopened = !m->teardown_quarantined && !READ_ONCE(m->parent->pf_fatal_reset) &&
		   (!m->rel_fsm || vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_ACTIVE);
	mutex_unlock(&m->chan_lock);
	return reopened;
}

/* -------------------------------------------------------------------------
 * VFIO device operations (Linux 7.0 emulated IOMMU mdev)
 * ------------------------------------------------------------------------- */

static int vgpu_vfio_init(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);

	INIT_WORK(&m->shadow_rescan_work, mdev_shadow_rescan_work_fn);
	return 0;
}

static void vgpu_vfio_release(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);

	kvfree(m->bar0_model);
	m->bar0_model = NULL;
	kvfree(m->hmap);
	m->hmap = NULL;
	kvfree(m->tmap);
	m->tmap = NULL;
	kvfree(READ_ONCE(m->rel_fsm));
	WRITE_ONCE(m->rel_fsm, NULL);
	kvfree(m->fence_q);
	m->fence_q = NULL;
	kvfree(m->bar1_scratch);
	m->bar1_scratch = NULL;
	kvfree(m->vas_scratch);
	m->vas_scratch = NULL;
	kvfree(m->ce_batch_state);
	m->ce_batch_state = NULL;
	kvfree(m->ce_orig_scratch);
	m->ce_orig_scratch = NULL;
	m->ce_orig_scratch_dw = 0;
	kvfree(m->rpc_req_buf);
	kvfree(m->rpc_tx_host_buf);
	kvfree(m->rpc_rsp_buf);
	kvfree(m->rpc_frame_buf);
	vgpu_split_release(m);
	kfree(m->q_ptes);
}

static int vgpu_vfio_open(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;

	mutex_lock(&m->chan_lock);
	WRITE_ONCE(m->rescan_work_stop, false);
	if (m->teardown_quarantined ||
	    !d || READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING ||
	    (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u)) {
		mutex_unlock(&m->chan_lock);
		return -EIO;
	}
	if (m->rel_fsm) {
		u32 st = vgpu_release_state(m->rel_fsm);
		if (st == VGPU_REL_STATE_SYS_UNPINNED &&
		    vgpu_release_can_restart_same_owner(m->rel_fsm) == 1u) {
			(void)vgpu_release_init(m->rel_fsm, m->vm_id, m->generation,
						m->slice.base, m->slice.size);
		} else if (st != VGPU_REL_STATE_ACTIVE) {
			mutex_unlock(&m->chan_lock);
			return -EBUSY;
		}
	}
	mutex_unlock(&m->chan_lock);

	if (atomic_inc_return(&m->open_count) == 1) {
		unsigned long flags;

		mutex_lock(&m->chan_lock);
		if (m->fence_q)
			(void)vgpu_fence_queue_reset(m->fence_q);
		memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
		memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
		m->mmu_flush_pending = false;
		mutex_unlock(&m->chan_lock);
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_reset(m->bar0_model);
		m->pending_gb202_cot = false;
		WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
		WRITE_ONCE(m->reset_done_gen, m->reset_req_gen);
		WRITE_ONCE(m->reset_ok_gen, m->reset_req_gen);
		m->reset_quarantined = false;
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		WRITE_ONCE(m->queue_linked, false);
		m->emul_golden_hc = 0;
		m->emul_golden_ho = 0;
		vgpu_split_state_reset(m);
		m->xp_cya1_init = false;
		atomic_set(&m->doorbell_seen, 0);
		spin_lock_irqsave(&m->bar_root_lock, flags);
		m->bar1_revoked = false;
		m->bar1_pd3e = 0;
		m->bar2_pd3e = 0;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, flags);
		spin_lock_irqsave(&m->bar1_sync_lock, flags);
		(void)vgpu_bar1_sync_init(&m->bar1_sync);
		(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
		spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
		/* Reset BAR1 PT dirty-marking policy state for this open. */
		WRITE_ONCE(m->bar1_pt_last_mark_ns, 0);
		atomic_set(&m->bar1_pt_inval_seen, 0);
		m->rpc_count = 0;
		m->gsp_thread = kthread_run(vgpu_rs_gsp_thread, m,
					    "vgpu_rs_vm%u", m->vm_id);
		if (IS_ERR(m->gsp_thread)) {
			int rc = PTR_ERR(m->gsp_thread);
			m->gsp_thread = NULL;
			atomic_dec(&m->open_count);
			return rc;
		}
		pr_info("vgpu_rs[vm%u]: VFIO open (slice=[0x%llx..0x%llx) %llu MiB)\n",
			m->vm_id, m->slice.base, m->slice.base + m->slice.size,
			m->slice.size >> 20);
		pr_info("vgpu_rs[vm%u]: BAR1 PT dirty-marking mode=%d (0=never, 1=event-driven, 2=always) period_us=%d\n",
			m->vm_id, READ_ONCE(vgpu_bar1_pt_dirty_mode),
			READ_ONCE(vgpu_bar1_pt_dirty_period_us));
	}
	return 0;
}

enum vgpu_vm_iso_result {
	VGPU_VM_ISO_ISOLATED = 0,
	VGPU_VM_ISO_NEED_PF_STOP = 1,
	VGPU_VM_ISO_PF_STOP_ACTIVE = 2,
};

/* Revoke a single VM's BAR1 PD0 slot and all mirrored VAS page tables, then
 * issue a physical MMU flush and recheck the PF-stop latch.
 * Caller MUST hold chan_lock -> pt_lock -> pin_lock (PR #4 M2). */
static bool mdev_revoke_vm_hw_mappings_locked(struct vgpu_rs_mdev *m,
					      bool revoke_active_shadows)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt;
	struct vgpu_bar1_slot bslot;
	bool bar1_wr_ok = true;
	bool flush_ok;
	unsigned long bflags;

	lockdep_assert_held(&m->chan_lock);
	lockdep_assert_held(&m->pt_lock);
	lockdep_assert_held(&m->pin_lock);

	if (mdev_bar1_slot_info(d, m->bar1_slot, &bslot)) {
		memset(m->bar1_pd0_cache, 0, (size_t)bslot.pd0_bytes);
		memset(m->bar1_pt_hash, 0, (size_t)bslot.pd0_bytes);
		if (vgpu_rs_phys_vram_rw(d, bslot.pd0_pa, m->bar1_pd0_cache,
					 (size_t)bslot.pd0_bytes, true) != 0)
			bar1_wr_ok = false;
	}
	if (!bar1_wr_ok)
		WRITE_ONCE(m->teardown_quarantined, true);

	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	list_for_each_entry(pt, &m->pt_list, lnode) {
		if (pt->cpu)
			memset(pt->cpu, 0, 4096);
		pt->dirty = true;
		pt->child_dirty = true;
		pt->hash_valid = false;
	}
	WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
	mdev_revoke_shadows_locked(m, revoke_active_shadows);
	wmb();

	flush_ok = (!READ_ONCE(d->pf_fatal_reset) &&
		    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
		    mdev_flush_phys_mmu(d) == 0);
	if (flush_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL))
		flush_ok = false;
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, flush_ok ? 1u : 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
	if (!flush_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		WRITE_ONCE(m->teardown_quarantined, true);
	}
	mdev_mark_pt_full_resync(m);

	return bar1_wr_ok && flush_ok &&
	       !READ_ONCE(d->pf_fatal_reset) &&
	       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
}

static bool mdev_hdma_overlaps_unmap_locked(struct vgpu_rs_mdev *m,
					    u64 hdma, u64 len,
					    u64 rel_lo, u64 rel_hi)
{
	struct vgpu_pin_entry *pe;
	struct vgpu_run_entry *re;
	u64 h_hi;

	lockdep_assert_held(&m->pin_lock);
	if (!len || hdma > U64_MAX - len)
		return true;
	h_hi = hdma + len;
	list_for_each_entry(pe, &m->pin_list, lnode) {
		if (pe->iova >= rel_lo && pe->iova < rel_hi) {
			u64 p_lo = (u64)pe->dma;
			u64 p_hi = p_lo + PAGE_SIZE;
			if (hdma < p_hi && p_lo < h_hi)
				return true;
		}
	}
	list_for_each_entry(re, &m->run_list, lnode) {
		u64 r_end = re->iova + ((u64)re->npages << 12);
		if (re->iova < rel_hi && r_end > rel_lo) {
			u64 d_lo = (u64)re->dma;
			u64 d_hi = d_lo + ((u64)re->npages << 12);
			if (hdma < d_hi && d_lo < h_hi)
				return true;
		}
	}
	return false;
}

/* Selective partial-unmap revocation (Astra PR #4 Round-2 #5):
 * Clears ONLY host mirror PTEs whose host DMA falls inside the unmapped
 * [rel_lo .. rel_hi) pin/run envelope (plus any guest_sys PT page living inside
 * [rel_lo .. rel_hi)), while preserving ALL VRAM translations, ALL unrelated
 * SYSMEM translations, and ALL surviving channels' private shadow fetch subtrees
 * so unrelated in-flight virtual transfers complete uninterrupted! */
static bool mdev_revoke_unmapped_ptes_locked(struct vgpu_rs_mdev *m,
					     u64 rel_lo, u64 rel_hi)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt;
	struct vgpu_ce_shadow_chan *sc;
	u64 cleared_ptes = 0ULL;
	u32 surviving_sh = 0u, ci;
	bool cleared_upper_dir = false;
	bool flush_ok;

	lockdep_assert_held(&m->chan_lock);
	lockdep_assert_held(&m->pt_lock);
	lockdep_assert_held(&m->pin_lock);

	list_for_each_entry(pt, &m->pt_list, lnode) {
		u8 glvl = pt->level & 0x7fu;
		u64 *ents = (u64 *)pt->cpu;

		if (!ents)
			continue;
		if (pt->guest_sys && (pt->guest_pa & ~0xfffULL) >= rel_lo &&
		    (pt->guest_pa & ~0xfffULL) < rel_hi) {
			memset(ents, 0, 4096);
			pt->gcopy_valid = false;
			pt->dirty = true;
			pt->child_dirty = true;
			pt->hash_valid = false;
			mdev_propagate_child_dirty(pt);
			if ((glvl >= 1u && glvl <= 3u) || glvl == 6u)
				cleared_upper_dir = true;
			cleared_ptes++;
			continue;
		}
		if (glvl == 4u || glvl == 5u) {
			u32 cnt = (glvl == 4u) ? 512u : 32u;
			u64 leaf_sz = (glvl == 4u) ? 0x1000ULL : 0x10000ULL;
			u32 idx;
			bool touched = false;
			bool is_v3 = mdev_is_v3(m);

			for (idx = 0; idx < cnt; idx++) {
				u64 e = ents[idx];
				if ((e & 1ULL) != 0ULL && ((e >> 1) & 3ULL) >= 2ULL) {
					u64 hdma = is_v3
						? (e & 0x000ffffffffff000ULL)
						: (((e >> 8) & 0x0fffffffffffULL) << 12);
					if (mdev_hdma_overlaps_unmap_locked(m, hdma, leaf_sz,
									    rel_lo, rel_hi)) {
						ents[idx] = 0ULL;
						touched = true;
						cleared_ptes++;
					}
				}
			}
			if (touched) {
				pt->dirty = true;
				pt->hash_valid = false;
				mdev_propagate_child_dirty(pt);
			}
		} else if (glvl == 0u) {
			u32 idx;
			bool touched = false;
			bool is_v3 = mdev_is_v3(m);

			for (idx = 0; idx < 512u; idx += 2u) {
				u64 e = ents[idx];
				if ((e & 1ULL) != 0ULL && ((e >> 1) & 3ULL) >= 2ULL) {
					u64 hdma = is_v3
						? (e & 0x000ffffffffff000ULL)
						: (((e >> 8) & 0x0fffffffffffULL) << 12);
					if (mdev_hdma_overlaps_unmap_locked(m, hdma, 2ULL << 20,
									    rel_lo, rel_hi)) {
						ents[idx] = 0ULL;
						touched = true;
						cleared_ptes++;
					}
				}
			}
			if (touched) {
				pt->dirty = true;
				pt->hash_valid = false;
				mdev_propagate_child_dirty(pt);
			}
		}
	}
	/* Refresh active shadowed channels' private PD1/PD2/PD3(/PD4) copies from the
	 * freshly-cleared shared directories under chan_lock -> pt_lock BEFORE
	 * the hardware MMU flush & backing release so removing a SYS-backed upper
	 * directory can never leave stale private directory entries reachable,
	 * while preserving adjacent unrelated translations and the immutable host
	 * shadow subtree (Astra PR #4 Round-3 #2). */
	if (cleared_upper_dir || cleared_ptes > 0ULL) {
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
		list_for_each_entry(pt, &m->pt_list, lnode) {
			if (!pt->priv_vas_installed)
				continue;
			if (mdev_pt_sync_shared_shadow_root_locked(m, pt, pt->priv_is_v3, true) != 0)
				vgpu_ce_shadow_clear_shared_guest_vas(pt->priv_is_v3,
								      pt->priv_pd4_cpu,
								      pt->priv_pd3_cpu,
								      pt->priv_pd2_cpu,
								      pt->priv_pd1_cpu);
		}
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			if (!ch->active || !ch->shadow || !ch->shadow->priv_vas_installed)
				continue;
			if (!m->shadow_pd0_cpu)
				vgpu_ce_shadow_clear_guest_vas(ch->shadow);
		}
	}
	list_for_each_entry(sc, &m->shadow_confirmed_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	list_for_each_entry(sc, &m->shadow_unresolved_free, lnode)
		mdev_shadow_clear_hw_maps(sc);
	atomic_inc(&m->va_tlb_gen);
	dma_wmb();
	wmb();

	flush_ok = (!READ_ONCE(d->pf_fatal_reset) &&
		    READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
		    mdev_flush_phys_mmu(d) == 0);
	if (flush_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL))
		flush_ok = false;
	if (!flush_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		WRITE_ONCE(m->teardown_quarantined, true);
	} else {
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].active && m->chans[ci].shadow)
				surviving_sh++;
		}
		vgpu_fault_note_partial_unmap_survived(surviving_sh, cleared_ptes);
	}
	return flush_ok &&
	       !READ_ONCE(d->pf_fatal_reset) &&
	       READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_RUNNING;
}

/* Shared VM-local isolation sequence (PR #4 M2):
 * Attempts to isolate ONLY this VM (close admission, drain doorbells/ALLOCs,
 * synchronously FREE all VM root clients in GSP-RM, revoke BAR1/VAS mirrors,
 * flush physical MMU) so a locally quarantined VM does not halt healthy
 * sibling VMs. Escalates cleanly to PF-wide stop on any unconfirmed step or
 * concurrent PF stop. Caller MUST hold NO per-mdev locks. */
static enum vgpu_vm_iso_result mdev_isolate_vm_local(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	bool roots_freed;
	bool revoked_ok;
	u32 ci;

	if (!d)
		return VGPU_VM_ISO_NEED_PF_STOP;

	mutex_lock(&m->chan_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&m->chan_lock);
		return VGPU_VM_ISO_PF_STOP_ACTIVE;
	}
	if (m->rel_fsm)
		(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
	WRITE_ONCE(m->teardown_quarantined, true);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		if (m->chans[ci].pending_submit_seq != 0ULL)
			m->chans[ci].pending_submit_canceled = true;
	}
	mutex_unlock(&m->chan_lock);

	if (wait_event_timeout(m->doorbell_wq,
			       READ_ONCE(m->active_doorbells) == 0u,
			       msecs_to_jiffies(5000)) == 0 &&
	    READ_ONCE(m->active_doorbells) != 0u)
		return VGPU_VM_ISO_NEED_PF_STOP;

	if (wait_event_timeout(m->alloc_wq,
			       !READ_ONCE(m->rpc_alloc_inflight),
			       msecs_to_jiffies(5000)) == 0 &&
	    READ_ONCE(m->rpc_alloc_inflight))
		return VGPU_VM_ISO_NEED_PF_STOP;

	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return VGPU_VM_ISO_PF_STOP_ACTIVE;

	roots_freed = guest_free_all_root_clients(m);
	if (!roots_freed)
		return VGPU_VM_ISO_NEED_PF_STOP;

	mutex_lock(&m->chan_lock);
	for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
		struct vgpu_guest_chan *ch = &m->chans[ci];
		unsigned long pflags;

		if (!ch->active)
			continue;
		mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
		(void)vgpu_chan_submit_deactivate(&ch->submit);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		ch->active = false;
		ch->inst_base = 0;
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	{
		unsigned long pflags;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		m->chan_hi_water = 0;
		bitmap_zero(m->inst_pdb_bloom, 4096);
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	revoked_ok = mdev_revoke_vm_hw_mappings_locked(m, true);
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);

	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return VGPU_VM_ISO_PF_STOP_ACTIVE;
	if (!revoked_ok)
		return VGPU_VM_ISO_NEED_PF_STOP;
	if (vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS))
		return VGPU_VM_ISO_NEED_PF_STOP;

	pr_info("vgpu_rs[vm%u]: isolated quarantined VM locally (siblings unaffected) before DMA release\n",
		m->vm_id);
	return VGPU_VM_ISO_ISOLATED;
}

/* Finalize any DMA mappings or pins left behind after a quarantined
 * mdev_quiesce_and_unpin() INSIDE vgpu_vfio_close() while VFIO is still
 * attached (allowing vfio_unpin_pages()) and holds a live THIS_MODULE ref.
 * Attempts VM-local isolation first so healthy siblings survive local VM
 * quarantine, escalating to PF-wide stop only when local isolation is
 * unconfirmed or PF stop is already active (Astra R12 #10 & PR #4 M2). */
static void mdev_finalize_quarantined_close(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_meta_pin_entry *me, *me_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;
	struct vgpu_ce_staged_pre *spre, *spre_tmp;
	enum vgpu_vm_iso_result iso_res;
	bool has_residual;
	bool allow_dma_release;
	bool owner_ok = true;
	u64 discharged_pins = 0ULL;

	if (!d)
		return;

	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	has_residual = !list_empty(&m->pt_list) ||
		       !list_empty(&m->pin_list) ||
		       !list_empty(&m->run_list) ||
		       !list_empty(&m->meta_pin_list) ||
		       !list_empty(&m->contig_list) ||
		       m->shadow_pd0_cpu != NULL ||
		       m->shadow_pd0_qnode != NULL ||
		       mdev_has_any_shadow_locked(m);
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);
	if (!has_residual)
		return;

	iso_res = mdev_isolate_vm_local(m);
	if (iso_res == VGPU_VM_ISO_ISOLATED) {
		allow_dma_release = true;
		vgpu_fault_note_iso_outcome(m->vm_id, true, false, false);
	} else {
		bool suppressed = false;
		allow_dma_release = mdev_wait_or_run_pf_stop(d);
		if (allow_dma_release &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS)) {
			/* Real PF emergency stop ALREADY executed on hardware; suppress its
			 * confirmation to test persistent quarantine retention + VFIO pin discharge. */
			allow_dma_release = false;
			suppressed = true;
		}
		vgpu_fault_note_iso_outcome(m->vm_id, false, true, suppressed);
		if (!allow_dma_release) {
			owner_ok = mdev_quarantine_ensure_owner(d);
			WARN_ON_ONCE(!owner_ok);
		}
	}

	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);

	/* Final PF-stop recheck: if another sibling initiated PF stop between
	 * VM-local isolation and lock acquisition, synchronize with PF stop! */
	if (allow_dma_release && iso_res == VGPU_VM_ISO_ISOLATED &&
	    (READ_ONCE(d->pf_fatal_reset) ||
	     READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)) {
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->pt_lock);
		mutex_unlock(&m->chan_lock);
		allow_dma_release = mdev_wait_or_run_pf_stop(d);
		if (!allow_dma_release) {
			owner_ok = mdev_quarantine_ensure_owner(d);
			WARN_ON_ONCE(!owner_ok);
		}
		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pt_lock);
		mutex_lock(&m->pin_lock);
	}

	list_for_each_entry_safe(pt, pt_tmp, &m->pt_list, lnode) {
		hlist_del(&pt->hnode);
		list_del(&pt->lnode);
		pt->meta_pin = NULL;
		if (allow_dma_release) {
			mdev_pt_free_shadow_root(d, pt);
			if (pt->cpu)
				dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
			kfree(pt->gcopy);
			kfree(pt);
		} else if (owner_ok) {
			mdev_quarantine_pt_entry(pt);
		}
	}
	/* Detach and dispose/quarantine all channel shadow references BEFORE freeing
	 * or quarantining m->shadow_pd0_cpu so detach never writes freed memory. */
	mdev_dispose_all_shadows_locked(m, allow_dma_release, owner_ok);
	if (m->shadow_pd0_cpu) {
		if (allow_dma_release) {
			dma_free_coherent(&d->pdev->dev, PAGE_SIZE, m->shadow_pd0_cpu, m->shadow_pd0_dma);
			m->shadow_pd0_cpu = NULL;
			m->shadow_pd0_dma = 0;
			kfree(m->shadow_pd0_qnode);
			m->shadow_pd0_qnode = NULL;
			bitmap_zero(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
		} else {
			/* Quarantine: hand off to reclaimable global quarantine list so any
			 * unquiesced GPU fetch never hits freed host memory and confirmed PF
			 * stop can reclaim the coherent allocation without leaking it. */
			struct vgpu_contig_entry *qce = m->shadow_pd0_qnode;
			m->shadow_pd0_qnode = NULL;
			if (owner_ok && qce) {
				qce->cpu = m->shadow_pd0_cpu;
				qce->dma = m->shadow_pd0_dma;
				qce->size = PAGE_SIZE;
				mdev_quarantine_contig_entry(qce);
			} else {
				kfree(qce);
			}
			m->shadow_pd0_cpu = NULL;
			m->shadow_pd0_dma = 0;
		}
	} else if (m->shadow_pd0_qnode) {
		kfree(m->shadow_pd0_qnode);
		m->shadow_pd0_qnode = NULL;
	}
	list_for_each_entry_safe(spre, spre_tmp, &m->ce_pre_overlays, lnode) {
		list_del(&spre->lnode);
		kfree(spre->old_data);
		kfree(spre->data);
		kfree(spre);
	}
	m->pt_node_count = 0;
	m->has_sys_pt = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	{
		unsigned long dflags;
		spin_lock_irqsave(&m->dirty_pt_lock, dflags);
		m->dirty_pt_cnt = 0;
		m->pt_full_resync = true;
		spin_unlock_irqrestore(&m->dirty_pt_lock, dflags);
	}
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);

	list_for_each_entry_safe(pe, pe_tmp, &m->pin_list, lnode) {
		hlist_del(&pe->hnode);
		list_del(&pe->lnode);
		if (allow_dma_release) {
			dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
			mdev_release_drv_dma_pin(pe->page);
			vfio_unpin_pages(&m->vdev, pe->iova, 1);
			kfree(pe);
		} else {
			vfio_unpin_pages(&m->vdev, pe->iova, 1);
			discharged_pins++;
			if (owner_ok)
				mdev_quarantine_pin_entry(pe);
		}
		if (m->pin_count > 0)
			m->pin_count--;
	}
	m->pin_count = 0;

	list_for_each_entry_safe(re, re_tmp, &m->run_list, lnode) {
		u32 off = 0;
		hlist_del(&re->hnode);
		list_del(&re->lnode);
		if (allow_dma_release) {
			dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
			sg_free_table(&re->sgt);
			if (re->pages && re->npages > 0u)
				mdev_release_drv_dma_pins(re->pages, re->npages);
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			kfree(re->pages);
			kfree(re);
		} else {
			while (off < re->npages) {
				u32 step = min_t(u32, re->npages - off, 512u);
				vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
				discharged_pins += step;
				off += step;
			}
			if (owner_ok)
				mdev_quarantine_run_entry(re);
		}
		if (m->run_count > 0)
			m->run_count--;
	}
	m->run_count = 0;

	list_for_each_entry_safe(ce, ce_tmp, &m->contig_list, lnode) {
		list_del(&ce->lnode);
		if (allow_dma_release) {
			if (ce->cpu)
				dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
			kfree(ce);
		} else if (owner_ok) {
			mdev_quarantine_contig_entry(ce);
		}
	}
	m->contig_buf_count = 0;
	/* Metadata pins are pure CPU read-only VFIO pins (zero GPU DMA mapping),
	 * so always discharge them cleanly on close (Astra PR #4 Round-5 #3). */
	list_for_each_entry_safe(me, me_tmp, &m->meta_pin_list, lnode) {
		hlist_del(&me->hnode);
		list_del(&me->lnode);
		vfio_unpin_pages(&m->vdev, me->iova, 1);
		discharged_pins++;
		kfree(me);
	}
	m->meta_pin_count = 0;
	if (!allow_dma_release)
		vgpu_fault_note_quarantine_stats(vgpu_ce_shadow_quarantined_bytes(), discharged_pins);

	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);
}

static void vgpu_vfio_close(struct vfio_device *vdev)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);

	if (atomic_dec_and_test(&m->open_count)) {
		mutex_lock(&m->chan_lock);
		WRITE_ONCE(m->rescan_work_stop, true);
		mutex_unlock(&m->chan_lock);
		cancel_work_sync(&m->shadow_rescan_work);
		if (m->gsp_thread) {
			kthread_stop(m->gsp_thread);
			m->gsp_thread = NULL;
		}
		if (vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_FORCE_QUARANTINE_CLOSE) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_ROOT_FREE_FAIL) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_MMU_FLUSH_FAIL) ||
		    vgpu_fault_peek(m->vm_id, m->generation, VGPU_FAULT_PF_STOP_SUPPRESS)) {
			mutex_lock(&m->chan_lock);
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
			mutex_unlock(&m->chan_lock);
		}
		mdev_quiesce_and_unpin(m, false);
		mdev_finalize_quarantined_close(m);
		mdev_clear_irqs(m);
		WRITE_ONCE(m->queue_linked, false);
		atomic_set(&m->doorbell_seen, 0);
		m->pending_rmargs_gpa = 0;
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		m->q_pte_count = 0;
		{
			u64 db_p50_us = 0, db_p99_us = 0, db_max_us = 0;
			vgpu_db_lat_percentiles_us(&m->prof_db_lat, &db_p50_us, &db_p99_us, &db_max_us);
			pr_info("vgpu_rs[vm%u]: PROF bar1=%lld(%lldms) bar3=%lld(%lldms) pramin=%lld(%lldms) direct_map=%s direct_rw=%lld(%lldms) pramin_rw=%lld(%lldms) win_moves=%lld db=%lld(%lldms p50=%lluus p99=%lluus max=%lluus) vas_fast=%lld vas_slow=%lld(%lldms full=%lld) ce=%lld(%lldms) shadow=(bytes=%llu peak_pb_dw=%u peak_gpe=%u stalls=%llu max_ret=%zu) mmu=%lld(%lldms) lg_sys=%lld/%lld bar1_marks=%lld (chg=%lld inv=%lld per=%lld alw=%lld)\n",
				m->vm_id,
				atomic64_read(&m->prof_bar1_ops), atomic64_read(&m->prof_bar1_ns) / 1000000LL,
				atomic64_read(&m->prof_bar3_ops), atomic64_read(&m->prof_bar3_ns) / 1000000LL,
				atomic64_read(&m->prof_pramin_ops), atomic64_read(&m->prof_pramin_ns) / 1000000LL,
				m->had_direct_map ? "yes" : "no",
				atomic64_read(&m->prof_direct_ops), atomic64_read(&m->prof_direct_ns) / 1000000LL,
				atomic64_read(&m->prof_pramin_rw_ops), atomic64_read(&m->prof_pramin_rw_ns) / 1000000LL,
				atomic64_read(&m->parent->pramin_window_moves),
				atomic64_read(&m->prof_db_ops), atomic64_read(&m->prof_db_ns) / 1000000LL,
				db_p50_us, db_p99_us, db_max_us,
				atomic64_read(&m->prof_vas_fast),
				atomic64_read(&m->prof_vas_slow), atomic64_read(&m->prof_vas_slow_ns) / 1000000LL,
				atomic64_read(&m->prof_full_resync),
				atomic64_read(&m->prof_ce_ops), atomic64_read(&m->prof_ce_ns) / 1000000LL,
				m->prof_shadow_copied_bytes, m->prof_shadow_peak_pb_dw,
				m->prof_shadow_peak_gpe, m->prof_shadow_stalls,
				m->prof_shadow_max_retained_bytes,
				atomic64_read(&m->prof_mmu_ops), atomic64_read(&m->prof_mmu_ns) / 1000000LL,
				atomic64_read(&m->prof_large_sys_ok), atomic64_read(&m->prof_large_sys_fallback),
				atomic64_read(&m->prof_bar1_marks),
				atomic64_read(&m->prof_bar1_mark_change),
				atomic64_read(&m->prof_bar1_mark_invalidate),
				atomic64_read(&m->prof_bar1_mark_period),
				atomic64_read(&m->prof_bar1_mark_always));
		}
		pr_info("vgpu_rs[vm%u]: VFIO close cleanly completed\n", m->vm_id);
	}
}

static ssize_t vgpu_vfio_read(struct vfio_device *vdev, char __user *buf,
			      size_t count, loff_t *ppos)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	u64 pos = (u64)*ppos;
	u32 region = (u32)(pos >> 40);
	u64 off = pos & ((1ULL << 40) - 1ULL);
	u8 tmp[8];

	if (region == VFIO_PCI_CONFIG_REGION_INDEX) {
		size_t n;
		if (off >= VGPU_MDEV_CFG_SIZE)
			return -EINVAL;
		n = min_t(size_t, count, VGPU_MDEV_CFG_SIZE - off);
		if (copy_to_user(buf, m->pci_cfg + off, n))
			return -EFAULT;
		*ppos += n;
		return n;
	}
	if (region == VFIO_PCI_BAR0_REGION_INDEX) {
		u64 bar0_sz = mdev_bar0_size(m);
		if (off + count > bar0_sz || count > sizeof(tmp))
			return -EINVAL;
		mdev_bar0_read(m, (u32)off, tmp, count);
		if (copy_to_user(buf, tmp, count))
			return -EFAULT;
		*ppos += count;
		return count;
	}
	if (region == VFIO_PCI_BAR1_REGION_INDEX || region == VFIO_PCI_BAR3_REGION_INDEX) {
		bool is_bar1 = (region == VFIO_PCI_BAR1_REGION_INDEX);
		u64 max_sz = is_bar1 ? VGPU_MDEV_BAR1_SIZE : VGPU_MDEV_BAR3_SIZE;
		if (off + count > max_sz || count > sizeof(tmp))
			return -EINVAL;
		memset(tmp, 0, count);
		mdev_bar_aperture_rw(m, is_bar1, off, tmp, count, false,
				     is_bar1 ? &m->prof_bar1_ops : &m->prof_bar3_ops,
				     is_bar1 ? &m->prof_bar1_ns : &m->prof_bar3_ns);
		if (copy_to_user(buf, tmp, count))
			return -EFAULT;
		*ppos += count;
		return count;
	}
	return -EINVAL;
}

static ssize_t vgpu_vfio_write(struct vfio_device *vdev, const char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	u64 pos = (u64)*ppos;
	u32 region = (u32)(pos >> 40);
	u64 off = pos & ((1ULL << 40) - 1ULL);
	u8 tmp[8];

	if (region == VFIO_PCI_CONFIG_REGION_INDEX) {
		size_t n;
		u8 kbuf[64];
		if (off >= VGPU_MDEV_CFG_SIZE)
			return -EINVAL;
		n = min_t(size_t, count, min_t(size_t, sizeof(kbuf), VGPU_MDEV_CFG_SIZE - off));
		if (copy_from_user(kbuf, buf, n))
			return -EFAULT;
		mdev_cfg_write_bytes(m, (loff_t)off, kbuf, n);
		*ppos += n;
		return n;
	}
	if (region == VFIO_PCI_BAR0_REGION_INDEX) {
		u64 bar0_sz = mdev_bar0_size(m);
		if (off + count > bar0_sz || count > sizeof(tmp))
			return -EINVAL;
		if (copy_from_user(tmp, buf, count))
			return -EFAULT;
		mdev_bar0_write(m, (u32)off, tmp, count);
		*ppos += count;
		return count;
	}
	if (region == VFIO_PCI_BAR1_REGION_INDEX || region == VFIO_PCI_BAR3_REGION_INDEX) {
		bool is_bar1 = (region == VFIO_PCI_BAR1_REGION_INDEX);
		u64 max_sz = is_bar1 ? VGPU_MDEV_BAR1_SIZE : VGPU_MDEV_BAR3_SIZE;
		if (off + count > max_sz || count > sizeof(tmp))
			return -EINVAL;
		if (copy_from_user(tmp, buf, count))
			return -EFAULT;
		mdev_bar_aperture_rw(m, is_bar1, off, tmp, count, true,
				     is_bar1 ? &m->prof_bar1_ops : &m->prof_bar3_ops,
				     is_bar1 ? &m->prof_bar1_ns : &m->prof_bar3_ns);
		*ppos += count;
		return count;
	}
	return -EINVAL;
}

static int vgpu_fill_region_info(struct vgpu_rs_mdev *m, struct vfio_region_info *info)
{
	struct vgpu_rs_dev *d = m->parent;

	info->cap_offset = 0;
	info->offset = (u64)info->index << 40;
	switch (info->index) {
	case VFIO_PCI_BAR0_REGION_INDEX:
		info->size = mdev_bar0_size(m);
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	case VFIO_PCI_BAR1_REGION_INDEX:
		info->size = VGPU_MDEV_BAR1_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		if (d && d->bar1_hw_ready && m->bar1_slot < d->bar1_max_slots &&
		    mdev_bar1_mmap_end(m, d) > mdev_bar1_mmap_start(m))
			info->flags |= VFIO_REGION_INFO_FLAG_MMAP | VFIO_REGION_INFO_FLAG_CAPS;
		return 0;
	case VFIO_PCI_BAR3_REGION_INDEX:
		info->size = VGPU_MDEV_BAR3_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	case VFIO_PCI_BAR2_REGION_INDEX:
	case VFIO_PCI_BAR4_REGION_INDEX:
	case VFIO_PCI_BAR5_REGION_INDEX:
	case VFIO_PCI_ROM_REGION_INDEX:
	case VFIO_PCI_VGA_REGION_INDEX:
		info->size = 0;
		info->flags = 0;
		return 0;
	case VFIO_PCI_CONFIG_REGION_INDEX:
		info->size = VGPU_MDEV_CFG_SIZE;
		info->flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
		return 0;
	default:
		return -EINVAL;
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
static int vgpu_vfio_get_region_info_caps(struct vfio_device *vdev,
					  struct vfio_region_info *info,
					  struct vfio_info_cap *caps)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	int rc = vgpu_fill_region_info(m, info);

	if (rc)
		return rc;
	if (info->index == VFIO_PCI_BAR1_REGION_INDEX &&
	    d && d->bar1_hw_ready && m->bar1_slot < d->bar1_max_slots &&
	    mdev_bar1_mmap_end(m, d) > mdev_bar1_mmap_start(m)) {
		u64 mmap_start = mdev_bar1_mmap_start(m);
		u64 mmap_end = mdev_bar1_mmap_end(m, d);
		struct {
			struct vfio_region_info_cap_sparse_mmap hdr;
			struct vfio_region_sparse_mmap_area area;
		} sparse = {
			.hdr = {
				.header = {
					.id = VFIO_REGION_INFO_CAP_SPARSE_MMAP,
					.version = 1,
				},
				.nr_areas = 1,
			},
			.area = {
				.offset = mmap_start,
				.size = mmap_end - mmap_start,
			},
		};
		rc = vfio_info_add_capability(caps, &sparse.hdr.header, sizeof(sparse));
		if (rc)
			return rc;
	}
	return 0;
}
#endif

static int vgpu_vfio_set_irqs(struct vgpu_rs_mdev *m, unsigned long arg)
{
	struct vfio_irq_set hdr;
	unsigned long minsz = offsetof(struct vfio_irq_set, data);
	s32 *fds = NULL;
	unsigned long flags;
	u32 i;

	if (copy_from_user(&hdr, (void __user *)arg, minsz))
		return -EFAULT;
	if (hdr.argsz < minsz || hdr.index >= VFIO_PCI_NUM_IRQS)
		return -EINVAL;
	if (hdr.flags & VFIO_IRQ_SET_DATA_NONE) {
		if (hdr.count == 0) {
			spin_lock_irqsave(&m->irq_lock, flags);
			if (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX)
				m->msix_enabled = false;
			else if (hdr.index == VFIO_PCI_MSI_IRQ_INDEX)
				m->msi_enabled = false;
			spin_unlock_irqrestore(&m->irq_lock, flags);
		}
		return 0;
	}
	if (!(hdr.flags & VFIO_IRQ_SET_DATA_EVENTFD))
		return 0;
	if (hdr.count == 0 || hdr.start >= VGPU_MDEV_MAX_IRQS ||
	    hdr.count > VGPU_MDEV_MAX_IRQS - hdr.start)
		return -EINVAL;
	if (hdr.argsz < minsz + hdr.count * sizeof(s32))
		return -EINVAL;

	fds = kmalloc_array(hdr.count, sizeof(s32), GFP_KERNEL);
	if (!fds)
		return -ENOMEM;
	if (copy_from_user(fds, (void __user *)(arg + minsz), hdr.count * sizeof(s32))) {
		kfree(fds);
		return -EFAULT;
	}

	for (i = 0; i < hdr.count; i++) {
		struct eventfd_ctx *efd = NULL, *old = NULL;
		u32 vec = hdr.start + i;

		if (fds[i] >= 0) {
			efd = eventfd_ctx_fdget(fds[i]);
			if (IS_ERR(efd)) {
				kfree(fds);
				return PTR_ERR(efd);
			}
		}
		spin_lock_irqsave(&m->irq_lock, flags);
		if (hdr.index == VFIO_PCI_INTX_IRQ_INDEX && vec == 0) {
			old = m->intx_efd;
			m->intx_efd = efd;
		} else if (hdr.index == VFIO_PCI_MSI_IRQ_INDEX && vec == 0) {
			old = m->msi_efd;
			m->msi_efd = efd;
			m->msi_enabled = (efd != NULL);
		} else if (hdr.index == VFIO_PCI_MSIX_IRQ_INDEX) {
			old = m->msix_efds[vec];
			m->msix_efds[vec] = efd;
			if (efd)
				m->msix_enabled = true;
		} else {
			old = efd;
		}
		spin_unlock_irqrestore(&m->irq_lock, flags);
		if (old)
			eventfd_ctx_put(old);
	}
	kfree(fds);
	return 0;
}

static long vgpu_vfio_ioctl(struct vfio_device *vdev, unsigned int cmd, unsigned long arg)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	unsigned long minsz;

	if (cmd == VFIO_DEVICE_GET_INFO) {
		struct vfio_device_info info;
		minsz = offsetofend(struct vfio_device_info, num_irqs);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		info.flags = VFIO_DEVICE_FLAGS_PCI | VFIO_DEVICE_FLAGS_RESET;
		info.num_regions = VFIO_PCI_NUM_REGIONS;
		info.num_irqs = VFIO_PCI_NUM_IRQS;
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_RESET) {
		unsigned long flags;
		u64 reset_gen;

		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_reset(m->bar0_model);
		m->pending_gb202_cot = false;
		WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
		reset_gen = m->reset_req_gen + 1ULL;
		WRITE_ONCE(m->reset_req_gen, reset_gen);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		wake_up_interruptible(&m->gsp_wq);
		/* Complete reset synchronously waiting strictly for THIS request's
		 * generation (never satisfied by an earlier in-flight reset), with
		 * timeout exceeding the 5 s quiesce drain window, and always prioritize
		 * quarantined -EIO over -ETIMEDOUT (Astra #13, R3 #4, R6 #4). */
		{
			bool timed_out = false;
			u64 done_gen, ok_gen;
			bool quarantined;

			if (m->gsp_thread) {
				if (!wait_event_timeout(m->reset_wq,
							READ_ONCE(m->reset_done_gen) >= reset_gen,
							msecs_to_jiffies(7000)))
					timed_out = true;
			}
			spin_lock_irqsave(&m->bar0_lock, flags);
			done_gen = m->reset_done_gen;
			ok_gen = m->reset_ok_gen;
			quarantined = m->reset_quarantined;
			spin_unlock_irqrestore(&m->bar0_lock, flags);
			if (done_gen >= reset_gen)
				return (ok_gen >= reset_gen) ? 0 : -EIO;
			if (quarantined)
				return -EIO;
			mutex_lock(&m->chan_lock);
			quarantined = m->teardown_quarantined ||
				      (m->rel_fsm &&
				       vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_QUARANTINED);
			mutex_unlock(&m->chan_lock);
			if (quarantined)
				return -EIO;
			return timed_out ? -ETIMEDOUT : 0;
		}
	}
	if (cmd == VFIO_DEVICE_GET_REGION_INFO) {
		struct vfio_region_info info;
		int rc;
		minsz = offsetofend(struct vfio_region_info, offset);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		rc = vgpu_fill_region_info(m, &info);
		if (rc)
			return rc;
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_GET_IRQ_INFO) {
		struct vfio_irq_info info;
		minsz = offsetofend(struct vfio_irq_info, count);
		if (copy_from_user(&info, (void __user *)arg, minsz))
			return -EFAULT;
		if (info.argsz < minsz)
			return -EINVAL;
		switch (info.index) {
		case VFIO_PCI_INTX_IRQ_INDEX:
		case VFIO_PCI_MSI_IRQ_INDEX:
			info.flags = VFIO_IRQ_INFO_EVENTFD;
			info.count = 1;
			break;
		case VFIO_PCI_MSIX_IRQ_INDEX:
			info.flags = VFIO_IRQ_INFO_EVENTFD | VFIO_IRQ_INFO_AUTOMASKED;
			info.count = VGPU_MDEV_MAX_IRQS;
			break;
		default:
			info.flags = 0;
			info.count = 0;
			break;
		}
		return copy_to_user((void __user *)arg, &info, minsz) ? -EFAULT : 0;
	}
	if (cmd == VFIO_DEVICE_SET_IRQS)
		return vgpu_vfio_set_irqs(m, arg);

	return -ENOTTY;
}

/* Coordinated single-leader PF-wide stop & hardware PCIe reset protocol (Astra R10 #10 & #11):
 * - Under d->pf_stop_lock, exactly ONE caller transitions RUNNING -> IN_PROGRESS
 *   and performs sibling quarantine, referenced-sibling drain (with d->mdev_lock
 *   released BEFORE waiting, including the caller's own active_doorbells), and
 *   vgpu_rs_pf_emergency_stop_and_reset(d, all_drained).
 * - Every concurrent sibling caller waits outside per-mdev locks on d->pf_stop_done
 *   and observes the exact same VGPU_PF_STOP_CONFIRMED vs VGPU_PF_STOP_FAILED result.
 * - Must be called with NO per-mdev locks held. */
static bool mdev_wait_or_run_pf_stop(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	bool is_leader = false;

	if (!d)
		return false;

	spin_lock_irqsave(&d->pf_stop_lock, flags);
	if (d->pf_stop_state == VGPU_PF_STOP_CONFIRMED) {
		spin_unlock_irqrestore(&d->pf_stop_lock, flags);
		return true;
	}
	if (d->pf_stop_state == VGPU_PF_STOP_FAILED) {
		spin_unlock_irqrestore(&d->pf_stop_lock, flags);
		return false;
	}
	if (d->pf_stop_state == VGPU_PF_STOP_RUNNING) {
		d->pf_stop_state = VGPU_PF_STOP_IN_PROGRESS;
		WRITE_ONCE(d->pf_fatal_reset, true);
		is_leader = true;
	}
	spin_unlock_irqrestore(&d->pf_stop_lock, flags);

	if (!is_leader) {
		wait_for_completion(&d->pf_stop_done);
		return READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_CONFIRMED;
	}

	{
		struct vgpu_rs_mdev *snap[VGPU_MDEV_MAX_VMS];
		struct vgpu_rs_mdev *sib;
		u32 cnt = 0, i;
		bool all_drained = true;

		/* Snapshot driver-owned drain-reader refs under d->mdev_lock, quarantine
		 * every mdev, and release d->mdev_lock BEFORE waiting on doorbell_wq so
		 * removal waits for drain_readers == 0 outside d->mdev_lock (Astra R11 #10). */
		mutex_lock(&d->mdev_lock);
		list_for_each_entry(sib, &d->mdev_list, list) {
			mutex_lock(&sib->chan_lock);
			if (sib->rel_fsm)
				(void)vgpu_release_step(sib->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(sib->teardown_quarantined, true);
			mutex_unlock(&sib->chan_lock);
			if (cnt < ARRAY_SIZE(snap)) {
				atomic_inc(&sib->drain_readers);
				snap[cnt++] = sib;
			} else {
				all_drained = false;
			}
		}
		mutex_unlock(&d->mdev_lock);

		for (i = 0; i < cnt; i++) {
			if (wait_event_timeout(snap[i]->doorbell_wq,
					       READ_ONCE(snap[i]->active_doorbells) == 0u,
					       msecs_to_jiffies(5000)) == 0) {
				if (READ_ONCE(snap[i]->active_doorbells) != 0u)
					all_drained = false;
			}
			/* Decrement is the reader's LAST access to snap[i]; wake the
			 * PF-owned d->drain_readers_wq so remove cannot free snap[i]
			 * underneath wake_up_all() (Astra R12 #10). */
			if (atomic_dec_and_test(&snap[i]->drain_readers))
				wake_up_all(&d->drain_readers_wq);
		}
		return vgpu_rs_pf_emergency_stop_and_reset(d, all_drained);
	}
}

static void vgpu_vfio_dma_unmap(struct vfio_device *vdev, u64 iova, u64 length)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_meta_pin_entry *me, *me_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	u64 end, rel_lo, rel_hi;
	u64 alloc_wait_tx = 0ULL;
	bool has_overlap = false;
	bool need_vm_escalate = false;
	bool need_pf_halt = false;

	if (!length || iova + length < iova)
		return;
	end = iova + length;
	rel_lo = iova;
	rel_hi = end;

	/* Hold chan_lock -> pt_lock -> pin_lock across overlap check, physical-CE
	 * drain, revocation, physical MMU flush, and DMA unmap/unpin so neither
	 * mdev_sync_all_vas nor an in-flight physical CE DMA can access unpinned
	 * pages (Astra T3 #9, #10).
	 *
	 * VFIO type1 + Linux DMA API dual contract (Astra R8/R9 #10):
	 *   1. Mark [rel_lo .. rel_hi) invalidating under pin_lock BEFORE admitting
	 *      new pins and cancel any overlapping unsubmitted ALLOC.
	 *   2. Wait ONLY for an OVERLAPPING submitted ALLOC tx_id (> 30 s transport
	 *      window) after dropping driver locks (zero VFIO deadlock).
	 *   3. Stop overlapping channels via PREEMPT+FREE; if per-channel stop or
	 *      untracked ALLOC cleanup fails, escalate to quarantined VM root teardown.
	 *   4. If VM root teardown OR BAR1 write OR GPU MMU flush fails, escalate to
	 *      coordinated PF-wide sibling quarantine + PCIe Bus Master Disable +
	 *      PCI_EXP_DEVSTA_TRPND drain + PCIe function reset so physical DMA is
	 *      positively stopped BEFORE dma_unmap_* and vfio_unpin_pages! */
	mutex_lock(&m->chan_lock);
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	list_for_each_entry(pe, &m->pin_list, lnode) {
		if (pe->iova >= iova && pe->iova < end) {
			u64 p_end = pe->iova + PAGE_SIZE;
			has_overlap = true;
			if (pe->iova < rel_lo)
				rel_lo = pe->iova;
			if (p_end > rel_hi)
				rel_hi = p_end;
		}
	}
	list_for_each_entry(re, &m->run_list, lnode) {
		u64 r_end = re->iova + ((u64)re->npages << 12);
		if (re->iova < end && r_end > iova) {
			has_overlap = true;
			if (re->iova < rel_lo)
				rel_lo = re->iova;
			if (r_end > rel_hi)
				rel_hi = r_end;
		}
	}
	/* Also check dedicated read-only SYS PT metadata pins and any guest_sys PT
	 * nodes so removing a SYS-backed upper directory or PT page NEVER takes the
	 * early return (Astra PR #4 Round-3 #2 & Round-5 #2/#3). */
	list_for_each_entry(me, &m->meta_pin_list, lnode) {
		if (me->iova >= iova && me->iova < end) {
			u64 m_end = me->iova + PAGE_SIZE;
			has_overlap = true;
			if (me->iova < rel_lo)
				rel_lo = me->iova;
			if (m_end > rel_hi)
				rel_hi = m_end;
		}
	}
	{
		struct vgpu_pt_node *pt;
		list_for_each_entry(pt, &m->pt_list, lnode) {
			u64 pt_pg = pt->guest_pa & ~0xfffULL;
			if (pt->guest_sys && pt_pg >= iova && pt_pg < end) {
				u64 pt_end = pt_pg + PAGE_SIZE;
				has_overlap = true;
				if (pt_pg < rel_lo)
					rel_lo = pt_pg;
				if (pt_end > rel_hi)
					rel_hi = pt_end;
			}
		}
	}
	if (!has_overlap) {
		mutex_unlock(&m->pin_lock);
		mutex_unlock(&m->pt_lock);
		mutex_unlock(&m->chan_lock);
		return;
	}
	m->unmap_inval_lo = rel_lo;
	m->unmap_inval_hi = rel_hi;
	m->unmap_inval_active = true;
	/* Cancel overlapping unsubmitted ALLOC; wait ONLY for an OVERLAPPING submitted
	 * ALLOC transaction ID (disjoint ALLOCs do not block unmap, Astra R9 #10). */
	if (m->rpc_alloc_inflight && mdev_rpc_alloc_overlaps_locked(m, rel_lo, rel_hi)) {
		if (!m->rpc_alloc_submitted)
			m->rpc_alloc_canceled = true;
		else
			alloc_wait_tx = m->rpc_alloc_tx_id;
	}
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);

	if (alloc_wait_tx != 0ULL) {
		mutex_unlock(&m->chan_lock);
		if (wait_event_timeout(m->alloc_wq,
				       !READ_ONCE(m->rpc_alloc_submitted) ||
				       READ_ONCE(m->rpc_alloc_tx_id) != alloc_wait_tx,
				       msecs_to_jiffies(32000)) == 0)
			need_vm_escalate = true;
		mutex_lock(&m->chan_lock);
	}

	/* Resolve any ambiguously completed ALLOC (transport err / malformed short reply)
	 * whose pins overlap [rel_lo .. rel_hi) via explicit host FREE or VM escalation. */
	{
		bool untracked_ov = false;
		u32 u_hc = 0, u_hp = 0, u_ho = 0;

		mutex_lock(&m->pin_lock);
		if (m->rpc_alloc_untracked) {
			if (m->rpc_alloc_pin_ovf) {
				untracked_ov = true;
			} else {
				u32 uk;
				for (uk = 0; uk < m->rpc_alloc_pin_cnt; uk++) {
					if (mdev_interval_overlaps(m->rpc_alloc_pin_lo[uk],
								   m->rpc_alloc_pin_hi[uk],
								   rel_lo, rel_hi)) {
						untracked_ov = true;
						break;
					}
				}
			}
			u_hc = m->rpc_alloc_host_hc;
			u_hp = m->rpc_alloc_hp;
			u_ho = m->rpc_alloc_ho;
		}
		mutex_unlock(&m->pin_lock);
		if (untracked_ov) {
			if (u_hc && u_ho &&
			    vgpu_rs_host_free_object(d, u_hc, u_hp, u_ho) == 0) {
				mutex_lock(&m->pin_lock);
				m->rpc_alloc_untracked = false;
				mutex_unlock(&m->pin_lock);
			} else {
				need_vm_escalate = true;
			}
		}
	}
	{
		u32 ci;
		bool pending_overlap_ce = false;

		/* Bump dma_unmap_gen and mark in-flight deferred CE tickets canceled
		 * WITHOUT clearing pending_submit_seq so the canceled submitter retains
		 * exclusive channel ownership until its rollback finishes under chan_lock
		 * (Astra R3 #10 & R4 #10). */
		WRITE_ONCE(m->dma_unmap_gen, m->dma_unmap_gen + 1ULL);
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].pending_submit_seq != 0ULL)
				m->chans[ci].pending_submit_canceled = true;
		}

		{
			u32 unmap_rec_claims = 0u;
			(void)mdev_drain_inflight_ce_pt(m, &unmap_rec_claims);
			if (m->fence_q)
				(void)mdev_retire_completed_fences_locked(m);
			if (unmap_rec_claims > 0u) {
				mutex_unlock(&m->chan_lock);
				mdev_finish_ce_reconcile(m, unmap_rec_claims);
				mutex_lock(&m->chan_lock);
			}
		}

		/* Scope unretired-CE escalation strictly to channels whose tracked
		 * physical-SYS DMA pins or sysmem control buffers overlap [rel_lo..rel_hi). */
		for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
			if (m->chans[ci].active && m->chans[ci].ce_dirty_state != 0u &&
			    mdev_chan_overlaps_unmap(&m->chans[ci], rel_lo, rel_hi)) {
				pending_overlap_ce = true;
				break;
			}
		}
		if (!pending_overlap_ce && m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) {
			u32 fi, cap = vgpu_fence_queue_capacity();
			for (fi = 0; fi < cap; fi++) {
				struct vgpu_pending_fence pf;
				if (vgpu_fence_queue_get(m->fence_q, fi, &pf) == 1 &&
				    pf.chan_idx < ARRAY_SIZE(m->chans) &&
				    mdev_chan_overlaps_unmap(&m->chans[pf.chan_idx], rel_lo, rel_hi)) {
					pending_overlap_ce = true;
					break;
				}
			}
		}
		if (pending_overlap_ce) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap [0x%llx..0x%llx) has unretired overlapping CE fences — escalating to VM root teardown\n",
					    m->vm_id, rel_lo, rel_hi);
			need_vm_escalate = true;
		}
		/* Never accept guest-memory GP_GET as proof physical DMA finished:
		 * require host-owned GSP-RM synchronous TSG preemption + permanent free
		 * for EVERY active channel (CE or non-CE) referencing [rel_lo..rel_hi),
		 * else escalate to VM-wide root teardown + quarantine (Astra R2/R4/R6/R8 #10). */
		for (ci = 0; ci < ARRAY_SIZE(m->chans) && !need_vm_escalate && !m->teardown_quarantined; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			u32 host_hc = 0, host_cls = 0, ti;
			bool is_tsg = false;
			bool preempt_ok = false;

			if (!ch->active)
				continue;
			if (!mdev_chan_overlaps_unmap(ch, rel_lo, rel_hi))
				continue;
			mutex_lock(&m->map_lock);
			if (m->hmap &&
			    vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation,
						  ch->hc, &host_hc, &host_cls) != VGPU_OK)
				host_hc = 0u;
			mutex_unlock(&m->map_lock);
			for (ti = 0; ti < ARRAY_SIZE(m->tsgs); ti++) {
				if (m->tsgs[ti].active && m->tsgs[ti].hc == ch->hc &&
				    m->tsgs[ti].ho == ch->hp) {
					is_tsg = true;
					break;
				}
			}
			if (host_hc && is_tsg) {
				u8 req[32];
				u8 rsp[64];
				u32 rpc_res = 0;
				size_t rsp_len = 0;
				int prc;

				memset(req, 0, sizeof(req));
				put_unaligned_le32(host_hc, req + 0);
				put_unaligned_le32(ch->hp, req + 4);
				put_unaligned_le32(0xa06c0105u, req + 8); /* NVA06C_CTRL_CMD_PREEMPT */
				put_unaligned_le32(0u, req + 12);
				put_unaligned_le32(8u, req + 16);       /* sizeof(NVA06C_CTRL_PREEMPT_PARAMS) = 8 */
				put_unaligned_le32(0u, req + 20);
				req[24] = 1u;                           /* bWait = NV_TRUE */
				req[25] = 1u;                           /* bManualTimeout = NV_TRUE */
				put_unaligned_le32(500000u, req + 28);  /* timeoutUs = 500 ms */
				prc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL,
							   req, sizeof(req),
							   &rpc_res, rsp, sizeof(rsp), &rsp_len);
				if (prc == VGPU_OK && rpc_res == 0u && rsp_len >= 16u &&
				    get_unaligned_le32(rsp + 12) == 0u) {
					int frc = vgpu_rs_host_free_object(d, host_hc, ch->hp, ch->ho);
					if (frc == 0) {
						unsigned long pflags;
						u64 errn_base = ch->errn_base;
						bool errn_sys = ch->errn_is_sys;
						u32 lost_ho = ch->ho;
						bool rc_notified = false;

						mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
						mdev_detach_chan_shadow_locked(m, ch, true);
						mutex_lock(&m->map_lock);
						if (ch->token_bound) {
							vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
									     ch->guest_token);
							vgpu_tokenmap_remove_by_host(m->tmap, ch->work_token);
							ch->token_bound = false;
						}
						mutex_unlock(&m->map_lock);
						(void)vgpu_chan_submit_deactivate(&ch->submit);
						ch->pending_submit_seq = 0ULL;
						ch->pending_submit_canceled = false;
						spin_lock_irqsave(&m->pdb_lock, pflags);
						{
							u64 freed_inst = (!ch->inst_is_sys) ? ch->inst_base : 0ULL;
							ch->active = false;
							ch->inst_base = 0;
							spin_unlock_irqrestore(&m->pdb_lock, pflags);
							if (freed_inst)
								mdev_invalidate_inst_base_ptes(m, freed_inst);
						}
						if (errn_base &&
						    (!errn_sys || !mdev_page_range_overlaps(errn_base, 0x1000ULL, rel_lo, rel_hi))) {
							u8 rc_hdr[14];
							__le16 rc_status = cpu_to_le16(0xffffu);
							int w1, w2;

							memset(rc_hdr, 0, sizeof(rc_hdr));
							put_unaligned_le32(31u, rc_hdr + 8);
							w1 = mdev_guest_mem_rw(m, errn_base, errn_sys,
									       rc_hdr, sizeof(rc_hdr), true);
							wmb();
							w2 = (w1 == 0) ? mdev_guest_mem_rw(m, errn_base + 14ULL, errn_sys,
											   &rc_status, sizeof(rc_status), true) : w1;
							rc_notified = (w1 == 0 && w2 == 0);
							if (!rc_notified)
								pr_warn_ratelimited("vgpu_rs[vm%u]: RC error notifier write failed for ho=0x%x (w1=%d w2=%d)\n",
										    m->vm_id, lost_ho, w1, w2);
						}
						if (m->bar0_model) {
							unsigned long bflags;
							int inj;
							spin_lock_irqsave(&m->bar0_lock, bflags);
							inj = vgpu_guest_bar0_raise_nonstall(m->bar0_model, 0u, 0x1u);
							spin_unlock_irqrestore(&m->bar0_lock, bflags);
							if (inj == 1)
								mdev_inject_irq(m, 0);
						}
						pr_warn("vgpu_rs[vm%u]: dma_unmap [0x%llx..0x%llx) overlapped chan ho=0x%x — preempted and freed (rc_notified=%d)\n",
							m->vm_id, rel_lo, rel_hi, lost_ho, rc_notified ? 1 : 0);
						preempt_ok = true;
					} else {
						pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap chan ho=0x%x host free FAILED rc=%d — escalating\n",
								    m->vm_id, ch->ho, frc);
					}
				}
			}
			if (!preempt_ok) {
				pr_warn_ratelimited("vgpu_rs[vm%u]: dma_unmap active chan ho=0x%x unpreempted (tsg=%d) — escalating\n",
						    m->vm_id, ch->ho, is_tsg);
				need_vm_escalate = true;
			}
		}

		/* Hardware-backed VM-level escalation: permanently quarantine the VM
		 * and synchronously FREE all VM root clients in GSP-RM (destroying
		 * every channel/TSG/VAS/ambiguous ALLOC object in hardware) BEFORE
		 * revoking IOMMU DMA mappings and returning VFIO pins (Astra R8 #10). */
		if (need_vm_escalate || m->teardown_quarantined) {
			bool roots_freed;

			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
			mutex_unlock(&m->chan_lock);
			roots_freed = guest_free_all_root_clients(m);
			mutex_lock(&m->chan_lock);
			if (roots_freed) {
				mutex_lock(&m->pin_lock);
				m->rpc_alloc_untracked = false;
				mutex_unlock(&m->pin_lock);
			} else {
				/* VM root teardown failed: require coordinated PF PCIe stop/reset
				 * before releasing DMA backing (Astra R9 #10). */
				need_pf_halt = true;
			}
			for (ci = 0; ci < ARRAY_SIZE(m->chans); ci++) {
				struct vgpu_guest_chan *ch = &m->chans[ci];
				unsigned long pflags;
				if (!ch->active)
					continue;
				mdev_detach_ce_pre_overlays_chan(m, ci, ch->submit.incarnation);
				(void)vgpu_chan_submit_deactivate(&ch->submit);
				spin_lock_irqsave(&m->pdb_lock, pflags);
				ch->active = false;
				ch->inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
			}
			pr_warn("vgpu_rs[vm%u]: dma_unmap escalated to quarantined VM root teardown (roots_freed=%d) before IOMMU revocation & unpin\n",
				m->vm_id, roots_freed ? 1 : 0);
		}
	}
	mutex_lock(&m->pt_lock);
	mutex_lock(&m->pin_lock);

	/* On ordinary partial VFIO unmap, selectively revoke ONLY translations backed
	 * by the unmapped [rel_lo .. rel_hi) release envelope so surviving channels'
	 * in-flight VRAM and unrelated SYSMEM transfers complete uninterrupted
	 * (Astra PR #4 Round-2 #5). On whole-VM escalation/quarantine, wipe everything. */
	if (need_vm_escalate || m->teardown_quarantined) {
		if (!mdev_revoke_vm_hw_mappings_locked(m, true))
			need_pf_halt = true;
	} else {
		if (!mdev_revoke_unmapped_ptes_locked(m, rel_lo, rel_hi))
			need_pf_halt = true;
	}

	/* Catastrophic hardware escalation + concurrent sibling synchronization:
	 * If this unmap requires PF halt OR any sibling has already entered PF stop
	 * (d->pf_fatal_reset), drop per-mdev locks and wait for the single shared PF
	 * stop leader's confirmed vs failed result (Astra R10 #10 & #11). */
	{
		bool pf_involved = need_pf_halt || READ_ONCE(d->pf_fatal_reset);
		bool allow_dma_unmap = true;
		bool owner_ok = true;

		if (pf_involved) {
			bool pf_stop_confirmed;

			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->pt_lock);
			mutex_unlock(&m->chan_lock);
			pf_stop_confirmed = mdev_wait_or_run_pf_stop(d);
			if (!pf_stop_confirmed) {
				owner_ok = mdev_quarantine_ensure_owner(d);
				WARN_ON_ONCE(!owner_ok);
			}
			mutex_lock(&m->chan_lock);
			mutex_lock(&m->pt_lock);
			mutex_lock(&m->pin_lock);
			allow_dma_unmap = pf_stop_confirmed;
		}

		/* Release VFIO external pins for [iova..end) cleanly in BOTH branches:
		 * - When hardware stop / isolation is CONFIRMED (`allow_dma_unmap == true`):
		 *   revoke IOMMU mappings via dma_unmap_*, release our driver-owned
		 *   FOLL_PIN (`folio_add_pins` acquired at admission), then discharge VFIO.
		 * - When PF PCIe stop/reset FAILED (`allow_dma_unmap == false`):
		 *   SKIP dma_unmap_* and KEEP our driver-owned FOLL_PIN intact (zero fallible
		 *   pin acquisition in the catastrophic callback!), transfer pe/re to the
		 *   module-lifetime quarantine owner (already pinned via
		 *   mdev_quarantine_ensure_owner while VFIO holds THIS_MODULE), and call
		 *   vfio_unpin_pages() to discharge VFIO type1 external-pin accounting
		 *   cleanly while Linux continues treating every folio as DMA-pinned
		 *   (Astra R11/R12 #10). */
		list_for_each_entry_safe(pe, pe_tmp, &m->pin_list, lnode) {
			if (pe->iova >= iova && pe->iova < end) {
				hlist_del(&pe->hnode);
				list_del(&pe->lnode);
				if (allow_dma_unmap) {
					dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
					mdev_release_drv_dma_pin(pe->page);
					vfio_unpin_pages(&m->vdev, pe->iova, 1);
					kfree(pe);
				} else {
					vfio_unpin_pages(&m->vdev, pe->iova, 1);
					if (owner_ok)
						mdev_quarantine_pin_entry(pe);
				}
				if (m->pin_count > 0)
					m->pin_count--;
			}
		}
		list_for_each_entry_safe(re, re_tmp, &m->run_list, lnode) {
			u64 r_end = re->iova + ((u64)re->npages << 12);
			if (re->iova < end && r_end > iova) {
				u32 off = 0;
				hlist_del(&re->hnode);
				list_del(&re->lnode);
				if (allow_dma_unmap) {
					dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
					sg_free_table(&re->sgt);
					if (re->pages && re->npages > 0u)
						mdev_release_drv_dma_pins(re->pages, re->npages);
					while (off < re->npages) {
						u32 step = min_t(u32, re->npages - off, 512u);
						vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
						off += step;
					}
					kfree(re->pages);
					kfree(re);
				} else {
					while (off < re->npages) {
						u32 step = min_t(u32, re->npages - off, 512u);
						vfio_unpin_pages(&m->vdev, re->iova + ((u64)off << 12), step);
						off += step;
					}
					if (owner_ok)
						mdev_quarantine_run_entry(re);
				}
				if (m->run_count > 0)
					m->run_count--;
			}
		}
		/* Detach & discharge read-only 4 KiB SYS PT metadata pins overlapping
		 * [iova..end) cleanly under chan_lock -> pt_lock -> pin_lock (zero GPU
		 * DMA mapping exists on metadata pins, Astra PR #4 Round-5 #2/#3). */
		{
			struct vgpu_pt_node *pt;
			list_for_each_entry(pt, &m->pt_list, lnode) {
				if (pt->meta_pin &&
				    pt->meta_pin->iova >= iova &&
				    pt->meta_pin->iova < end)
					pt->meta_pin = NULL;
			}
		}
		list_for_each_entry_safe(me, me_tmp, &m->meta_pin_list, lnode) {
			if (me->iova >= iova && me->iova < end) {
				hlist_del(&me->hnode);
				list_del(&me->lnode);
				vfio_unpin_pages(&m->vdev, me->iova, 1);
				kfree(me);
				if (m->meta_pin_count > 0u)
					m->meta_pin_count--;
			}
		}
	}
	m->unmap_inval_active = false;
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->pt_lock);
	mutex_unlock(&m->chan_lock);
}

static int vgpu_vfio_mmap(struct vfio_device *vdev, struct vm_area_struct *vma)
{
	struct vgpu_rs_mdev *m = container_of(vdev, struct vgpu_rs_mdev, vdev);
	struct vgpu_rs_dev *d = m->parent;
	u64 pgoff = vma->vm_pgoff;
	u64 region = pgoff >> (40 - PAGE_SHIFT);
	u64 off = (pgoff & ((1ULL << (40 - PAGE_SHIFT)) - 1ULL)) << PAGE_SHIFT;
	u64 len = vma->vm_end - vma->vm_start;
	phys_addr_t phys_base;
	unsigned long pfn;

	u64 mmap_start = mdev_bar1_mmap_start(m);
	u64 mmap_end = mdev_bar1_mmap_end(m, d);

	if (region != VFIO_PCI_BAR1_REGION_INDEX || !d || !d->bar1_hw_ready ||
	    m->bar1_slot >= d->bar1_max_slots || mmap_end <= mmap_start)
		return -EINVAL;
	if (off < mmap_start || off >= mmap_end || len == 0 ||
	    len > mmap_end - off)
		return -EINVAL;
	if ((vma->vm_flags & VM_SHARED) == 0)
		return -EINVAL;

	phys_base = d->bar1_phys_base + m->bar1_hw_off + off;
	pfn = phys_base >> PAGE_SHIFT;
	vma->vm_page_prot = pgprot_writecombine(vma->vm_page_prot);
	vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	pr_info("vgpu_rs[vm%u]: VFIO sparse mmap BAR1 guest[0x%llx..+0x%llx) -> phys=0x%llx\n",
		m->vm_id, off, len, (u64)phys_base);
	return remap_pfn_range(vma, vma->vm_start, pfn, len, vma->vm_page_prot);
}

static const struct vfio_device_ops vgpu_rs_vfio_ops = {
	.name = "vgpu_rs_vfio",
	.init = vgpu_vfio_init,
	.release = vgpu_vfio_release,
	.open_device = vgpu_vfio_open,
	.close_device = vgpu_vfio_close,
	.read = vgpu_vfio_read,
	.write = vgpu_vfio_write,
	.mmap = vgpu_vfio_mmap,
	.ioctl = vgpu_vfio_ioctl,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	.get_region_info_caps = vgpu_vfio_get_region_info_caps,
#endif
	.dma_unmap = vgpu_vfio_dma_unmap,
	.bind_iommufd = vfio_iommufd_emulated_bind,
	.unbind_iommufd = vfio_iommufd_emulated_unbind,
	.attach_ioas = vfio_iommufd_emulated_attach_ioas,
	.detach_ioas = vfio_iommufd_emulated_detach_ioas,
};

/* -------------------------------------------------------------------------
 * mdev_driver probe / remove / sysfs callbacks
 * ------------------------------------------------------------------------- */

static struct vgpu_mdev_type_desc *find_type_desc(struct mdev_type *mt)
{
	return container_of(mt, struct vgpu_mdev_type_desc, mtype);
}

static unsigned int vgpu_mdev_get_available(struct mdev_type *mtype)
{
	struct vgpu_mdev_type_desc *td = find_type_desc(mtype);
	struct vgpu_rs_dev *d = g_mdev_parent_dev;
	struct vgpu_rs_mdev *m;
	u32 active_type = 0, used_vm_ids, type_rem, slot_rem_vm, heap_avail = 0u;

	if (!d || !td->vram_bytes)
		return 0;
	mutex_lock(&d->mdev_lock);
	list_for_each_entry(m, &d->mdev_list, list) {
		if (m->type_desc == td)
			active_type++;
	}
	used_vm_ids = (u32)bitmap_weight(&d->vm_id_bitmap, VGPU_MDEV_MAX_VMS);
	mutex_unlock(&d->mdev_lock);

	mutex_lock(&d->heap_lock);
	if (d->fbheap)
		heap_avail = vgpu_fbheap_avail_slices_v1(d->fbheap, td->vram_bytes);
	mutex_unlock(&d->heap_lock);

	type_rem = active_type >= td->max_instances ? 0u : td->max_instances - active_type;
	slot_rem_vm = used_vm_ids >= VGPU_MDEV_MAX_VMS ? 0u : VGPU_MDEV_MAX_VMS - used_vm_ids;
	return min3(type_rem, slot_rem_vm, heap_avail);
}

static ssize_t vgpu_mdev_show_description(struct mdev_type *mtype, char *buf)
{
	struct vgpu_mdev_type_desc *td = find_type_desc(mtype);
	struct vgpu_rs_dev *d = g_mdev_parent_dev;
	const char *chip;
	if (d && d->chip.profile_id == VGPU_PROFILE_GB202_RTX5090)
		chip = "GB202";
	else if (d && d->chip.profile_id == VGPU_PROFILE_GA106_RTX3060)
		chip = "GA106";
	else
		chip = "GA102";

	return sysfs_emit(buf, "framebuffer=%lluM, max_instance=%u, chip=%s\n",
			  td->vram_bytes >> 20, td->max_instances, chip);
}

static int vgpu_mdev_probe(struct mdev_device *mdev)
{
	struct vgpu_rs_dev *d = g_mdev_parent_dev;
	struct vgpu_mdev_type_desc *td = find_type_desc(mdev->type);
	struct vgpu_rs_mdev *m;
	int rc;

	if (!d || !d->gsp_booted || !d->fbheap ||
	    READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING)
		return -ENODEV;

	m = vfio_alloc_device(vgpu_rs_mdev, vdev, &mdev->dev, &vgpu_rs_vfio_ops);
	if (IS_ERR(m))
		return PTR_ERR(m);

	m->mdev = mdev;
	m->parent = d;
	m->type_desc = td;
	spin_lock_init(&m->bar0_lock);
	spin_lock_init(&m->irq_lock);
	spin_lock_init(&m->pdb_lock);
	spin_lock_init(&m->bar1_sync_lock);
	spin_lock_init(&m->bar_root_lock);
	mutex_init(&m->chan_lock);
	mutex_init(&m->pin_lock);
	mutex_init(&m->pt_lock);
	mutex_init(&m->map_lock);
	init_waitqueue_head(&m->reset_wq);
	m->reset_req_gen = 0ULL;
	m->reset_done_gen = 0ULL;
	m->reset_ok_gen = 0ULL;
	m->reset_quarantined = false;
	INIT_LIST_HEAD(&m->pin_list);
	INIT_LIST_HEAD(&m->run_list);
	INIT_LIST_HEAD(&m->contig_list);
	INIT_LIST_HEAD(&m->shadow_confirmed_free);
	INIT_LIST_HEAD(&m->shadow_unresolved_free);
	atomic_set(&m->shadow_chan_cnt, 0);
	INIT_LIST_HEAD(&m->pt_list);
	INIT_LIST_HEAD(&m->meta_pin_list);
	INIT_LIST_HEAD(&m->ce_pre_overlays);
	bitmap_zero(m->pt_page_bloom, 65536);
	bitmap_zero(m->bar_pt_bloom, 65536);
	bitmap_zero(m->bar1_pt_bloom, 65536);
	bitmap_zero(m->inst_pdb_bloom, 4096);
	m->chan_hi_water = 0;
	m->bar1_has_pt_overlap = false;
	spin_lock_init(&m->dirty_pt_lock);
	spin_lock_init(&m->va_tlb_lock);
	atomic_set(&m->va_tlb_gen, 1);
	atomic_set(&m->bar_tlb_gen, 1);
	m->pt_full_resync = true;
	atomic_set(&m->pt_vram_dirty, 1);
	m->has_sys_pt = false;
	{
		u32 hi;
		for (hi = 0; hi < ARRAY_SIZE(m->pin_ht); hi++)
			INIT_HLIST_HEAD(&m->pin_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->run_ht); hi++)
			INIT_HLIST_HEAD(&m->run_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->meta_pin_ht); hi++)
			INIT_HLIST_HEAD(&m->meta_pin_ht[hi]);
		for (hi = 0; hi < ARRAY_SIZE(m->pt_ht); hi++)
			INIT_HLIST_HEAD(&m->pt_ht[hi]);
	}
	init_waitqueue_head(&m->gsp_wq);
	init_waitqueue_head(&m->doorbell_wq);
	init_waitqueue_head(&m->alloc_wq);
	init_waitqueue_head(&m->reconcile_wq);
	atomic_set(&m->drain_readers, 0);
	atomic_set(&m->open_count, 0);
	atomic_set(&m->gsp_kick, 0);

	m->bar0_model = kvzalloc(vgpu_guest_bar0_storage_size(), GFP_KERNEL);
	m->hmap = kvzalloc(vgpu_handlemap_storage_size(), GFP_KERNEL);
	m->tmap = kvzalloc(vgpu_tokenmap_storage_size(), GFP_KERNEL);
	WRITE_ONCE(m->rel_fsm, kvzalloc(vgpu_release_storage_size(), GFP_KERNEL));
	m->fence_q = kvzalloc(vgpu_fence_queue_storage_size(), GFP_KERNEL);
	m->bar1_scratch = kvzalloc(vgpu_bar1_scratch_size(), GFP_KERNEL);
	m->vas_scratch = kvzalloc(vgpu_vas_scratch_size(), GFP_KERNEL);
	m->ce_batch_state = kvzalloc(vgpu_ce_batch_size_v1(), GFP_KERNEL);
	m->rpc_req_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_tx_host_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_rsp_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->rpc_frame_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	m->bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
	if (!m->bar0_model || !m->hmap || !m->tmap || !m->rel_fsm || !m->fence_q ||
	    !m->bar1_scratch || !m->vas_scratch || !m->ce_batch_state ||
	    !m->rpc_req_buf || !m->rpc_tx_host_buf || !m->rpc_rsp_buf || !m->rpc_frame_buf) {
		rc = -ENOMEM;
		goto err_put;
	}
	if (vgpu_handlemap_init(m->hmap) != VGPU_OK ||
	    vgpu_tokenmap_init(m->tmap) != VGPU_OK ||
	    vgpu_fence_queue_init(m->fence_q) != VGPU_OK) {
		rc = -EINVAL;
		goto err_put;
	}

	mutex_lock(&d->mdev_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&d->mdev_lock);
		rc = -EIO;
		goto err_put;
	}
	{
		unsigned long bit = find_first_zero_bit(&d->vm_id_bitmap, VGPU_MDEV_MAX_VMS);
		unsigned long bslot;
		if (bit >= VGPU_MDEV_MAX_VMS) {
			mutex_unlock(&d->mdev_lock);
			rc = -ENOSPC;
			goto err_put;
		}
		set_bit(bit, &d->vm_id_bitmap);
		m->vm_id = (u32)(bit + 1);
		d->next_vm_id = m->vm_id;
		bslot = (d->bar1_hw_ready && d->bar1_max_slots > 0u)
			? find_first_zero_bit(&d->bar1_slot_bitmap, d->bar1_max_slots)
			: VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		if (bslot < d->bar1_max_slots) {
			set_bit(bslot, &d->bar1_slot_bitmap);
			m->bar1_slot = (u32)bslot;
		} else {
			m->bar1_slot = VGPU_MDEV_BAR1_MAX_SLOTS_CAP;
		}
	}
	m->generation = ++d->next_generation;
	m->handle_prefix = 0xc1a00000u + (m->vm_id << 16);
	{
		struct vgpu_bar1_slot bslot;
		if (mdev_bar1_slot_info(d, m->bar1_slot, &bslot))
			m->bar1_hw_off = bslot.hw_bar1_off;
		else
			m->bar1_hw_off = 0ULL;
	}
	memset(m->bar1_pd0_cache, 0, sizeof(m->bar1_pd0_cache));
	(void)vgpu_bar1_sync_init(&m->bar1_sync);
	(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
	mutex_unlock(&d->mdev_lock);

	/* Allocate disjoint real RTX 3090 VRAM slice via Verus-verified FbHeap! */
	mutex_lock(&d->heap_lock);
	rc = vgpu_fbheap_alloc_slice(d->fbheap, m->vm_id, m->generation,
				     td->vram_bytes, &m->slice);
	mutex_unlock(&d->heap_lock);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs[vm%u]: Verus FbHeap alloc_slice(%llu MiB) FAILED rc=%d\n",
		       m->vm_id, td->vram_bytes >> 20, rc);
		goto err_put;
	}
	m->slice_valid = true;
	(void)vgpu_release_init(m->rel_fsm, m->vm_id, m->generation,
				m->slice.base, m->slice.size);

	/* Opt-in host-only linear BAR1 direct map of this VM's slice: allocated
	 * now (after the slice is leased, before the guest touches it).  On a
	 * recoverable failure the mdev still works through PRAMIN
	 * (mdev_dm_map_slice logs why), but a self-test restore failure leaves the
	 * guest dword untrusted, so mdev creation must unwind (quarantine) rather
	 * than continue via PRAMIN. */
	if (vgpu_slice_direct_map) {
		int dmrc = mdev_dm_map_slice(m);
		if (dmrc == VGPU_DM_ST_RESTORE_FAILED) {
			pr_err("vgpu_rs[vm%u]: slice direct map self-test restore failed - unwinding mdev creation\n",
			       m->vm_id);
			rc = -EIO;
			goto err_slice;
		}
	}

	rc = vgpu_guest_bar0_init_profile(m->bar0_model, m->slice.size, d->chip.profile_id);
	if (rc != VGPU_OK)
		goto err_slice;

	mdev_init_pci_cfg(m);
	dev_set_drvdata(&mdev->dev, m);

	/* Publish the fully initialized sibling into d->mdev_list BEFORE VFIO
	 * registration, rejecting publication once pf_fatal_reset is latched, so
	 * no VFIO-accessible sibling can ever miss the PF stop snapshot (Astra R11 #10). */
	mutex_lock(&d->mdev_lock);
	if (READ_ONCE(d->pf_fatal_reset) ||
	    READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_RUNNING) {
		mutex_unlock(&d->mdev_lock);
		rc = -EIO;
		goto err_slice;
	}
	list_add_tail(&m->list, &d->mdev_list);
	m->in_mdev_list = true;
	mutex_unlock(&d->mdev_lock);

	rc = vfio_register_emulated_iommu_dev(&m->vdev);
	if (rc) {
		pr_err("vgpu_rs[vm%u]: vfio_register_emulated_iommu_dev FAILED rc=%d\n",
		       m->vm_id, rc);
		mutex_lock(&d->mdev_lock);
		if (m->in_mdev_list) {
			list_del(&m->list);
			m->in_mdev_list = false;
		}
		mutex_unlock(&d->mdev_lock);
		wait_event(d->drain_readers_wq, atomic_read(&m->drain_readers) == 0);
		goto err_slice;
	}
	m->vfio_registered = true;

	pr_info("vgpu_rs[vm%u]: created mdev %s type=%s real VRAM slice=[0x%llx..0x%llx) (%llu MiB)\n",
		m->vm_id, dev_name(&mdev->dev), td->mtype.sysfs_name,
		m->slice.base, m->slice.base + m->slice.size, m->slice.size >> 20);
	return 0;

err_slice:
	/* Tear down the opt-in host-only slice direct map before the slice's VRAM
	 * is released so no BAR1 window outlives the slice lease on this failure
	 * path (mirrors vgpu_mdev_remove).  A failed revoke leaves a stale PD1/leaf
	 * mapping and a BAR1 VA still reserved (never reused), so the slice must be
	 * quarantined rather than handed back to another mdev. */
	if (mdev_dm_unmap_slice(m) != 0)
		m->slice_dm_quarantine = true;
	if (m->slice_valid) {
		mutex_lock(&d->heap_lock);
		vgpu_fbheap_release_slice(d->fbheap, &m->slice,
					   m->slice_dm_quarantine ? 0 : 1);
		mutex_unlock(&d->heap_lock);
		m->slice_valid = false;
	}
err_put:
	if (m->vm_id >= 1u && m->vm_id <= VGPU_MDEV_MAX_VMS) {
		mutex_lock(&d->mdev_lock);
		clear_bit(m->vm_id - 1u, &d->vm_id_bitmap);
		if (m->bar1_slot < d->bar1_max_slots)
			clear_bit(m->bar1_slot, &d->bar1_slot_bitmap);
		mutex_unlock(&d->mdev_lock);
	}
	vfio_put_device(&m->vdev);
	return rc;
}

static void vgpu_mdev_remove(struct mdev_device *mdev)
{
	struct vgpu_rs_mdev *m = dev_get_drvdata(&mdev->dev);
	struct vgpu_rs_dev *d;

	if (!m)
		return;
	d = m->parent;

	if (m->vfio_registered) {
		vfio_unregister_group_dev(&m->vdev);
		m->vfio_registered = false;
	}

	mutex_lock(&d->mdev_lock);
	if (m->in_mdev_list) {
		list_del(&m->list);
		m->in_mdev_list = false;
	}
	mutex_unlock(&d->mdev_lock);
	/* Wait OUTSIDE d->mdev_lock on PF-owned d->drain_readers_wq for any
	 * PF-stop drain leader holding a snapshot reference on m before tearing
	 * down or freeing m (Astra R11/R12 #10). */
	wait_event(d->drain_readers_wq, atomic_read(&m->drain_readers) == 0);

	mutex_lock(&m->chan_lock);
	WRITE_ONCE(m->rescan_work_stop, true);
	mutex_unlock(&m->chan_lock);
	cancel_work_sync(&m->shadow_rescan_work);

	/* Resume cleanly from SysUnpinned (if already closed) or drive Active -> SysUnpinned
	 * if never opened, using the unified checked teardown helper (Astra Round-2 #4). */
	mdev_quiesce_and_unpin(m, false);
	mdev_clear_irqs(m);

	/* Tear down the opt-in host-only slice direct map BEFORE the slice's VRAM is
	 * scrubbed/freed so no stale BAR1 window outlives the slice lease.  A failed
	 * revoke leaves the BAR1 VA reserved and a stale PD1/leaf mapping, so the
	 * slice must be quarantined rather than reused by another mdev. */
	if (mdev_dm_unmap_slice(m) != 0)
		m->slice_dm_quarantine = true;

	if (m->slice_valid && d->fbheap) {
		u32 first_blk = (u32)(m->slice.base >> 21);
		u32 blk_cnt = (u32)(m->slice.size >> 21);
		struct vgpu_scrub_ticket t;
		uint64_t fence = 0;
		bool scrub_started = false;
		bool quar;
		int zrc = -EIO;

		mutex_lock(&m->chan_lock);
		quar = m->teardown_quarantined ||
		       (m->rel_fsm && vgpu_release_is_quarantined(m->rel_fsm) != 0u) ||
		       m->slice_dm_quarantine;
		mutex_unlock(&m->chan_lock);

		mutex_lock(&d->heap_lock);
		vgpu_fbheap_release_slice(d->fbheap, &m->slice, quar ? 0 : 1);
		if (!quar &&
		    vgpu_fbheap_scrub_begin(d->fbheap, first_blk, blk_cnt, &t) == VGPU_OK &&
		    vgpu_fbheap_scrub_submit(d->fbheap, &t, &fence) == VGPU_OK)
			scrub_started = true;
		mutex_unlock(&d->heap_lock);

		/* Physically zero-fill and readback-verify the released VRAM slice BEFORE
		 * marking blocks FreeClean; quarantine on failure (Astra #1). */
		if (scrub_started) {
			ktime_t t0 = ktime_get();
			zrc = vgpu_rs_phys_vram_zero(d, m->slice.base, m->slice.size);
			if (zrc == 0 &&
			    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_SCRUB_READBACK_FAIL))
				zrc = -EIO;
			mutex_lock(&d->heap_lock);
			vgpu_fbheap_scrub_done(d->fbheap, &t, fence,
					       zrc == 0 ? 1 : 0,
					       zrc == 0 ? 1 : 0);
			mutex_unlock(&d->heap_lock);
			if (zrc == 0)
				pr_info("vgpu_rs[vm%u]: physically scrubbed %llu MiB VRAM slice in %lld ms\n",
					m->vm_id, m->slice.size >> 20, ktime_ms_delta(ktime_get(), t0));
			else
				pr_err("vgpu_rs[vm%u]: physical VRAM scrub FAILED rc=%d — slice quarantined!\n",
				       m->vm_id, zrc);
		}
		mutex_lock(&m->chan_lock);
		if (m->rel_fsm) {
			if (vgpu_release_step(m->rel_fsm, VGPU_REL_OP_CONFIRM_SCRUB,
					      (scrub_started && zrc == 0) ? 1u : 0u) != VGPU_OK)
				WRITE_ONCE(m->teardown_quarantined, true);
			if (vgpu_release_is_quarantined(m->rel_fsm) != 0u)
				WRITE_ONCE(m->teardown_quarantined, true);
		}
		mutex_unlock(&m->chan_lock);
		m->slice_valid = false;
	}

	/* Only release vm_id and bar1_slot AFTER ReleaseMachine reaches Reusable (Astra Finding #5). */
	mutex_lock(&m->chan_lock);
	{
		bool reusable = !m->teardown_quarantined &&
				(!m->rel_fsm || vgpu_release_is_reusable(m->rel_fsm) == 1u);
		mutex_unlock(&m->chan_lock);
		vgpu_fault_note_vm_reusable(m->vm_id, reusable);
		if (reusable) {
			mutex_lock(&d->mdev_lock);
			if (m->vm_id >= 1u && m->vm_id <= VGPU_MDEV_MAX_VMS)
				clear_bit(m->vm_id - 1u, &d->vm_id_bitmap);
			if (m->bar1_slot < d->bar1_max_slots)
				clear_bit(m->bar1_slot, &d->bar1_slot_bitmap);
			mutex_unlock(&d->mdev_lock);
		} else {
			pr_err("vgpu_rs[vm%u]: teardown quarantined — withholding vm_id and bar1_slot %u\n",
			       m->vm_id, m->bar1_slot);
		}
	}

	/* Quarantine handoff and VFIO external-pin discharge MUST already have
	 * completed inside vgpu_vfio_close() / vgpu_vfio_dma_unmap() while VFIO
	 * was still open and held THIS_MODULE (Astra R12 #10). */
	mutex_lock(&m->pt_lock);
	WARN_ON_ONCE(!list_empty(&m->pt_list));
	mutex_unlock(&m->pt_lock);
	mutex_lock(&m->pin_lock);
	WARN_ON_ONCE(!list_empty(&m->pin_list) ||
		     !list_empty(&m->run_list) ||
		     !list_empty(&m->meta_pin_list) ||
		     !list_empty(&m->contig_list));
	mutex_unlock(&m->pin_lock);

	pr_info("vgpu_rs[vm%u]: removed mdev %s cleanly\n", m->vm_id, dev_name(&mdev->dev));
	vfio_put_device(&m->vdev);
}

static struct mdev_driver vgpu_rs_mdev_driver = {
	.device_api = VFIO_DEVICE_API_PCI_STRING,
	.max_instances = VGPU_MDEV_MAX_VMS,
	.probe = vgpu_mdev_probe,
	.remove = vgpu_mdev_remove,
	.get_available = vgpu_mdev_get_available,
	.show_description = vgpu_mdev_show_description,
	.driver = {
		.name = "vgpu_rs_mdev",
		.owner = THIS_MODULE,
	},
};

#ifdef VGPU_FAULT_TEST
static int mdev_test_reclaim_suppressed_quarantine(void *ctx)
{
	struct vgpu_rs_dev *d = ctx;
	LIST_HEAD(pins);
	LIST_HEAD(runs);
	LIST_HEAD(pts);
	LIST_HEAD(contigs);
	struct vgpu_pin_entry *pe, *pe_tmp;
	struct vgpu_run_entry *re, *re_tmp;
	struct vgpu_pt_node *pt, *pt_tmp;
	struct vgpu_contig_entry *ce, *ce_tmp;
	struct pci_dev *qpdev = NULL;
	bool put_mod = false;
	unsigned long flags;

	if (!d || READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_CONFIRMED)
		return -EBUSY;

	spin_lock_irqsave(&g_dma_quarantine_lock, flags);
	list_splice_init(&g_dma_quarantined_pins, &pins);
	list_splice_init(&g_dma_quarantined_runs, &runs);
	list_splice_init(&g_dma_quarantined_pts, &pts);
	list_splice_init(&g_dma_quarantined_contigs, &contigs);
	qpdev = g_dma_quarantine_pdev;
	g_dma_quarantine_pdev = NULL;
	put_mod = g_dma_quarantine_mod_pinned;
	g_dma_quarantine_mod_pinned = false;
	spin_unlock_irqrestore(&g_dma_quarantine_lock, flags);

	vgpu_ce_shadow_test_reclaim_quarantined();

	list_for_each_entry_safe(pt, pt_tmp, &pts, lnode) {
		list_del(&pt->lnode);
		mdev_pt_free_shadow_root(d, pt);
		if (pt->cpu)
			dma_free_coherent(&d->pdev->dev, 4096, pt->cpu, pt->dma);
		kfree(pt->gcopy);
		kfree(pt);
	}
	list_for_each_entry_safe(pe, pe_tmp, &pins, lnode) {
		list_del(&pe->lnode);
		dma_unmap_page(&d->pdev->dev, pe->dma, PAGE_SIZE, DMA_BIDIRECTIONAL);
		mdev_release_drv_dma_pin(pe->page);
		kfree(pe);
	}
	list_for_each_entry_safe(re, re_tmp, &runs, lnode) {
		list_del(&re->lnode);
		dma_unmap_sgtable(&d->pdev->dev, &re->sgt, DMA_BIDIRECTIONAL, 0);
		sg_free_table(&re->sgt);
		if (re->pages && re->npages > 0u)
			mdev_release_drv_dma_pins(re->pages, re->npages);
		kfree(re->pages);
		kfree(re);
	}
	list_for_each_entry_safe(ce, ce_tmp, &contigs, lnode) {
		list_del(&ce->lnode);
		if (ce->cpu)
			dma_free_coherent(&d->pdev->dev, ce->size, ce->cpu, ce->dma);
		kfree(ce);
	}
	if (qpdev)
		pci_dev_put(qpdev);
	if (put_mod)
		module_put(THIS_MODULE);
	pr_info("vgpu_rs_fault_test: reclaimed confirmed-stopped suppressed quarantine for clean test unload\n");
	return 0;
}
#endif

/* Build the built-in default type table (1g/2g/4g/8g) with the per-chip
 * pretty_name / max_instances overrides applied to a kcalloc'd copy. */
static int vgpu_mdev_build_builtin(struct vgpu_rs_dev *d)
{
	const char *pretty[VGPU_MDEV_BUILTIN_TYPES];
	u32 max_inst[VGPU_MDEV_BUILTIN_TYPES];
	u32 i;

	if (d->chip.profile_id == VGPU_PROFILE_GB202_RTX5090) {
		pretty[0] = "RTX 5090 1GiB VRAM Slice (Verus-verified)";
		max_inst[0] = VGPU_FBHEAP_MAX_SLICES;
		pretty[1] = "RTX 5090 2GiB VRAM Slice (Verus-verified)";
		max_inst[1] = 14;
		pretty[2] = "RTX 5090 4GiB VRAM Slice (Verus-verified)";
		max_inst[2] = 7;
		pretty[3] = "RTX 5090 8GiB VRAM Slice (Verus-verified)";
		max_inst[3] = 3;
	} else if (d->chip.profile_id == VGPU_PROFILE_GA106_RTX3060) {
		pretty[0] = "RTX 3060 1GiB VRAM Slice (Verus-verified)";
		max_inst[0] = VGPU_FBHEAP_MAX_SLICES;
		pretty[1] = "RTX 3060 2GiB VRAM Slice (Verus-verified)";
		max_inst[1] = 6;
		pretty[2] = "RTX 3060 4GiB VRAM Slice (Verus-verified)";
		max_inst[2] = 3;
		pretty[3] = "RTX 3060 8GiB VRAM Slice (Verus-verified)";
		max_inst[3] = 1;
	} else {
		pretty[0] = "RTX 3090 1GiB VRAM Slice (Verus-verified)";
		max_inst[0] = VGPU_FBHEAP_MAX_SLICES;
		pretty[1] = "RTX 3090 2GiB VRAM Slice (Verus-verified)";
		max_inst[1] = 10;
		pretty[2] = "RTX 3090 4GiB VRAM Slice (Verus-verified)";
		max_inst[2] = 5;
		pretty[3] = "RTX 3090 8GiB VRAM Slice (Verus-verified)";
		max_inst[3] = 2;
	}

	g_mdev_types = kcalloc(VGPU_MDEV_BUILTIN_TYPES, sizeof(*g_mdev_types), GFP_KERNEL);
	if (!g_mdev_types)
		return -ENOMEM;
	g_mdev_type_ptrs = kcalloc(VGPU_MDEV_BUILTIN_TYPES, sizeof(*g_mdev_type_ptrs), GFP_KERNEL);
	if (!g_mdev_type_ptrs) {
		kfree(g_mdev_types);
		g_mdev_types = NULL;
		return -ENOMEM;
	}
	g_mdev_type_count = VGPU_MDEV_BUILTIN_TYPES;
	for (i = 0; i < VGPU_MDEV_BUILTIN_TYPES; i++) {
		g_mdev_types[i].vram_bytes = g_mdev_builtin_types[i].vram_bytes;
		g_mdev_types[i].max_instances = max_inst[i];
		g_mdev_types[i].mtype.sysfs_name =
			kstrdup(g_mdev_builtin_types[i].mtype.sysfs_name, GFP_KERNEL);
		g_mdev_types[i].mtype.pretty_name = kstrdup(pretty[i], GFP_KERNEL);
		if (!g_mdev_types[i].mtype.sysfs_name ||
		    !g_mdev_types[i].mtype.pretty_name) {
			vgpu_mdev_free_types();
			return -ENOMEM;
		}
		g_mdev_type_ptrs[i] = &g_mdev_types[i].mtype;
	}
	return 0;
}

/* Build the type table from operator-supplied `profiles` sizes.  Each size has
 * already passed the pure parser's grammar checks; here we additionally enforce
 * that a slice never exceeds the usable heap and derive max_instances from the
 * usable heap and the global VM cap (the same rule get_available() relies on). */
static int vgpu_mdev_build_custom(struct vgpu_rs_dev *d,
				  const u64 *sizes, u32 count)
{
	u32 i;

	g_mdev_types = kcalloc(count, sizeof(*g_mdev_types), GFP_KERNEL);
	if (!g_mdev_types)
		return -ENOMEM;
	g_mdev_type_ptrs = kcalloc(count, sizeof(*g_mdev_type_ptrs), GFP_KERNEL);
	if (!g_mdev_type_ptrs) {
		kfree(g_mdev_types);
		g_mdev_types = NULL;
		return -ENOMEM;
	}
	g_mdev_type_count = count;
	for (i = 0; i < count; i++) {
		u64 heap_slices;
		int nrc;

		if (sizes[i] > d->usable_size) {
			pr_err("vgpu_rs: profiles[%u]: slice %llu MiB exceeds usable heap %llu MiB\n",
			       i, sizes[i] >> 20, d->usable_size >> 20);
			vgpu_mdev_free_types();
			return -EINVAL;
		}
		heap_slices = d->usable_size / sizes[i];
		if (heap_slices > VGPU_MDEV_MAX_VMS)
			heap_slices = VGPU_MDEV_MAX_VMS;

		g_mdev_types[i].vram_bytes = sizes[i];
		g_mdev_types[i].max_instances = (u32)heap_slices;
		nrc = vgpu_mdev_make_custom_names(sizes[i], d->chip.profile_id,
						  &g_mdev_types[i].mtype.sysfs_name,
						  &g_mdev_types[i].mtype.pretty_name);
		if (nrc) {
			vgpu_mdev_free_types();
			return nrc;
		}
		g_mdev_type_ptrs[i] = &g_mdev_types[i].mtype;
	}
	return 0;
}

int vgpu_rs_mdev_init(struct vgpu_rs_dev *d)
{
	const char *prof;
	int rc;

	/* Fail closed unless a single PF with a validated profile is active. */
	if (!d || !d->chip_detected ||
	    (d->chip.profile_id != VGPU_PROFILE_GA102_RTX3090 &&
	     d->chip.profile_id != VGPU_PROFILE_GA106_RTX3060 &&
	     d->chip.profile_id != VGPU_PROFILE_GB202_RTX5090))
		return -EOPNOTSUPP;
	if (g_mdev_parent_dev != NULL)
		return -EBUSY;

	g_mdev_parent_dev = d;

	prof = vgpu_rs_profiles_param();
	if (prof && *prof) {
		u64 sizes[VGPU_MDEV_MAX_TYPES];
		unsigned int count = 0;

		rc = vgpu_rs_mdev_parse_profiles(prof, sizes, &count);
		if (rc) {
			pr_err("vgpu_rs: invalid profiles=\"%s\" (rc=%d): expected 1..%u comma-separated sizes like \"7g,3g,2g,1g\" or \"7168m,2048m\" (each >= 1 GiB, 2 MiB aligned, no duplicates, no overflow)\n",
			       prof, rc, VGPU_MDEV_MAX_TYPES);
			g_mdev_parent_dev = NULL;
			return -EINVAL;
		}
		if (count == 0) {
			/* Blank profiles -> built-in default set. */
			rc = vgpu_mdev_build_builtin(d);
		} else {
			rc = vgpu_mdev_build_custom(d, sizes, count);
		}
	} else {
		/* No profiles module param -> built-in default set. */
		rc = vgpu_mdev_build_builtin(d);
	}
	if (rc) {
		if (rc == -ENOMEM)
			pr_err("vgpu_rs: failed to allocate mdev type table (rc=%d)\n", rc);
		g_mdev_parent_dev = NULL;
		return rc;
	}

	mutex_lock(&g_singleton_lock);
	memset(&g_sgl_0afe, 0, sizeof(g_sgl_0afe));
	memset(&g_sgl_0a9f, 0, sizeof(g_sgl_0a9f));
	mutex_unlock(&g_singleton_lock);
	mutex_lock(&g_golden_lock);
	g_golden_ctx_done = false;
	g_golden_quarantined = false;
	g_golden_owner_vm_id = 0;
	memset(g_golden_bufs, 0, sizeof(g_golden_bufs));
	mutex_unlock(&g_golden_lock);
	INIT_LIST_HEAD(&d->mdev_list);
	mutex_init(&d->mdev_lock);

	/* Initialize & self-test physical BAR1 BEFORE exposing mdev creation in sysfs (Astra H4). */
	vgpu_hw_bar1_init(d);

	rc = mdev_register_driver(&vgpu_rs_mdev_driver);
	if (rc) {
		pr_err("vgpu_rs: mdev_register_driver FAILED rc=%d\n", rc);
		vgpu_hw_bar1_fini(d);
		vgpu_mdev_free_types();
		g_mdev_parent_dev = NULL;
		return rc;
	}
	d->mdev_driver_registered = true;

	rc = mdev_register_parent(&d->mdev_parent, &d->pdev->dev,
				  &vgpu_rs_mdev_driver,
				  g_mdev_type_ptrs, g_mdev_type_count);
	if (rc) {
		pr_err("vgpu_rs: mdev_register_parent FAILED rc=%d\n", rc);
		mdev_unregister_driver(&vgpu_rs_mdev_driver);
		d->mdev_driver_registered = false;
		vgpu_hw_bar1_fini(d);
		vgpu_mdev_free_types();
		g_mdev_parent_dev = NULL;
		return rc;
	}
	d->mdev_parent_registered = true;
#ifdef VGPU_FAULT_TEST
	vgpu_fault_test_set_reclaim_cb(mdev_test_reclaim_suppressed_quarantine, d);
#endif
	{
		char tbuf[192] = "";
		size_t off = 0;
		u32 i;

		for (i = 0; i < g_mdev_type_count; i++) {
			int len = snprintf(tbuf + off, sizeof(tbuf) - off,
					   (i ? ", pci-%s x%u" : "pci-%s x%u"),
					   g_mdev_types[i].mtype.sysfs_name,
					   g_mdev_types[i].max_instances);
			if (len > 0 && (size_t)len < sizeof(tbuf) - off)
				off += (size_t)len;
		}
		pr_info("vgpu_rs: M6 VFIO-mdev parent registered on %s (types: %s; max %u VMs)\n",
			pci_name(d->pdev), tbuf, VGPU_MDEV_MAX_VMS);
	}
	return 0;
}

void vgpu_rs_mdev_exit(struct vgpu_rs_dev *d)
{
	if (!d)
		return;
	vgpu_fault_test_set_reclaim_cb(NULL, NULL);
	/* Unregister mdev parent & driver FIRST so all mdev users drain.
	 * Golden DMA disposal is deferred to vgpu_rs_mdev_release_golden() AFTER
	 * run_teardown_if_needed() confirms WPR2_HI==0 & GSP halt (Astra R4 #11). */
	if (d->mdev_parent_registered) {
		mdev_unregister_parent(&d->mdev_parent);
		d->mdev_parent_registered = false;
	}
	if (d->mdev_driver_registered) {
		mdev_unregister_driver(&vgpu_rs_mdev_driver);
		d->mdev_driver_registered = false;
	}
	vgpu_hw_bar1_fini(d);
	vgpu_mdev_free_types();
	g_mdev_parent_dev = NULL;
}
