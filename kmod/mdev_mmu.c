// SPDX-License-Identifier: MIT
/*
 * mdev_mmu.c - RO metadata pins, 5-level GMMU VAS mirror, guest memory RW & GMMU walker, and BAR1 HW/EPT mirror.
 */

#include "vgpu_rs_mdev_internal.h"
#include "vgpu_dm.h"

/* -------------------------------------------------------------------------
 * Verus-verified GA102 GMMU v2 5-level VAS mirror (guest PDB -> host DMA PDB)
 * ------------------------------------------------------------------------- */

static u32 mdev_pt_hash(u64 guest_pa, bool guest_sys, u8 level)
{
	return (u32)(((guest_pa >> 12) ^ (guest_pa >> 20) ^ ((u64)level << 4) ^ (u64)guest_sys) & 255u);
}

static u32 mdev_meta_pin_hash(u64 iova)
{
	return (u32)(((iova >> 12) ^ (iova >> 20)) & 255u);
}

/* Acquire a shared, read-only 4 KiB external VFIO pin for a guest SYS page-table
 * metadata page (NO device DMA mapping, NO 2 MiB coalescing, NO IOMMU_WRITE).
 * Safe under canonical pt_lock -> pin_lock order (Astra PR #4 Round-5 #2/#3). */
static int mdev_meta_pin_acquire(struct vgpu_rs_mdev *m, u64 gpa,
				 struct vgpu_meta_pin_entry **out_me)
{
	u64 iova = gpa & ~0xfffULL;
	u32 bkt = mdev_meta_pin_hash(iova);
	struct vgpu_meta_pin_entry *me;
	struct page *pg = NULL;
	int rc;

	mutex_lock(&m->pin_lock);
	if (m->unmap_inval_active &&
	    mdev_interval_overlaps(iova, iova + PAGE_SIZE,
				   m->unmap_inval_lo, m->unmap_inval_hi)) {
		mutex_unlock(&m->pin_lock);
		return -EAGAIN;
	}
	hlist_for_each_entry(me, &m->meta_pin_ht[bkt], hnode) {
		if (me->iova == iova) {
			me->refcnt++;
			if (out_me)
				*out_me = me;
			mutex_unlock(&m->pin_lock);
			return 0;
		}
	}
	me = kzalloc(sizeof(*me), GFP_KERNEL);
	if (!me) {
		mutex_unlock(&m->pin_lock);
		return -ENOMEM;
	}
	rc = vfio_pin_pages(&m->vdev, iova, 1, IOMMU_READ, &pg);
	if (rc != 1 || !pg) {
		kfree(me);
		mutex_unlock(&m->pin_lock);
		return rc < 0 ? rc : -EFAULT;
	}
	if (PageReserved(pg) || is_zone_device_page(pg)) {
		vfio_unpin_pages(&m->vdev, iova, 1);
		kfree(me);
		mutex_unlock(&m->pin_lock);
		return -EOPNOTSUPP;
	}
	me->iova = iova;
	me->page = pg;
	me->refcnt = 1u;
	hlist_add_head(&me->hnode, &m->meta_pin_ht[bkt]);
	list_add_tail(&me->lnode, &m->meta_pin_list);
	m->meta_pin_count++;
	if (out_me)
		*out_me = me;
	mutex_unlock(&m->pin_lock);
	return 0;
}

static void mdev_meta_pin_release(struct vgpu_rs_mdev *m, u64 gpa)
{
	u64 iova = gpa & ~0xfffULL;
	u32 bkt = mdev_meta_pin_hash(iova);
	struct vgpu_meta_pin_entry *me;

	mutex_lock(&m->pin_lock);
	hlist_for_each_entry(me, &m->meta_pin_ht[bkt], hnode) {
		if (me->iova == iova) {
			if (me->refcnt > 1u) {
				me->refcnt--;
			} else {
				hlist_del(&me->hnode);
				list_del(&me->lnode);
				vfio_unpin_pages(&m->vdev, me->iova, 1);
				kfree(me);
				if (m->meta_pin_count > 0u)
					m->meta_pin_count--;
			}
			break;
		}
	}
	mutex_unlock(&m->pin_lock);
}

static bool mdev_pa_in_bar1_mapped_locked(const struct vgpu_rs_mdev *m, u64 pa);

struct vgpu_pt_node *mdev_pt_get_or_alloc(struct vgpu_rs_mdev *m,
						 u64 guest_pa, bool guest_sys, u8 level)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 bkt = mdev_pt_hash(guest_pa, guest_sys, level);
	struct vgpu_pt_node *node;
	struct vgpu_meta_pin_entry *meta_pin = NULL;
	void *cpu;
	dma_addr_t dma = 0;

	hlist_for_each_entry(node, &m->pt_ht[bkt], hnode) {
		if (node->guest_pa == guest_pa &&
		    node->guest_sys == guest_sys &&
		    node->level == level) {
			if (guest_sys && !node->meta_pin) {
				if (mdev_meta_pin_acquire(m, guest_pa, &meta_pin) != 0)
					return NULL;
				node->meta_pin = meta_pin;
			}
			return node;
		}
	}
	/* Check node capacity and allocate host mirror resources BEFORE acquiring
	 * any read-only VFIO metadata pin so rejected nodes leave the VFIO pin
	 * count completely unchanged (Astra PR #4 Round-5 #3). */
	if (m->pt_node_count >= VGPU_PT_MAX_NODES)
		return NULL;
	node = kzalloc(sizeof(*node), GFP_KERNEL);
	if (!node)
		return NULL;
	cpu = dma_alloc_coherent(&d->pdev->dev, 4096, &dma, GFP_KERNEL);
	if (!cpu) {
		kfree(node);
		return NULL;
	}
	if (guest_sys) {
		if (mdev_meta_pin_acquire(m, guest_pa, &meta_pin) != 0) {
			dma_free_coherent(&d->pdev->dev, 4096, cpu, dma);
			kfree(node);
			return NULL;
		}
	}
	memset(cpu, 0, 4096);
	node->guest_pa = guest_pa;
	node->guest_sys = guest_sys;
	node->level = level;
	node->meta_pin = meta_pin;
	node->cpu = cpu;
	node->dma = dma;
	node->gcopy = !guest_sys ? kmalloc(level == 5 ? 256u : 4096u, GFP_KERNEL) : NULL;
	node->gcopy_valid = false;
	node->dirty = true;
	node->child_dirty = true;
	node->reserved_slot = -1;
	hlist_add_head(&node->hnode, &m->pt_ht[bkt]);
	list_add_tail(&node->lnode, &m->pt_list);
	m->pt_node_count++;
	if (guest_sys) {
		m->has_sys_pt = true;
	} else {
		set_bit((unsigned long)((guest_pa >> 12) & 0xffffULL), m->pt_page_bloom);
		if (m->bar1_has_mapped_vram &&
		    mdev_pa_in_bar1_mapped_locked(m, guest_pa & ~0xfffULL))
			smp_store_release(&m->bar1_has_pt_overlap, true);
	}
	return node;
}

void mdev_mark_pt_page_dirty(struct vgpu_rs_mdev *m, u64 pg)
{
	unsigned long flags;
	u32 i;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	if (!m->pt_full_resync) {
		bool found = false;
		for (i = 0; i < m->dirty_pt_cnt; i++) {
			if (m->dirty_pt_pages[i] == pg) {
				found = true;
				break;
			}
		}
		if (!found) {
			if (m->dirty_pt_cnt < ARRAY_SIZE(m->dirty_pt_pages))
				m->dirty_pt_pages[m->dirty_pt_cnt++] = pg;
			else
				m->pt_full_resync = true;
		}
	}
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	atomic_inc(&m->va_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
}

void mdev_mark_pt_full_resync(struct vgpu_rs_mdev *m)
{
	unsigned long flags;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	m->pt_full_resync = true;
	m->dirty_pt_cnt = 0;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);
	atomic_inc(&m->va_tlb_gen);
	atomic_inc(&m->bar_tlb_gen);
	atomic_set(&m->pt_vram_dirty, 1);
}

bool mdev_propagate_child_dirty(struct vgpu_pt_node *node)
{
	struct vgpu_pt_node *p = node->parent;
	bool saw_multi = node->multi_parent;
	u32 depth = 0;

	while (p && depth < 8u) {
		if (p->multi_parent)
			saw_multi = true;
		p->child_dirty = true;
		p = p->parent;
		depth++;
	}
	return saw_multi;
}

/* Mark all cached PT/PD nodes dirty while preserving FNV-1a hashes so full
 * resyncs re-read every guest PT page and skip unchanged host rewrites/pins. */
static void mdev_mark_all_pt_nodes_dirty_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		node->dirty = true;
		node->child_dirty = true;
	}
}

/* Immediately invalidate all cached PT/PD nodes and hashes under pt_lock (error path). */
static void mdev_invalidate_all_pt_nodes_locked(struct vgpu_rs_mdev *m)
{
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		node->dirty = true;
		node->child_dirty = true;
		node->hash_valid = false;
	}
}

/* Drain recorded dirty VRAM PT pages into per-node dirty flags (caller holds pt_lock). */
static void mdev_drain_dirty_pt_pages(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	u32 cnt = 0, i;
	bool full = false;
	struct vgpu_pt_node *node;

	spin_lock_irqsave(&m->dirty_pt_lock, flags);
	full = m->pt_full_resync;
	m->pt_full_resync = false;
	if (!full && m->dirty_pt_cnt > 0) {
		cnt = m->dirty_pt_cnt;
		memcpy(m->drain_pt_pages, m->dirty_pt_pages, cnt * sizeof(u64));
	}
	m->dirty_pt_cnt = 0;
	spin_unlock_irqrestore(&m->dirty_pt_lock, flags);

	if (full) {
		atomic64_inc(&m->prof_full_resync);
		mdev_mark_all_pt_nodes_dirty_locked(m);
		return;
	}
	{
		bool any_multi = false;
		for (i = 0; i < cnt; i++) {
			u64 pg = m->drain_pt_pages[i];
			/* A 4 KiB VRAM page may hold a 4 KiB PT/PD or up to sixteen 256 B PT_BIG tables. */
			list_for_each_entry(node, &m->pt_list, lnode) {
				if (!node->guest_sys && (node->guest_pa & ~0xfffULL) == pg) {
					node->dirty = true;
					if (mdev_propagate_child_dirty(node))
						any_multi = true;
				}
			}
		}
		if (any_multi) {
			u8 max_dir_lvl = mdev_is_v3(m) ? 3u : 2u;
			list_for_each_entry(node, &m->pt_list, lnode) {
				u8 lvl = node->level & 0x7fu;
				if (lvl <= max_dir_lvl || (mdev_is_v3(m) && lvl == 6u))
					node->child_dirty = true;
			}
		}
	}
}

/* Deleted: mdev_read_pt_cached replaced by zero-kmalloc mdev_vas_read_guest_cb. */

static bool mdev_pt_reverse_dma(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level,
				u64 *out_guest_pa, bool *out_guest_sys)
{
	struct vgpu_pt_node *node;
	mutex_lock(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		if ((u64)node->dma == dma_pa && (node->level & 0x7fu) == level) {
			*out_guest_pa = node->guest_pa;
			*out_guest_sys = node->guest_sys;
			mutex_unlock(&m->pt_lock);
			return true;
		}
	}
	mutex_unlock(&m->pt_lock);
	return false;
}

struct vgpu_pt_node *mdev_pt_find_node_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level)
{
	struct vgpu_pt_node *node;

	lockdep_assert_held(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		if ((u64)node->dma == dma_pa && (node->level & 0x7fu) == level)
			return node;
	}
	return NULL;
}

const u64 *mdev_pt_find_cpu_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level)
{
	struct vgpu_pt_node *node = mdev_pt_find_node_by_dma_locked(m, dma_pa, level);

	return node ? (const u64 *)node->cpu : NULL;
}

void mdev_pt_free_shadow_root(struct vgpu_rs_dev *d, struct vgpu_pt_node *pt)
{
	if (!d || !d->pdev || !pt)
		return;
	if (pt->priv_pd4_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd4_cpu, pt->priv_pd4_dma);
		pt->priv_pd4_cpu = NULL;
	}
	if (pt->priv_pd3_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd3_cpu, pt->priv_pd3_dma);
		pt->priv_pd3_cpu = NULL;
	}
	if (pt->priv_pd2_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd2_cpu, pt->priv_pd2_dma);
		pt->priv_pd2_cpu = NULL;
	}
	if (pt->priv_pd1_cpu) {
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, pt->priv_pd1_cpu, pt->priv_pd1_dma);
		pt->priv_pd1_cpu = NULL;
	}
	pt->priv_vas_installed = false;
}

int mdev_pt_sync_shared_shadow_root_locked(struct vgpu_rs_mdev *m,
					   struct vgpu_pt_node *root,
					   bool is_v3,
					   bool force_refresh)
{
	struct vgpu_rs_dev *d = m->parent;
	const u64 *h_pd4 = NULL, *h_pd3 = NULL, *h_pd2 = NULL, *h_pd1 = NULL;
	u64 h_pd3_e = 0ULL, h_pd2_e = 0ULL, h_pd1_e = 0ULL;
	bool init_hole = false;

	lockdep_assert_held(&m->pt_lock);
	if (!root || !root->cpu || !m->shadow_pd0_cpu)
		return -EINVAL;

	if (!root->priv_pd3_cpu) {
		struct device *dev = &d->pdev->dev;
		if (is_v3) {
			root->priv_pd4_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd4_dma, GFP_KERNEL);
			if (!root->priv_pd4_cpu)
				goto err_alloc;
			memset(root->priv_pd4_cpu, 0, PAGE_SIZE);
		}
		root->priv_pd3_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd3_dma, GFP_KERNEL);
		root->priv_pd2_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd2_dma, GFP_KERNEL);
		root->priv_pd1_cpu = dma_alloc_coherent(dev, PAGE_SIZE, &root->priv_pd1_dma, GFP_KERNEL);
		if (!root->priv_pd3_cpu || !root->priv_pd2_cpu || !root->priv_pd1_cpu)
			goto err_alloc;
		memset(root->priv_pd3_cpu, 0, PAGE_SIZE);
		memset(root->priv_pd2_cpu, 0, PAGE_SIZE);
		memset(root->priv_pd1_cpu, 0, PAGE_SIZE);
		root->priv_is_v3 = is_v3;
		init_hole = true;
	}

	if (is_v3) {
		h_pd4 = (const u64 *)root->cpu;
		h_pd3_e = h_pd4[0];
		if ((h_pd3_e & 1ULL) == 0ULL && ((h_pd3_e >> 1) & 3ULL) >= 2ULL) {
			u64 pd3_dma = h_pd3_e & 0x000ffffffffff000ULL;
			h_pd3 = mdev_pt_find_cpu_by_dma_locked(m, pd3_dma, 3);
		}
		if (h_pd3) {
			h_pd2_e = h_pd3[0];
			if ((h_pd2_e & 1ULL) == 0ULL && ((h_pd2_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd2_dma = h_pd2_e & 0x000ffffffffff000ULL;
				h_pd2 = mdev_pt_find_cpu_by_dma_locked(m, pd2_dma, 2);
			}
		}
		if (h_pd2) {
			h_pd1_e = h_pd2[3];
			if ((h_pd1_e & 1ULL) == 0ULL && ((h_pd1_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd1_dma = h_pd1_e & 0x000ffffffffff000ULL;
				h_pd1 = mdev_pt_find_cpu_by_dma_locked(m, pd1_dma, 1);
			}
		}
	} else {
		h_pd3 = (const u64 *)root->cpu;
		h_pd2_e = h_pd3[0];
		if ((h_pd2_e & 1ULL) == 0ULL && ((h_pd2_e >> 1) & 3ULL) >= 2ULL) {
			u64 pd2_dma = ((h_pd2_e >> 8) & 0x0fffffffffffULL) << 12;
			h_pd2 = mdev_pt_find_cpu_by_dma_locked(m, pd2_dma, 2);
		}
		if (h_pd2) {
			h_pd1_e = h_pd2[3];
			if ((h_pd1_e & 1ULL) == 0ULL && ((h_pd1_e >> 1) & 3ULL) >= 2ULL) {
				u64 pd1_dma = ((h_pd1_e >> 8) & 0x0fffffffffffULL) << 12;
				h_pd1 = mdev_pt_find_cpu_by_dma_locked(m, pd1_dma, 1);
			}
		}
	}

	if (!init_hole && !force_refresh && root->priv_vas_installed &&
	    root->priv_last_gen == m->pt_mirror_gen &&
	    root->priv_last_pd3_e == h_pd3_e &&
	    root->priv_last_pd2_e == h_pd2_e &&
	    root->priv_last_pd1_e == h_pd1_e)
		return 0;

	vgpu_ce_shadow_sync_shared_vas(is_v3,
				       root->priv_pd4_cpu, root->priv_pd3_dma,
				       root->priv_pd3_cpu, root->priv_pd2_dma,
				       root->priv_pd2_cpu, root->priv_pd1_dma,
				       root->priv_pd1_cpu, m->shadow_pd0_dma,
				       h_pd4, h_pd3, h_pd2, h_pd1,
				       init_hole || !root->priv_vas_installed);
	root->priv_last_pd3_e = h_pd3_e;
	root->priv_last_pd2_e = h_pd2_e;
	root->priv_last_pd1_e = h_pd1_e;
	root->priv_last_gen = m->pt_mirror_gen;
	root->priv_vas_installed = true;
	return 0;

err_alloc:
	mdev_pt_free_shadow_root(d, root);
	return -ENOMEM;
}

/* Downgrade any already-mirrored writable VID leaf PTE overlapping a newly
 * allocated channel's inst_base to READ_ONLY in-place + flush MMU (Astra #6). */
int mdev_protect_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base)
{
	struct vgpu_pt_node *node;
	u64 target_lo = m->slice.base + inst_base;
	u64 target_hi = target_lo + 0x1000ULL;
	bool changed = false;
	int rc = 0;

	if (!inst_base)
		return 0;
	mutex_lock(&m->pt_lock);
	{
		bool is_v3 = mdev_is_v3(m);
		u64 ro_bit = is_v3 ? (1ULL << 5) : (1ULL << 6);

		list_for_each_entry(node, &m->pt_list, lnode) {
			u64 *tbl = (u64 *)node->cpu;
			u32 j;
			if (!tbl)
				continue;
			if (node->level == 4u) { /* 4 KiB PT_SMALL */
				for (j = 0; j < 512u; j++) {
					u64 e = tbl[j];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = is_v3 ? (e & 0x000000fffffff000ULL)
							       : (((e >> 8) & 0x01ffffffULL) << 12);
						if (pa < target_hi && pa + 0x1000ULL > target_lo) {
							WRITE_ONCE(tbl[j], e | ro_bit);
							changed = true;
						}
					}
				}
			} else if (node->level == 5u) { /* 64 KiB PT_BIG */
				for (j = 0; j < 32u; j++) {
					u64 e = tbl[j];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
								: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0xffffULL;
						if (pa < target_hi && pa + 0x10000ULL > target_lo) {
							WRITE_ONCE(tbl[j], e | ro_bit);
							changed = true;
						}
					}
				}
			} else if (node->level == 0u) { /* 2 MiB leaf in PD0 big half */
				for (j = 0; j < 256u; j++) {
					u64 e = tbl[j * 2u];
					if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && !(e & ro_bit)) {
						u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
								: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0x1fffffULL;
						if (pa < target_hi && pa + 0x200000ULL > target_lo) {
							WRITE_ONCE(tbl[j * 2u], e | ro_bit);
							changed = true;
						}
					}
				}
			}
		}
	}
	if (changed)
		wmb();
	/* Also invalidate Phase C BAR1 HW PT cache so any pre-existing EPT BAR1 mapping
	 * overlapping this channel's inst_base is immediately revoked (Astra C1). */
	memset(m->bar1_pt_hash, 0, sizeof(m->bar1_pt_hash));
	mdev_bar1_mark_dirty(m);
	mutex_unlock(&m->pt_lock);
	if (mdev_bar1_is_synced(m)) {
		int brc = mdev_sync_bar1_hw(m, NULL);
		if (brc != 0)
			rc = brc;
	}
	if (changed) {
		int frc = mdev_flush_phys_mmu(m->parent);
		if (frc != 0) {
			WRITE_ONCE(m->teardown_quarantined, true);
			rc = frc;
		}
	}
	return rc;
}

/* Invalidate cached leaf hashes for any mirrored VID leaf currently marked
 * READ_ONLY overlapping a freed channel's inst_base so subsequent VRAM reuse
 * restores writable permissions cleanly (Astra PR12 R1 #3). */
void mdev_invalidate_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base)
{
	struct vgpu_pt_node *node;
	u64 target_lo = m->slice.base + inst_base;
	u64 target_hi = target_lo + 0x1000ULL;
	bool is_v3 = mdev_is_v3(m);
	u64 ro_bit = is_v3 ? (1ULL << 5) : (1ULL << 6);
	bool any = false, any_multi = false;

	if (!inst_base)
		return;
	mutex_lock(&m->pt_lock);
	list_for_each_entry(node, &m->pt_list, lnode) {
		const u64 *tbl = (const u64 *)node->cpu;
		u32 j;
		bool hit = false;
		if (!tbl)
			continue;
		if (node->level == 4u) {
			for (j = 0; j < 512u; j++) {
				u64 e = tbl[j];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = is_v3 ? (e & 0x000000fffffff000ULL)
						       : (((e >> 8) & 0x01ffffffULL) << 12);
					if (pa < target_hi && pa + 0x1000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		} else if (node->level == 5u) {
			for (j = 0; j < 32u; j++) {
				u64 e = tbl[j];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
							: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0xffffULL;
					if (pa < target_hi && pa + 0x10000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		} else if (node->level == 0u) {
			for (j = 0; j < 256u; j++) {
				u64 e = tbl[j * 2u];
				if ((e & 1ULL) && (((e >> 1) & 3ULL) == 0u) && (e & ro_bit)) {
					u64 pa = (is_v3 ? (e & 0x000000fffffff000ULL)
							: (((e >> 8) & 0x01ffffffULL) << 12)) & ~0x1fffffULL;
					if (pa < target_hi && pa + 0x200000ULL > target_lo) {
						hit = true;
						break;
					}
				}
			}
		}
		if (hit) {
			node->hash_valid = false;
			node->dirty = true;
			any = true;
			if (mdev_propagate_child_dirty(node))
				any_multi = true;
		}
	}
	if (any_multi) {
		u8 max_dir_lvl = is_v3 ? 3u : 2u;
		list_for_each_entry(node, &m->pt_list, lnode) {
			u8 lvl = node->level & 0x7fu;
			if (lvl <= max_dir_lvl || (is_v3 && lvl == 6u))
				node->child_dirty = true;
		}
	}
	if (any)
		atomic_set(&m->pt_vram_dirty, 1);
	mutex_unlock(&m->pt_lock);
}

/* Snapshot active VID channel inst_base addresses under pdb_lock for Astra C1 checks. */
u32 mdev_snapshot_inst_bases(struct vgpu_rs_mdev *m, u64 *dst, u32 cap)
{
	unsigned long flags;
	u32 ci, cnt = 0;

	spin_lock_irqsave(&m->pdb_lock, flags);
	for (ci = 0; ci < m->chan_hi_water && cnt < cap; ci++) {
		const struct vgpu_guest_chan *ch = &m->chans[ci];
		if (!ch->active || ch->inst_is_sys || !ch->inst_base)
			continue;
		dst[cnt++] = ch->inst_base;
	}
	spin_unlock_irqrestore(&m->pdb_lock, flags);
	return cnt;
}

static int32_t mdev_read_guest_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				  uint8_t *dst, size_t len)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	return mdev_guest_mem_rw(m, pa, is_sys != 0u, dst, len, false);
}

u64 mdev_encode_sys_pde4k(u64 guest_pde, dma_addr_t child_dma)
{
	return (guest_pde & 0xfff00000000000f8ULL) | (1ULL << 3) | (2ULL << 1) |
	       (((u64)child_dma >> 4) & 0x000fffffffffff00ULL);
}

static int32_t mdev_vas_acquire_cb(void *ctx, uint64_t guest_pa, uint32_t is_sys,
				   uint8_t level, uint64_t parent_hdl,
				   struct vgpu_vas_pt_info *out_info)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *parent_node = (struct vgpu_pt_node *)(uintptr_t)parent_hdl;
	struct vgpu_pt_node *node;

	node = mdev_pt_get_or_alloc(m, guest_pa, is_sys != 0u, level);
	if (!node)
		return -ENOMEM;
	if (parent_node) {
		if (node->parent && node->parent != parent_node)
			node->multi_parent = true;
		node->parent = parent_node;
	}
	out_info->hdl = (uint64_t)(uintptr_t)node;
	out_info->host_dma = (uint64_t)node->dma;
	out_info->dirty = node->dirty ? 1u : 0u;
	out_info->child_dirty = node->child_dirty ? 1u : 0u;
	out_info->has_sys_desc = node->has_sys_desc ? 1u : 0u;
	out_info->gcopy_valid = node->gcopy_valid ? 1u : 0u;
	out_info->hash_valid = node->hash_valid ? 1u : 0u;
	out_info->reserved_slot = node->reserved_slot;
	out_info->last_hash = node->last_hash;
	return 0;
}

/* Apply host-exclusive monotonic (live==0 -> valid) CE PT overlays ONLY in host
 * RAM before Verus VAS translation — NEVER writes guest VRAM, and covers ALL
 * 5 GMMU levels including PD3 root snapshots (Astra R4 #8 & R5 #8). */
static bool mdev_apply_ce_pre_overlays_locked(struct vgpu_rs_mdev *m, u64 guest_pa,
					      u64 *dst_u64, size_t count_u64)
{
	struct vgpu_ce_staged_pre *spre;
	u64 node_lo = guest_pa;
	u64 node_hi = node_lo + (u64)(count_u64 * sizeof(u64));
	bool any_overlaid = false;

	if (list_empty(&m->ce_pre_overlays))
		return false;
	list_for_each_entry(spre, &m->ce_pre_overlays, lnode) {
		u64 g_lo, g_hi, ov_lo, ov_hi, cur;
		if (spre->h_pa < m->slice.base)
			continue;
		g_lo = spre->h_pa - m->slice.base;
		if (g_lo >= m->slice.size || spre->len > m->slice.size - g_lo)
			continue;
		g_hi = g_lo + (u64)spre->len;
		if (g_lo >= node_hi || g_hi <= node_lo)
			continue;
		ov_lo = max(g_lo, node_lo);
		ov_hi = min(g_hi, node_hi);
		for (cur = ov_lo; cur + 8ULL <= ov_hi; cur += 8ULL) {
			size_t s_off = (size_t)(cur - g_lo);
			size_t slot = (size_t)((cur - node_lo) >> 3);
			u64 old_w = get_unaligned_le64(spre->old_data + s_off);
			u64 new_w = get_unaligned_le64(spre->data + s_off);
			if (slot < count_u64 && dst_u64[slot] == 0ULL &&
			    old_w == 0ULL && (new_w & 7ULL) != 0ULL) {
				dst_u64[slot] = new_w;
				any_overlaid = true;
			}
		}
	}
	return any_overlaid;
}

static int32_t mdev_vas_read_guest_cb(void *ctx, uint64_t hdl, uint64_t *dst_u64,
				      size_t count_u64)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	size_t sz = count_u64 * sizeof(u64);
	int rc;

	if (!node)
		return -EINVAL;
	if (node->guest_sys) {
		size_t pg_off = (size_t)(node->guest_pa & 0xfffULL);
		if (!node->meta_pin || !node->meta_pin->page ||
		    sz > PAGE_SIZE || pg_off > PAGE_SIZE - sz)
			return -EIO;
		memcpy_from_page((char *)dst_u64, node->meta_pin->page, pg_off, sz);
		rc = 0;
	} else if (node->gcopy) {
		if (!node->gcopy_valid || node->dirty) {
			if (mdev_guest_mem_rw(m, node->guest_pa, false, node->gcopy, sz, false))
				return -EIO;
			node->gcopy_valid = true;
			node->dirty = false;
		}
		memcpy(dst_u64, node->gcopy, sz);
		rc = 0;
	} else {
		rc = mdev_guest_mem_rw(m, node->guest_pa, false, dst_u64, sz, false);
	}
	if (rc == 0 && !node->guest_sys &&
	    mdev_apply_ce_pre_overlays_locked(m, node->guest_pa, dst_u64, count_u64)) {
		node->dirty = true;
		node->gcopy_valid = false;
		node->hash_valid = false;
	}
	return rc;
}

static uint64_t mdev_vas_read_host_cb(void *ctx, uint64_t hdl, size_t idx)
{
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	(void)ctx;
	if (!node || !node->cpu || idx >= 512u)
		return 0ULL;
	return ((const u64 *)node->cpu)[idx];
}

static void mdev_vas_write_host_cb(void *ctx, uint64_t hdl, size_t idx, uint64_t val)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	u64 *htbl;

	if (!node || !node->cpu || idx >= 512u)
		return;
	htbl = (u64 *)node->cpu;
	if (htbl[idx] != val) {
		WRITE_ONCE(htbl[idx], val);
		m->pt_any_changed = true;
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
	}
}

static void mdev_vas_finish_cb(void *ctx, uint64_t hdl, uint64_t parent_hdl,
			       uint32_t is_sys_node, uint32_t has_sys_desc,
			       uint32_t set_hash, uint64_t new_hash,
			       uint32_t hash_valid, uint32_t clear_child_dirty,
			       uint32_t barrier)
{
	struct vgpu_pt_node *node = (struct vgpu_pt_node *)(uintptr_t)hdl;
	struct vgpu_pt_node *parent_node = (struct vgpu_pt_node *)(uintptr_t)parent_hdl;
	(void)ctx;

	if (barrier)
		wmb();
	if (!node)
		return;
	if (set_hash) {
		node->last_hash = new_hash;
		node->hash_valid = (hash_valid != 0u);
	}
	if (clear_child_dirty) {
		node->has_sys_desc = (has_sys_desc != 0u);
		node->child_dirty = false;
	}
	if (parent_node && (is_sys_node != 0u || has_sys_desc != 0u))
		parent_node->has_sys_desc = true;
}

static int32_t mdev_vas_pin_gpa_cb(void *ctx, uint64_t gpa, uint64_t *out_dma,
				   uint32_t *out_in_2m)
{
	struct vgpu_rs_mdev *m = (struct vgpu_rs_mdev *)ctx;
	u64 dma = 0;
	bool in_2m = false;
	int rc = mdev_pin_gpa_ex(m, gpa, &dma, &in_2m, false);
	if (rc != 0) {
		/* Re-arm outer VAS walk so VRAM-only PT trees retry temporary SYS leaf
		 * pin failures on subsequent doorbells once backing appears (Astra PR12 R2 #3). */
		atomic_set(&m->pt_vram_dirty, 1);
		return rc;
	}
	*out_dma = dma;
	*out_in_2m = in_2m ? 1u : 0u;
	return 0;
}

static void mdev_vas_cond_resched_cb(void *ctx)
{
	(void)ctx;
	cond_resched();
}

static int mdev_run_vas_mirror_locked(struct vgpu_rs_mdev *m, u64 pdb_pa, bool pdb_sys,
				      const u64 g_pd3[4], struct vgpu_vas_mirror_result *out_res)
{
	struct vgpu_vas_mirror_ops ops = {
		.ctx = m,
		.pt_acquire = mdev_vas_acquire_cb,
		.pt_read_guest = mdev_vas_read_guest_cb,
		.pt_read_host = mdev_vas_read_host_cb,
		.pt_write_host = mdev_vas_write_host_cb,
		.pt_finish = mdev_vas_finish_cb,
		.pin_gpa = mdev_vas_pin_gpa_cb,
		.cond_resched = mdev_vas_cond_resched_cb,
	};
	u32 inst_cnt;

	if (!m->vas_scratch)
		return -ENOMEM;
	if (!mdev_slice_lease_valid(m))
		return -ESTALE;
	inst_cnt = mdev_snapshot_inst_bases(m, m->inst_snap, ARRAY_SIZE(m->inst_snap));
	if (mdev_is_v3(m))
		return vgpu_vas_mirror_pd4_v3(&ops, m->slice.base, m->slice.size,
					      pdb_pa, pdb_sys ? 1u : 0u, g_pd3,
					      m->inst_snap, inst_cnt, m->vas_scratch, out_res);
	return vgpu_vas_mirror_pd3_v1(&ops, m->slice.base, m->slice.size,
				      pdb_pa, pdb_sys ? 1u : 0u, g_pd3,
				      m->inst_snap, inst_cnt, m->vas_scratch, out_res);
}

int mdev_flush_phys_mmu(struct vgpu_rs_dev *d)
{
	static u32 mmu_inv_log = 0;
	u32 v_ga = 0, tries;
	bool ok = false;

	if (!d)
		return -ENODEV;

	/* Serialize PF MMU invalidations across VMs and require completion (Astra #12).
	 * Register offsets & trigger word come from the validated PF chip descriptor. */
	mutex_lock(&d->mmu_inv_lock);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_lo, 0u);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_hi, 0u);
	vgpu_rs_phys_write32(d, d->chip.reg_mmu_inv_trigger, d->chip.mmu_inv_trigger_val);
	for (tries = 0; tries < 1000u; tries++) {
		v_ga = vgpu_rs_phys_read32(d, d->chip.reg_mmu_inv_trigger);
		if (!(v_ga & 0x80000000u)) {
			ok = true;
			break;
		}
		udelay(1);
	}
	mutex_unlock(&d->mmu_inv_lock);

	if (!ok) {
		pr_err_ratelimited("vgpu_rs: MMU_FLUSH TIMEOUT ga102(0xb830b0)=0x%08x\n", v_ga);
		return -ETIMEDOUT;
	}
	if (mmu_inv_log < 1u) {
		pr_info("vgpu_rs: MMU_FLUSH OK ga102(0xb830b0)=0x%08x (tries=%u)\n",
			v_ga, tries);
		mmu_inv_log++;
	}
	return 0;
}

/* Unified PD3 root snapshot & mirror helper called under m->pt_lock by BOTH
 * mdev_sync_chan_vas() and mdev_mirror_pd3_root(). For guest SYS roots, this
 * acquires the read-only 4 KiB external VFIO metadata pin FIRST, reads the
 * 32-byte PD3 directly from that pinned struct page, and mirrors/publishes
 * under the SAME pt_lock so type1 can never swap the backing between read and
 * pin (Astra PR #4 Round-5 #2). */
static int mdev_snapshot_and_mirror_pd3_locked(struct vgpu_rs_mdev *m,
					       u64 pdb_pa, bool pdb_sys,
					       struct vgpu_vas_mirror_result *out_mres)
{
	u64 g_pd3[4] = { 0, 0, 0, 0 };
	size_t root_bytes = mdev_is_v3(m) ? 16u : sizeof(g_pd3);
	size_t root_u64s = mdev_is_v3(m) ? 2u : 4u;
	int mrc;

	lockdep_assert_held(&m->pt_lock);
	memset(out_mres, 0, sizeof(*out_mres));

	if (pdb_sys) {
		struct vgpu_meta_pin_entry *root_me = NULL;
		size_t pg_off = (size_t)(pdb_pa & 0xfffULL);
		int prc;

		if (pg_off > PAGE_SIZE - root_bytes)
			return -EINVAL;
		prc = mdev_meta_pin_acquire(m, pdb_pa, &root_me);
		if (prc != 0)
			return prc;
		memcpy_from_page((char *)g_pd3, root_me->page, pg_off, root_bytes);
		mrc = mdev_run_vas_mirror_locked(m, pdb_pa, true, g_pd3, out_mres);
		/* Release temporary snapshot ref: on success root node holds refcnt>=1
		 * continuously; on failure before node creation refcnt drops to 0. */
		mdev_meta_pin_release(m, pdb_pa);
		if (mrc != VGPU_OK || !out_mres->ok) {
			mdev_invalidate_all_pt_nodes_locked(m);
			mdev_mark_pt_full_resync(m);
			return -ENOMEM;
		}
		return 0;
	}

	if (mdev_guest_mem_rw(m, pdb_pa, false, g_pd3, root_bytes, false))
		return -EIO;
	/* Cover PD3/PD4 root entries with the host-RAM monotonic overlay (Astra R5 #8). */
	if (mdev_apply_ce_pre_overlays_locked(m, pdb_pa, g_pd3, root_u64s))
		atomic_set(&m->pt_vram_dirty, 1);
	mrc = mdev_run_vas_mirror_locked(m, pdb_pa, false, g_pd3, out_mres);
	if (mrc != VGPU_OK || !out_mres->ok) {
		mdev_invalidate_all_pt_nodes_locked(m);
		mdev_mark_pt_full_resync(m);
		return -ENOMEM;
	}
	return 0;
}

static int mdev_sync_chan_vas(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			      u64 pre_mirrored_pa, bool pre_mirrored_sys,
			      u64 pre_mirrored_pd3_dma, u64 pre_mirror_gen,
			      u64 *out_mirror_gen)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_vas_mirror_result mres;
	u32 pdb_lo, pdb_hi, target;
	u64 pdb_pa;
	bool pdb_sys;
	u32 new_pdb[2];
	u8 snap_pdb[8];
	unsigned long pflags;
	bool pdb_valid;
	int snap_rc;

	if (!ch || !ch->active || !ch->inst_base)
		return 0;

	spin_lock_irqsave(&m->pdb_lock, pflags);
	pdb_valid = ch->guest_pdb_valid;
	memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
	spin_unlock_irqrestore(&m->pdb_lock, pflags);

	if (!pdb_valid) {
		if (mdev_guest_mem_rw(m, ch->inst_base + 0x200u, ch->inst_is_sys,
				      snap_pdb, 8, false))
			return -EIO;
		pdb_lo = get_unaligned_le32(snap_pdb + 0);
		pdb_hi = get_unaligned_le32(snap_pdb + 4);
		if (!pdb_lo && !pdb_hi && ch->shadow && ch->shadow->hw_inst_cpu) {
			/* If GSP-RM itself wrote PDB into host-owned hw_inst during ALLOC,
			 * recover guest PDB by checking hw_inst+0x200 against priv_pd3_dma. */
			u32 hlo = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x200u);
			u32 hhi = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x204u);
			u64 hpa = ((u64)hhi << 32) | (u64)(hlo & ~0xfffu);
			u64 shadow_root = ch->shadow->is_v3 ? (u64)ch->shadow->priv_pd4_dma
							    : (u64)ch->shadow->priv_pd3_dma;
			if (hpa && hpa != shadow_root && hpa != ch->shadow->installed_root_dma) {
				u32 htgt = hlo & 3u;
				if (htgt == 0u && hpa >= m->slice.base &&
				    hpa < m->slice.base + m->slice.size) {
					u64 gpa = hpa - m->slice.base;
					pdb_lo = (u32)(gpa & ~0xfffULL) | (hlo & 0xfffu);
					pdb_hi = (u32)(gpa >> 32);
					put_unaligned_le32(pdb_lo, snap_pdb + 0);
					put_unaligned_le32(pdb_hi, snap_pdb + 4);
				} else if (htgt >= 2u) {
					pdb_lo = hlo;
					pdb_hi = hhi;
					put_unaligned_le32(pdb_lo, snap_pdb + 0);
					put_unaligned_le32(pdb_hi, snap_pdb + 4);
				}
			}
		}
		if (!pdb_lo && !pdb_hi)
			return 0;
		spin_lock_irqsave(&m->pdb_lock, pflags);
		if (!ch->guest_pdb_valid) {
			memcpy(ch->guest_pdb, snap_pdb, sizeof(snap_pdb));
			ch->guest_pdb_valid = true;
		} else {
			memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
		}
		spin_unlock_irqrestore(&m->pdb_lock, pflags);
	}
	pdb_lo = get_unaligned_le32(snap_pdb + 0);
	pdb_hi = get_unaligned_le32(snap_pdb + 4);
	target = pdb_lo & 3u;
	if (target == 1u)
		return -EINVAL;
	pdb_sys = (target >= 2u);
	pdb_pa = ((u64)pdb_hi << 32) | (u64)(pdb_lo & ~0xfffu);
	if (!pdb_pa)
		return 0;
	if (pdb_sys) {
		u64 orig_pa = 0;
		bool orig_sys = false;
		u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
		if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
			pdb_pa = orig_pa;
			pdb_sys = orig_sys;
		}
	}

	mutex_lock(&m->pt_lock);
	{
		bool reused_mirror = false;
		if (pre_mirrored_pd3_dma != 0ULL &&
		    m->pt_mirror_gen == pre_mirror_gen &&
		    pdb_pa == pre_mirrored_pa &&
		    pdb_sys == pre_mirrored_sys) {
			u8 rlvl = mdev_is_v3(m) ? 6u : 3u;
			struct vgpu_pt_node *rn =
				mdev_pt_find_node_by_dma_locked(m, pre_mirrored_pd3_dma, rlvl);
			if (rn && rn->guest_pa == pdb_pa && rn->guest_sys == pdb_sys) {
				memset(&mres, 0, sizeof(mres));
				mres.ok = 1u;
				mres.pd3_dma = pre_mirrored_pd3_dma;
				reused_mirror = true;
			}
		}
		if (!reused_mirror) {
			snap_rc = mdev_snapshot_and_mirror_pd3_locked(m, pdb_pa, pdb_sys, &mres);
			if (snap_rc != 0) {
				mutex_unlock(&m->pt_lock);
				return snap_rc;
			}
		}
		if (out_mirror_gen)
			*out_mirror_gen = m->pt_mirror_gen;
	}
	{
		u64 install_pd3_dma = mres.pd3_dma;
		bool need_install = !ch->mirror_installed ||
				    ch->mirror_pd3_dma != mres.pd3_dma;

		/* For shadowed physical-CE channels, splice the per-VAS shared host-only
		 * [PD4[0]->]PD3[0]->PD2[3]->PD1[511] -> m->shadow_pd0[slot] shadow hole
		 * so sibling channels in the same TSG share one identical hardware PDB
		 * while keeping disjoint 2 MiB shadow GPFIFO/PB/COMP VA slots! */
		if (ch->shadow) {
			u8 root_lvl = ch->shadow->is_v3 ? 6u : 3u;
			struct vgpu_pt_node *root_node =
				mdev_pt_find_node_by_dma_locked(m, mres.pd3_dma, root_lvl);
			if (root_node && m->shadow_pd0_cpu) {
				int s_rc = mdev_pt_sync_shared_shadow_root_locked(
						m, root_node, ch->shadow->is_v3, need_install);
				if (s_rc != 0) {
					mutex_unlock(&m->pt_lock);
					return s_rc;
				}
				install_pd3_dma = ch->shadow->is_v3
					? (u64)root_node->priv_pd4_dma
					: (u64)root_node->priv_pd3_dma;
				ch->shadow->installed_root_dma = install_pd3_dma;
				ch->shadow->last_h_pd4_dma = ch->shadow->is_v3 ? mres.pd3_dma : 0ULL;
				ch->shadow->last_h_pd3_dma = ch->shadow->is_v3 ? 0ULL : mres.pd3_dma;
				ch->shadow->last_pt_mirror_gen = m->pt_mirror_gen;
				ch->shadow->priv_vas_installed = true;
			} else {
				mutex_unlock(&m->pt_lock);
				return -EIO;
			}
			if (!ch->mirror_installed)
				need_install = true;
		}

		/* Compute new_pdb from local install_pd3_dma and publish ch->mirror_pd3_dma
		 * ONLY AFTER physical inst+0x200 write succeeds (Astra R4 #6). */
		new_pdb[0] = (u32)(install_pd3_dma & ~0xfffULL) | (pdb_lo & 0xff8u) | 0x6u; /* VOL=1 | SYS_COH */
		new_pdb[1] = (u32)(install_pd3_dma >> 32);
		if (ch->shadow && ch->shadow->hw_inst_cpu) {
			u32 cur_pdb[2];
			memcpy(cur_pdb, (const u8 *)ch->shadow->hw_inst_cpu + 0x200u, 8u);
			if (!need_install && (cur_pdb[0] != new_pdb[0] || cur_pdb[1] != new_pdb[1])) {
				pr_warn("vgpu_rs[vm%u]: SHADOW hw_inst+0x200 drifted ho=0x%x cur=%08x:%08x want=%08x:%08x -> restoring\n",
					m->vm_id, ch->ho, cur_pdb[1], cur_pdb[0], new_pdb[1], new_pdb[0]);
				need_install = true;
			}
			if (need_install) {
				memcpy((u8 *)ch->shadow->hw_inst_cpu + 0x200u, new_pdb, 8u);
				dma_wmb();
				ch->mirror_pd3_dma = mres.pd3_dma;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (memcmp(ch->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0)
					ch->mirror_installed = true;
				else
					atomic_set(&m->pt_vram_dirty, 1);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				m->pt_any_changed = true;
			}
			mutex_unlock(&m->pt_lock);
			if (need_install)
				pr_info("vgpu_rs[vm%u]: mirrored SHADOW VAS ho=0x%x hw_inst=0x%llx g_pdb=0x%llx(%s) -> priv_pd3=0x%llx (vid=%u sys=%u)\n",
					m->vm_id, ch->ho, (u64)ch->shadow->hw_inst_dma, pdb_pa,
					pdb_sys ? "SYS" : "VID", install_pd3_dma,
					mres.vid_cnt, mres.sys_cnt);
			return 0;
		}
		if (!ch->inst_is_sys &&
		    mdev_fbheap_in_slice(d, &m->slice, m->slice.base + ch->inst_base + 0x200u, 8)) {
			if (need_install) {
				if (vgpu_rs_vram_rw_m(m, m->slice.base + ch->inst_base + 0x200u,
						 new_pdb, 8, true) != 0) {
					mutex_unlock(&m->pt_lock);
					return -EIO;
				}
				ch->mirror_pd3_dma = mres.pd3_dma;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				if (memcmp(ch->guest_pdb, snap_pdb, sizeof(snap_pdb)) == 0)
					ch->mirror_installed = true;
				else
					atomic_set(&m->pt_vram_dirty, 1);
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				m->pt_any_changed = true;
			}
			mutex_unlock(&m->pt_lock);
			if (need_install)
				pr_info("vgpu_rs[vm%u]: mirrored VAS ho=0x%x inst=0x%llx g_pdb=0x%llx(%s) -> h_pd3=0x%llx (vid=%u sys=%u)\n",
					m->vm_id, ch->ho, ch->inst_base, pdb_pa, pdb_sys ? "SYS" : "VID",
					install_pd3_dma, mres.vid_cnt, mres.sys_cnt);
			return 0;
		}
		mutex_unlock(&m->pt_lock);
	}
	return 0;
}

int mdev_mirror_pd3_root(struct vgpu_rs_mdev *m, u64 gpa, bool pdb_sys,
				u64 *out_dma, u32 *vid_cnt, u32 *sys_cnt)
{
	struct vgpu_vas_mirror_result mres;
	int snap_rc;

	mutex_lock(&m->pt_lock);
	mdev_drain_dirty_pt_pages(m);
	snap_rc = mdev_snapshot_and_mirror_pd3_locked(m, gpa, pdb_sys, &mres);
	if (snap_rc != 0) {
		mutex_unlock(&m->pt_lock);
		return snap_rc;
	}
	if (out_dma)
		*out_dma = mres.pd3_dma;
	if (vid_cnt)
		*vid_cnt += mres.vid_cnt;
	if (sys_cnt)
		*sys_cnt += mres.sys_cnt;
	mutex_unlock(&m->pt_lock);
	return 0;
}

int mdev_sync_all_vas(struct vgpu_rs_mdev *m)
{
	u32 done_cnt = 0;
	u32 drain_claims = 0u;
	u32 i, j;
	bool need_walk = false;
	bool any_changed = false;
	int ret = 0;

	mutex_lock(&m->chan_lock);
	if (m->fence_q && vgpu_fence_queue_has_pending(m->fence_q)) {
		if (vgpu_fence_queue_take_overflow(m->fence_q, 1u))
			mdev_mark_pt_full_resync(m);
		(void)mdev_retire_completed_fences_locked(m);
		need_walk = true;
	}
	if (m->mmu_flush_pending)
		need_walk = true;
	/* Fast path: when all page tables live in VID_MEM (!has_sys_pt), every active
	 * non-phys-CE channel with a valid PDB is already mirrored, and no VRAM PT write,
	 * CE DMA, or RM RPC occurred since the last sync, skip redundant PRAMIN reads
	 * and MMU flushes (<100 ns). */
	if (!need_walk && atomic_read(&m->pt_vram_dirty) == 0 && !m->has_sys_pt) {
		for (i = 0; i < m->chan_hi_water; i++) {
			const struct vgpu_guest_chan *ch = &m->chans[i];
			if (ch->active && (ch->ce_dirty_state != 0u ||
			    (ch->submit.lifecycle == VGPU_CHAN_LC_PREPARING &&
			     ch->inst_protected && ch->mirror_installed) ||
			    (ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
			     m->ce_reconcile_pending == 0u &&
			     ch->submit.mirror_epoch < m->mirror_epoch) ||
			    (ch->inst_base && !ch->mirror_installed &&
			     (ch->guest_pdb_valid || ch->is_phys_ce)))) {
				need_walk = true;
				break;
			}
		}
		if (!need_walk) {
			atomic64_inc(&m->prof_vas_fast);
			mutex_unlock(&m->chan_lock);
			return 0;
		}
	}
	/* Clear dirty bit BEFORE walking so any concurrent VRAM write re-arms it. */
	{
	u64 vas_t0 = ktime_get_ns();
	bool ce_still_pending;
	atomic_xchg(&m->pt_vram_dirty, 0);
	ce_still_pending = mdev_drain_inflight_ce_pt(m, &drain_claims);
	if (ce_still_pending)
		atomic_set(&m->pt_vram_dirty, 1);
	m->pt_any_changed = false;
	mutex_lock(&m->pt_lock);
	mdev_drain_dirty_pt_pages(m);
	mutex_unlock(&m->pt_lock);

	for (i = 0; i < m->chan_hi_water; i++) {
		struct vgpu_guest_chan *ch = &m->chans[i];
		int seen_idx = -1;
		u64 pre_pa = 0ULL, pre_dma = 0ULL, pre_mirror_gen = 0ULL, done_mirror_gen = 0ULL;
		bool pre_sys = false;
		int rc;

		if (!ch->active)
			continue;
		if (ch->guest_pdb_valid && ch->mirror_installed) {
			unsigned long pflags;
			u8 snap_pdb[8];
			bool snap_ok;
			u32 lo, hi;
			u64 pa;
			bool is_sys;

			spin_lock_irqsave(&m->pdb_lock, pflags);
			snap_ok = ch->guest_pdb_valid && ch->mirror_installed;
			if (snap_ok)
				memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (snap_ok) {
				lo = get_unaligned_le32(snap_pdb + 0);
				hi = get_unaligned_le32(snap_pdb + 4);
				pa = ((u64)hi << 32) | (u64)(lo & ~0xfffu);
				is_sys = ((lo & 3u) >= 2u);
				for (j = 0; j < done_cnt; j++) {
					if (m->vas_sync_done.pa[j] == pa &&
					    m->vas_sync_done.is_sys[j] == is_sys) {
						seen_idx = (int)j;
						break;
					}
				}
				if (seen_idx >= 0) {
					if (!ch->shadow)
						continue;
					/* Sibling shadowed CE channels sharing the same VAS only need
					 * one full mirror + shared shadow root sync per mdev_sync_all_vas()
					 * pass; verify pt_mirror_gen, root DMA, and hw_inst+0x200 before skipping. */
					if (m->vas_sync_done.shadow_synced[seen_idx] &&
					    ch->shadow->priv_vas_installed &&
					    ch->shadow->hw_inst_cpu &&
					    m->vas_sync_done.mirror_gen[seen_idx] == READ_ONCE(m->pt_mirror_gen) &&
					    ch->mirror_pd3_dma == m->vas_sync_done.dma[seen_idx] &&
					    ch->shadow->installed_root_dma == m->vas_sync_done.priv_dma[seen_idx]) {
						u32 want0 = (u32)(ch->shadow->installed_root_dma & ~0xfffULL) |
							    (lo & 0xff8u) | 0x6u;
						u32 want1 = (u32)(ch->shadow->installed_root_dma >> 32);
						u32 cur0 = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x200u);
						u32 cur1 = get_unaligned_le32((const u8 *)ch->shadow->hw_inst_cpu + 0x204u);
						if (cur0 == want0 && cur1 == want1)
							continue;
					}
					if (m->vas_sync_done.dma[seen_idx] != 0ULL) {
						pre_pa = pa;
						pre_sys = is_sys;
						pre_dma = m->vas_sync_done.dma[seen_idx];
						pre_mirror_gen = m->vas_sync_done.mirror_gen[seen_idx];
					}
				}
			}
		}
		rc = mdev_sync_chan_vas(m, ch, pre_pa, pre_sys, pre_dma,
					pre_mirror_gen, &done_mirror_gen);
		if (rc != 0) {
			ret = rc;
		} else {
			unsigned long pflags;
			u8 snap_pdb[8];
			bool snap_ok;

			spin_lock_irqsave(&m->pdb_lock, pflags);
			snap_ok = ch->guest_pdb_valid && ch->mirror_installed;
			if (snap_ok)
				memcpy(snap_pdb, ch->guest_pdb, sizeof(snap_pdb));
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (snap_ok) {
				u32 lo = get_unaligned_le32(snap_pdb + 0);
				u32 hi = get_unaligned_le32(snap_pdb + 4);
				u64 pa = ((u64)hi << 32) | (u64)(lo & ~0xfffu);
				bool is_sys = ((lo & 3u) >= 2u);
				if (seen_idx < 0) {
					for (j = 0; j < done_cnt; j++) {
						if (m->vas_sync_done.pa[j] == pa &&
						    m->vas_sync_done.is_sys[j] == is_sys) {
							seen_idx = (int)j;
							break;
						}
					}
				}
				if (seen_idx >= 0) {
					m->vas_sync_done.dma[seen_idx] = ch->mirror_pd3_dma;
					if (ch->shadow) {
						m->vas_sync_done.shadow_synced[seen_idx] = true;
						m->vas_sync_done.priv_dma[seen_idx] = ch->shadow->installed_root_dma;
						m->vas_sync_done.mirror_gen[seen_idx] = ch->shadow->last_pt_mirror_gen;
					} else if (m->vas_sync_done.mirror_gen[seen_idx] != done_mirror_gen) {
						m->vas_sync_done.shadow_synced[seen_idx] = false;
						m->vas_sync_done.mirror_gen[seen_idx] = done_mirror_gen;
					}
				} else if (done_cnt < ARRAY_SIZE(m->vas_sync_done.pa)) {
					m->vas_sync_done.pa[done_cnt] = pa;
					m->vas_sync_done.dma[done_cnt] = ch->mirror_pd3_dma;
					m->vas_sync_done.priv_dma[done_cnt] = ch->shadow ? ch->shadow->installed_root_dma : 0ULL;
					m->vas_sync_done.mirror_gen[done_cnt] = ch->shadow
						? ch->shadow->last_pt_mirror_gen
						: done_mirror_gen;
					m->vas_sync_done.is_sys[done_cnt] = is_sys;
					m->vas_sync_done.shadow_synced[done_cnt] = (ch->shadow != NULL);
					done_cnt++;
				}
			}
		}
	}
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active) {
			u32 vc = 0, sc = 0;
			bool seen = false;
			int mrc;
			for (j = 0; j < done_cnt; j++) {
				if (m->vas_sync_done.pa[j] == m->set_pd3[i].gpa &&
				    m->vas_sync_done.is_sys[j] == m->set_pd3[i].is_sys) {
					seen = true;
					break;
				}
			}
			if (seen)
				continue;
			if (done_cnt < ARRAY_SIZE(m->vas_sync_done.pa)) {
				m->vas_sync_done.pa[done_cnt] = m->set_pd3[i].gpa;
				m->vas_sync_done.is_sys[done_cnt] = m->set_pd3[i].is_sys;
				m->vas_sync_done.shadow_synced[done_cnt] = false;
				done_cnt++;
			}
			mrc = mdev_mirror_pd3_root(m, m->set_pd3[i].gpa, m->set_pd3[i].is_sys,
						   &m->set_pd3[i].mirror_dma, &vc, &sc);
			if (mrc != 0)
				ret = mrc;
		}
	}
	any_changed = m->pt_any_changed;
	if (any_changed)
		m->mmu_flush_pending = true;
	/* If any VAS mirror failed (e.g. synthetic PT allocation failure after
	 * clearing a node's dirty flag), force a full resync and re-arm
	 * pt_vram_dirty so a subsequent doorbell cannot take the clean fast path. */
	if (ret != 0)
		mdev_mark_pt_full_resync(m);
	atomic64_inc(&m->prof_vas_slow);
	atomic64_add(ktime_get_ns() - vas_t0, &m->prof_vas_slow_ns);
	}
	/* Flush physical GA102 MMU TLB BEFORE releasing chan_lock so no concurrent
	 * vCPU/doorbell can take the fast-path skip and ring a GPU channel before
	 * the TLB invalidation for these mirrored PDE/PTE writes has completed.
	 * Preserve `mmu_flush_pending` across failed flushes so a byte-identical
	 * retry cannot skip invalidation (Astra Review Finding #6). */
	if (m->mmu_flush_pending) {
		u64 mf_t0 = ktime_get_ns();
		int rc = mdev_flush_phys_mmu(m->parent);
		atomic64_inc(&m->prof_mmu_ops);
		atomic64_add(ktime_get_ns() - mf_t0, &m->prof_mmu_ns);
		if (rc) {
			atomic_set(&m->pt_vram_dirty, 1);
			ret = rc;
		} else {
			m->mmu_flush_pending = false;
			m->mirror_epoch++;
		}
	}
	if (drain_claims > 0u) {
		if (ret == 0 &&
		    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_RECONCILE_FAIL))
			ret = -EIO;
		if (ret != 0) {
			if (m->rel_fsm)
				(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
			WRITE_ONCE(m->teardown_quarantined, true);
			m->mmu_flush_pending = true;
			vgpu_fault_note_reconcile_quarantined();
		}
		if (m->ce_reconcile_pending >= drain_claims)
			m->ce_reconcile_pending -= drain_claims;
		else
			m->ce_reconcile_pending = 0u;
		if (m->ce_reconcile_pending == 0u)
			wake_up_all(&m->reconcile_wq);
	}
	/* Publish Preparing channels to Active only after inst_base protection,
	 * mirror install, MMU flush, and any pending post-CE overlay-detach
	 * reconciliation have all succeeded (Verus submission contract & Astra R8 #8). */
	if (ret == 0 && !m->mmu_flush_pending && m->ce_reconcile_pending == 0u) {
		for (i = 0; i < ARRAY_SIZE(m->chans); i++) {
			struct vgpu_guest_chan *ch = &m->chans[i];
			if (!ch->active)
				continue;
			if (ch->submit.lifecycle == VGPU_CHAN_LC_PREPARING &&
			    ch->inst_protected && ch->mirror_installed)
				(void)vgpu_chan_submit_publish_active(&ch->submit, 1u, 1u, 1u);
			if (ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE)
				(void)vgpu_chan_submit_note_flushed(&ch->submit, m->mirror_epoch);
		}
	}
	mutex_unlock(&m->chan_lock);
	return ret;
}

/* Walk a channel's own GMMU v2 VAS (from NV_RAMIN_PAGE_DIR_BASE at inst+0x200).
 * Snapshots guest_pdb + pdb_epoch under pdb_lock, publishes pd3_cache ONLY under
 * pdb_lock when (pdb_epoch, va_tlb_gen) still match, and validates ONE common
 * va_tlb_gen across the entire root-to-leaf walk (Astra R7/R8 #3). */
int mdev_chan_gmmu_walk(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			       u64 va, u64 *out_pa, bool *out_sys)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	u32 attempt;

	if (!ch || !ch->inst_base)
		return -ENOENT;
	if (va >= va_limit)
		return -EINVAL;

	for (attempt = 0; attempt < 4u; attempt++) {
		u32 pdb[2] = { 0, 0 };
		u64 inst_base, pdb_pa, pd3e = 0;
		bool inst_is_sys, guest_pdb_valid, pdb_sys;
		bool pd3_cached = false;
		u32 target, idx, gen, snap_pdb_epoch;
		unsigned long pflags;
		bool gen_changed = false;
		int wrc;

		/* Sample one common generation BEFORE reading PDB/PD3/lower levels (Astra R7/R8 #3). */
		gen = (u32)atomic_read(&m->va_tlb_gen);
		idx = mdev_is_v3(m) ? (u32)((va >> 56) & 1ULL) : (u32)((va >> 47) & 3ULL);
		spin_lock_irqsave(&m->pdb_lock, pflags);
		inst_base = ch->inst_base;
		inst_is_sys = ch->inst_is_sys;
		guest_pdb_valid = ch->guest_pdb_valid;
		snap_pdb_epoch = ch->pdb_epoch;
		if (guest_pdb_valid) {
			pdb[0] = get_unaligned_le32(ch->guest_pdb + 0);
			pdb[1] = get_unaligned_le32(ch->guest_pdb + 4);
		}
		if (ch->pd3_cache_gen == gen && ch->pd3_cache_pdb_epoch == snap_pdb_epoch &&
		    ch->pd3_cache[idx]) {
			pd3e = ch->pd3_cache[idx];
			pd3_cached = true;
		}
		spin_unlock_irqrestore(&m->pdb_lock, pflags);

		if (!inst_base)
			return -ENOENT;
		if (!guest_pdb_valid) {
			int rrc = mdev_guest_mem_rw(m, inst_base + 0x200u, inst_is_sys, pdb, 8, false);
			if (rrc)
				return (rrc < 0 && rrc != -ENOENT) ? rrc : -EIO;
		}
		target = pdb[0] & 3u;
		if (target == 1u) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			return -ENOENT;
		}
		pdb_sys = (target >= 2u);
		pdb_pa = ((u64)pdb[1] << 32) | (u64)(pdb[0] & ~0xfffu);
		if (!pdb_pa) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			return -ENOENT;
		}
		if (pdb_sys) {
			u64 orig_pa = 0;
			bool orig_sys = false;
			u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
			if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
				pdb_pa = orig_pa;
				pdb_sys = orig_sys;
			}
		}

		if (pdb_sys || !pd3_cached) {
			u64 g_pd3[4] = { 0, 0, 0, 0 };
			size_t root_bytes = mdev_is_v3(m) ? 16u : sizeof(g_pd3);
			u32 root_idx = mdev_is_v3(m) ? (u32)((va >> 56) & 1ULL) : idx;
			int rrc;
			if (!pdb_sys) {
				set_bit((unsigned long)((pdb_pa >> 12) & 0xffffULL), m->pt_page_bloom);
				smp_mb();
			}
			rrc = mdev_guest_mem_rw(m, pdb_pa, pdb_sys, g_pd3, root_bytes, false);
			if (rrc)
				return (rrc < 0 && rrc != -ENOENT) ? rrc : -EIO;
			if (!pdb_sys) {
				bool root_same;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				root_same = (ch->pdb_epoch == snap_pdb_epoch &&
					     (u32)atomic_read(&m->va_tlb_gen) == gen);
				if (root_same) {
					memcpy(ch->pd3_cache, g_pd3, sizeof(g_pd3));
					ch->pd3_cache_gen = gen;
					ch->pd3_cache_pdb_epoch = snap_pdb_epoch;
				}
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (!root_same)
					continue;
			}
			pd3e = g_pd3[root_idx];
		}

		if (!pd3e) {
			if ((u32)atomic_read(&m->va_tlb_gen) != gen)
				continue;
			pr_info_ratelimited("vgpu_rs[vm%u]:   chan_gmmu inst=0x%llx pdb_lo=0x%08x pdb_hi=0x%08x pd3e=0 va=0x%llx\n",
					    m->vm_id, inst_base, pdb[0], pdb[1], va);
			return -ENOENT;
		}

		wrc = mdev_gmmu_v2_walk_once(m, pd3e,
					     mdev_is_v3(m) ? (va & ((1ULL << 56) - 1ULL))
							   : (va & ((1ULL << 47) - 1ULL)),
					     false, gen, out_pa, out_sys, &gen_changed);
		if (gen_changed)
			continue;
		/* Verify authoritative PDB epoch did not change during the lower walk (Astra R8 #3). */
		{
			bool epoch_same;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			epoch_same = (ch->pdb_epoch == snap_pdb_epoch);
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			if (!epoch_same)
				continue;
		}
		return wrc;
	}
	return -EAGAIN;
}

/* Mark the exact 5-level guest GMMU page-table path (PD3->PD2->PD1->PD0->PT) for `va`
 * in `ch`'s VAS dirty via Verus-verified Rust vgpu_gmmu_walk_v1 (8-bit PD0 index). */
void mdev_mark_va_path_dirty(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch, u64 va)
{
	u64 va_limit = mdev_is_v3(m) ? (1ULL << 57) : (1ULL << 49);
	u32 pdb[2] = { 0, 0 };
	u64 pdb_pa;
	bool pdb_sys;
	u32 target, i;
	struct vgpu_walk_result wres;

	if (!ch || !ch->inst_base || va >= va_limit)
		return;
	if (ch->guest_pdb_valid) {
		pdb[0] = get_unaligned_le32(ch->guest_pdb + 0);
		pdb[1] = get_unaligned_le32(ch->guest_pdb + 4);
	} else {
		if (mdev_guest_mem_rw(m, ch->inst_base + 0x200u, ch->inst_is_sys, pdb, 8, false))
			return;
	}
	target = pdb[0] & 3u;
	if (target == 1u)
		return;
	pdb_sys = (target >= 2u);
	pdb_pa = ((u64)pdb[1] << 32) | (u64)(pdb[0] & ~0xfffu);
	if (!pdb_pa)
		return;
	if (pdb_sys) {
		u64 orig_pa = 0;
		bool orig_sys = false;
		u8 root_lvl = mdev_is_v3(m) ? 6u : 3u;
		if (mdev_pt_reverse_dma(m, pdb_pa, root_lvl, &orig_pa, &orig_sys)) {
			pdb_pa = orig_pa;
			pdb_sys = orig_sys;
		}
	}
	memset(&wres, 0, sizeof(wres));
	if ((mdev_is_v3(m)
		? vgpu_gmmu_walk_v3(VGPU_WALK_ROOT_CHAN_PDB, pdb_pa, pdb_sys ? 1u : 0u,
				    va, 1u, m, mdev_read_guest_cb, &wres)
		: vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_CHAN_PDB, pdb_pa, pdb_sys ? 1u : 0u,
				    va, 1u, m, mdev_read_guest_cb, &wres)) != VGPU_OK)
		return;
	for (i = 0; i < wres.vid_pt_cnt && i < VGPU_MAX_WALK_VID_PTS; i++)
		mdev_mark_pt_page_dirty(m, wres.vid_pt_pages[i]);
}

/* -------------------------------------------------------------------------
 * Guest VRAM / Sysmem + GA102 GMMU v2 walker (for PRAMIN, BAR1, BAR2/BAR3)
 * ------------------------------------------------------------------------- */

int mdev_guest_mem_rw(struct vgpu_rs_mdev *m, u64 pa, bool is_sys,
			     void *buf, size_t len, bool write)
{
	struct vgpu_rs_dev *d = m->parent;

	if (is_sys) {
		if (atomic_read(&m->open_count) <= 0)
			return -ENODEV;
		/* Fast path: already-pinned single-page guest SYSMEM access via kmap_local_page
		 * avoids vfio_dma_rw pin/unpin overhead (~50 ns vs ~20 us). */
		if (len > 0 && ((pa & 0xfffULL) + len) <= 4096ULL) {
			u64 iova = pa & ~0xfffULL;
			u64 base2m = iova & ~0x1fffffULL;
			u32 rbkt = (u32)(((base2m >> 21) ^ (base2m >> 29)) & 255ULL);
			u32 bkt = (u32)((iova >> 12) & 1023u);
			struct vgpu_run_entry *re;
			struct vgpu_pin_entry *pe;
			struct page *hit_pg = NULL;

			mutex_lock(&m->pin_lock);
			hlist_for_each_entry(re, &m->run_ht[rbkt], hnode) {
				if (re->iova == base2m && re->npages == 512u) {
					hit_pg = re->pages[(iova - base2m) >> 12];
					break;
				}
			}
			if (!hit_pg) {
				hlist_for_each_entry(pe, &m->pin_ht[bkt], hnode) {
					if (pe->iova == iova) {
						hit_pg = pe->page;
						break;
					}
				}
			}
			if (hit_pg) {
				void *va = kmap_local_page(hit_pg);
				if (write)
					memcpy((u8 *)va + (pa & 0xfffULL), buf, len);
				else
					memcpy(buf, (u8 *)va + (pa & 0xfffULL), len);
				kunmap_local(va);
				mutex_unlock(&m->pin_lock);
				return 0;
			}
			mutex_unlock(&m->pin_lock);
		}
		return vfio_dma_rw(&m->vdev, pa, buf, len, write);
	}
	if (!vgpu_range_ok(pa, (u64)len, m->slice.size) ||
	    !mdev_fbheap_in_slice(d, &m->slice, m->slice.base + pa, len))
		return -ERANGE;
	/* Protect EVERY active channel's inst+0x200..0x207 PDB across arbitrary overlaps (Astra #6). */
	{
		unsigned long pflags;
		u32 ci;
		bool any_protected = false;

		if (write) {
			bool single_pg = (len <= 4096u &&
					  (((pa ^ (pa + len - 1ULL)) & ~0xfffULL) == 0ULL));
			spin_lock_irqsave(&m->pdb_lock, pflags);
			if (!single_pg ||
			    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom)) {
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					struct vgpu_guest_chan *ch = &m->chans[ci];
					u64 pdb_start;
					if (!ch->active || ch->inst_is_sys || !ch->inst_base)
						continue;
					pdb_start = ch->inst_base + 0x200u;
					if (pa < pdb_start + 8ULL && pa + len > pdb_start) {
						u64 ov_lo = max(pa, pdb_start);
						u64 ov_hi = min(pa + len, pdb_start + 8ULL);
						u8 old_pdb[8];
						memcpy(old_pdb, ch->guest_pdb, sizeof(old_pdb));
						memcpy(ch->guest_pdb + (ov_lo - pdb_start),
						       (const u8 *)buf + (ov_lo - pa),
						       (size_t)(ov_hi - ov_lo));
						/* Never allow raw guest bytes into physical inst+0x200 for any active channel (Astra T3 #6). */
						any_protected = true;
						if (memcmp(old_pdb, ch->guest_pdb, sizeof(old_pdb)) != 0) {
							ch->mirror_installed = false;
							ch->pdb_epoch++;
							ch->pd3_cache_gen = 0;
							atomic_inc(&m->va_tlb_gen);
						}
						ch->guest_pdb_valid = true;
						atomic_set(&m->pt_vram_dirty, 1);
					}
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			{
				int wr_err = 0;

				if (any_protected) {
					size_t off = 0;
					while (off < len) {
						u64 cur = pa + off;
						bool blocked = false;
						spin_lock_irqsave(&m->pdb_lock, pflags);
						for (ci = 0; ci < m->chan_hi_water; ci++) {
							const struct vgpu_guest_chan *ch = &m->chans[ci];
							u64 ps;
							if (!ch->active || ch->inst_is_sys || !ch->inst_base)
								continue;
							ps = ch->inst_base + 0x200u;
							if (cur >= ps && cur < ps + 8ULL) {
								blocked = true;
								break;
							}
						}
						spin_unlock_irqrestore(&m->pdb_lock, pflags);
						if (!blocked) {
							int vrc = vgpu_rs_vram_rw_m(m, m->slice.base + cur,
										       (u8 *)buf + off, 1, true);
							if (vrc != 0) {
								wr_err = vrc;
								break;
							}
						}
						off++;
					}
				} else {
					wr_err = vgpu_rs_vram_rw_m(m, m->slice.base + pa, buf, len, true);
				}
				/* Always conservatively mark dirty across the attempted write range
				 * EVEN on partial write error so any written prefix cannot escape
				 * mirror invalidation (Astra R4 #6). */
				wmb();
				{
					u64 pg = pa & ~0xfffULL;
					u64 last_pg = (pa + (len ? len - 1ULL : 0ULL)) & ~0xfffULL;
					while (pg <= last_pg) {
						unsigned long bit = (unsigned long)((pg >> 12) & 0xffffULL);
						if (test_bit(bit, m->pt_page_bloom)) {
							mdev_mark_pt_page_dirty(m, pg);
							mdev_bar1_mark_dirty(m);
						}
						if (test_bit(bit, m->bar_pt_bloom)) {
							atomic_inc(&m->bar_tlb_gen);
							mdev_bar1_mark_dirty(m);
						}
						if (m->slice.size > 0x200000ULL && pg == m->slice.size - 0x200000ULL) {
							/* Legacy guest write to bar1PdeBase clears cached BAR1 root and
							 * re-enables lazy discovery atomically under bar_root_lock (Astra R10 #3). */
							unsigned long rflags;
							spin_lock_irqsave(&m->bar_root_lock, rflags);
							m->bar1_pd3e = 0;
							m->bar1_revoked = false;
							m->bar_root_epoch++;
							atomic_inc(&m->bar_tlb_gen);
							spin_unlock_irqrestore(&m->bar_root_lock, rflags);
							mdev_bar1_mark_dirty(m);
						} else if (test_bit(bit, m->bar1_pt_bloom)) {
							mdev_bar1_mark_dirty(m);
						}
						if (pg > last_pg - 0x1000ULL)
							break;
						pg += 0x1000ULL;
					}
				}
				if (wr_err)
					return wr_err;
			}
			return 0;
		} else {
			bool single_pg = (len <= 4096u &&
					  (((pa ^ (pa + len - 1ULL)) & ~0xfffULL) == 0ULL));
			int vrc = vgpu_rs_vram_rw_m(m, m->slice.base + pa, buf, len, false);
			if (vrc != 0)
				return vrc;
			spin_lock_irqsave(&m->pdb_lock, pflags);
			if (!single_pg ||
			    test_bit((unsigned long)((pa >> 12) & 0xfffULL), m->inst_pdb_bloom)) {
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					const struct vgpu_guest_chan *ch = &m->chans[ci];
					u64 pdb_start;
					if (!ch->active || ch->inst_is_sys ||
					    !ch->inst_base || !ch->guest_pdb_valid)
						continue;
					pdb_start = ch->inst_base + 0x200u;
					if (pa < pdb_start + 8ULL && pa + len > pdb_start) {
						u64 ov_lo = max(pa, pdb_start);
						u64 ov_hi = min(pa + len, pdb_start + 8ULL);
						memcpy((u8 *)buf + (ov_lo - pa),
						       ch->guest_pdb + (ov_lo - pdb_start),
						       (size_t)(ov_hi - ov_lo));
					}
				}
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			return 0;
		}
	}
	return vgpu_rs_vram_rw_m(m, m->slice.base + pa, buf, len, write);
}

struct vgpu_gmmu_walk_cb_ctx {
	struct vgpu_rs_mdev *m;
	unsigned long *bloom;
	int read_err; /* non-zero if any PT read failed with I/O error (Astra R4 #3) */
};

/* Register each VID PT page in the write-tracking bloom bitmap BEFORE reading
 * its bytes (with smp_mb) so a concurrent writer cannot miss the bit and leave
 * bar_tlb_gen/va_tlb_gen unchanged (Astra Review Finding #3). */
static int32_t mdev_gmmu_walk_read_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				      uint8_t *dst, size_t len)
{
	struct vgpu_gmmu_walk_cb_ctx *wc = (struct vgpu_gmmu_walk_cb_ctx *)ctx;
	int rc;

	if (is_sys == 0u) {
		set_bit((unsigned long)((pa >> 12) & 0xffffULL), wc->bloom);
		smp_mb();
	}
	rc = mdev_guest_mem_rw(wc->m, pa, is_sys != 0u, dst, len, false);
	if (rc != 0 && wc->read_err == 0)
		wc->read_err = (rc < 0 && rc != -ENOENT) ? rc : -EIO;
	return rc;
}

int mdev_gmmu_v2_walk_once_ex(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
			      bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
			      bool *out_gen_changed, bool *out_msg_kind)
{
	u64 va_pg = va & ~0xfffULL;
	atomic_t *gen_ptr = is_bar ? &m->bar_tlb_gen : &m->va_tlb_gen;
	unsigned long *bloom = is_bar ? m->bar_pt_bloom : m->pt_page_bloom;
	u32 tlb_idx = (u32)(((va_pg >> 12) ^ (va_pg >> 20) ^ (pd3e >> 12)) & 255ULL);
	unsigned long tflags;
	struct vgpu_walk_result wres;
	struct vgpu_gmmu_walk_cb_ctx wctx = { .m = m, .bloom = bloom, .read_err = 0 };

	*out_gen_changed = false;
	if (out_msg_kind)
		*out_msg_kind = false;
	/* Validate caller's common generation BEFORE returning any mapping-dependent
	 * hit or miss, including invalid/stale PD3E (Astra R8 #3). */
	spin_lock_irqsave(&m->va_tlb_lock, tflags);
	if ((u32)atomic_read(gen_ptr) != gen) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		*out_gen_changed = true;
		return -EAGAIN;
	}
	if (!pd3e || (pd3e & 1ULL) || (mdev_is_v3(m) ? (va >> 56) : (va >> 47))) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		return -ENOENT;
	}
	if (m->va_tlb[tlb_idx].is_bar == is_bar &&
	    m->va_tlb[tlb_idx].gen == gen &&
	    m->va_tlb[tlb_idx].pd3e == pd3e &&
	    m->va_tlb[tlb_idx].va_pg == va_pg) {
		*out_pa = m->va_tlb[tlb_idx].pa_pg + (va & 0xfffULL);
		*out_sys = m->va_tlb[tlb_idx].is_sys;
		if (out_msg_kind)
			*out_msg_kind = m->va_tlb[tlb_idx].is_msg_kind;
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		return 0;
	}
	spin_unlock_irqrestore(&m->va_tlb_lock, tflags);

	/* Slow walk delegated to Verus-verified Rust GMMU walker (5-level V2 or 6-level V3).
	 * Preserve table-read I/O errors so callers NEVER fall back to BAR2/direct
	 * addressing on an I/O failure (Astra R4 #3). */
	memset(&wres, 0, sizeof(wres));
	wctx.read_err = 0;
	if ((mdev_is_v3(m)
		? vgpu_gmmu_walk_v3(VGPU_WALK_ROOT_SINGLE_PD4E, pd3e, 0u, va, 0u,
				    &wctx, mdev_gmmu_walk_read_cb, &wres)
		: vgpu_gmmu_walk_v1(VGPU_WALK_ROOT_SINGLE_PD3E, pd3e, 0u, va, 0u,
				    &wctx, mdev_gmmu_walk_read_cb, &wres)) != VGPU_OK)
		return wctx.read_err ? wctx.read_err : -EIO;
	if (wctx.read_err != 0)
		return wctx.read_err;
	if (!wres.found) {
		/* Unconditionally recheck caller's common generation BEFORE accepting -ENOENT
		 * (`WalkResult::empty()` leaves `all_pt_vid == false`, Astra R6/R7 #3). */
		bool gen_same;
		spin_lock_irqsave(&m->va_tlb_lock, tflags);
		gen_same = ((u32)atomic_read(gen_ptr) == gen);
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		if (!gen_same) {
			*out_gen_changed = true;
			return -EAGAIN;
		}
		return -ENOENT;
	}

	/* Unconditionally validate caller's common generation on EVERY successful walk
	 * (including mixed VID/SYS walks); keep `all_pt_vid` solely for TLB cache insertion
	 * (Astra R8 #3). */
	spin_lock_irqsave(&m->va_tlb_lock, tflags);
	if ((u32)atomic_read(gen_ptr) != gen) {
		spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
		*out_gen_changed = true;
		return -EAGAIN;
	}
	if (wres.all_pt_vid) {
		m->va_tlb[tlb_idx].pd3e = pd3e;
		m->va_tlb[tlb_idx].va_pg = va_pg;
		m->va_tlb[tlb_idx].pa_pg = wres.pa_pg;
		m->va_tlb[tlb_idx].is_sys = (wres.is_sys != 0u);
		m->va_tlb[tlb_idx].is_msg_kind = (wres.is_msg_kind != 0u);
		m->va_tlb[tlb_idx].is_bar = is_bar;
		m->va_tlb[tlb_idx].gen = gen;
	}
	spin_unlock_irqrestore(&m->va_tlb_lock, tflags);
	*out_sys = (wres.is_sys != 0u);
	if (out_msg_kind)
		*out_msg_kind = (wres.is_msg_kind != 0u);
	*out_pa = wres.pa_pg + (va & 0xfffULL);
	return 0;
}

int mdev_gmmu_v2_walk_once(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
			   bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
			   bool *out_gen_changed)
{
	return mdev_gmmu_v2_walk_once_ex(m, pd3e, va, is_bar, gen, out_pa,
					 out_sys, out_gen_changed, NULL);
}

/* BAR1/BAR2 GMMU walk: atomically snapshots (bar_tlb_gen, BAR root PD3E,
 * bar_root_epoch) under bar_root_lock on every retry attempt (Astra R8/R9 #3). */
int mdev_bar_gmmu_walk(struct vgpu_rs_mdev *m, bool is_bar2, u64 va,
			      u64 *out_pa, bool *out_sys)
{
	u32 attempt;

	for (attempt = 0; attempt < 4u; attempt++) {
		unsigned long rflags;
		u32 gen, snap_epoch;
		u64 pd3e;
		bool gen_changed = false;
		bool epoch_same;
		int rc;

		spin_lock_irqsave(&m->bar_root_lock, rflags);
		gen = (u32)atomic_read(&m->bar_tlb_gen);
		snap_epoch = m->bar_root_epoch;
		pd3e = is_bar2 ? m->bar2_pd3e : m->bar1_pd3e;
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);

		rc = mdev_gmmu_v2_walk_once(m, pd3e, va, true, gen,
					    out_pa, out_sys, &gen_changed);
		if (gen_changed)
			continue;
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		epoch_same = (m->bar_root_epoch == snap_epoch);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		if (!epoch_same)
			continue;
		return rc;
	}
	return -EAGAIN;
}

/* Discover guest BAR1 PD3E (PD2 -> PD1 -> PD0 with 256 MiB BAR1 signature:
 * PD0[0].big = valid PT_BIG, PD0[127].small = valid PT_SMALL) when GSP-client
 * OpenRM sets up BAR1 without sending RPC_FN_UPDATE_BAR_PDE(type=0).
 * Slow reads run unlocked; candidate is installed under bar_root_lock ONLY IF
 * bar_root_epoch is unchanged and BAR1 is neither populated nor revoked (Astra R9 #3). */
u64 mdev_ensure_bar1_pd3e(struct vgpu_rs_mdev *m)
{
	unsigned long rflags;
	u64 pd3e, b2, cand = 0;
	u32 snap_epoch;
	bool revoked;
	u64 b2_pd2 = 0, b2_pd1 = 0, b2_pd0 = 0, b2_pt = 0;
	u64 e = 0, dual[2] = { 0, 0 }, pa = 0;
	u32 j;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	pd3e = m->bar1_pd3e;
	b2 = m->bar2_pd3e;
	revoked = m->bar1_revoked;
	snap_epoch = m->bar_root_epoch;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);

	if (pd3e || revoked)
		return pd3e;
	/* 1. Direct read from guest bar1PdeBase (slice.size - 2 MiB) reported in GET_GSP_STATIC_INFO! */
	if (m->slice.size > 0x200000ULL) {
		u64 b1_base = m->slice.size - 0x200000ULL;
		u64 tmp_cand = 0;
		u32 dtag = 0u;
		if (!mdev_guest_mem_rw(m, b1_base, false, &tmp_cand, 8, false)) {
			dtag = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(tmp_cand, 0u, &pa)
					     : vgpu_gmmu_decode_pde_v1(tmp_cand, 0u, &pa);
			if (dtag >= 2u)
				cand = tmp_cand;
		}
	}
	if (!cand && !mdev_is_v3(m) && b2 && vgpu_gmmu_decode_pde_v1(b2, 0u, &b2_pd2) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd2, false, &e, 8, false) &&
	    vgpu_gmmu_decode_pde_v1(e, 0u, &b2_pd1) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd1, false, &e, 8, false) &&
	    vgpu_gmmu_decode_pde_v1(e, 0u, &b2_pd0) == 2u &&
	    !mdev_guest_mem_rw(m, b2_pd0, false, dual, 16, false) &&
	    vgpu_gmmu_decode_pde_v1(dual[1], 0u, &b2_pt) == 2u) {
		for (j = 0; j < 256u; j++) {
			u64 pte = 0, cand_pd2, e1 = 0, pd1 = 0, e0 = 0, pd0 = 0, tmp = 0;
			u64 pd0_0[2] = { 0, 0 }, pd0_last[2] = { 0, 0 };
			u64 last_idx = 127ULL;
			if (mdev_guest_mem_rw(m, b2_pt + (u64)j * 8ULL, false, &pte, 8, false))
				continue;
			if (!(pte & 1ULL) || ((pte >> 1) & 3ULL) != 0ULL)
				continue;
			cand_pd2 = ((pte >> 8) & 0x01ffffffULL) << 12;
			if (cand_pd2 == b2_pd2)
				continue;
			if (mdev_guest_mem_rw(m, cand_pd2, false, &e1, 8, false) ||
			    vgpu_gmmu_decode_pde_v1(e1, 0u, &pd1) != 2u || pd1 == b2_pd1)
				continue;
			if (mdev_guest_mem_rw(m, pd1, false, &e0, 8, false) ||
			    vgpu_gmmu_decode_pde_v1(e0, 0u, &pd0) != 2u || !pd0 || pd0 == b2_pd0)
				continue;
			if (mdev_guest_mem_rw(m, pd0, false, pd0_0, 16, false))
				continue;
			if (mdev_guest_mem_rw(m, pd0 + last_idx * 16ULL, false, pd0_last, 16, false))
				continue;
			if (vgpu_gmmu_decode_pde_v1(pd0_0[0], 1u, &tmp) == 2u &&
			    vgpu_gmmu_decode_pde_v1(pd0_last[1], 0u, &tmp) == 2u) {
				cand = ((cand_pd2 >> 4) & 0x0000000fffffff00ULL) | 0x2ULL;
				break;
			}
		}
	}
	if (!cand)
		return 0;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	if (m->bar_root_epoch == snap_epoch && !m->bar1_revoked && m->bar1_pd3e == 0ULL) {
		m->bar1_pd3e = cand;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		pd3e = cand;
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		pr_info("vgpu_rs[vm%u]: latched BAR1 pd3e=0x%llx (epoch=%u)\n",
			m->vm_id, cand, snap_epoch + 1u);
		return pd3e;
	}
	pd3e = m->bar1_pd3e;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	return pd3e;
}

/* Phase C: Partitioned physical BAR1 hardware aperture (single Verus-proved layout source):
 * - Native PF ReBAR mode (4 GiB / 8 GiB): Multi-PD0 layout via PD1[1..12],
 *   providing up to 24 x 256 MiB full-BAR1 EPT slots in [512 MiB..6.5 GiB)
 *   while leaving GSP-RM's PD1[0] ([0..512 MiB)) 100% untouched.
 * - Legacy 256 MiB fallback: 3 x 64 MiB EPT slots inside GSP-RM PD0[32..127]. */
static void mdev_dm_pool_fini(struct vgpu_rs_dev *d);

void vgpu_hw_bar1_fini(struct vgpu_rs_dev *d)
{
	if (!d)
		return;
	if (d->bar1_hw_ready) {
		if (d->bar1_rebar_mode && d->bar1_vram_pd1_pa && d->bar1_pd1_count) {
			u64 zeros[VGPU_MDEV_BAR1_REBAR_MAX_PD1];
			u32 cnt = min_t(u32, d->bar1_pd1_count, VGPU_MDEV_BAR1_REBAR_MAX_PD1);
			memset(zeros, 0, sizeof(zeros));
			(void)vgpu_rs_phys_vram_rw(d,
						   d->bar1_vram_pd1_pa +
						   (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   zeros, (size_t)cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);
			pr_info("vgpu_rs: cleared BAR1 PD1[1..%u] cleanly on unload\n", cnt);
		} else if (d->bar1_vram_pd0_pa) {
			u8 zeros[32u * 16u];
			u32 s;
			memset(zeros, 0, sizeof(zeros));
			for (s = VGPU_MDEV_BAR1_LEGACY_BASE_SLOT; s < 128u; s += 32u) {
				u32 n = min_t(u32, 32u, 128u - s);
				(void)vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd0_pa + (u64)s * 16ULL,
							   zeros, (size_t)n * 16u, true);
			}
			(void)mdev_flush_phys_mmu(d);
		}
	}
	/* Tear down the slice direct-map pool while the PD1 base/count metadata
	 * (bar1_vram_pd1_pa, bar1_pd1_count) is still valid, so the previously
	 * wired high PD1 entries can be cleared to their real parent address. */
	mdev_dm_pool_fini(d);
	/* Reset the BAR1 PT metadata only when the direct-map teardown succeeded.
	 * On a failed clear/flush (bar1_dm_fini_failed) leave the state as-is so we
	 * never program writes using a zeroed PD1 base/count; the device needs a
	 * reset. */
	if (!d->bar1_dm_fini_failed) {
		d->bar1_hw_ready = false;
		d->bar1_rebar_mode = false;
		d->bar1_vram_pd1_pa = 0;
		d->bar1_vram_pd0_pa = 0;
		d->bar1_pd1_count = 0;
		d->bar1_max_slots = 0;
		d->bar1_pd0_slots = 0;
		d->bar1_mmap_size = 0;
	}
}

static bool vgpu_hw_bar1_selftest_slot(struct vgpu_rs_dev *d, u64 pd0_entry_pa,
				       u64 bar1_va_off, u64 test_vram_pa,
				       u64 test_vram_pt_pa, bool full_3level)
{
	void __iomem *test_map = NULL;
	bool is_v3 = dev_is_v3(d);
	u64 leaf2m = is_v3 ? (0x09ULL | (test_vram_pa & 0x000000fffffff000ULL))
			   : (((test_vram_pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
	u64 zero64 = 0ULL;
	u32 test_init = 0xc0ffee42u, got2m = 0, back2m = 0, got4k = 0, back4k = 0, zero32 = 0;

	/* 1. 2 MiB VID_MEM leaf */
	(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &leaf2m, 8, true);
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &zero64, 8, true);
	(void)mdev_flush_phys_mmu(d);

	test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
	if (test_map) {
		got2m = readl(test_map);
		if (got2m == 0xc0ffee42u) {
			writel(0x12345678u, test_map);
			mb();
			(void)readl(test_map);
			rmb();
			(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back2m, 4, false);
		}
		iounmap(test_map);
		test_map = NULL;
	}
	(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
	(void)mdev_flush_phys_mmu(d);

	if (got2m != 0xc0ffee42u || back2m != 0x12345678u) {
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);
		return false;
	}
	if (!full_3level) {
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);
		return true;
	}

	/* 2. 4 KiB VID_MEM PT_SMALL + 3. 64 KiB VID_MEM PT_BIG */
	{
		u64 pde_sml = is_v3 ? vgpu_gmmu_encode_vram_pde4k_v3(test_vram_pt_pa)
				    : (((test_vram_pt_pa >> 4) & 0x000fffffffffff00ULL) | 0x02ULL);
		u64 pde_big = is_v3 ? vgpu_gmmu_encode_vram_pde_big_v3(test_vram_pt_pa)
				    : (((test_vram_pt_pa >> 4) & 0x000ffffffffffff0ULL) | 0x02ULL);
		u64 pte0 = is_v3 ? (0x09ULL | (test_vram_pa & 0x000000fffffff000ULL))
				 : (((test_vram_pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
		u32 got64k = 0, back64k = 0;

		test_init = 0xfeedfaceu;
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pt_pa, &pte0, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &pde_sml, 8, true);
		(void)mdev_flush_phys_mmu(d);

		test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
		if (test_map) {
			got4k = readl(test_map);
			if (got4k == 0xfeedfaceu) {
				writel(0x87654321u, test_map);
				mb();
				(void)readl(test_map);
				rmb();
				(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back4k, 4, false);
			}
			iounmap(test_map);
			test_map = NULL;
		}
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa + 8ULL, &zero64, 8, true);
		(void)mdev_flush_phys_mmu(d);

		test_init = 0xcafebabeu;
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &test_init, 4, true);
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &pde_big, 8, true);
		(void)mdev_flush_phys_mmu(d);
		test_map = ioremap_wc(d->bar1_phys_base + bar1_va_off, 4096);
		if (test_map) {
			got64k = readl(test_map);
			if (got64k == 0xcafebabeu) {
				writel(0x13572468u, test_map);
				mb();
				(void)readl(test_map);
				rmb();
				(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &back64k, 4, false);
			}
			iounmap(test_map);
		}
		(void)vgpu_rs_phys_vram_rw(d, pd0_entry_pa, &zero64, 8, true);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pt_pa, &zero64, 8, true);
		(void)mdev_flush_phys_mmu(d);
		(void)vgpu_rs_phys_vram_rw(d, test_vram_pa, &zero32, 4, true);

		if (got64k != 0xcafebabeu || back64k != 0x13572468u) {
			pr_warn("vgpu_rs: BAR1 64K PT_BIG self-test FAILED @ 0x%llx (got=0x%08x back=0x%08x)\n",
				bar1_va_off, got64k, back64k);
			return false;
		}
	}
	return got4k == 0xfeedfaceu && back4k == 0x87654321u;
}

/* -------------------------------------------------------------------------
 * Opt-in host-only slice direct map (slice_direct_map = 1).
 *
 * Physical native-ReBAR BAR1 above the EPT slot region (see
 * vgpu_bar1_layout_v1 / vgpu_bar1_slot_hw_offset in core/src/bar1_rebar.rs) is
 * free host VA.  We carve the slice's VRAM out of it with a per-parent
 * first-fit bitmap allocator (2 MiB units), wire host-only PD1 entries (never
 * PD1[0], which is GSP-RM's) and 2 MiB leaves so an ioremap_wc window of
 * [va, va+slice.size) maps linear back onto the VRAM slice.  Slice-internal
 * host accesses then go through that window instead of the 1 MiB PRAMIN BAR0
 * window moves in vgpu_rs_phys_vram_rw (governed by m->slice_va).
 *
 * All pooling/PD1/leaf state below is guarded by d->bar1_dm_lock, which is a
 * process-context mutex: every caller (mdev create/remove, vgpu_hw_bar1_init /
 * fini, and the map/revoke paths) is sleepable, and we never hold IRQs off
 * while programming leaves.  The pool itself is built LAZILY on the first slice
 * map (never at module load or mdev create), so with slice_direct_map=0 no
 * bitmap is allocated and no PD1 read / PRAMIN access ever happens; the pool
 * teardown is likewise a no-op when the pool was never used.  PD1/leaf VRAM
 * writes go through vgpu_rs_phys_vram_rw and their returns are always checked;
 * an MMU invalidation (mdev_flush_phys_mmu) must succeed before an ioremap is
 * used or before a revoke is considered clean.  A failed revoke keeps the BAR1
 * VA reserved (never reused) and quarantines the VRAM slice from reuse; a
 * failed restore in the self-test quarantines the slice and unwinds mdev
 * creation because the guest dword is now untrusted.
 * ------------------------------------------------------------------------- */

/* Number of extra PD1 entries we can back with fresh host PD0 pages before
 * running into the scratch region (the PD0-page budget). */
static u32 mdev_dm_high_pd1_budget(const struct vgpu_rs_dev *d)
{
	u64 base_off = d->bar1_layout.pd0_pool_off +
		       (u64)d->bar1_pd1_count * 4096ULL;
	u64 scratch_off = d->bar1_layout.scratch_off;

	if (scratch_off <= base_off)
		return 0;
	return (u32)((scratch_off - base_off) / 4096ULL);
}

/* Per-entry PD1 clear and MMU flush callbacks for vgpu_dm_fini_clear_high.
 * The ctx is the parent vgpu_rs_dev; bar1_vram_pd1_pa / bar1_pd1_count are
 * still valid (fini is invoked before vgpu_hw_bar1_fini zeroes them). */
static int dm_fini_pd1_write(void *ctx, uint32_t pd1_idx, uint64_t val,
			     uint32_t bar1_pd1_count)
{
	struct vgpu_rs_dev *d = ctx;

	(void)bar1_pd1_count;
	return vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd1_pa + (u64)pd1_idx * 8ULL,
				    &val, 8, true);
}

static int dm_fini_flush(void *ctx)
{
	return mdev_flush_phys_mmu((struct vgpu_rs_dev *)ctx);
}

/* Free the whole per-parent VA pool state (module unload / teardown).  Clears
 * every claimed high PD1 entry back to zero (single qword each) while the PD1
 * base/count metadata is still valid, invalidates, and only THEN discards the
 * bitmap and resets the pool metadata.  On any clear/flush failure the state is
 * KEPT as-is and bar1_dm_fini_failed is latched, so the device needs a reset
 * and the PD1 base/count metadata is never reset by the caller. */
static void mdev_dm_pool_fini(struct vgpu_rs_dev *d)
{
	uint32_t fail_idx = 0;
	int rc;

	if (!d->bar1_dm_init_done) {
		/* Lazy-init no-op: the pool was never used, so nothing was wired
		 * and there is no PD1 state to clear. */
		kfree(d->bar1_dm_bitmap);
		d->bar1_dm_bitmap = NULL;
		d->bar1_dm_fini_failed = false;
		return;
	}

	rc = vgpu_dm_fini_clear_high(d->bar1_pd1_count, d->bar1_dm_high_pd1_count,
				     dm_fini_pd1_write, dm_fini_flush, d, &fail_idx);
	if (!vgpu_dm_fini_reset_metadata(rc)) {
		pr_err("vgpu_rs: slice direct map pool teardown: PD1 clear/flush FAILED (rc=%d, first failed pd1 idx=%u) - device needs a reset\n",
			rc, fail_idx);
		/* Keep the bitmap and all pool metadata; leave the PD1 base/count
		 * (bar1_vram_pd1_pa, bar1_pd1_count) untouched by the caller. */
		d->bar1_dm_fini_failed = true;
		return;
	}

	d->bar1_dm_fini_failed = false;
	kfree(d->bar1_dm_bitmap);
	d->bar1_dm_bitmap = NULL;
	d->bar1_dm_init_done = false;
	d->bar1_dm_pool_start = 0;
	d->bar1_dm_pool_len = 0;
	d->bar1_dm_pd0_base_pa = 0;
	d->bar1_dm_high_pd1_count = 0;
	d->bar1_dm_nbits = 0;
	d->bar1_dm_free_units = 0;
}

/* Compute and install the host-direct VA pool for a native-ReBAR BAR1.  The
 * pool is [slot_region_end .. bar1_phys_len), capped so it never needs more
 * host PD0 pages than the PT-pool budget allows, and never overlaps PD1[0]
 * (GSP-RM) or any guest EPT slot window.  Every PD1 index the pool will claim
 * is probed first and must be zero (fail closed); the bitmap is pre-allocated
 * here so that freeing never allocates.
 *
 * Ownership assumption: vgpu_rs owns PD1[1..31] (see core/src/bar1_rebar.rs);
 * the GSP-RM host client uses PD1[0] only.  Every claim below is verified zero
 * before it is used, and the pool is kept strictly above the EPT slot region.
 *
 * Caller must hold d->bar1_dm_lock.  This is LAZY: it is only invoked on the
 * first slice map, never at module load or mdev create, so with
 * slice_direct_map=0 no bitmap is allocated and no PD1/PRAMIN access happens. */
static void mdev_dm_pool_init_locked(struct vgpu_rs_dev *d)
{
	u64 slot_end, pool_start, pool_len, max_pool_end;
	u64 base_off, scratch_off, pd0_base;
	u32 avail_pages, last_pool_idx, need_pages, i;
	unsigned long words;
	unsigned long *bitmap;
	u32 nbits;

	if (!d->bar1_hw_ready || !d->bar1_rebar_mode)
		return;
	slot_end = d->bar1_layout.gsp_reserved_bytes +
		   (u64)d->bar1_layout.max_slots * d->bar1_layout.mmap_size_per_vm;
	pool_start = slot_end;
	/* 2 MiB-align both ends: the slot region ends on a PD1 boundary so
	 * pool_start is already aligned; round pool_len down later. */
	pool_start = (pool_start + (VGPU_DM_ALIGN - 1)) & ~(VGPU_DM_ALIGN - 1);

	/* Geometry gate: the direct map is only supported on a 16 GiB native
	 * ReBAR BAR1 whose 24 x 256 MiB EPT slot region ends exactly at
	 * 0x1a0000000 (slot_end), with the pool start matching.  Anything else
	 * (4 GiB / 8 GiB fallback, legacy, a different slot geometry) leaves the
	 * feature unavailable and every slice falls back to PRAMIN. */
	if (d->bar1_phys_len != (16ULL << 30) ||
	    slot_end > d->bar1_phys_len ||
	    pool_start != 0x1a0000000ULL) {
		pr_info("vgpu_rs: slice direct map unsupported geometry (phys_len=0x%llx slot_end=0x%llx pool_start=0x%llx) - using PRAMIN\n",
			(u64)d->bar1_phys_len, slot_end, pool_start);
		return;
	}

	pool_len = d->bar1_phys_len - slot_end;
	pool_len = (pool_len / VGPU_DM_ALIGN) * VGPU_DM_ALIGN;
	if (!pool_len)
		return;

	/* Cap the pool to the PD0-page budget: the pool may only span PD1
	 * indices we can back with fresh host PD0 pages below the scratch region. */
	avail_pages = mdev_dm_high_pd1_budget(d);
	if (!avail_pages) {
		pr_info("vgpu_rs: slice direct map unsupported geometry (no PD0-page budget below scratch) - using PRAMIN\n");
		return;
	}
	max_pool_end = ((u64)(d->bar1_pd1_count + avail_pages) + 1ULL) << 29;
	if (pool_start >= max_pool_end) {
		pr_info("vgpu_rs: slice direct map unsupported geometry (pool start 0x%llx beyond PD0 budget end 0x%llx) - using PRAMIN\n",
			pool_start, max_pool_end);
		return;
	}
	if (pool_start + pool_len > max_pool_end)
		pool_len = max_pool_end - pool_start;
	pool_len = (pool_len / VGPU_DM_ALIGN) * VGPU_DM_ALIGN;
	if (!pool_len)
		return;

	/* Fresh host PD0 pages for high PD1 entries start right past the ones
	 * vgpu_hw_bar1_init wired for PD1[1..bar1_pd1_count]. */
	pd0_base = d->bar1_vram_pd0_pa + (u64)d->bar1_pd1_count * 4096ULL;
	last_pool_idx = (u32)((pool_start + pool_len - 1ULL) >> 29);
	need_pages = (last_pool_idx > d->bar1_pd1_count) ?
		     (last_pool_idx - d->bar1_pd1_count) : 0u;
	base_off = d->bar1_layout.pd0_pool_off +
		   (u64)d->bar1_pd1_count * 4096ULL;
	scratch_off = d->bar1_layout.scratch_off;
	/* Isolation/BUG_ON-free assert: the high PD0 pages must not reach scratch. */
	if (base_off + (u64)need_pages * 4096ULL > scratch_off) {
		pr_info("vgpu_rs: slice direct map unsupported geometry (PD0 budget: need %u pages, free %lu KiB) - using PRAMIN\n",
			need_pages, (unsigned long)((scratch_off - base_off) >> 10));
		return;
	}

	/* Probe & require zero on every PD1 index the pool will claim. */
	for (i = d->bar1_pd1_count + 1u; i <= last_pool_idx; i++) {
		u64 val = 0ULL;
		if (vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd1_pa + (u64)i * 8ULL,
					 &val, 8, false) != 0) {
			pr_warn("vgpu_rs: slice direct map PD1 probe FAILED (idx %u) - using PRAMIN\n",
				i);
			return;
		}
		if (val != 0ULL) {
			pr_warn("vgpu_rs: slice direct map PD1[%u] busy (0x%llx) - using PRAMIN\n",
				i, val);
			return;
		}
	}

	nbits = (u32)(pool_len >> 21);
	words = vgpu_dm_bitmap_words(nbits);
	bitmap = kcalloc(words, sizeof(unsigned long), GFP_KERNEL);
	if (!bitmap)
		return;

	d->bar1_dm_bitmap = bitmap;
	d->bar1_dm_nbits = nbits;
	d->bar1_dm_free_units = nbits;
	d->bar1_dm_pd0_base_pa = pd0_base;
	d->bar1_dm_pool_start = pool_start;
	d->bar1_dm_pool_len = pool_len;
	d->bar1_dm_high_pd1_count = 0;
	d->bar1_dm_init_done = true;
	d->bar1_dm_fini_failed = false;
	pr_info("vgpu_rs: slice direct map VA pool [0x%llx..0x%llx) (%llu MiB, up to %u PD1 entries) at %llu GiB BAR1 (slot region ends 0x%llx)\n",
		pool_start, pool_start + pool_len, pool_len >> 20,
		last_pool_idx - d->bar1_pd1_count,
		(u64)d->bar1_phys_len >> 30, slot_end);
}

/* First-fit 2 MiB-unit VA allocation.  Returns -ENOSPC if no free run is large
 * enough.  Caller holds bar1_dm_lock. */
static int mdev_dm_va_alloc_locked(struct vgpu_rs_dev *d, u64 size, u64 *va_out)
{
	u64 need, unit_idx;
	unsigned long unit;
	int rc = 0;

	if (!d->bar1_dm_init_done || !d->bar1_dm_bitmap)
		return -ENOSPC;
	need = vgpu_dm_units(size);
	if (!need)
		need = 1;

	unit = vgpu_dm_bitmap_alloc(d->bar1_dm_bitmap, d->bar1_dm_nbits, need);
	if (unit == (unsigned long)-1) {
		rc = -ENOSPC;
	} else {
		for (unit_idx = 0; unit_idx < need; unit_idx++)
			vgpu_dm_bit_set(d->bar1_dm_bitmap, unit + unit_idx);
		d->bar1_dm_free_units -= (u32)need;
		*va_out = vgpu_dm_unit_va(d->bar1_dm_pool_start, unit);
	}
	return rc;
}

/* Return a VA range to the pool.  Caller holds bar1_dm_lock.  Frees never
 * allocate: it only clears bits in the pre-allocated bitmap.  Counting is
 * guarded so a double-free cannot skew the free-byte totals (the audit requires
 * accurate free-total reads). */
static void mdev_dm_va_free_locked(struct vgpu_rs_dev *d, u64 va, u64 size)
{
	u64 need, unit, i;
	u32 actual = 0;

	if (!d->bar1_dm_init_done || !d->bar1_dm_bitmap || !size)
		return;
	need = vgpu_dm_units(size);
	if (!need)
		need = 1;
	unit = (va - d->bar1_dm_pool_start) >> 21;
	if (unit + need > (u64)d->bar1_dm_nbits)
		return;
	for (i = 0; i < need; i++) {
		if (vgpu_dm_bit_test(d->bar1_dm_bitmap, unit + i)) {
			vgpu_dm_bit_clear(d->bar1_dm_bitmap, unit + i);
			actual++;
		}
	}
	d->bar1_dm_free_units += actual;
}

/* Isolate-check that a VA range never touches PD1[0] or any EPT slot window. */
static bool mdev_dm_va_range_isolated(const struct vgpu_rs_dev *d, u64 va, u64 size)
{
	u64 slot_end = d->bar1_layout.gsp_reserved_bytes +
		       (u64)d->bar1_layout.max_slots * d->bar1_layout.mmap_size_per_vm;

	if (size == 0 || va >= d->bar1_phys_len || va + size > d->bar1_phys_len)
		return false;
	/* Never inside GSP-RM PD1[0] ([0 .. gsp_reserved_bytes)). */
	if (va < d->bar1_layout.gsp_reserved_bytes)
		return false;
	/* Never inside a guest EPT slot window ([gsp .. slot_end)). */
	if (va < slot_end)
		return false;
	return true;
}

/* Wire any host-only PD1 entries needed to cover [va, va+size) so that the
 * leaf writes land in PD0 pages whose PD1 entries are live.  High PD1 entries
 * (index > bar1_pd1_count) are wired strictly increasing from
 * bar1_pd1_count+1, each with a fresh host PD0 page from the pool.  Before
 * claiming a high entry it is read back and must be zero (fail closed).
 * Never touches PD1[0] and never writes past an entry's 8 bytes.
 * Must be called under bar1_dm_lock. */
static int mdev_dm_pd1_ensure_locked(struct vgpu_rs_dev *d, u64 va, u64 size)
{
	u32 first_pd1 = vgpu_dm_pd1_index(va);
	u32 last_pd1 = vgpu_dm_pd1_index(va + size - 1ULL);
	u32 idx;

	if (size == 0 || last_pd1 < first_pd1)
		return -EINVAL;
	for (idx = first_pd1; idx <= last_pd1; idx++) {
		if (idx == 0)
			return -EINVAL; /* GSP-RM PD1[0], never ours */
		if (idx <= d->bar1_pd1_count)
			continue; /* already wired by vgpu_hw_bar1_init */
		/* High entry: wire every index from current high+1 up to idx so the
		 * PD0 page PA math in mdev_dm_pd0_pa stays consistent. */
		while (d->bar1_pd1_count + d->bar1_dm_high_pd1_count + 1u <= idx) {
			u32 hi = d->bar1_pd1_count + d->bar1_dm_high_pd1_count + 1u;
			u64 pd0_pa = d->bar1_dm_pd0_base_pa +
				     (u64)d->bar1_dm_high_pd1_count * 4096ULL;
			u64 entry_off = vgpu_dm_pd1_entry_off((u64)hi << 29);
			u64 pde, val = 0ULL;

			/* Fail closed: the entry must be zero before we claim it. */
			if (vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd1_pa + entry_off,
						 &val, 8, false) != 0 || val != 0ULL)
				return -EIO;
			/* PD0 page must be zero except where leaves are written. */
			if (vgpu_rs_phys_vram_zero(d, pd0_pa, 4096ULL) != 0)
				return -EIO;
			pde = dev_is_v3(d)
				? vgpu_gmmu_encode_vram_pde4k_v3(pd0_pa)
				: (((pd0_pa >> 4) & 0x000fffffffffff00ULL) | 0x02ULL);
			/* ONE 8-byte PD1 entry only - never clobber PD1[hi+1]. */
			if (vgpu_rs_phys_vram_rw(d, d->bar1_vram_pd1_pa + entry_off,
						 &pde, 8, true) != 0)
				return -EIO;
			d->bar1_dm_high_pd1_count++;
		}
	}
	return 0;
}

/* Resolve the host-only PD0 page PA for a wired PD1 index.  Only valid for an
 * index already wired (see mdev_dm_pd1_ensure_locked). */
static u64 mdev_dm_pd0_pa(const struct vgpu_rs_dev *d, u32 pd1_idx)
{
	if (pd1_idx >= VGPU_MDEV_BAR1_REBAR_PD1_BASE && pd1_idx <= d->bar1_pd1_count)
		return d->bar1_vram_pd0_pa +
		       (u64)(pd1_idx - VGPU_MDEV_BAR1_REBAR_PD1_BASE) * 4096ULL;
	return d->bar1_dm_pd0_base_pa +
	       (u64)(pd1_idx - d->bar1_pd1_count - 1u) * 4096ULL;
}

/* 2 MiB VID_MEM leaf (same encoding as vgpu_hw_bar1_selftest_slot). */
static u64 mdev_dm_leaf2m(const struct vgpu_rs_dev *d, u64 vram_pa)
{
	if (dev_is_v3(d))
		return 0x09ULL | (vram_pa & 0x000000fffffff000ULL);
	return (((vram_pa >> 4) & 0x000fffffffffff00ULL) | 0x09ULL);
}

/* Write 2 MiB leaves mapping [va..va+size) -> [src_base..src_base+size).  The
 * caller must have wired the PD1 entries (mdev_dm_pd1_ensure_locked) and hold
 * bar1_dm_lock. */
static int mdev_dm_write_leaves_locked(struct vgpu_rs_dev *d, u64 va,
				       u64 size, u64 src_base)
{
	u64 done = 0, zero64 = 0ULL;

	while (done < size) {
		u64 cur_va = va + done;
		u64 cur_src = src_base + done;
		u32 pd1_idx = vgpu_dm_pd1_index(cur_va);
		u64 entry_off = vgpu_dm_pd0_entry_off(cur_va);
		u64 leaf2m;
		u64 pd0_pa;

		if (pd1_idx == 0)
			return -EINVAL;
		if (pd1_idx > d->bar1_pd1_count + d->bar1_dm_high_pd1_count)
			return -EINVAL;
		pd0_pa = mdev_dm_pd0_pa(d, pd1_idx);
		leaf2m = mdev_dm_leaf2m(d, cur_src);
		if (vgpu_rs_phys_vram_rw(d, pd0_pa + entry_off,
					 &leaf2m, 8, true) != 0)
			return -EIO;
		if (vgpu_rs_phys_vram_rw(d, pd0_pa + entry_off + 8ULL,
					 &zero64, 8, true) != 0)
			return -EIO;
		done += VGPU_DM_UNIT_SIZE;
	}
	return 0;
}

/* Clear exactly the 2 MiB leaves a slice used (used at teardown).  The PD1
 * entries remain wired; a later slice reuses them.  Caller holds bar1_dm_lock. */
static int mdev_dm_clear_leaves_locked(struct vgpu_rs_dev *d, u64 va, u64 size)
{
	u64 done = 0, zero64 = 0ULL;
	int rc = 0;

	while (done < size) {
		u64 cur_va = va + done;
		u32 pd1_idx = vgpu_dm_pd1_index(cur_va);
		u64 entry_off = vgpu_dm_pd0_entry_off(cur_va);
		u64 pd0_pa;

		if (pd1_idx == 0)
			break;
		if (pd1_idx > d->bar1_pd1_count + d->bar1_dm_high_pd1_count)
			break;
		pd0_pa = mdev_dm_pd0_pa(d, pd1_idx);
		if (vgpu_rs_phys_vram_rw(d, pd0_pa + entry_off,
					 &zero64, 8, true) != 0)
			rc = -EIO;
		if (vgpu_rs_phys_vram_rw(d, pd0_pa + entry_off + 8ULL,
					 &zero64, 8, true) != 0)
			rc = -EIO;
		done += VGPU_DM_UNIT_SIZE;
	}
	return rc;
}

/* Clear the leaves a slice used and invalidate the MMU.  On success the BAR1 VA
 * is returned to the pool; on failure the VA is kept reserved (never reused)
 * and -EIO is returned so the caller quarantines the slice.  Takes
 * bar1_dm_lock. */
static int mdev_dm_revoke(struct vgpu_rs_dev *d, u64 va, u64 size, bool free_va)
{
	int rc;

	mutex_lock(&d->bar1_dm_lock);
	rc = mdev_dm_clear_leaves_locked(d, va, size);
	if (rc == 0 && mdev_flush_phys_mmu(d) != 0)
		rc = -EIO;
	if (rc == 0 && free_va)
		mdev_dm_va_free_locked(d, va, size);
	else if (rc != 0)
		pr_warn("vgpu_rs: slice direct map revoke FAILED va=0x%llx size=%llu - VA kept, slice quarantined\n",
			va, size);
	mutex_unlock(&d->bar1_dm_lock);
	return rc;
}

/* Validate an established direct map by bouncing a canary through the direct
 * window and the PRAMIN window at one dword in EACH 512 MiB PD0 span (PD1
 * entry) the slice covers, not only the final leaf.  `va` is the direct-map
 * BAR1 VA (passed in explicitly so the caller has not yet committed it to
 * m->slice_map_va) and `map` the ioremap_wc window over it.  For every span:
 *   1. read the original via PRAMIN (if this fails nothing was written, so we
 *      fail the self-test with -EIO without attempting any write/restore),
 *   2. write a PRAMIN-seeded canary via PRAMIN and verify it reads back through
 *      the direct map BEFORE any direct-map write,
 *   3. write a second canary via the direct map and verify via PRAMIN,
 *   4. ALWAYS restore the original via PRAMIN (cleanup) and verify the restore.
 * A failure of the restore write or its read-back verification is reported as
 * VGPU_DM_ST_RESTORE_FAILED (unrecoverable: the guest dword is untrusted), and
 * the caller must revoke, quarantine the slice, and unwind mdev creation.  If
 * an earlier canary step failed but the restore succeeded, memory is clean, so
 * a recoverable -EIO lets the caller fall back to the PRAMIN path.  Never reads
 * m->slice_map_va. */
static int mdev_dm_selftest(struct vgpu_rs_mdev *m, u64 va, void __iomem *map)
{
	struct vgpu_rs_dev *d = m->parent;
	u64 size = m->slice.size;
	u32 first_pd1 = vgpu_dm_pd1_index(va);
	u32 last_pd1 = vgpu_dm_pd1_index(va + size - 1ULL);
	u32 pd1;

	if (size < 4ULL)
		return -EINVAL;
	for (pd1 = first_pd1; pd1 <= last_pd1; pd1++) {
		u64 span_start = (u64)pd1 << 29;
		u64 test_va = (span_start > va) ? span_start : va;
		u64 rel = test_va - va;
		u64 phys = m->slice.base + rel;
		u32 orig = 0, canary_a = 0xdeadbeefu ^ (u32)pd1;
		u32 canary_b = 0x5a5aa5a5u ^ (u32)pd1;
		u32 back = 0;
		bool ok = true;

		/* 1. read the original via PRAMIN.  On failure nothing was written
		 * at this location, so fail the self-test without any write/restore
		 * (a recoverable PRAMIN fallback is safe). */
		if (vgpu_rs_phys_vram_rw(d, phys, &orig, 4, false) != 0)
			return -EIO;
		/* 2. PRAMIN-seeded canary, verified via the direct map FIRST. */
		if (vgpu_rs_phys_vram_rw(d, phys, &canary_a, 4, true) != 0)
			ok = false;
		if (ok) {
			mb();
			back = readl(map + rel);
			rmb();
			if (back != canary_a)
				ok = false;
		}
		/* 3. direct-map canary, verified via PRAMIN. */
		if (ok) {
			writel(canary_b, map + rel);
			mb();
			(void)readl(map + rel);
			rmb();
			back = 0;
			if (vgpu_rs_phys_vram_rw(d, phys, &back, 4, false) != 0 ||
			    back != canary_b)
				ok = false;
		}
		/* 4. ALWAYS restore the original and verify (cleanup), so no canary
		 * is left behind even if a step above failed.  A failure of the
		 * restore write or its verification leaves the guest dword
		 * untrusted: report the DISTINCT error. */
		if (vgpu_rs_phys_vram_rw(d, phys, &orig, 4, true) != 0)
			return VGPU_DM_ST_RESTORE_FAILED;
		back = 0;
		if (vgpu_rs_phys_vram_rw(d, phys, &back, 4, false) != 0 ||
		    back != orig)
			return VGPU_DM_ST_RESTORE_FAILED;
		/* The restore succeeded, so the span is clean.  If a canary step
		 * failed, the direct map itself is suspect: fall back to the PRAMIN
		 * path with a recoverable error. */
		if (!ok)
			return -EIO;
	}
	return 0;
}

/* Build and validate the host-only slice direct map for an mdev.  Call at
 * mdev create, after the VRAM slice is allocated and before the guest starts.
 * The per-parent VA pool is built LAZILY on the first slice map (never at load
 * or mdev create), so with slice_direct_map=0 no bitmap is allocated and no
 * PD1/PRAMIN access happens.  On a recoverable failure (unavailable pool,
 * self-test canary mismatch after a clean restore) the mdev keeps working
 * through the PRAMIN path and logs why; if the leaves cannot be revoke-cleaned,
 * m->slice_dm_quarantine is set.  On a self-test RESTORE failure the guest
 * dword is untrusted: we revoke, quarantine regardless of the revoke outcome,
 * and return VGPU_DM_ST_RESTORE_FAILED so mdev creation unwinds. */
int mdev_dm_map_slice(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d;
	u64 va = 0, size, phys_base;
	void __iomem *map = NULL;
	int rc;

	if (!m || !(d = m->parent))
		return -ENODEV;
	size = m->slice.size;
	if (!size)
		return -EINVAL;
	if (m->slice_va)
		return 0; /* already mapped */

	mutex_lock(&d->bar1_dm_lock);
	/* Lazy pool init: build the VA pool only on first use. */
	if (!d->bar1_dm_init_done)
		mdev_dm_pool_init_locked(d);
	if (!d->bar1_hw_ready || !d->bar1_rebar_mode || !d->bar1_dm_init_done) {
		mutex_unlock(&d->bar1_dm_lock);
		return -ENOSPC;
	}

	rc = mdev_dm_va_alloc_locked(d, size, &va);
	if (rc != 0) {
		pr_info("vgpu_rs[vm%u]: slice direct map unavailable (need %llu MiB, free %llu MiB) - using PRAMIN\n",
			m->vm_id, size >> 20, ((u64)d->bar1_dm_free_units << 21) >> 20);
		mutex_unlock(&d->bar1_dm_lock);
		return rc;
	}
	/* Isolation/BUG_ON-free assert: the allocated VA never overlaps PD1[0]
	 * (GSP-RM) or any guest EPT slot window. */
	if (!mdev_dm_va_range_isolated(d, va, size)) {
		mdev_dm_va_free_locked(d, va, size);
		mutex_unlock(&d->bar1_dm_lock);
		return -EINVAL;
	}

	phys_base = m->slice.base;
	rc = mdev_dm_pd1_ensure_locked(d, va, size);
	if (rc == 0)
		rc = mdev_dm_write_leaves_locked(d, va, size, phys_base);
	mutex_unlock(&d->bar1_dm_lock);
	if (rc != 0)
		goto revoke;

	/* Do not ioremap or self-test until the invalidation succeeded. */
	if (mdev_flush_phys_mmu(d) != 0) {
		rc = -EIO;
		goto revoke;
	}
	map = ioremap_wc(d->bar1_phys_base + va, size);
	if (!map) {
		rc = -ENOMEM;
		goto revoke;
	}
	rc = mdev_dm_selftest(m, va, map);
	if (rc == VGPU_DM_ST_RESTORE_FAILED) {
		pr_warn("vgpu_rs[vm%u]: slice direct map self-test RESTORE FAILED - guest VRAM untrusted, unwinding mdev\n",
			m->vm_id);
		iounmap(map);
		map = NULL;
		goto revoke_quarantine;
	}
	if (rc != 0) {
		pr_warn("vgpu_rs[vm%u]: slice direct map self-test FAILED - using PRAMIN\n",
			m->vm_id);
		iounmap(map);
		map = NULL;
		goto revoke;
	}

	m->slice_va = map;
	m->slice_map_va = va;
	m->had_direct_map = true;
	pr_info("vgpu_rs[vm%u]: slice direct map ON (va=0x%llx..+%llu MiB, slice=[0x%llx..+%llu MiB))\n",
		m->vm_id, va, size >> 20, m->slice.base, size >> 20);
	return 0;

revoke:
	if (mdev_dm_revoke(d, va, size, true) != 0) {
		m->slice_dm_quarantine = true;
		pr_warn("vgpu_rs[vm%u]: slice direct map revoke FAILED - slice quarantined\n",
			m->vm_id);
	}
	return rc;

revoke_quarantine:
	/* Self-test restore failed: the guest dword is now untrusted.  Revoke the
	 * mapping and quarantine the slice REGARDLESS of the revoke outcome, then
	 * fail mdev creation so the caller unwinds (never continue via PRAMIN on a
	 * corrupted guest dword). */
	m->slice_dm_quarantine = true;
	if (mdev_dm_revoke(d, va, size, true) != 0)
		pr_warn("vgpu_rs[vm%u]: slice direct map revoke FAILED - slice quarantined\n",
			m->vm_id);
	return VGPU_DM_ST_RESTORE_FAILED;
}

/* Tear down the host-only slice direct map.  Call at mdev remove BEFORE the
 * slice is scrubbed/freed and on any path that would otherwise leave a stale
 * window.  Returns 0 on a clean revoke; <0 (and sets m->slice_dm_quarantine)
 * if the MMU invalidation failed. */
int mdev_dm_unmap_slice(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d;
	u64 va, size;
	int rc;

	if (!m || !(d = m->parent) || !m->slice_va)
		return 0;
	va = m->slice_map_va;
	size = m->slice.size;
	iounmap(m->slice_va);
	m->slice_va = NULL;
	m->slice_map_va = 0;

	rc = mdev_dm_revoke(d, va, size, true);
	if (rc != 0)
		m->slice_dm_quarantine = true;
	return rc;
}

/* Fast slice-internal host VRAM access.  Uses the host-only linear BAR1 direct
 * map when the range is inside this VM's own slice, the map is live, and the
 * access is 4-byte aligned in address AND length; anything sub-dword or
 * unaligned falls back to the GPU-wide PRAMIN window (vgpu_rs_phys_vram_rw). */
int vgpu_rs_vram_rw_m(struct vgpu_rs_mdev *m, u64 phys_fb_off,
		     void *buf, size_t len, bool write)
{
	struct vgpu_rs_dev *d;
	void __iomem *va;
	u64 off, t0;

	if (!m || !buf)
		return -EINVAL;
	d = m->parent;
	if (len == 0)
		return 0;
	if (phys_fb_off + len < phys_fb_off)
		return -EINVAL;

	if (m->slice_va &&
	    (phys_fb_off & 3ULL) == 0 && (len & 3u) == 0 &&
	    phys_fb_off >= m->slice.base &&
	    phys_fb_off + len <= m->slice.base + m->slice.size) {
		off = phys_fb_off - m->slice.base;
		va = m->slice_va + off;
		t0 = ktime_get_ns();
		if (write) {
			memcpy_toio(va, buf, len);
			/* Flush like PRAMIN: mb() then read the naturally aligned
			 * dword (i.e. (addr & ~3), == va + vgpu_dm_aligned_dword_off)
			 * holding the final written byte, then rmb(). */
			mb();
			(void)readl(va + vgpu_dm_aligned_dword_off(len));
			rmb();
		} else {
			memcpy_fromio(buf, va, len);
			rmb();
		}
		atomic64_inc(&m->prof_direct_ops);
		atomic64_add(ktime_get_ns() - t0, &m->prof_direct_ns);
		return 0;
	}

	t0 = ktime_get_ns();
	{
		int rc = vgpu_rs_phys_vram_rw(d, phys_fb_off, buf, len, write);
		atomic64_inc(&m->prof_pramin_rw_ops);
		atomic64_add(ktime_get_ns() - t0, &m->prof_pramin_rw_ns);
		return rc;
	}
}

void vgpu_hw_bar1_init(struct vgpu_rs_dev *d)
{
	u64 bar1_pde_pa = d->static_info.bar1_pde_base;
	u64 orig_pd3e = 0, orig_pd2e0 = 0, orig_pd1_pa = 0, orig_pd1e0 = 0, orig_pd0_pa = 0;
	struct vgpu_bar1_layout lay;

	d->bar1_hw_ready = false;
	d->bar1_rebar_mode = false;
	d->bar1_vram_pd1_pa = 0;
	d->bar1_vram_pd0_pa = 0;
	d->bar1_pd1_count = 0;
	d->bar1_max_slots = 0;
	d->bar1_pd0_slots = 0;
	d->bar1_mmap_size = 0;
	memset(&d->bar1_layout, 0, sizeof(d->bar1_layout));
	d->bar1_phys_base = pci_resource_start(d->pdev, 1);
	d->bar1_phys_len = pci_resource_len(d->pdev, 1);
	if (!d->bar1_phys_base || d->bar1_phys_len < (256ULL << 20) ||
	    !bar1_pde_pa || !d->bar1_vram_pt_pool ||
	    (d->bar1_vram_pt_pool & 0x1fffffULL) != 0ULL) {
		pr_info("vgpu_rs: physical BAR1 unavailable (%pa len=0x%llx pde=0x%llx pool=0x%llx) — using trapped BAR1\n",
			&d->bar1_phys_base, (u64)d->bar1_phys_len, bar1_pde_pa, d->bar1_vram_pt_pool);
		return;
	}

	/* Walk GSP-RM's live bar1_pde ([PD4 ->] PD3 -> PD2 -> PD1 -> PD0[0]). */
	if (dev_is_v3(d)) {
		u64 orig_pd4e = 0, p3 = 0, p2 = 0;
		(void)vgpu_rs_phys_vram_rw(d, bar1_pde_pa, &orig_pd4e, 8, false);
		if (vgpu_gmmu_decode_pde_v3(orig_pd4e, 0u, &p3) == 2u) {
			(void)vgpu_rs_phys_vram_rw(d, p3, &orig_pd3e, 8, false);
			if (vgpu_gmmu_decode_pde_v3(orig_pd3e, 0u, &p2) == 2u) {
				(void)vgpu_rs_phys_vram_rw(d, p2, &orig_pd2e0, 8, false);
				if (vgpu_gmmu_decode_pde_v3(orig_pd2e0, 0u, &orig_pd1_pa) == 2u) {
					(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa, &orig_pd1e0, 8, false);
					if (vgpu_gmmu_decode_pde_v3(orig_pd1e0, 0u, &orig_pd0_pa) != 2u)
						orig_pd0_pa = 0;
				}
			}
		}
	} else {
		(void)vgpu_rs_phys_vram_rw(d, bar1_pde_pa, &orig_pd3e, 8, false);
		if ((orig_pd3e & 7ULL) == 2ULL) {
			u64 p2 = ((orig_pd3e >> 8) & 0x01ffffffULL) << 12;
			(void)vgpu_rs_phys_vram_rw(d, p2, &orig_pd2e0, 8, false);
			if ((orig_pd2e0 & 7ULL) == 2ULL) {
				orig_pd1_pa = ((orig_pd2e0 >> 8) & 0x01ffffffULL) << 12;
				(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa, &orig_pd1e0, 8, false);
				if ((orig_pd1e0 & 7ULL) == 2ULL)
					orig_pd0_pa = ((orig_pd1e0 >> 8) & 0x01ffffffULL) << 12;
			}
		}
	}
	if (!orig_pd1_pa || !orig_pd0_pa) {
		pr_warn("vgpu_rs: BAR1 VRAM PD1/PD0 not found (orig_pd3=0x%llx) — using trapped BAR1\n",
			orig_pd3e);
		return;
	}

	/* Path A: Native PF ReBAR Multi-PD0 mode via Verus-proved vgpu_bar1_layout_v1. */
	if (vgpu_bar1_layout_v1(d->bar1_phys_len, d->bar1_vram_pt_pool_size,
				VGPU_BAR1_MODE_CAP_FULL, &lay) == VGPU_OK &&
	    lay.rebar_mode != 0u && lay.pd1_count > 0u && lay.max_slots > 0u) {
		u32 avail_pd1 = (u32)((d->bar1_phys_len - lay.gsp_reserved_bytes) >> 29);
		u32 check_pd1 = min_t(u32, avail_pd1, 15u);
		u32 pd1_cnt = min_t(u32, lay.pd1_count, VGPU_MDEV_BAR1_REBAR_MAX_PD1);
		u64 chk_pd1[15];
		u64 new_pd1[VGPU_MDEV_BAR1_REBAR_MAX_PD1];
		u64 pd0_pool_pa = d->bar1_vram_pt_pool + lay.pd0_pool_off;
		u64 test_vram_pa = d->bar1_vram_pt_pool + lay.scratch_off;
		u64 test_vram_pt_pa = test_vram_pa + 0x100000ULL;
		struct vgpu_bar1_slot first_slot, last_slot;
		bool pd1_clean = true;
		u32 k;

		memset(chk_pd1, 0, sizeof(chk_pd1));
		(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
					   chk_pd1, (size_t)check_pd1 * 8u, false);
		for (k = 0; k < check_pd1; k++) {
			if (chk_pd1[k] != 0ULL) {
				pr_warn("vgpu_rs: BAR1 PD1[%u] non-zero (0x%llx) — falling back from ReBAR Multi-PD0\n",
					VGPU_MDEV_BAR1_REBAR_PD1_BASE + k, chk_pd1[k]);
				pd1_clean = false;
				break;
			}
		}

		if (pd1_clean &&
		    vgpu_bar1_slot_v1(&lay, 0u, pd0_pool_pa, d->bar1_vram_pt_pool, &first_slot) == VGPU_OK &&
		    vgpu_bar1_slot_v1(&lay, lay.max_slots - 1u, pd0_pool_pa, d->bar1_vram_pt_pool, &last_slot) == VGPU_OK) {
			bool ok_first, ok_last;

			for (k = 0; k < pd1_cnt; k++) {
				u64 pd0_k_pa = pd0_pool_pa + (u64)k * 4096ULL;
				new_pd1[k] = dev_is_v3(d)
					? vgpu_gmmu_encode_vram_pde4k_v3(pd0_k_pa)
					: (((pd0_k_pa >> 4) & 0x000fffffffffff00ULL) | 0x02ULL);
			}
			(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   new_pd1, (size_t)pd1_cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);

			ok_first = vgpu_hw_bar1_selftest_slot(d, first_slot.pd0_pa, first_slot.hw_bar1_off,
							      test_vram_pa, test_vram_pt_pa, true);
			ok_last = ok_first &&
				  vgpu_hw_bar1_selftest_slot(d, last_slot.pd0_pa, last_slot.hw_bar1_off,
							     test_vram_pa, test_vram_pt_pa, false);
			if (ok_first && ok_last) {
				d->bar1_layout = lay;
				d->bar1_rebar_mode = true;
				d->bar1_vram_pd1_pa = orig_pd1_pa;
				d->bar1_vram_pd0_pa = pd0_pool_pa;
				d->bar1_pd1_count = pd1_cnt;
				d->bar1_mmap_size = lay.mmap_size_per_vm;
				d->bar1_pd0_slots = lay.pd0_slots_per_vm;
				d->bar1_max_slots = lay.max_slots;
				d->bar1_hw_ready = true;
				pr_info("vgpu_rs: Phase C physical BAR1 EPT mmap SELF-TEST PASS at %llu GiB BAR1 (%u x 256 MiB slots in [512M..%lluM), PD1[1..%u] wired, PD1[0] untouched, BAR1=%pa pool=0x%llx/16M)\n",
					(u64)d->bar1_phys_len >> 30,
					d->bar1_max_slots,
					(lay.gsp_reserved_bytes >> 20) + (u64)d->bar1_max_slots * (lay.mmap_size_per_vm >> 20),
					pd1_cnt, &d->bar1_phys_base, d->bar1_vram_pt_pool);
				return;
			}

			/* Fail closed: clear PD1[1..pd1_cnt] and flush MMU before fallback. */
			memset(new_pd1, 0, sizeof(new_pd1));
			(void)vgpu_rs_phys_vram_rw(d, orig_pd1_pa + (u64)VGPU_MDEV_BAR1_REBAR_PD1_BASE * 8ULL,
						   new_pd1, (size_t)pd1_cnt * 8u, true);
			(void)mdev_flush_phys_mmu(d);
			pr_warn("vgpu_rs: ReBAR Multi-PD0 BAR1 self-test FAILED (first=%u last=%u) — trying legacy 3x64M fallback\n",
				ok_first ? 1u : 0u, ok_last ? 1u : 0u);
		}
	}

	/* Path B: Legacy 256 MiB fallback (3 x 64 MiB inside GSP-RM's PD0[32..127]) via vgpu_bar1_layout_v1. */
	if (vgpu_bar1_layout_v1(d->bar1_phys_len, d->bar1_vram_pt_pool_size,
				VGPU_BAR1_MODE_CAP_LEGACY, &lay) == VGPU_OK &&
	    lay.max_slots > 0u) {
		struct vgpu_bar1_slot s0;
		size_t total_pd0_bytes = (size_t)lay.max_slots * (size_t)lay.pd0_slots_per_vm * 16u;
		u64 *chk_pd0;
		u32 si;

		if (vgpu_bar1_slot_v1(&lay, 0u, orig_pd0_pa, d->bar1_vram_pt_pool, &s0) != VGPU_OK)
			return;
		chk_pd0 = kmalloc(total_pd0_bytes, GFP_KERNEL);
		if (!chk_pd0)
			return;
		(void)vgpu_rs_phys_vram_rw(d, s0.pd0_pa, chk_pd0, total_pd0_bytes, false);
		for (si = 0; si < (u32)(total_pd0_bytes / 8u); si++) {
			if (chk_pd0[si] != 0ULL) {
				pr_warn("vgpu_rs: BAR1 PD0 slot %u non-zero (0x%llx) — disabling hw BAR1\n",
					VGPU_MDEV_BAR1_LEGACY_BASE_SLOT + si / 2u, chk_pd0[si]);
				kfree(chk_pd0);
				return;
			}
		}
		kfree(chk_pd0);

		if (vgpu_hw_bar1_selftest_slot(d, s0.pd0_pa, s0.hw_bar1_off,
					       d->bar1_vram_pt_pool + lay.scratch_off,
					       d->bar1_vram_pt_pool + lay.scratch_off + 0x100000ULL, true)) {
			d->bar1_layout = lay;
			d->bar1_rebar_mode = false;
			d->bar1_vram_pd1_pa = orig_pd1_pa;
			d->bar1_vram_pd0_pa = orig_pd0_pa;
			d->bar1_mmap_size = lay.mmap_size_per_vm;
			d->bar1_pd0_slots = lay.pd0_slots_per_vm;
			d->bar1_max_slots = lay.max_slots;
			d->bar1_hw_ready = true;
			pr_info("vgpu_rs: Phase C physical BAR1 EPT mmap SELF-TEST PASS (2M+64K+4K VRAM-PT OK, BAR1=%pa 3x64M in [64M..256M), PD0=0x%llx pool=0x%llx)\n",
				&d->bar1_phys_base, orig_pd0_pa, d->bar1_vram_pt_pool);
		} else {
			pr_warn("vgpu_rs: Phase C physical BAR1 legacy self-test FAILED — using trapped BAR1\n");
		}
	}
}

static bool mdev_revoke_bar1_hw_locked(struct vgpu_rs_mdev *m,
				       const struct vgpu_bar1_slot *bslot)
{
	struct vgpu_rs_dev *d = m->parent;
	unsigned long bflags;
	bool wr_ok, flush_ok;

	memset(m->bar1_pd0_cache, 0, (size_t)bslot->pd0_bytes);
	memset(m->bar1_pt_hash, 0, (size_t)bslot->pd0_bytes);
	wr_ok = (vgpu_rs_phys_vram_rw(d, bslot->pd0_pa, m->bar1_pd0_cache,
				      (size_t)bslot->pd0_bytes, true) == 0);
	bitmap_zero(m->bar1_4k_bloom, 65536);
	m->bar1_2m_cnt = 0;
	m->bar1_has_mapped_vram = false;
	smp_store_release(&m->bar1_has_pt_overlap, false);
	flush_ok = (wr_ok && mdev_flush_phys_mmu(d) == 0);
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_mark_revoked(&m->bar1_sync, flush_ok ? 1u : 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
	if (!flush_ok)
		WRITE_ONCE(m->teardown_quarantined, true);
	return flush_ok;
}

bool mdev_revoke_bar1_hw(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	bool ok;

	if (!mdev_bar1_slot_info(d, m->bar1_slot, &bslot))
		return true;
	mutex_lock(&m->pt_lock);
	ok = mdev_revoke_bar1_hw_locked(m, &bslot);
	mutex_unlock(&m->pt_lock);
	return ok;
}

static bool mdev_pa_in_bar1_mapped_locked(const struct vgpu_rs_mdev *m, u64 pa)
{
	u32 i;

	if (test_bit((unsigned long)((pa >> 12) & 0xffffULL), m->bar1_4k_bloom))
		return true;
	for (i = 0u; i < m->bar1_2m_cnt; i++) {
		u64 base = m->bar1_2m_pa[i];
		if (pa >= base && pa < base + 0x200000ULL)
			return true;
	}
	return false;
}

static void mdev_mark_bar1_mapped_pts_dirty_locked(struct vgpu_rs_mdev *m,
						   bool update_overlap_cache)
{
	struct vgpu_pt_node *node;
	u32 hits = 0;
	bool any_multi = false;

	if (!m->bar1_has_mapped_vram) {
		if (update_overlap_cache)
			smp_store_release(&m->bar1_has_pt_overlap, false);
		return;
	}
	list_for_each_entry(node, &m->pt_list, lnode) {
		u64 pa;
		if (node->guest_sys)
			continue;
		pa = node->guest_pa & ~0xfffULL;
		if (mdev_pa_in_bar1_mapped_locked(m, pa)) {
			node->dirty = true;
			hits++;
			if (mdev_propagate_child_dirty(node))
				any_multi = true;
		}
	}
	if (any_multi) {
		u8 max_dir_lvl = mdev_is_v3(m) ? 3u : 2u;
		list_for_each_entry(node, &m->pt_list, lnode) {
			u8 lvl = node->level & 0x7fu;
			if (lvl <= max_dir_lvl || (mdev_is_v3(m) && lvl == 6u))
				node->child_dirty = true;
		}
	}
	if (update_overlap_cache)
		smp_store_release(&m->bar1_has_pt_overlap, hits > 0u);
	if (hits > 0u) {
		static u32 b1_hit_log = 0;
		if (b1_hit_log++ < 8u)
			pr_info("vgpu_rs[vm%u]: bar1_mapped_pt dirty hits=%u (pt_nodes=%u 2m=%u)\n",
				m->vm_id, hits, m->pt_node_count, m->bar1_2m_cnt);
		atomic_inc(&m->va_tlb_gen);
		atomic_set(&m->pt_vram_dirty, 1);
	}
}

void mdev_mark_bar1_mapped_pts_dirty(struct vgpu_rs_mdev *m)
{
	if (!smp_load_acquire(&m->bar1_has_pt_overlap))
		return;
	mutex_lock(&m->pt_lock);
	mdev_mark_bar1_mapped_pts_dirty_locked(m, true);
	mutex_unlock(&m->pt_lock);
}

struct mdev_bar1_cb_ctx {
	struct vgpu_rs_mdev *m;
	unsigned long *new_4k_bloom;
	u32 new_2m_cnt;
};

static int32_t mdev_bar1_read_guest_cb(void *ctx, uint64_t pa, uint32_t is_sys,
				       uint8_t *dst, size_t len)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	return mdev_guest_mem_rw(c->m, pa, is_sys != 0u, dst, len, false);
}

static int32_t mdev_bar1_write_vram_cb(void *ctx, uint64_t vram_pa,
				       const uint8_t *src, size_t len)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	return vgpu_rs_phys_vram_rw(c->m->parent, vram_pa, (void *)src, len, true);
}

static void mdev_bar1_note_pt_bloom_cb(void *ctx, uint64_t pa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	set_bit((unsigned long)((pa >> 12) & 0xffffULL), c->m->pt_page_bloom);
	set_bit((unsigned long)((pa >> 12) & 0xffffULL), c->m->bar1_pt_bloom);
}

static void mdev_bar1_note_4k_cb(void *ctx, uint64_t gpa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	set_bit((unsigned long)((gpa >> 12) & 0xffffULL), c->new_4k_bloom);
}

static void mdev_bar1_note_2m_cb(void *ctx, uint64_t gpa)
{
	struct mdev_bar1_cb_ctx *c = (struct mdev_bar1_cb_ctx *)ctx;
	if (c->new_2m_cnt < ARRAY_SIZE(c->m->bar1_new_2m_pa))
		c->m->bar1_new_2m_pa[c->new_2m_cnt++] = gpa;
}

static int mdev_sync_bar1_hw_locked(struct vgpu_rs_mdev *m,
				    const struct vgpu_bar1_slot *bslot,
				    u64 *g_pd0, unsigned long *new_4k_bloom,
				    bool *changed)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_mirror_stats mstats;
	struct mdev_bar1_cb_ctx cb_ctx;
	struct vgpu_bar1_mirror_ops mops;
	u64 pd3e, pd2_pa = 0, e1 = 0, pd1_pa = 0, e0 = 0, pd0_pa = 0;
	u32 tag2, tag1, tag0, inst_cnt;
	bool pd0_sys;
	uint64_t target_gen = 0;
	unsigned long bflags, rflags;
	bool was_synced, revoked;

	if (changed)
		*changed = false;

	spin_lock_irqsave(&m->bar_root_lock, rflags);
	revoked = m->bar1_revoked;
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	if (revoked || atomic_read(&m->open_count) <= 0)
		return 0;
	if (!mdev_slice_lease_valid(m)) {
		(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -ESTALE;
	}

	/* Snapshot dirty_gen BEFORE walking guest BAR1 PTs so concurrent
	 * writes advance dirty_gen past target_gen. */
	spin_lock_irqsave(&m->bar1_sync_lock, bflags);
	(void)vgpu_bar1_sync_begin(&m->bar1_sync, &target_gen);
	was_synced = (m->bar1_sync.synced != 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);

	pd3e = mdev_ensure_bar1_pd3e(m);
	if (mdev_is_v3(m)) {
		u64 pd3_pa = 0, e3 = 0;
		u32 tag3 = pd3e ? vgpu_gmmu_decode_pde_v3(pd3e, 0u, &pd3_pa) : 0u;
		if (tag3 < 2u)
			return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
		if (tag3 == 2u)
			set_bit((unsigned long)((pd3_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
		if (mdev_guest_mem_rw(m, pd3_pa, tag3 == 3u, &e3, 8, false)) {
			if (was_synced)
				(void)mdev_revoke_bar1_hw_locked(m, bslot);
			return -EIO;
		}
		tag2 = vgpu_gmmu_decode_pde_v3(e3, 0u, &pd2_pa);
	} else {
		tag2 = pd3e ? vgpu_gmmu_decode_pde_v1(pd3e, 0u, &pd2_pa) : 0u;
	}
	if (tag2 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	if (tag2 == 2u)
		set_bit((unsigned long)((pd2_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	if (mdev_guest_mem_rw(m, pd2_pa, tag2 == 3u, &e1, 8, false)) {
		if (was_synced)
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}
	tag1 = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(e1, 0u, &pd1_pa)
			     : vgpu_gmmu_decode_pde_v1(e1, 0u, &pd1_pa);
	if (tag1 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	if (tag1 == 2u)
		set_bit((unsigned long)((pd1_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	if (mdev_guest_mem_rw(m, pd1_pa, tag1 == 3u, &e0, 8, false)) {
		if (was_synced)
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}
	tag0 = mdev_is_v3(m) ? vgpu_gmmu_decode_pde_v3(e0, 0u, &pd0_pa)
			     : vgpu_gmmu_decode_pde_v1(e0, 0u, &pd0_pa);
	if (tag0 < 2u)
		return (was_synced && !mdev_revoke_bar1_hw_locked(m, bslot)) ? -EIO : 0;
	pd0_sys = (tag0 == 3u);

	if (mdev_guest_mem_rw(m, pd0_pa, pd0_sys, g_pd0, (size_t)bslot->pd0_bytes, false)) {
		(void)mdev_revoke_bar1_hw_locked(m, bslot);
		return -EIO;
	}

	if (tag2 == 2u)
		set_bit((unsigned long)((pd2_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	if (tag1 == 2u)
		set_bit((unsigned long)((pd1_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	if (!pd0_sys) {
		set_bit((unsigned long)((pd0_pa >> 12) & 0xffffULL), m->pt_page_bloom);
		set_bit((unsigned long)((pd0_pa >> 12) & 0xffffULL), m->bar1_pt_bloom);
	}

	cb_ctx.m = m;
	cb_ctx.new_4k_bloom = new_4k_bloom;
	cb_ctx.new_2m_cnt = 0u;
	mops.ctx = &cb_ctx;
	mops.read_guest = mdev_bar1_read_guest_cb;
	mops.write_vram = mdev_bar1_write_vram_cb;
	mops.note_pt_bloom = mdev_bar1_note_pt_bloom_cb;
	mops.note_mapped_4k = mdev_bar1_note_4k_cb;
	mops.note_mapped_2m = mdev_bar1_note_2m_cb;
	memset(&mstats, 0, sizeof(mstats));
	inst_cnt = mdev_snapshot_inst_bases(m, m->inst_snap, ARRAY_SIZE(m->inst_snap));
	/* Publish conservative true BEFORE in-place hardware BAR1 leaf updates so any
	 * concurrent doorbell blocks on pt_lock and scans updated BAR1 mappings (Astra PR12 R1 #5). */
	smp_store_release(&m->bar1_has_pt_overlap, true);
	{
		int32_t m_rc;
		if (mdev_is_v3(m)) {
			u32 s_lo = (u32)(mdev_bar1_mmap_start(m) >> 21);
			u32 s_hi = (u32)(mdev_bar1_mmap_end(m, d) >> 21);
			if (s_hi > bslot->pd0_slots)
				s_hi = bslot->pd0_slots;
			if (s_lo > s_hi)
				s_lo = s_hi;
			m_rc = vgpu_bar1_mirror_pd0_v3_ept(&mops, m->slice.base, m->slice.size,
							   g_pd0, bslot->pd0_slots,
							   s_lo, s_hi,
							   bslot->pt_small_pa, bslot->pt_big_pa,
							   bslot->pt_big_stride,
							   m->inst_snap, inst_cnt,
							   m->bar1_pd0_cache, m->bar1_pt_hash,
							   m->bar1_scratch, &mstats);
		} else {
			m_rc = vgpu_bar1_mirror_pd0_v1(&mops, m->slice.base, m->slice.size,
						       g_pd0, bslot->pd0_slots,
						       bslot->pt_small_pa, bslot->pt_big_pa,
						       bslot->pt_big_stride,
						       m->inst_snap, inst_cnt,
						       m->bar1_pd0_cache, m->bar1_pt_hash,
						       m->bar1_scratch, &mstats);
		}
		if (m_rc != VGPU_OK) {
			if (m_rc == VGPU_ERR_UNSUPPORTED)
				pr_err_ratelimited("vgpu_rs[vm%u]: GB202 BAR1 SYS_MEM/SMSKED_MESSAGE leaf in EPT-mapped range — refused hw BAR1 mirror before VRAM writes (reload with gb202_bar1_ept=0 for trapped fallback)\n",
						   m->vm_id);
			(void)mdev_revoke_bar1_hw_locked(m, bslot);
			return (m_rc == VGPU_ERR_UNSUPPORTED) ? -EOPNOTSUPP : -EIO;
		}
	}

	if (mstats.changed) {
		if (changed)
			*changed = true;
		mdev_mark_bar1_mapped_pts_dirty_locked(m, false);
		bitmap_copy(m->bar1_4k_bloom, new_4k_bloom, 65536);
		memcpy(m->bar1_2m_pa, m->bar1_new_2m_pa, cb_ctx.new_2m_cnt * sizeof(u64));
		m->bar1_2m_cnt = cb_ctx.new_2m_cnt;
		m->bar1_has_mapped_vram = (mstats.has_mapped_vram != 0u);
		smp_store_release(&m->bar1_has_pt_overlap, m->bar1_has_mapped_vram);
	} else if (!m->bar1_has_mapped_vram) {
		smp_store_release(&m->bar1_has_pt_overlap, false);
	}

	{
		bool now_synced = mdev_bar1_is_synced(m);

		if (mstats.changed || !now_synced) {
			if (vgpu_rs_phys_vram_rw(d, bslot->pd0_pa, m->bar1_pd0_cache,
						 (size_t)bslot->pd0_bytes, true) != 0 ||
			    mdev_flush_phys_mmu(d) != 0) {
				(void)mdev_revoke_bar1_hw_locked(m, bslot);
				WRITE_ONCE(m->teardown_quarantined, true);
				return -EIO;
			}
			if (!now_synced || mstats.vid_cnt > 0 || mstats.sys_cnt > 0) {
				static u32 b1_dbg = 0;
				if (!now_synced || b1_dbg++ < 15u)
					pr_info("vgpu_rs[vm%u]: synced hw BAR1 slot=%u [0x%llx..+%lluM) VRAM-PT (vid=%u sys_skip=%u pd0[0]=%llx/%llx pd0[1]=%llx/%llx)\n",
						m->vm_id, m->bar1_slot, m->bar1_hw_off,
						bslot->mmap_size >> 20, mstats.vid_cnt, mstats.sys_cnt,
						m->bar1_pd0_cache[0], m->bar1_pd0_cache[1],
						m->bar1_pd0_cache[2], m->bar1_pd0_cache[3]);
			}
		}
		spin_lock_irqsave(&m->bar1_sync_lock, bflags);
		(void)vgpu_bar1_sync_finish(&m->bar1_sync, target_gen, 1u, 1u, 1u);
		spin_unlock_irqrestore(&m->bar1_sync_lock, bflags);
		return 0;
	}
}

int mdev_sync_bar1_hw(struct vgpu_rs_mdev *m, bool *changed)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	u64 *g_pd0;
	unsigned long *new_4k_bloom;
	int rc;

	if (changed)
		*changed = false;
	if (!mdev_bar1_slot_info(d, m->bar1_slot, &bslot) || !m->bar1_scratch ||
	    mdev_bar1_mmap_end(m, d) <= mdev_bar1_mmap_start(m) ||
	    READ_ONCE(m->bar1_revoked) || atomic_read(&m->open_count) <= 0)
		return 0;

	g_pd0 = kmalloc((size_t)bslot.pd0_bytes, GFP_KERNEL);
	new_4k_bloom = bitmap_zalloc(65536, GFP_KERNEL);
	if (!g_pd0 || !new_4k_bloom) {
		kfree(g_pd0);
		bitmap_free(new_4k_bloom);
		return -ENOMEM;
	}

	mutex_lock(&m->pt_lock);
	rc = mdev_sync_bar1_hw_locked(m, &bslot, g_pd0, new_4k_bloom, changed);
	mutex_unlock(&m->pt_lock);
	kfree(g_pd0);
	bitmap_free(new_4k_bloom);
	return rc;
}

int mdev_update_bar1_root_and_sync(struct vgpu_rs_mdev *m, u64 entry)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_bar1_slot bslot;
	bool has_hw = mdev_bar1_slot_info(d, m->bar1_slot, &bslot) && (m->bar1_scratch != NULL);
	u64 *g_pd0 = NULL;
	unsigned long *new_4k_bloom = NULL;
	unsigned long rflags;
	int rc = 0;

	if (entry != 0ULL && has_hw) {
		g_pd0 = kmalloc((size_t)bslot.pd0_bytes, GFP_KERNEL);
		new_4k_bloom = bitmap_zalloc(65536, GFP_KERNEL);
		if (!g_pd0 || !new_4k_bloom) {
			kfree(g_pd0);
			bitmap_free(new_4k_bloom);
			return -ENOMEM;
		}
	}

	mutex_lock(&m->pt_lock);
	spin_lock_irqsave(&m->bar_root_lock, rflags);
	m->bar1_pd3e = entry;
	m->bar1_revoked = (entry == 0ULL);
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	atomic_inc(&m->va_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	mdev_bar1_mark_dirty(m);

	if (has_hw) {
		if (entry == 0ULL) {
			rc = mdev_revoke_bar1_hw_locked(m, &bslot) ? 0 : -EIO;
		} else {
			rc = mdev_sync_bar1_hw_locked(m, &bslot, g_pd0, new_4k_bloom, NULL);
			if (rc != 0) {
				spin_lock_irqsave(&m->bar_root_lock, rflags);
				m->bar1_pd3e = 0ULL;
				m->bar1_revoked = true;
				m->bar_root_epoch++;
				atomic_inc(&m->bar_tlb_gen);
				atomic_inc(&m->va_tlb_gen);
				spin_unlock_irqrestore(&m->bar_root_lock, rflags);
			}
		}
	}
	mutex_unlock(&m->pt_lock);
	kfree(g_pd0);
	bitmap_free(new_4k_bloom);
	return rc;
}
