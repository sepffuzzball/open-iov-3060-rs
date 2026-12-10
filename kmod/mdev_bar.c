// SPDX-License-Identifier: MIT
/*
 * mdev_bar.c - Virtual PCI config space, BAR0/BAR1 trapped read/write handlers, and doorbell dispatch.
 */

#include "vgpu_rs_mdev_internal.h"
#include "vgpu_bar1_mark.h"

/* -------------------------------------------------------------------------
 * BAR1 PT dirty-marking policy (bar1_pt_dirty_mode / bar1_pt_dirty_period_us)
 * ------------------------------------------------------------------------- */

/* Observe a guest TLB/MMU invalidate by latching it; the next doorbell (or the
 * invalidate handler itself) consumes the latch and, under mode 1, marks the
 * BAR1-overlapping PT pages dirty.  Safe to call from any context. */
void mdev_bar1_note_invalidate(struct vgpu_rs_mdev *m)
{
	atomic_set(&m->bar1_pt_inval_seen, 1);
}

/* Account a just-applied BAR1 PT mark in the PROF counters by reason. */
unsigned int mdev_bar1_apply_mark(struct vgpu_rs_mdev *m, unsigned int reasons)
{
	atomic64_inc(&m->prof_bar1_marks);
	if (reasons & VGPU_BAR1_MARK_REASON_CHANGE)
		atomic64_inc(&m->prof_bar1_mark_change);
	if (reasons & VGPU_BAR1_MARK_REASON_INVALIDATE)
		atomic64_inc(&m->prof_bar1_mark_invalidate);
	if (reasons & VGPU_BAR1_MARK_REASON_PERIOD)
		atomic64_inc(&m->prof_bar1_mark_period);
	if (reasons & VGPU_BAR1_MARK_REASON_ALWAYS)
		atomic64_inc(&m->prof_bar1_mark_always);
	return reasons;
}

/* Decide whether to mark BAR1-overlapping PT pages dirty for this doorbell.
 * bar1_pt_dirty_mode=2 (ALWAYS, the production default) preserves the current
 * behavior: mark unconditionally.  mode=1 is event-driven (mapping change,
 * observed guest invalidate, or the periodic safety-net window elapsed).
 * mode=0 never marks on a doorbell (diagnostic; correctness relies on the
 * explicit invalidate event). */
void mdev_bar1_maybe_mark(struct vgpu_rs_mdev *m, bool bar1_changed)
{
	int mode = READ_ONCE(vgpu_bar1_pt_dirty_mode);
	unsigned int reasons;

	if (mode == VGPU_BAR1_MARK_MODE_NEVER)
		return;

	if (mode == VGPU_BAR1_MARK_MODE_ALWAYS) {
		reasons = VGPU_BAR1_MARK_REASON_ALWAYS;
	} else {
		int invalidate_seen = (atomic_xchg(&m->bar1_pt_inval_seen, 0) != 0);
		int period_elapsed;
		u64 now = ktime_get_ns();
		u64 last = READ_ONCE(m->bar1_pt_last_mark_ns);
		u64 period_ns = (u64)READ_ONCE(vgpu_bar1_pt_dirty_period_us) * 1000u;

		period_elapsed = vgpu_bar1_period_elapsed(last, now, period_ns);

		reasons = vgpu_bar1_mark_decide((unsigned int)mode, bar1_changed,
					        invalidate_seen, period_elapsed);
	}

	if (reasons != VGPU_BAR1_MARK_REASON_NONE) {
		mdev_mark_bar1_mapped_pts_dirty(m);
		WRITE_ONCE(m->bar1_pt_last_mark_ns, ktime_get_ns());
		(void)mdev_bar1_apply_mark(m, reasons);
	}
}

/* -------------------------------------------------------------------------
 * PCI config space init & access (GA102 RTX 3090 10de:2204)
 * ------------------------------------------------------------------------- */

void mdev_init_pci_cfg(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	u8 *cfg = m->pci_cfg;
	u16 ven = d && d->chip_detected ? d->chip.guest_pci_vendor : 0x10deu;
	u16 dev = d && d->chip_detected ? d->chip.guest_pci_device : 0x2204u;
	u16 sven = d && d->chip_detected ? d->chip.guest_pci_subsys_vendor : 0x1458u;
	u16 sdev = d && d->chip_detected ? d->chip.guest_pci_subsys_device : 0x4044u;
	u8 rev = d && d->chip_detected ? d->chip.guest_pci_rev : 0xa1u;

	memset(cfg, 0, sizeof(m->pci_cfg));

	/* Guest PCI Vendor / Device ID from validated profile guest identity */
	cfg[0x00] = (u8)(ven & 0xffu);
	cfg[0x01] = (u8)(ven >> 8);
	cfg[0x02] = (u8)(dev & 0xffu);
	cfg[0x03] = (u8)(dev >> 8);

	/* Command: IO + Mem + BusMaster; Status: Capabilities list */
	cfg[0x04] = 0x07;
	cfg[0x06] = 0x10;

	/* Revision, Class 03:00:00 (VGA compatible controller) */
	cfg[0x08] = rev;
	cfg[0x0b] = 0x03;
	cfg[0x0c] = 0x10; /* Cache line size */

	/* BAR0: 16 MiB 32-bit; BAR1: 256 MiB 64-bit pref; BAR3: 32 MiB 64-bit pref */
	cfg[0x10] = 0x00;
	cfg[0x14] = 0x0c;
	cfg[0x20] = 0x0c;

	/* Subsystem Vendor / Device from validated profile guest identity */
	cfg[0x2c] = (u8)(sven & 0xffu);
	cfg[0x2d] = (u8)(sven >> 8);
	cfg[0x2e] = (u8)(sdev & 0xffu);
	cfg[0x2f] = (u8)(sdev >> 8);

	/* Capabilities Pointer -> 0x40 (PM) */
	cfg[0x34] = 0x40;
	cfg[0x3d] = 0x01; /* INTA */

	/* 0x40: Power Management Cap -> next 0x48 */
	cfg[0x40] = 0x01;
	cfg[0x41] = 0x48;
	cfg[0x42] = 0x03;

	if (mdev_is_v3(m)) {
		/* GB202 hardware PCFG layout (gh100/dev_xtl_ep_pcfg_gpu.h):
		 * 0x48: MSI Cap -> next 0x60
		 * 0x60: PCIe Endpoint Cap v2 (LinkCap at 0x6c, LinkCtrl/Sta at 0x70/0x72) -> next 0xa0
		 * 0xa0: MSI-X Cap (32 vectors, table BAR0+0x2000, PBA BAR0+0x3000) -> next 0x00 */
		cfg[0x48] = 0x05;
		cfg[0x49] = 0x60;
		cfg[0x4a] = 0x80;

		cfg[0x60] = 0x10;
		cfg[0x61] = 0xa0;
		cfg[0x62] = 0x02;
		cfg[0x6a] = 0x10;
		cfg[0x6c] = 0x04; /* Gen4 (5GT/8GT/16GT) x16 */
		cfg[0x6d] = 0x01;
		cfg[0x72] = 0x04; /* Negotiated Link Speed Gen4 x16 */
		cfg[0x73] = 0x01;

		cfg[0xa0] = 0x11;
		cfg[0xa1] = 0x00;
		cfg[0xa2] = (u8)(VGPU_MDEV_MAX_IRQS - 1);
		cfg[0xa5] = 0x20; /* Table BIR=0, off=0x2000 */
		cfg[0xa9] = 0x30; /* PBA BIR=0, off=0x3000 */
	} else {
		/* GA102 hardware PCFG layout:
		 * 0x48: MSI Cap (64-bit, 1 vector) -> next 0x68 */
		cfg[0x48] = 0x05;
		cfg[0x49] = 0x68;
		cfg[0x4a] = 0x80;

		/* 0x68: MSI-X Cap (32 vectors, table BAR0+0x2000, PBA BAR0+0x3000) -> next 0x78 */
		cfg[0x68] = 0x11;
		cfg[0x69] = 0x78;
		cfg[0x6a] = (u8)(VGPU_MDEV_MAX_IRQS - 1);
		cfg[0x6d] = 0x20; /* Table BIR=0, off=0x2000 */
		cfg[0x71] = 0x30; /* PBA BIR=0, off=0x3000 */

		/* 0x78: PCIe Endpoint Cap v2 (Gen4 x16 at 0x84 / 0x8a) */
		cfg[0x78] = 0x10;
		cfg[0x79] = 0x00;
		cfg[0x7a] = 0x02;
		cfg[0x82] = 0x10;
		cfg[0x84] = 0x04;
		cfg[0x85] = 0x01;
		cfg[0x8a] = 0x04;
		cfg[0x8b] = 0x01;
	}
}

static u8 mdev_cfg_byte_wmask(bool is_v3, loff_t pos)
{
	/* Standard PCI Type 0 header writable fields:
	 * 0x04..0x05 Command, 0x0c..0x0d CacheLine/Latency, 0x3c IntLine.
	 * Never overwrite RO Status (0x06..0x07), HeaderType (0x0e), IntPin (0x3d). */
	if (pos == 0x04 || pos == 0x05 || pos == 0x0c || pos == 0x0d || pos == 0x3c)
		return 0xffu;
	/* 0x40 PM Cap: 0x44..0x45 PMCSR writable; 0x40..0x43 and 0x46..0x47 RO. */
	if (pos == 0x44 || pos == 0x45)
		return 0xffu;
	/* 0x48 MSI Cap (64-bit): 0x4a..0x5b MsgCtl/Addr/Data/Mask writable; 0x48..0x49 RO. */
	if (pos >= 0x4a && pos <= 0x5b)
		return 0xffu;
	if (is_v3) {
		/* GB202: 0x60 PCIe Cap v2 (DevCtl 0x68..0x69, LinkCtl 0x70..0x71,
		 * DevCtl2 0x88..0x89, LinkCtl2 0x90..0x91); 0x6a..0x6f & 0x72..0x73 RO! */
		if (pos == 0x68 || pos == 0x69 ||
		    pos == 0x70 || pos == 0x71 ||
		    pos == 0x88 || pos == 0x89 ||
		    pos == 0x90 || pos == 0x91)
			return 0xffu;
		/* 0xa0 MSI-X Cap: 0xa2..0xa3 MsgCtl; bits [10:0] TableSize RO, [15:14] RW. */
		if (pos == 0xa3)
			return 0xc0u;
	} else {
		/* GA102: 0x68 MSI-X Cap: 0x6a..0x6b MsgCtl; bits [15:14] RW, TableSize RO. */
		if (pos == 0x6b)
			return 0xc0u;
		/* 0x78 PCIe Cap v2: DevCtl 0x80..0x81, LinkCtl 0x88..0x89,
		 * DevCtl2 0xa0..0xa1, LinkCtl2 0xa8..0xa9; DevSta/LinkCap/LinkSta RO! */
		if (pos == 0x80 || pos == 0x81 ||
		    pos == 0x88 || pos == 0x89 ||
		    pos == 0xa0 || pos == 0xa1 ||
		    pos == 0xa8 || pos == 0xa9)
			return 0xffu;
	}
	return 0x00u;
}

void mdev_cfg_write_bytes(struct vgpu_rs_mdev *m, loff_t off,
				 const u8 *src, size_t len)
{
	u32 val32;
	size_t i;
	bool is_v3 = mdev_is_v3(m);

	if (off < 0 || off + len > VGPU_MDEV_CFG_SIZE)
		return;

	/* BAR0 / BAR1 sizing probes */
	if (off == 0x10 && len == 4) {
		u64 bar0_sz = mdev_bar0_size(m);
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = (u32)(~(bar0_sz - 1ULL));
		else
			val32 &= (u32)(~(bar0_sz - 1ULL));
		put_unaligned_le32(val32, m->pci_cfg + 0x10);
		return;
	}
	if (off == 0x14 && len == 4) {
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = (u32)(~(VGPU_MDEV_BAR1_SIZE - 1)) | 0x0cu;
		else
			val32 = (val32 & (u32)(~(VGPU_MDEV_BAR1_SIZE - 1))) | 0x0cu;
		put_unaligned_le32(val32, m->pci_cfg + 0x14);
		return;
	}
	if (off == 0x18 && len == 4) {
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = 0xffffffffu;
		put_unaligned_le32(val32, m->pci_cfg + 0x18);
		return;
	}
	if (off == 0x20 && len == 4) {
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = (u32)(~(VGPU_MDEV_BAR3_SIZE - 1)) | 0x0cu;
		else
			val32 = (val32 & (u32)(~(VGPU_MDEV_BAR3_SIZE - 1))) | 0x0cu;
		put_unaligned_le32(val32, m->pci_cfg + 0x20);
		return;
	}
	if (off == 0x24 && len == 4) {
		val32 = get_unaligned_le32(src);
		if (val32 == 0xffffffffu)
			val32 = 0xffffffffu;
		put_unaligned_le32(val32, m->pci_cfg + 0x24);
		return;
	}
	/* Apply per-byte writable mask across every affected byte so multi-byte
	 * writes (e.g. 4-byte write at 0x04 or 0x70) never overwrite RO fields. */
	for (i = 0; i < len; i++) {
		u8 wmask = mdev_cfg_byte_wmask(is_v3, off + (loff_t)i);
		if (wmask)
			m->pci_cfg[off + i] = (u8)((m->pci_cfg[off + i] & ~wmask) |
						   (src[i] & wmask));
	}
}

/* -------------------------------------------------------------------------
 * BAR0 & BAR1 trapped access handlers
 * ------------------------------------------------------------------------- */

static bool phys_bar0_ro_safe(bool is_v3, u32 off)
{
	/* Explicit allowlist of documented, side-effect-free identity, fuse,
	 * strap, and capability registers (Astra #17). Never exposes physical MMU
	 * fault registers (0x100c80..0x100cff), GSP falcons, WPR2, or other VMs. */
	if (off <= 0x00000100u) /* NV_PMC_BOOT_0 / BOOT_42 / PMC identity */
		return true;
	if (off >= 0x00009400u && off < 0x00009500u) /* NV_PTIMER */
		return true;
	if (off == 0x00bb0080u || off == 0x00bb0084u) /* NV_VIRTUAL_FUNCTION_TIME_0/1 (read-only PTIMER) */
		return true;
	if (off >= 0x00021000u && off < 0x00022000u) /* NV_FUSE / opt_* straps */
		return true;
	if (off >= 0x00022400u && off < (is_v3 ? 0x00023000u : 0x00022800u)) /* NV_PTOP device/chip config (GB202 DEVICE_INFO2 at 0x22800..0x22d84) */
		return true;
	if (is_v3 && off == 0x00820434u) /* GB202 read-only NV_FUSE strap probed by WDDM */
		return true;
	if (off >= 0x00101000u && off < 0x00101200u) /* NV_PEXTDEV_BOOT_0 straps */
		return true;
	if (off >= 0x00120000u && off < 0x00124000u) /* NV_PGRAPH_PRI_GPCS_CONFIG / fuse topology */
		return true;
	if (off >= 0x00100c00u && off < 0x00100c80u) /* NV_PFB_FBHUB non-fault config only */
		return true;
	if (off >= 0x00001000u && off < 0x00001800u) /* NV_PBUS identity/config */
		return true;
	if (off == 0x0008c300u) /* NV_XP_PL_CYA_1 PCIe link config (read-only) */
		return true;
	if (off == 0x001040d8u) /* NV_CE_GRCE_MASK constant hardware strap (GB202 C--4R) */
		return true;
	if (off != 0x00110094u)
		pr_info_ratelimited("vgpu_rs: BAR0 read blocked by allowlist off=0x%08x\n", off);
	return false;
}

static void mdev_pramin_rw(struct vgpu_rs_mdev *m, u32 pramin_off,
			   void *buf, size_t count, bool write)
{
	unsigned long flags;
	u32 win, target;
	u64 pa;
	u64 t0 = ktime_get_ns();

	spin_lock_irqsave(&m->bar0_lock, flags);
	win = vgpu_guest_bar0_window(m->bar0_model);
	spin_unlock_irqrestore(&m->bar0_lock, flags);

	target = (win >> 24) & 3u;
	pa = ((u64)(win & 0x00ffffffu) << 16) + (u64)pramin_off;
	if (target == 0u)
		mdev_guest_mem_rw(m, pa, false, buf, count, write);
	else if (target >= 2u)
		mdev_guest_mem_rw(m, pa, true, buf, count, write);
	atomic64_inc(&m->prof_pramin_ops);
	atomic64_add(ktime_get_ns() - t0, &m->prof_pramin_ns);
}

void mdev_bar0_read(struct vgpu_rs_mdev *m, u32 off, void *dst, size_t count)
{
	struct vgpu_rs_dev *d = m->parent;

	memset(dst, 0, count);

	/* 1. MSI-X table & PBA */
	if (off >= VGPU_MDEV_MSIX_TBL_OFF &&
	    off + count <= VGPU_MDEV_MSIX_TBL_OFF + VGPU_MDEV_MSIX_TBL_SIZE) {
		memcpy(dst, (u8 *)m->msix_table + (off - VGPU_MDEV_MSIX_TBL_OFF), count);
		return;
	}
	if (off >= VGPU_MDEV_MSIX_PBA_OFF &&
	    off + count <= VGPU_MDEV_MSIX_PBA_OFF + VGPU_MDEV_MSIX_PBA_SIZE) {
		memcpy(dst, (u8 *)&m->msix_pba + (off - VGPU_MDEV_MSIX_PBA_OFF), count);
		return;
	}

	/* 2. NV_PCFG mirror (BAR0+0x88000 on GA102, BAR0+0x92000 on GB202 -> PCI config space) */
	{
		u32 pcfg_off = mdev_pcfg_off(m);
		if (off >= pcfg_off &&
		    off + count <= pcfg_off + VGPU_MDEV_PCFG_SIZE) {
			memcpy(dst, m->pci_cfg + (off - pcfg_off), count);
			return;
		}
	}

	/* 3. VBIOS PROM (BAR0+0x300000..0x400000 -> real RTX 3090 VBIOS) */
	if (off >= VGPU_MDEV_PROM_OFF &&
	    off + count <= VGPU_MDEV_PROM_OFF + VGPU_MDEV_PROM_SIZE) {
		u32 rom_off = off - VGPU_MDEV_PROM_OFF;
		if (d->vbios_rom && rom_off + count <= d->vbios_len)
			memcpy(dst, d->vbios_rom + rom_off, count);
		return;
	}

	/* 4. PRAMIN window (BAR0+0x700000..0x800000 -> real RTX 3090 VRAM slice or guest sysmem!) */
	if (off >= VGPU_MDEV_PRAMIN_OFF &&
	    off + count <= VGPU_MDEV_PRAMIN_OFF + VGPU_MDEV_PRAMIN_SIZE) {
		mdev_pramin_rw(m, off - VGPU_MDEV_PRAMIN_OFF, dst, count, false);
		return;
	}

	/* 5. Pure-Rust GA102 GuestBar0Model (32-bit aligned registers) */
	if (count == 4 && (off & 3u) == 0) {
		unsigned long flags;
		u32 val = 0;
		int handled;

		/* NV_FUSE_STATUS_OPT_DISPLAY (GA102 0x820c04 / legacy 0x21c04):
		 * bit 0 = 1 (DISABLE) advertises a clean displayless multi-VM GPU. */
		if (off == 0x00820c04u || off == 0x00021c04u) {
			put_unaligned_le32(0x00000001u, dst);
			return;
		}
		if (off == 0x0008c300u) {
			if (!m->xp_cya1_init) {
				m->xp_cya1 = vgpu_rs_phys_read32(d, 0x0008c300u);
				m->xp_cya1_init = true;
			}
			put_unaligned_le32(m->xp_cya1, dst);
			return;
		}

		spin_lock_irqsave(&m->bar0_lock, flags);
		handled = vgpu_guest_bar0_read32(m->bar0_model, off, ktime_get_ns(), &val);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
		if (handled == 1) {
			put_unaligned_le32(val, dst);
			return;
		}
		if (phys_bar0_ro_safe(mdev_is_v3(m), off)) {
			val = vgpu_rs_phys_read32(d, off);
			put_unaligned_le32(val, dst);
		}
		return;
	}
}

static bool mdev_doorbell_enter(struct vgpu_rs_mdev *m)
{
	bool admitted;

	mutex_lock(&m->chan_lock);
	admitted = mdev_hw_admitted_locked(m);
	if (admitted)
		m->active_doorbells++;
	mutex_unlock(&m->chan_lock);
	return admitted;
}

static void mdev_doorbell_exit(struct vgpu_rs_mdev *m)
{
	mutex_lock(&m->chan_lock);
	if (m->active_doorbells > 0u)
		m->active_doorbells--;
	if (m->active_doorbells == 0u)
		wake_up_all(&m->doorbell_wq);
	mutex_unlock(&m->chan_lock);
}

static int mdev_bind_doorbell_token(struct vgpu_rs_mdev *m, u32 guest_tok, u32 *out_host_tok)
{
	/* Try GSP-RM token query first; for OpenRM channels where GSP-RM
	 * returns NV_ERR_NOT_SUPPORTED (0x40), bind strictly within this VM's
	 * disjoint 128-channel bank (req_chid < 128, matching owned gchid) and
	 * valid hardware runlist IDs only (Astra T3 #12).
	 *
	 * Token bitfield layout:
	 * - GA102: [31:16] = runlistId, [15:0] = chId
	 * - GB202 (dev_vm.h NV_VIRTUAL_FUNCTION_DOORBELL):
	 *   bit 30 = RUNLIST_DOORBELL_ENABLE (0x40000000, REQUIRED),
	 *   [22:16] = RUNLIST_ID, [11:0] = VECTOR (chId),
	 *   reserved bits 0xbf80f000 MUST be zero (fail-closed). */
	bool is_v3 = mdev_is_v3(m);
	bool tok_shape_ok = is_v3 ? ((guest_tok & 0xff80f000u) == 0x40000000u) : true;
	u32 req_runlist = is_v3 ? ((guest_tok >> 16) & 0x7fu) : (guest_tok >> 16);
	u32 req_chid = is_v3 ? (guest_tok & 0xfffu) : (guest_tok & 0xffffu);
	u32 vm_chid_off = (m->vm_id > 1u) ? ((m->vm_id - 1u) * 128u) : 0u;
	int tlk_rc;

	mutex_lock(&m->chan_lock);
	mdev_query_all_unbound_tokens(m);
	if (tok_shape_ok) {
		u32 ci;

		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			bool matched_gchid = false;
			bool matched_cid = false;
			u32 gchid;
			u32 cur_rl = is_v3 ? ((ch->work_token >> 16) & 0x7fu)
					   : (ch->work_token >> 16);
			bool rl_ok = false;

			if (!ch->active || !ch->mirror_installed || ch->runlist_locked)
				continue;
			if (ch->token_bound && cur_rl != 0u)
				continue;
			/* On GB202 (per-runlist ChRAM), distinct runlists reuse the same
			 * per-runlist ChID. Restrict the fallback STRICTLY to:
			 * 1. Guest-banked channels (`flags & 0x200000`, disjoint per-VM
			 *    128-ChID bank on every runlist; NEVER firmware-assigned
			 *    `!(flags & 0x200000)` channels, which require authoritative
			 *    GSP-RM `GET_WORK_SUBMIT_TOKEN`), AND
			 * 2. Silicon-verified 1-to-1 `NV_PTOP_DEVICE_INFO2` engine->runlist
			 *    mappings (matching `spec_profile_engine_runlist_allowed`;
			 *    SEC2/runlist 4, runlist 5, and >16 unconditionally denied). */
			if (is_v3) {
				u32 eng_rl = 0u;
				if (!(ch->flags & 0x200000u))
					continue;
				if (!mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &eng_rl) ||
				    req_runlist != eng_rl)
					continue;
			}
			/* Strict Verus-proved profile-gated per-engine hardware runlist allowlist (Astra C4). */
			rl_ok = (vgpu_profile_engine_runlist_v1(
					m->parent->chip.profile_id,
					req_runlist,
					ch->token_bound ? 1u : 0u,
					(ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
					ch->has_gr_obj ? 1u : 0u,
					ch->is_nvdec_chan ? 1u : 0u,
					ch->is_nvenc_chan ? 1u : 0u) != 0u);
			if (!rl_ok)
				continue;
			gchid = (((ch->flags >> 12) & 0x1ffu) * 8u) + ((ch->flags >> 8) & 7u);
			if ((ch->flags & 0x200000u) && req_chid < 128u && gchid == req_chid)
				matched_gchid = true;
			else if (!is_v3 && !(ch->flags & 0x200000u) && ch->cid == req_chid)
				matched_cid = true;
			if (matched_gchid || matched_cid) {
				u32 host_chid = matched_gchid ? (req_chid + vm_chid_off) : ch->cid;
				u32 bound_host_tok;
				u32 old_gtok = ch->guest_token;
				u32 old_htok = ch->work_token;
				bool had_old = false;
				int irc;

				if (is_v3 && host_chid >= 4096u)
					continue;
				bound_host_tok = is_v3
					? (0x40000000u | (req_runlist << 16) | (host_chid & 0xfffu))
					: ((req_runlist << 16) | (host_chid & 0xffffu));
				mutex_lock(&m->map_lock);
				if (ch->token_bound && old_gtok != guest_tok) {
					u32 live_old = 0u;
					if (vgpu_tokenmap_lookup(m->tmap, m->vm_id,
								 m->generation,
								 old_gtok, &live_old) == VGPU_OK &&
					    live_old == old_htok) {
						had_old = true;
						(void)vgpu_tokenmap_remove(m->tmap, m->vm_id,
									   m->generation,
									   old_gtok);
					}
				}
				irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
							   guest_tok, bound_host_tok);
				if (irc != VGPU_OK && had_old) {
					if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
								 old_gtok, old_htok) != VGPU_OK) {
						ch->guest_token = 0u;
						ch->work_token = 0u;
						ch->token_bound = false;
					}
				}
				mutex_unlock(&m->map_lock);
				if (irc == VGPU_OK) {
					ch->guest_token = guest_tok;
					ch->work_token = bound_host_tok;
					ch->token_bound = true;
					ch->runlist_locked = true;
				}
				break;
			}
		}
	}
	mutex_unlock(&m->chan_lock);

	mutex_lock(&m->map_lock);
	tlk_rc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
				      guest_tok, out_host_tok);
	mutex_unlock(&m->map_lock);
	return tlk_rc;
}

static void mdev_dump_active_chans(struct vgpu_rs_mdev *m)
{
	u32 ci;

	mutex_lock(&m->chan_lock);
	for (ci = 0; ci < m->chan_hi_water; ci++) {
		const struct vgpu_guest_chan *c = &m->chans[ci];
		if (!c->active)
			continue;
		pr_info("vgpu_rs[vm%u]: CHAN[%u] ho=0x%x cid=%u eng=0x%x flags=0x%x gtok=0x%x htok=0x%x mir=%d ce=%u pce=%u gr=%u dec=%u enc=%u sh=%u\n",
			m->vm_id, ci, c->ho, c->cid, c->eng_type, c->flags,
			c->guest_token, c->work_token, c->mirror_installed,
			c->is_ce_chan, c->is_phys_ce, c->has_gr_obj,
			c->is_nvdec_chan, c->is_nvenc_chan, c->is_shadowed);
	}
	mutex_unlock(&m->chan_lock);
}

static void mdev_handle_legacy_doorbell(struct vgpu_rs_mdev *m, u32 host_tok)
{
	struct vgpu_rs_dev *d = m->parent;
	/* Fail-closed: safe starts false and becomes true ONLY when a live,
	 * owned, mirrored channel matches host_tok AND GPFIFO guard passes (Astra #3, #5, T3 #2). */
	u32 ci;
	bool wait_ce = false;
	bool wait_ce_touched_pt = false;
	bool wait_ce_unapplied_pt = false;
	u32 wait_ci = 0;
	u64 wait_incarnation = 0;
	u64 wait_seq = 0;
	u64 wait_uaddr = 0;
	bool wait_userd_sys = false;
	u32 wait_entries = 1024u;
	u32 wait_put = 0;
	bool wait_sem_required = false;
	bool wait_sem_valid = false;
	u64 wait_sem_pa = 0;
	bool wait_sem_sys = false;
	u32 wait_sem_val = 0;
	bool need_pre_sync = false;
	bool ring_db = false;
	u32 pre_sync_ci = 0;
	u64 pre_dma_gen = 0;
	struct vgpu_doorbell_ticket pre_ticket;
	bool have_ce_rollback = false;
	u32 ce_orig_gp_put = 0;
	u64 ce_orig_pb_ext_base = 0;
	struct vgpu_ce_chan_regs ce_orig_regs;
	LIST_HEAD(staged_pbs);
	LIST_HEAD(staged_pres);
	u64 overlay_seq = 0ULL;
	int db_try;

	memset(&pre_ticket, 0, sizeof(pre_ticket));
	memset(&ce_orig_regs, 0, sizeof(ce_orig_regs));
	for (db_try = 0; db_try < 3; db_try++) {
		struct vgpu_ce_retry_sem rsem;
		u32 leg_rec_claims = 0u;

		memset(&rsem, 0, sizeof(rsem));
		mutex_lock(&m->chan_lock);
		/* Check release-state & admission BEFORE scanning CE or applying
		 * any VRAM pre-copy side effect (Astra Round-3 #4). */
		if (m->teardown_quarantined ||
		    (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)) {
			mutex_unlock(&m->chan_lock);
			pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (admission closed / quarantined)\n",
					    m->vm_id, host_tok);
			break;
		}
		for (ci = 0; ci < m->chan_hi_water; ci++) {
			struct vgpu_guest_chan *ch = &m->chans[ci];
			if (ch->active && ch->token_bound && ch->work_token == host_tok) {
				bool safe = false;
				bool ce_touched_pt = false;
				bool ce_did_phys = false;
				bool ce_pre_copied = false;
				bool ce_unapplied_pt = false;
				if (!ch->mirror_installed ||
				    ch->submit.lifecycle != VGPU_CHAN_LC_ACTIVE ||
				    ch->pending_submit_seq != 0ULL) {
					pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (unmirrored/lc=%u/pending=%llu)\n",
							    m->vm_id, host_tok, ch->submit.lifecycle,
							    ch->pending_submit_seq);
				} else if (ch->gp_offset) {
					u64 ce_t0 = ktime_get_ns();
					bool ce_ok;
					if (ch->ce_dirty_state) {
						(void)mdev_drain_inflight_ce_pt(m, &leg_rec_claims);
						(void)mdev_retire_completed_fences_locked(m);
						if (leg_rec_claims > 0u)
							break;
					}
					/* Refuse to overwrite retained ce_dirty_put when prior unretired
					 * work could not drain or fence queue has no free slot (Astra R2 #9). */
					if (ch->ce_dirty_state != 0u ||
					    (m->fence_q && !vgpu_fence_queue_has_free_slot(m->fence_q))) {
						(void)mdev_retire_completed_fences_locked(m);
						if (ch->ce_dirty_state != 0u ||
						    (m->fence_q && !vgpu_fence_queue_has_free_slot(m->fence_q))) {
							pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (prior CE fence unretired / queue full)\n",
									    m->vm_id, host_tok);
							break;
						}
					}
					/* Snapshot cursor & persistent CE regs so a rejected ticket
					 * never leaves prematurely advanced state (Astra #10). */
					ce_orig_gp_put = ch->last_gp_put;
					ce_orig_pb_ext_base = ch->gp_pb_ext_base;
					mdev_ce_load_init_regs(ch, &ce_orig_regs, true);
					ce_orig_regs.line_cnt = ch->ce_line_cnt;
					ce_ok = mdev_translate_ce_gpfifo(m, ch, &ce_touched_pt,
									 &ce_did_phys, &ce_pre_copied,
									 &ce_unapplied_pt,
									 db_try == 0 ? &rsem : NULL,
									 &staged_pbs,
									 &staged_pres);
					atomic64_inc(&m->prof_ce_ops);
					atomic64_add(ktime_get_ns() - ce_t0, &m->prof_ce_ns);
					if (rsem.needed) {
						mdev_free_staged_pbs(&staged_pbs);
						mdev_free_staged_pres(&staged_pres);
						break;
					}
					if (!ce_ok) {
						mdev_free_staged_pbs(&staged_pbs);
						mdev_free_staged_pres(&staged_pres);
						pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (CE guard rejected)\n",
								    m->vm_id, host_tok);
					} else {
						have_ce_rollback = true;
						safe = true;
					}
				} else {
					safe = true;
				}
				if (safe) {
					/* Final synchronized release-state & admission gate under chan_lock (Astra R2 & R3 #4). */
					bool vm_blocked = m->teardown_quarantined ||
							  (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE);
					bool committed = false;
					u64 this_seq = ++m->submit_seq;

					if (ce_pre_copied ||
					    m->mmu_flush_pending ||
					    m->ce_reconcile_pending != 0u ||
					    ch->submit.mirror_epoch < m->mirror_epoch) {
						/* Reserve unique pending transaction owner + pin unmap generation
						 * before dropping chan_lock (Astra R2/R3 #10 & R9 #8). */
						pre_ticket.incarnation = ch->submit.incarnation;
						pre_ticket.seq = this_seq;
						pre_ticket.required_mirror_epoch = m->mirror_epoch;
						pre_ticket.pre_sync_ok = 0u;
						pre_ticket.vm_quarantined = vm_blocked ? 1u : 0u;
						pre_dma_gen = m->dma_unmap_gen;
						ch->pending_submit_seq = this_seq;
						ch->pending_submit_canceled = false;
						pre_sync_ci = ci;
						need_pre_sync = true;
						ring_db = true;
						committed = true;
					} else {
						struct vgpu_doorbell_ticket tk;
						bool pb_ok = false;

						tk.incarnation = ch->submit.incarnation;
						tk.seq = this_seq;
						tk.required_mirror_epoch = m->mirror_epoch;
						tk.pre_sync_ok = 1u;
						tk.vm_quarantined = vm_blocked ? 1u : 0u;
						/* Commit pushbuffer writebacks (with atomic orig_pb rollback)
						 * BEFORE advancing Rust commit_doorbell (Astra R3 #10 & R8 #8). */
						if (!vm_blocked &&
						    m->ce_reconcile_pending == 0u &&
						    ch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
						    ch->submit.incarnation == tk.incarnation &&
						    tk.seq > ch->submit.last_committed_seq &&
						    ch->submit.mirror_epoch >= tk.required_mirror_epoch)
							pb_ok = mdev_commit_staged_pbs(m, ch, &staged_pbs);
						else
							mdev_free_staged_pbs(&staged_pbs);
						if (pb_ok &&
						    vgpu_chan_submit_commit_doorbell(&ch->submit, &tk) == 1u) {
							if (ch->is_ce_chan || ch->is_phys_ce || ce_did_phys)
								ch->ce_ever_rung = true;
							atomic_set(&m->doorbell_seen, 1);
							vgpu_rs_phys_write32(d, d->chip.reg_vf_doorbell, host_tok);
							committed = true;
						} else {
							if (have_ce_rollback) {
								ch->last_gp_put = ce_orig_gp_put;
								ch->gp_pb_ext_base = ce_orig_pb_ext_base;
								mdev_ce_restore_regs(ch, &ce_orig_regs);
							}
							pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (Verus submit_commit rejected)\n",
									    m->vm_id, host_tok);
						}
					}
					if (committed && (ce_touched_pt || ce_did_phys)) {
						bool unapp = ce_unapplied_pt || (ce_touched_pt && !ce_pre_copied);
						ch->ce_dirty_put = ch->last_gp_put;
						ch->ce_dirty_seq = this_seq;
						/* Leave ce_dirty_state=0 until doorbell is actually rung (Astra T3 #8). */
						if (!need_pre_sync) {
							ch->ce_dirty_overlay_seq = 0ULL;
							ch->ce_dirty_unapplied_pt = unapp;
							ch->ce_dirty_state = 1u;
						}
						if (ce_touched_pt)
							atomic_set(&m->pt_vram_dirty, 1);
						wait_ce = true;
						wait_ce_touched_pt = ce_touched_pt;
						wait_ce_unapplied_pt = unapp;
						wait_ci = ci;
						wait_incarnation = ch->submit.incarnation;
						wait_seq = this_seq;
						wait_uaddr = ch->userd_active ? ch->userd_active : ch->userd_base;
						wait_userd_sys = ch->userd_is_sys;
						wait_entries = ch->gp_entries ? ch->gp_entries : 1024u;
						wait_put = ch->last_gp_put;
						wait_sem_required = (ch->ce_sem_valid && ch->ce_sem_va != 0ULL);
						if (wait_sem_required &&
						    !mdev_chan_gmmu_walk(m, ch, ch->ce_sem_va,
									 &wait_sem_pa, &wait_sem_sys)) {
							wait_sem_valid = true;
							wait_sem_val = ch->ce_sem_val;
						}
					}
				}
				break;
			}
		}
		mutex_unlock(&m->chan_lock);

		if (leg_rec_claims > 0u) {
			mdev_finish_ce_reconcile(m, leg_rec_claims);
			continue;
		}
		if (rsem.needed) {
			u32 rtry, rmax = rsem.is_va_miss ? 1500u : 30u;
			u32 mi;
			for (rtry = 0; rtry < rmax && !fatal_signal_pending(current); rtry++) {
				u32 sv = 0;
				if (!mdev_guest_mem_rw(m, rsem.pa, rsem.is_sys, &sv, 4, false) &&
				    (s32)(sv - rsem.val) >= 0)
					break;
				usleep_range(300, 600);
			}
			if (rsem.miss_va_cnt > 0u) {
				mutex_lock(&m->chan_lock);
				for (ci = 0; ci < m->chan_hi_water; ci++) {
					struct vgpu_guest_chan *ch = &m->chans[ci];
					if (ch->active && ch->token_bound && ch->work_token == host_tok) {
						for (mi = 0; mi < rsem.miss_va_cnt; mi++)
							mdev_mark_va_path_dirty(m, ch, rsem.miss_vas[mi]);
						break;
					}
				}
				mutex_unlock(&m->chan_lock);
				(void)mdev_sync_all_vas(m);
			}
			continue;
		}
		break;
	}

	if (need_pre_sync) {
		int pre_rc;
		bool pre_committed = false;
		bool hold_pending_for_evict = false;

		if (!list_empty(&staged_pres)) {
			struct vgpu_ce_staged_pre *sp, *sp_tmp;
			overlay_seq = pre_ticket.seq;
			mutex_lock(&m->pt_lock);
			list_for_each_entry_safe(sp, sp_tmp, &staged_pres, lnode) {
				u64 g_lo = (sp->h_pa >= m->slice.base) ? (sp->h_pa - m->slice.base) : 0ULL;
				u64 pg = g_lo & ~0xfffULL;
				u64 last_pg = (g_lo + (sp->len ? sp->len - 1ULL : 0ULL)) & ~0xfffULL;
				sp->owner_seq = overlay_seq;
				sp->chan_idx = pre_sync_ci;
				sp->chan_incarnation = pre_ticket.incarnation;
				list_move_tail(&sp->lnode, &m->ce_pre_overlays);
				while (pg <= last_pg) {
					mdev_mark_pt_page_dirty(m, pg);
					if (pg > last_pg - 0x1000ULL)
						break;
					pg += 0x1000ULL;
				}
			}
			mutex_unlock(&m->pt_lock);
		}
		if (READ_ONCE(m->ce_reconcile_pending) != 0u)
			wait_event_timeout(m->reconcile_wq,
					   READ_ONCE(m->ce_reconcile_pending) == 0u,
					   msecs_to_jiffies(2000));
		pre_rc = mdev_sync_all_vas(m);

		mutex_lock(&m->chan_lock);
		if (pre_rc == 0 && m->mmu_flush_pending) {
			mutex_unlock(&m->chan_lock);
			pre_rc = mdev_sync_all_vas(m);
			mutex_lock(&m->chan_lock);
		}
		if (ring_db && pre_sync_ci < ARRAY_SIZE(m->chans)) {
			struct vgpu_guest_chan *pch = &m->chans[pre_sync_ci];
			bool vm_blocked = m->teardown_quarantined ||
					  (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE);
			bool owns_pending = (pch->active &&
					     pch->submit.incarnation == pre_ticket.incarnation &&
					     pch->pending_submit_seq == pre_ticket.seq);
			bool canceled = pch->pending_submit_canceled ||
					(m->dma_unmap_gen != pre_dma_gen);
			bool pb_ok = false;

			pre_ticket.required_mirror_epoch = m->mirror_epoch;
			pre_ticket.pre_sync_ok = (pre_rc == 0 && !m->mmu_flush_pending) ? 1u : 0u;
			pre_ticket.vm_quarantined = vm_blocked ? 1u : 0u;
			if (owns_pending && !canceled && !vm_blocked && pre_rc == 0 &&
			    !m->mmu_flush_pending &&
			    m->ce_reconcile_pending == 0u &&
			    pch->token_bound &&
			    pch->work_token == host_tok &&
			    pch->submit.lifecycle == VGPU_CHAN_LC_ACTIVE &&
			    pch->submit.incarnation == pre_ticket.incarnation &&
			    pre_ticket.seq > pch->submit.last_committed_seq &&
			    pch->submit.mirror_epoch >= pre_ticket.required_mirror_epoch)
				pb_ok = mdev_commit_staged_pbs(m, pch, &staged_pbs);
			else
				mdev_free_staged_pbs(&staged_pbs);
			if (pb_ok &&
			    vgpu_chan_submit_commit_doorbell(&pch->submit, &pre_ticket) == 1u) {
				pch->pending_submit_seq = 0ULL;
				pch->pending_submit_canceled = false;
				if (pch->is_ce_chan || pch->is_phys_ce || wait_ce)
					pch->ce_ever_rung = true;
				if (wait_ce && wait_ci == pre_sync_ci &&
				    pch->ce_dirty_put == wait_put &&
				    pch->ce_dirty_seq == wait_seq) {
					/* Publish overlay ownership, dirty state, and submission identity
					 * atomically under chan_lock BEFORE ringing, transferring sole
					 * ownership out of local `overlay_seq` so drain and waiter can
					 * never race on detachment (Astra R7 #8). */
					pch->ce_dirty_overlay_seq = overlay_seq;
					pch->ce_dirty_unapplied_pt = wait_ce_unapplied_pt;
					pch->ce_dirty_state = 1u;
					overlay_seq = 0ULL;
				}
				atomic_set(&m->doorbell_seen, 1);
				vgpu_rs_phys_write32(d, d->chip.reg_vf_doorbell, host_tok);
				pre_committed = true;
			} else {
				/* Sole-owner rollback: dma_unmap sets pending_submit_canceled
				 * WITHOUT releasing pending_submit_seq so no newer doorbell
				 * can start past unwritten work or get overwritten (Astra R4 #10). */
				if (owns_pending) {
					if (have_ce_rollback) {
						pch->last_gp_put = ce_orig_gp_put;
						pch->gp_pb_ext_base = ce_orig_pb_ext_base;
						mdev_ce_restore_regs(pch, &ce_orig_regs);
					}
					/* If speculative pre-sync overlays were published, keep
					 * pending_submit_seq held across eviction & reconciliation
					 * so admission stays blocked on this channel until the
					 * overlay is evicted or the VM is quarantined (Astra R6 #8). */
					if (overlay_seq) {
						hold_pending_for_evict = true;
					} else {
						pch->pending_submit_seq = 0ULL;
						pch->pending_submit_canceled = false;
					}
				}
				pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED deferred DOORBELL tok=0x%x (pre_rc=%d inc=%llu/%llu lc=%u rec=%u ep=%llu/%llu own=%d can=%d pb=%d)\n",
						    m->vm_id, host_tok, pre_rc,
						    pre_ticket.incarnation, pch->submit.incarnation,
						    pch->submit.lifecycle, m->ce_reconcile_pending,
						    pch->submit.mirror_epoch, pre_ticket.required_mirror_epoch,
						    owns_pending ? 1 : 0, canceled ? 1 : 0, pb_ok ? 1 : 0);
				wait_ce = false;
			}
		} else {
			mdev_free_staged_pbs(&staged_pbs);
			wait_ce = false;
		}
		mutex_unlock(&m->chan_lock);
		if (!pre_committed && overlay_seq) {
			int ev_rc;
			mdev_detach_ce_pre_overlays(m, overlay_seq);
			overlay_seq = 0ULL;
			/* Re-sync from real guest VRAM to evict speculative overlay entries;
			 * quarantine if eviction or MMU flush fails (Astra R5/R6 #8). */
			ev_rc = mdev_sync_all_vas(m);
			mutex_lock(&m->chan_lock);
			if (ev_rc != 0) {
				if (m->rel_fsm)
					(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
				WRITE_ONCE(m->teardown_quarantined, true);
				pr_err("vgpu_rs[vm%u]: failed to evict aborted CE PT overlay rc=%d — quarantining\n",
				       m->vm_id, ev_rc);
			}
			if (hold_pending_for_evict && pre_sync_ci < ARRAY_SIZE(m->chans)) {
				struct vgpu_guest_chan *pch = &m->chans[pre_sync_ci];
				if (pch->active &&
				    pch->submit.incarnation == pre_ticket.incarnation &&
				    pch->pending_submit_seq == pre_ticket.seq) {
					pch->pending_submit_seq = 0ULL;
					pch->pending_submit_canceled = false;
				}
			}
			mutex_unlock(&m->chan_lock);
		}
	} else {
		mdev_free_staged_pbs(&staged_pbs);
		mdev_free_staged_pres(&staged_pres);
	}

	if (wait_ce) {
		bool gp_done = (wait_uaddr == 0ULL);
		/* Never treat an unresolved required semaphore as already done (Astra R2 #9). */
		bool sem_done = !wait_sem_required;
		u32 tries;
		u32 max_tries = wait_ce_unapplied_pt ? 2500u : 500u;

		for (tries = 0; tries < max_tries && (!gp_done || !sem_done); tries++) {
			if (!gp_done) {
				u32 gp_get = 0;
				if (!mdev_guest_mem_rw(m, wait_uaddr + 0x88u, wait_userd_sys, &gp_get, 4, false)) {
					u32 ahead = (gp_get + wait_entries - wait_put) % wait_entries;
					if (ahead < wait_entries / 2u)
						gp_done = true;
				}
			}
			if (!sem_done && wait_sem_valid) {
				u32 sv = 0;
				if (!mdev_guest_mem_rw(m, wait_sem_pa, wait_sem_sys, &sv, 4, false)) {
					if ((s32)(sv - wait_sem_val) >= 0)
						sem_done = true;
				}
			}
			if (gp_done && sem_done)
				break;
			if (gp_done && !wait_ce_unapplied_pt && !wait_sem_required && tries >= 400u)
				break;
			if (tries < 250u)
				udelay(2);
			else
				usleep_range(50, 100);
		}
		{
			u32 j;
			bool fully_done = (gp_done && sem_done);
			bool need_reconcile = false;
			/* Wait for async CE DMA writes to flush to VRAM when no WFI semaphore
			 * verified completion (prevents premature PRAMIN readback of stale zero PTEs). */
			if (fully_done && (!wait_sem_valid || tries <= 2u))
				usleep_range(800, 1200);
			mutex_lock(&m->chan_lock);
			/* Single-owner handoff shared with mdev_drain_inflight_ce_pt:
			 * only act if ce_dirty_state is still armed for this exact
			 * (incarnation, seq, put) (Astra R2 #9 & R7/R8 #8). */
			if (m->chans[wait_ci].active &&
			    m->chans[wait_ci].ce_dirty_state != 0u &&
			    m->chans[wait_ci].submit.incarnation == wait_incarnation &&
			    m->chans[wait_ci].ce_dirty_seq == wait_seq &&
			    m->chans[wait_ci].token_bound &&
			    m->chans[wait_ci].work_token == host_tok &&
			    m->chans[wait_ci].ce_dirty_put == wait_put) {
				struct vgpu_guest_chan *ch = &m->chans[wait_ci];
				bool keep_dirty = false;
				bool unapp = ch->ce_dirty_unapplied_pt || wait_ce_unapplied_pt;
				u64 owned_ov = ch->ce_dirty_overlay_seq;
				if (!fully_done) {
					if (ch->ce_dirty_full) {
						mdev_mark_pt_full_resync(m);
					} else {
						for (j = 0; j < ch->ce_dirty_cnt; j++)
							mdev_mark_pt_page_dirty(m, ch->ce_dirty_pages[j]);
					}
					if (wait_sem_required && !wait_sem_valid) {
						/* Unresolved semaphore VA: retain channel dirty armed rather
						 * than weakening to a GP_GET-only queue entry (Astra R2 #9). */
						ch->ce_dirty_full = true;
						ch->ce_dirty_unapplied_pt = unapp;
						keep_dirty = true;
					} else if (!mdev_push_pending_fence(m, wait_ci,
									    wait_incarnation,
									    wait_uaddr, wait_userd_sys,
									    wait_entries, wait_put,
									    wait_sem_valid, wait_sem_pa,
									    wait_sem_sys, wait_sem_val,
									    ch->ce_dirty_full,
									    ch->ce_dirty_pages, ch->ce_dirty_cnt,
									    owned_ov, unapp)) {
						ch->ce_dirty_full = true;
						ch->ce_dirty_unapplied_pt = unapp;
						keep_dirty = true;
					}
					if (ch->ce_dirty_bar) {
						atomic_inc(&m->bar_tlb_gen);
						mdev_bar1_mark_dirty(m);
					}
				}
				if (!keep_dirty) {
					/* Route completion overlay & unapplied-PT retirement through the
					 * single unified helper shared with drain and shadow paths
					 * (Astra PR #4 Round-3 #3 & Round-4 M1). */
					if (fully_done) {
						need_reconcile = mdev_consume_completed_dirty_owner_locked(
								m, ch, wait_ce_unapplied_pt);
					} else {
						ch->ce_dirty_overlay_seq = 0ULL;
						ch->ce_dirty_unapplied_pt = false;
						ch->ce_dirty_state = 0u;
						ch->ce_sem_valid = false;
						ch->ce_dirty_bar = false;
						ch->ce_dirty_full = false;
						ch->ce_dirty_cnt = 0u;
					}
				}
			}
			mutex_unlock(&m->chan_lock);
			if (need_reconcile)
				mdev_finish_ce_reconcile(m, 1u);
		}
	}
	if (overlay_seq) {
		mdev_detach_ce_pre_overlays(m, overlay_seq);
		overlay_seq = 0ULL;
	}
	(void)wait_ce_touched_pt;
}

static void mdev_handle_doorbell(struct vgpu_rs_mdev *m, u32 off, u32 guest_tok)
{
	u32 host_tok = 0;
	int tlk_rc;
	u64 db_t0 = ktime_get_ns();
	bool bar1_changed = false;

	/* Gate admission AND account this doorbell in active_doorbells BEFORE
	 * preliminary BAR1/VAS sync so teardown cannot race hardware programming
	 * after dropping chan_lock for root FREE (Astra R4 #4, R11 #10). */
	if (!mdev_doorbell_enter(m)) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (admission closed / quarantined)\n",
				    m->vm_id, guest_tok);
		return;
	}

	if (mdev_bar1_needs_sync(m) && mdev_sync_bar1_hw(m, &bar1_changed) != 0) {
		pr_err_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (BAR1 sync/flush failed)\n",
				   m->vm_id, guest_tok);
		goto doorbell_out;
	}
	/* Wait for any in-flight post-CE overlay-detach reconciliation before
	 * preliminary VAS sync so siblings sharing a VAS never see stale overlays (Astra R8 #8). */
	if (READ_ONCE(m->ce_reconcile_pending) != 0u)
		wait_event_timeout(m->reconcile_wq,
				   READ_ONCE(m->ce_reconcile_pending) == 0u,
				   msecs_to_jiffies(2000));
	mdev_bar1_maybe_mark(m, bar1_changed);
	{
		int vas_rc = mdev_sync_all_vas(m);
		if (vas_rc != 0) {
			pr_err_ratelimited("vgpu_rs[vm%u]: BLOCKED DOORBELL tok=0x%x (VAS sync/MMU flush failed rc=%d)\n",
					   m->vm_id, guest_tok, vas_rc);
			goto doorbell_out;
		}
	}

	mutex_lock(&m->map_lock);
	tlk_rc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
				      guest_tok, &host_tok);
	mutex_unlock(&m->map_lock);
	if (tlk_rc != VGPU_OK)
		tlk_rc = mdev_bind_doorbell_token(m, guest_tok, &host_tok);

	if (tlk_rc == VGPU_OK && mdev_is_shadow_token(m, host_tok)) {
		mdev_handle_shadow_ce_doorbell(m, host_tok, false, 0u, 0ULL, 0ULL);
	} else if (tlk_rc == VGPU_OK) {
		mdev_handle_legacy_doorbell(m, host_tok);
	} else {
		static u32 unmap_dump = 0;
		pr_info_ratelimited("vgpu_rs[vm%u]: DOORBELL off=0x%x tok=0x%x (unmapped — blocked)\n",
				    m->vm_id, off, guest_tok);
		if (unmap_dump++ == 0u)
			mdev_dump_active_chans(m);
	}
	{
		u64 db_dt_ns = ktime_get_ns() - db_t0;
		atomic64_inc(&m->prof_db_ops);
		atomic64_add(db_dt_ns, &m->prof_db_ns);
		vgpu_db_lat_record(&m->prof_db_lat, db_dt_ns);
	}
doorbell_out:
	mdev_doorbell_exit(m);
}

void mdev_bar0_write(struct vgpu_rs_mdev *m, u32 off, const void *src, size_t count)
{
	/* 1. MSI-X table */
	if (off >= VGPU_MDEV_MSIX_TBL_OFF &&
	    off + count <= VGPU_MDEV_MSIX_TBL_OFF + VGPU_MDEV_MSIX_TBL_SIZE) {
		memcpy((u8 *)m->msix_table + (off - VGPU_MDEV_MSIX_TBL_OFF), src, count);
		return;
	}

	/* 2. NV_PCFG mirror writes */
	{
		u32 pcfg_off = mdev_pcfg_off(m);
		if (off >= pcfg_off &&
		    off + count <= pcfg_off + VGPU_MDEV_PCFG_SIZE) {
			mdev_cfg_write_bytes(m, off - pcfg_off, src, count);
			return;
		}
	}

	/* 3. PRAMIN window writes -> real RTX 3090 VRAM slice or guest sysmem! */
	if (off >= VGPU_MDEV_PRAMIN_OFF &&
	    off + count <= VGPU_MDEV_PRAMIN_OFF + VGPU_MDEV_PRAMIN_SIZE) {
		mdev_pramin_rw(m, off - VGPU_MDEV_PRAMIN_OFF, (void *)src, count, true);
		return;
	}

	if (count == 4 && off == 0x0008c300u) {
		m->xp_cya1 = get_unaligned_le32(src);
		m->xp_cya1_init = true;
		return;
	}
	if (count == 4 && off == 0x00001704u) {
		u32 bval = get_unaligned_le32(src);
		if ((bval & 0x80000000u) && mdev_doorbell_enter(m)) {
			mdev_bar1_mark_dirty(m);
			(void)mdev_sync_bar1_hw(m, NULL);
			mdev_doorbell_exit(m);
		}
	}
	if (count == 4 && off == 0x00100cb8u) {
		if (mdev_doorbell_enter(m)) {
			(void)mdev_sync_bar1_hw(m, NULL);
			mdev_doorbell_exit(m);
		}
	}
	/* 4. Pure-Rust GA102/GB202 GuestBar0Model */
	if (count == 4 && (off & 3u) == 0) {
		struct vgpu_guest_trap_action act;
		unsigned long flags;
		u32 val = get_unaligned_le32(src);
		u64 reset_gen = 0ULL;

		memset(&act, 0, sizeof(act));
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_write32(m->bar0_model, off, val, &act);
		if (act.kind == VGPU_TRAP_BOOTER_LOADED) {
			m->pending_gb202_cot = false;
			WRITE_ONCE(m->pending_rmargs_gpa, act.arg_u64);
		} else if (act.kind == VGPU_TRAP_GB202_COT_BOOT) {
			m->pending_gb202_cot = true;
			WRITE_ONCE(m->pending_rmargs_gpa, act.arg_u64);
		} else if (act.kind == VGPU_TRAP_BOOTER_UNLOADED) {
			m->pending_gb202_cot = false;
			WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			reset_gen = m->reset_req_gen + 1ULL;
			WRITE_ONCE(m->reset_req_gen, reset_gen);
		}
		spin_unlock_irqrestore(&m->bar0_lock, flags);

		switch (act.kind) {
		case VGPU_TRAP_RAISE_MSIX0:
			mdev_inject_irq(m, 0);
			break;
		case VGPU_TRAP_BOOTER_LOADED:
			pr_info("vgpu_rs[vm%u]: guest Booter Load -> rmargs_gpa=0x%llx\n",
				m->vm_id, act.arg_u64);
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_GB202_COT_BOOT:
			pr_info("vgpu_rs[vm%u]: guest GB202 FSP-COT boot -> boot_params_gpa=0x%llx\n",
				m->vm_id, act.arg_u64);
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_BOOTER_UNLOADED:
			pr_info("vgpu_rs[vm%u]: guest Booter Unload -> cold reset\n", m->vm_id);
			wake_up_interruptible(&m->gsp_wq);
			if (m->gsp_thread)
				(void)wait_event_timeout(m->reset_wq,
							 READ_ONCE(m->reset_done_gen) >= reset_gen,
							 msecs_to_jiffies(5000));
			break;
		case VGPU_TRAP_GSP_QUEUE_KICK:
			atomic_set(&m->gsp_kick, 1);
			wake_up_interruptible(&m->gsp_wq);
			break;
		case VGPU_TRAP_MMU_INVALIDATE:
			/* Observe the guest TLB/MMU invalidate so an event-driven
			 * doorbell (bar1_pt_dirty_mode=1) marks BAR1-overlapping PTs.
			 * Join the same admission/drain barrier as doorbells so teardown
			 * cannot race BAR1/VAS hardware sync (Astra R5 #4, R11 #10). */
			mdev_bar1_note_invalidate(m);
			if (mdev_doorbell_enter(m)) {
				(void)mdev_sync_bar1_hw(m, NULL);
				mdev_bar1_maybe_mark(m, false);
				(void)mdev_sync_all_vas(m);
				mdev_doorbell_exit(m);
			}
			break;
		case VGPU_TRAP_DOORBELL:
			mdev_handle_doorbell(m, off, act.arg_u32);
			break;
		default:
			break;
		}
	}
}

/* Translate a BAR1 or BAR3 (BAR2) guest MMIO read/write through its GMMU v2
 * page table, selecting flat mode vs page-table walk from one atomic bar_root_lock
 * state snapshot (Astra #21 & R8/R9 #3). */
void mdev_bar_aperture_rw(struct vgpu_rs_mdev *m, bool is_bar1, u64 off,
				 void *buf, size_t count, bool write,
				 atomic64_t *ops_cnt, atomic64_t *ns_cnt)
{
	size_t done = 0;
	u64 t0 = ktime_get_ns();

	if (is_bar1)
		(void)mdev_ensure_bar1_pd3e(m);

	while (done < count) {
		u64 cur = off + done;
		size_t chunk = min_t(size_t, count - done, 0x1000u - (size_t)(cur & 0xfffu));
		u32 attempt;

		for (attempt = 0; attempt < 4u; attempt++) {
			unsigned long rflags;
			u64 root_pd3e;
			u32 gen, snap_epoch;
			bool revoked, gen_changed = false, epoch_same;
			u64 pa = 0;
			bool is_sys = false, is_msg_kind = false;
			int wrc;

			spin_lock_irqsave(&m->bar_root_lock, rflags);
			gen = (u32)atomic_read(&m->bar_tlb_gen);
			snap_epoch = m->bar_root_epoch;
			root_pd3e = is_bar1 ? m->bar1_pd3e : m->bar2_pd3e;
			revoked = m->bar1_revoked;
			spin_unlock_irqrestore(&m->bar_root_lock, rflags);

			if (!root_pd3e) {
				if (is_bar1 && !revoked)
					mdev_guest_mem_rw(m, cur, false, (u8 *)buf + done, chunk, write);
				break;
			}
			wrc = mdev_gmmu_v2_walk_once_ex(m, root_pd3e, cur, true, gen,
							&pa, &is_sys, &gen_changed, &is_msg_kind);
			if (gen_changed)
				continue;
			spin_lock_irqsave(&m->bar_root_lock, rflags);
			epoch_same = (m->bar_root_epoch == snap_epoch);
			spin_unlock_irqrestore(&m->bar_root_lock, rflags);
			if (!epoch_same)
				continue;
			if (wrc == 0) {
				if (is_bar1 && mdev_is_v3(m) && is_sys && is_msg_kind) {
					/* Hopper/Blackwell BLACKWELL_USERMODE_A (pBar1VF) maps
					 * NV_VIRTUAL_FUNCTION (0x30000..0x3ffff) via BAR1 SYS PTE
					 * with KIND=0xF (SMSKED_MESSAGE). Route doorbell writes
					 * (0x30090) and PTIMER reads (0x30080/84) through our
					 * Verus-verified BAR0 trap handler; fail-closed otherwise. */
					if (write &&
					    (pa == 0x00030090ULL || pa == 0x00bb0090ULL) &&
					    chunk == 4u) {
						mdev_bar0_write(m, 0x00bb0090u, (u8 *)buf + done, 4u);
					} else if (!write && chunk == 4u &&
						   (pa == 0x00030080ULL || pa == 0x00030084ULL ||
						    pa == 0x00bb0080ULL || pa == 0x00bb0084ULL)) {
						u32 b0_off = (pa < 0x00b80000ULL)
							? (0x00b80000u + (u32)pa)
							: (u32)pa;
						mdev_bar0_read(m, b0_off, (u8 *)buf + done, 4u);
					} else if (!write) {
						memset((u8 *)buf + done, 0, chunk);
					}
				} else {
					mdev_guest_mem_rw(m, pa, is_sys, (u8 *)buf + done, chunk, write);
				}
			}
			break;
		}
		done += chunk;
	}
	atomic64_inc(ops_cnt);
	atomic64_add(ktime_get_ns() - t0, ns_cnt);
}
