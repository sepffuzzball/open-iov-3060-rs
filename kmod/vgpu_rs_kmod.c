// SPDX-License-Identifier: MIT
/*
 * vgpu_rs_kmod.c - Thin Linux kernel module wrapper for open-iov-lab-rs.
 *
 * All GA102 (570.144) binary parsing, WPR2 layout/ABI encoding, Falcon BROM
 * DMA sequencing, CPU sequencer execution, RPC framing, and isolation guards
 * live in `#![no_std]` `#![forbid(unsafe_code)]` Rust (`vgpu_rs_rust.o`).
 *
 * This C file provides ONLY thin Linux kernel plumbing:
 *   - PCI device power-locking, BAR0 mapping, and bus-master control
 *   - `request_firmware` and `dma_alloc_coherent` chunk allocation
 *   - `VgpuMmioOps`, `VgpuClockOps`, and `VgpuQueueOps` callbacks
 */

#include <linux/acpi.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/firmware.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/pm_runtime.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vgaarb.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <asm/barrier.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include "vgpu_rs_kmod.h"
#include "vgpu_rs_fault_test.h"

static char *bdf = "";
module_param(bdf, charp, 0444);
MODULE_PARM_DESC(bdf, "Target GA102 PCI BDF (e.g. 0000:81:00.0)");

static bool hazard_ack;
module_param(hazard_ack, bool, 0444);
MODULE_PARM_DESC(hazard_ack, "Must be set to 1 to claim physical GPU");

static bool boot_gsp;
module_param(boot_gsp, bool, 0444);
MODULE_PARM_DESC(boot_gsp, "Boot real GA102 570.144 GSP-RM to INIT_DONE (default 0: read-only M3.0 probe)");

static bool rebar_bar1 = true;
module_param(rebar_bar1, bool, 0444);
MODULE_PARM_DESC(rebar_bar1, "Resize PF BAR1 via native PCIe ReBAR (8 GiB -> 4 GiB fallback) for 24x256 MiB EPT BAR1 (default 1)");

static char *profiles = "";
module_param(profiles, charp, 0444);
MODULE_PARM_DESC(profiles, "Comma-separated mdev VRAM slice sizes, each <N>g (GiB) or <N>m (MiB), e.g. 7g,3g,2g,1g or 7168m,2048m (default empty: built-in 1g/2g/4g/8g; max 8 entries, each >= 1 GiB and 2 MiB aligned)");

const char *vgpu_rs_profiles_param(void)
{
	return profiles;
}

/* Detected chip short name used in cosmetic log lines that currently hardcode
 * a chip (e.g. the GA102 INIT_DONE banner printed for GA106). */
static const char *kmod_chip_name(u32 profile_id)
{
	switch (profile_id) {
	case VGPU_PROFILE_GB202_RTX5090:
		return "GB202";
	case VGPU_PROFILE_GA106_RTX3060:
		return "GA106";
	default:
		return "GA102";
	}
}

#define REG_PMC_BOOT_0_PROBE    0x00000000u
#define REG_PMC_BOOT_42_PROBE   0x00000a00u
#define VGPU_BAR0_ID_PROBE_LEN  0x00001000u
/* NV_PFB_NISO_FLUSH_SYSMEM_ADDR / _HI: host GPU sysmem flush buffer target
 * programmed by CPU-RM for GA10x GSP clients (see program_flush_sysmem_buffer). */
#define REG_PFB_NISO_FLUSH_SYSMEM_ADDR    0x00100c10u
#define REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI 0x00100c40u

static struct vgpu_rs_dev *g_dev;

/* -------------------------------------------------------------------------
 * Coherent DMA chunk helpers
 * ------------------------------------------------------------------------- */

static void *chunk_page_va(const struct dma_chunk *c, u32 page)
{
	if (!c->page_va && !c->va)
		return NULL;
	if (c->page_va)
		return c->page_va[page];
	return (u8 *)c->va + (size_t)page * VGPU_PAGE_SIZE;
}

static dma_addr_t chunk_page_dma(const struct dma_chunk *c, u32 page)
{
	if (c->page_dma)
		return c->page_dma[page];
	return c->dma + (dma_addr_t)page * VGPU_PAGE_SIZE;
}

static void chunk_free(struct pci_dev *pdev, struct dma_chunk *c)
{
	u32 i;

	if (pdev && c->page_dma) {
		for (i = 0; i < c->pages; i++) {
			if (c->page_va && c->page_va[i])
				dma_free_coherent(&pdev->dev, VGPU_PAGE_SIZE,
						  c->page_va[i], c->page_dma[i]);
		}
	} else if (pdev && c->va) {
		dma_free_coherent(&pdev->dev, (size_t)c->pages * VGPU_PAGE_SIZE,
				  c->va, c->dma);
	}
	kfree(c->page_va);
	kfree(c->page_dma);
	memset(c, 0, sizeof(*c));
}

static int chunk_alloc(struct pci_dev *pdev, struct dma_chunk *c, u32 pages,
		       bool require_contiguous)
{
	size_t bytes = (size_t)pages * VGPU_PAGE_SIZE;
	u32 i;

	memset(c, 0, sizeof(*c));
	c->va = dma_alloc_coherent(&pdev->dev, bytes, &c->dma,
				   GFP_KERNEL | __GFP_NOWARN);
	if (c->va) {
		memset(c->va, 0, bytes);
		c->pages = pages;
		return 0;
	}
	if (require_contiguous)
		return -ENOMEM;

	c->page_va = kcalloc(pages, sizeof(*c->page_va), GFP_KERNEL);
	c->page_dma = kcalloc(pages, sizeof(*c->page_dma), GFP_KERNEL);
	if (!c->page_va || !c->page_dma)
		goto err;

	c->pages = pages;
	for (i = 0; i < pages; i++) {
		c->page_va[i] = dma_alloc_coherent(&pdev->dev, VGPU_PAGE_SIZE,
						   &c->page_dma[i], GFP_KERNEL);
		if (!c->page_va[i])
			goto err;
		memset(c->page_va[i], 0, VGPU_PAGE_SIZE);
	}
	return 0;
err:
	chunk_free(pdev, c);
	return -ENOMEM;
}

static void log_chunk_fill_pa_table(struct dma_chunk *c)
{
	__le64 *pt = chunk_page_va(c, 0);
	u32 i;

	for (i = 0; i < c->pages; i++)
		pt[i + 1] = cpu_to_le64(chunk_page_dma(c, i));
}

static void radix3_free(struct pci_dev *pdev, struct radix3_buf *r3)
{
	u32 i;

	chunk_free(pdev, &r3->table);
	for (i = 0; i < r3->nr_chunks; i++)
		chunk_free(pdev, &r3->chunks[i]);
	memset(r3, 0, sizeof(*r3));
}

static void *radix3_page_va(const struct radix3_buf *r3, u32 page)
{
	u32 i, base = 0;

	for (i = 0; i < r3->nr_chunks; i++) {
		if (page < base + r3->chunks[i].pages)
			return chunk_page_va(&r3->chunks[i], page - base);
		base += r3->chunks[i].pages;
	}
	return NULL;
}

static dma_addr_t radix3_page_dma(const struct radix3_buf *r3, u32 page)
{
	u32 i, base = 0;

	for (i = 0; i < r3->nr_chunks; i++) {
		if (page < base + r3->chunks[i].pages)
			return chunk_page_dma(&r3->chunks[i], page - base);
		base += r3->chunks[i].pages;
	}
	return 0;
}

static int radix3_build(struct pci_dev *pdev, struct radix3_buf *r3,
			const u8 *data, u64 size)
{
	u32 data_pages = (u32)DIV_ROUND_UP_ULL(size, VGPU_PAGE_SIZE);
	u32 l2_pages = DIV_ROUND_UP(data_pages, 512u);
	u32 rem = data_pages;
	u32 i, page;
	int rc;

	memset(r3, 0, sizeof(*r3));
	if (!size || l2_pages > 512u)
		return -ERANGE;

	r3->data_pages = data_pages;
	r3->l2_pages = l2_pages;

	rc = chunk_alloc(pdev, &r3->table, 2u + l2_pages, false);
	if (rc)
		return rc;

	while (rem) {
		u32 n = min_t(u32, rem, VGPU_RADIX3_CHUNK_PAGES);

		if (r3->nr_chunks >= VGPU_RADIX3_MAX_CHUNKS) {
			rc = -ENOSPC;
			goto err;
		}
		rc = chunk_alloc(pdev, &r3->chunks[r3->nr_chunks], n, false);
		if (rc)
			goto err;
		r3->nr_chunks++;
		rem -= n;
	}

	/* L0[0] -> L1 */
	*(__le64 *)chunk_page_va(&r3->table, 0) =
		cpu_to_le64(chunk_page_dma(&r3->table, 1));
	/* L1[i] -> L2[i] */
	for (i = 0; i < l2_pages; i++)
		*((__le64 *)chunk_page_va(&r3->table, 1) + i) =
			cpu_to_le64(chunk_page_dma(&r3->table, 2u + i));

	/* L2 leaves -> 4 KiB data pages + copy */
	for (page = 0; page < data_pages; page++) {
		u64 off = (u64)page * VGPU_PAGE_SIZE;
		u32 bytes = (u32)min_t(u64, VGPU_PAGE_SIZE, size - off);
		u8 *dst = radix3_page_va(r3, page);

		if (!dst) {
			rc = -EINVAL;
			goto err;
		}
		*((__le64 *)chunk_page_va(&r3->table, 2u + page / 512u) +
		  (page % 512u)) = cpu_to_le64(radix3_page_dma(r3, page));
		memcpy(dst, data + off, bytes);
	}
	return 0;
err:
	radix3_free(pdev, r3);
	return rc;
}

static int queue_init(struct pci_dev *pdev, struct dma_chunk *q)
{
	struct msgq_tx_hdr *tx;
	__le64 *ptes;
	u32 i;
	int rc;

	rc = chunk_alloc(pdev, q, VGPU_QUEUE_PTE_COUNT, false);
	if (rc)
		return rc;

	ptes = chunk_page_va(q, 0);
	for (i = 0; i < VGPU_QUEUE_PTE_COUNT; i++)
		ptes[i] = cpu_to_le64(chunk_page_dma(q, i));

	tx = chunk_page_va(q, VGPU_QUEUE_CMD_PAGE);
	tx->version = cpu_to_le32(0);
	tx->size = cpu_to_le32(VGPU_QUEUE_CMD_SIZE);
	tx->msg_size = cpu_to_le32(VGPU_PAGE_SIZE);
	tx->msg_count = cpu_to_le32((VGPU_QUEUE_CMD_SIZE - VGPU_PAGE_SIZE) /
				    VGPU_PAGE_SIZE);
	tx->write_ptr = cpu_to_le32(0);
	tx->flags = cpu_to_le32(1u); /* MSGQ_FLAGS_SWAP_RX */
	tx->rx_hdr_off = cpu_to_le32(0x20u);
	tx->entry_off = cpu_to_le32(VGPU_PAGE_SIZE);
	return 0;
}

/* -------------------------------------------------------------------------
 * Rust FFI callbacks: MMIO, Clock, GSP Queue
 * ------------------------------------------------------------------------- */

static void __iomem *kmod_bar0_ptr(struct vgpu_rs_dev *d, u32 off)
{
	u32 bar0_lim;
	u32 pramin_base;
	u32 pramin_size;

	if (!d || !d->chip_detected)
		return NULL;
	bar0_lim = d->chip.bar0_min_size;
	pramin_base = d->chip.reg_pramin_base;
	pramin_size = d->chip.pramin_size;
	if (off >= bar0_lim)
		return NULL;
	if (off < pramin_base)
		return d->bar0_lo ? d->bar0_lo + off : NULL;
	if (off < pramin_base + pramin_size)
		return d->pramin_wc ? d->pramin_wc + (off - pramin_base) : NULL;
	return d->bar0_hi ? d->bar0_hi + (off - (pramin_base + pramin_size)) : NULL;
}

static uint32_t kmod_mmio_read32(void *ctx, uint32_t off)
{
	struct vgpu_rs_dev *d = ctx;
	void __iomem *p = kmod_bar0_ptr(d, off);

	if (!p || (off & 3u))
		return 0xbadf0000u;
	return ioread32(p);
}

static void kmod_mmio_write32(void *ctx, uint32_t off, uint32_t val)
{
	struct vgpu_rs_dev *d = ctx;
	void __iomem *p = kmod_bar0_ptr(d, off);

	if (!p || (off & 3u))
		return;
	iowrite32(val, p);
}

static uint64_t kmod_wall_time_ns(void *ctx)
{
	struct timespec64 ts;

	(void)ctx;
	ktime_get_real_ts64(&ts);
	return ((uint64_t)(u32)ts.tv_sec * 1000000ULL +
		(uint64_t)(ts.tv_nsec / NSEC_PER_USEC)) * 1000ULL;
}

static uint64_t kmod_mono_us(void *ctx)
{
	(void)ctx;
	return (uint64_t)ktime_to_us(ktime_get());
}

static void kmod_delay_us(void *ctx, uint64_t us)
{
	(void)ctx;
	if (us == 0)
		return;
	if (us <= 1000ULL)
		udelay((unsigned long)us);
	else if (us <= 20000ULL)
		usleep_range((unsigned long)us, (unsigned long)us + 200UL);
	else
		msleep(DIV_ROUND_UP_ULL(us, 1000ULL));
}

static u32 ring_distance(u32 from, u32 to, u32 count)
{
	u32 d = to + count - from;

	if (d >= count)
		d -= count;
	return d;
}

static int32_t kmod_queue_submit(void *ctx, const uint8_t *data, size_t len)
{
	struct vgpu_rs_dev *d = ctx;
	struct msgq_tx_hdr *cmd_hdr;
	u32 msg_count, wp, elem_count, i, slot, new_wp;

	if (!d || !d->queue.pages || !data || len == 0 ||
	    (len % VGPU_PAGE_SIZE) != 0)
		return VGPU_ERR_INVAL;

	elem_count = (u32)(len / VGPU_PAGE_SIZE);
	cmd_hdr = chunk_page_va(&d->queue, VGPU_QUEUE_CMD_PAGE);
	msg_count = le32_to_cpu(READ_ONCE(cmd_hdr->msg_count));
	wp = le32_to_cpu(READ_ONCE(cmd_hdr->write_ptr));
	if (msg_count == 0 || wp >= msg_count || elem_count >= msg_count)
		return VGPU_ERR_INVAL;

	for (i = 0; i < elem_count; i++) {
		slot = wp + i;
		if (slot >= msg_count)
			slot -= msg_count;
		memcpy(chunk_page_va(&d->queue, VGPU_QUEUE_CMD_PAGE + 1u + slot),
		       data + (size_t)i * VGPU_PAGE_SIZE, VGPU_PAGE_SIZE);
	}

	dma_wmb();
	new_wp = wp + elem_count;
	if (new_wp >= msg_count)
		new_wp -= msg_count;
	WRITE_ONCE(cmd_hdr->write_ptr, cpu_to_le32(new_wp));
	wmb();
	return VGPU_OK;
}

static void publish_status_read_ptr(struct vgpu_rs_dev *d, u32 rp)
{
	u8 *cmd_page = chunk_page_va(&d->queue, VGPU_QUEUE_CMD_PAGE);
	struct msgq_tx_hdr *cmd_hdr = (struct msgq_tx_hdr *)cmd_page;
	u32 rx_hdr_off = le32_to_cpu(READ_ONCE(cmd_hdr->rx_hdr_off));

	if (rx_hdr_off >= sizeof(*cmd_hdr) && rx_hdr_off + 4u <= VGPU_PAGE_SIZE) {
		__le32 *rx_ptr = (__le32 *)(cmd_page + rx_hdr_off);

		dma_wmb();
		WRITE_ONCE(*rx_ptr, cpu_to_le32(rp));
	}
}

static ptrdiff_t kmod_queue_poll_status(void *ctx, uint8_t *out, size_t cap)
{
	struct vgpu_rs_dev *d = ctx;
	const struct msgq_tx_hdr *tx;
	u32 wp, avail, elem_count, i, src, new_rp;
	const u8 *first_slot;

	if (!d || !d->queue.pages || !out || cap < VGPU_PAGE_SIZE)
		return VGPU_ERR_INVAL;

	tx = chunk_page_va(&d->queue, VGPU_QUEUE_STAT_PAGE);
	if (!d->stat_linked) {
		u32 ver = le32_to_cpu(READ_ONCE(tx->version));
		u32 sz = le32_to_cpu(READ_ONCE(tx->size));
		u32 msz = le32_to_cpu(READ_ONCE(tx->msg_size));
		u32 mcnt = le32_to_cpu(READ_ONCE(tx->msg_count));
		u32 eoff = le32_to_cpu(READ_ONCE(tx->entry_off));

		if (ver == 0 && sz == VGPU_QUEUE_STAT_SIZE &&
		    msz == VGPU_PAGE_SIZE && mcnt > 0 && mcnt <= 63u &&
		    eoff == VGPU_PAGE_SIZE) {
			d->stat_linked = true;
			d->stat_msg_count = mcnt;
			d->stat_entry_off = eoff;
			d->stat_rp = 0;
			pr_info("vgpu_rs: status queue linked (msgCount=%u writePtr=%u)\n",
				mcnt, le32_to_cpu(READ_ONCE(tx->write_ptr)));
		} else {
			return 0;
		}
	}

	wp = le32_to_cpu(READ_ONCE(tx->write_ptr));
	dma_rmb();
	if (wp >= d->stat_msg_count)
		return VGPU_ERR_PRI;
	avail = ring_distance(d->stat_rp, wp, d->stat_msg_count);
	if (avail == 0)
		return 0;

	first_slot = chunk_page_va(&d->queue,
				   VGPU_QUEUE_STAT_PAGE + 1u + d->stat_rp);
	elem_count = le32_to_cpu(READ_ONCE(*(const __le32 *)(first_slot + 0x28)));
	dma_rmb();
	if (elem_count == 0 || elem_count > 16u || elem_count > avail)
		return VGPU_ERR_BAD_PROTOCOL;
	if ((size_t)elem_count * VGPU_PAGE_SIZE > cap)
		return VGPU_ERR_BUF_TOO_SMALL;

	for (i = 0; i < elem_count; i++) {
		src = d->stat_rp + i;
		if (src >= d->stat_msg_count)
			src -= d->stat_msg_count;
		memcpy(out + (size_t)i * VGPU_PAGE_SIZE,
		       chunk_page_va(&d->queue, VGPU_QUEUE_STAT_PAGE + 1u + src),
		       VGPU_PAGE_SIZE);
	}

	new_rp = d->stat_rp + elem_count;
	if (new_rp >= d->stat_msg_count)
		new_rp -= d->stat_msg_count;
	d->stat_rp = new_rp;
	publish_status_read_ptr(d, new_rp);

	/* Log GSP async events (including fn=4128 NOCAT during pre-INIT_DONE bring-up) */
	if (elem_count >= 1u) {
		u32 ev_fn = le32_to_cpu(*(const __le32 *)(out + 0x3c));
		u32 ev_len = le32_to_cpu(*(const __le32 *)(out + 0x40));
		u32 ev_res = le32_to_cpu(*(const __le32 *)(out + 0x44));
		bool in_boot = READ_ONCE(d->boot_in_progress);
		if ((ev_fn >= 4096u && ev_fn != 4128u) || in_boot) {
			u32 w0 = le32_to_cpu(*(const __le32 *)(out + 0x50));
			u32 w1 = le32_to_cpu(*(const __le32 *)(out + 0x54));
			u32 w2 = le32_to_cpu(*(const __le32 *)(out + 0x58));
			u32 w3 = le32_to_cpu(*(const __le32 *)(out + 0x5c));
			char sbuf[220];
			size_t slen = 0, off;
			for (off = 0x50; off < (size_t)elem_count * VGPU_PAGE_SIZE && off < 0x300 && slen < sizeof(sbuf) - 1; off++) {
				u8 c = out[off];
				if (c >= 0x20 && c < 0x7f)
					sbuf[slen++] = (char)c;
				else if (slen > 0 && sbuf[slen - 1] != ' ')
					sbuf[slen++] = ' ';
			}
			sbuf[slen] = '\0';
			pr_warn("vgpu_rs: GSP_EVENT fn=%u(0x%x) res=0x%x len=%u w=[0x%x,0x%x,0x%x,0x%x] txt='%s'\n",
				ev_fn, ev_fn, ev_res, ev_len, w0, w1, w2, w3, sbuf);
		}
	}

	return (ptrdiff_t)((size_t)elem_count * VGPU_PAGE_SIZE);
}

/* -------------------------------------------------------------------------
 * PCI / SystemInfo helpers
 * ------------------------------------------------------------------------- */

static void pack_bus_info(u8 out[10], struct pci_dev *dev, bool include_subsys)
{
	__le16 v;

	memset(out, 0, 10);
	if (!dev)
		return;
	v = cpu_to_le16(dev->device);
	memcpy(out + 0, &v, 2);
	v = cpu_to_le16(dev->vendor);
	memcpy(out + 2, &v, 2);
	if (include_subsys) {
		v = cpu_to_le16(dev->subsystem_device);
		memcpy(out + 4, &v, 2);
		v = cpu_to_le16(dev->subsystem_vendor);
		memcpy(out + 6, &v, 2);
	}
	out[8] = dev->revision;
}

static u64 compute_cl_pdb_properties(struct pci_dev *pdev)
{
	struct pci_dev *bridge = pci_upstream_bridge(pdev);
	struct pci_dev *port;
	u64 props = 0;
	u32 cap = 0;
	unsigned int depth;

	/* IS_CHIPSET_IO_COHERENT (bit 4) */
	props |= BIT_ULL(4);
	/* PCIE_CONFIG_ACCESSIBLE (bit 23) */
	if (!acpi_disabled)
		props |= BIT_ULL(23);
	if (!bridge)
		return props;

	if (!pcie_capability_read_dword(bridge, PCI_EXP_LNKCAP, &cap) &&
	    (cap & PCI_EXP_LNKCAP_ASPM_L1))
		props |= BIT_ULL(27);

	for (port = bridge, depth = 0; port && depth < 16;
	     depth++, port = pci_upstream_bridge(port)) {
		u32 dc2 = 0, dctl2 = 0;
		u16 fl = 0;

		if (pcie_capability_read_dword(port, PCI_EXP_DEVCAP2, &dc2) ||
		    pcie_capability_read_dword(port, PCI_EXP_DEVCTL2, &dctl2) ||
		    !(dc2 & PCI_EXP_DEVCAP2_LTR) ||
		    !(dctl2 & PCI_EXP_DEVCTL2_LTR_EN))
			break;
		if (!pcie_capability_read_word(port, PCI_EXP_FLAGS, &fl) &&
		    ((fl & PCI_EXP_FLAGS_TYPE) >> 4) == PCI_EXP_TYPE_ROOT_PORT) {
			props |= BIT_ULL(26);
			break;
		}
	}
	return props;
}

static void fill_system_info_params(struct vgpu_system_info_params *p,
				    struct pci_dev *pdev)
{
	struct pci_dev *bridge, *fhb;
	u64 bars[3] = { 0, 0, 0 };
	u32 cfg_id = 0, cfg_rev = 0, cfg_sub = 0, cap = 0;
	unsigned int i, nbars = 0;

	memset(p, 0, sizeof(*p));
	for (i = 0; i < 6 && nbars < 3; i++) {
		if (!pci_resource_start(pdev, i) || !pci_resource_len(pdev, i))
			continue;
		if ((pci_resource_flags(pdev, i) & PCI_BASE_ADDRESS_SPACE) !=
		    PCI_BASE_ADDRESS_SPACE_MEMORY)
			continue;
		bars[nbars++] = pci_resource_start(pdev, i);
	}
	p->gpu_phys_addr = bars[0];
	p->gpu_phys_fb_addr = bars[1];
	p->gpu_phys_inst_addr = bars[2];
	p->nv_domain_bus_device_func =
		((u64)pci_domain_nr(pdev->bus) << 32) |
		((u64)pdev->bus->number << 8) |
		(u64)PCI_SLOT(pdev->devfn);
	p->max_user_va = (u64)TASK_SIZE;
	p->host_page_size = (u64)PAGE_SIZE;
	p->cl_pdb_properties = compute_cl_pdb_properties(pdev);

	if (!pci_read_config_dword(pdev, 0x00, &cfg_id) &&
	    !pci_read_config_dword(pdev, 0x08, &cfg_rev) &&
	    !pci_read_config_dword(pdev, 0x2c, &cfg_sub)) {
		p->pci_device_id = cfg_id;
		p->pci_sub_device_id = cfg_sub;
		p->pci_revision_id = cfg_rev & 0xffu;
	} else {
		p->pci_device_id = ((u32)pdev->device << 16) | pdev->vendor;
		p->pci_sub_device_id = ((u32)pdev->subsystem_device << 16) |
				       pdev->subsystem_vendor;
		p->pci_revision_id = pdev->revision & 0xffu;
	}

	if (!pcie_capability_read_dword(pdev, PCI_EXP_DEVCAP, &cap) &&
	    (cap & PCI_EXP_DEVCAP_FLR))
		p->b_flr_supported = 1;
	cap = 0;
	if (!pcie_capability_read_dword(pdev, PCI_EXP_LNKCAP, &cap))
		p->pcie_config_reg_link_cap = cap;

	bridge = pci_upstream_bridge(pdev);
	if (bridge) {
		p->b_gpu_behind_bridge = 1;
		p->upstream_address_valid = 1;
		cap = 0;
		if (!pcie_capability_read_dword(bridge, PCI_EXP_LNKCAP, &cap)) {
			if (!(cap & PCI_EXP_LNKCAP_ASPM_L0S))
				p->b_upstream_l0s_unsupported = 1;
			if (!(cap & PCI_EXP_LNKCAP_ASPM_L1))
				p->b_upstream_l1_unsupported = 1;
		} else {
			p->b_upstream_l0s_unsupported = 1;
			p->b_upstream_l1_unsupported = 1;
		}
		i = pci_find_ext_capability(bridge, PCI_EXT_CAP_ID_L1SS);
		if (i && !pci_read_config_dword(bridge, i + PCI_L1SS_CTL1, &cap))
			p->chipset_l1ss_enable = cap;
	}

	fhb = pci_get_domain_bus_and_slot(pci_domain_nr(pdev->bus), 0, 0);
	if (fhb) {
		pack_bus_info(p->fhb_bus_info, fhb, false);
		pack_bus_info(p->chipset_id_info, fhb, true);
		pci_dev_put(fhb);
	}
	p->b_is_primary = (vga_default_device() == pdev) ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Verified core self-test (Verus-proved FFI guards)
 * ------------------------------------------------------------------------- */

static int run_verified_core_selftest(void)
{
	uint64_t slice_base = 0x2000000ULL;
	uint64_t slice_size = 0x10000000ULL;
	uint64_t gpte_vid = 0x1ULL | ((0x40000ULL >> 12) << 8) | (0x08ULL << 56);
	uint64_t hpte = 0;
	uint8_t changed = 0, unknown = 0, sk;
	struct vgpu_ce_guard guard;
	struct vgpu_ce_hit hit;
	struct vgpu_phys_ce_plan plan;
	struct vgpu_allowlist_decision dec;
	int32_t rc;

	if (vgpu_range_ok(0xFFFFFFFFFFFFFE00ULL, 0x200ULL, 0x200000000ULL))
		return -EINVAL;
	if (!vgpu_slice_ok(slice_base, slice_size))
		return -EINVAL;
	if (!vgpu_window_in_host_va_hole(0x100000000ULL))
		return -EINVAL;

	rc = vgpu_vid_leaf_build(slice_base, slice_size, gpte_vid,
				 VGPU_VOL_FORCE1, &hpte);
	if (rc != VGPU_OK || !vgpu_vid_leaf_in_slice(slice_base, slice_size, hpte))
		return -EFAULT;

	sk = vgpu_sanitize_kind(0x08u, &changed, &unknown);
	if (sk != 0x06u || !changed || unknown)
		return -EINVAL;

	if (vgpu_ce_guard_init(&guard) != VGPU_OK)
		return -EINVAL;
	if (vgpu_ce_guard_step(&guard, 0x200100c0u, &hit) != VGPU_OK)
		return -EINVAL;
	if (vgpu_ce_guard_step(&guard, (1u << 12), &hit) != VGPU_ERR_DENIED ||
	    hit.verdict != VGPU_CE_VERDICT_PHYS_LAUNCH)
		return -EACCES;

	rc = vgpu_phys_ce_plan(slice_base, slice_size, 0x1000ULL, 0x2000ULL,
			       0x1000ULL, &plan);
	if (rc != VGPU_OK || plan.host_src != slice_base + 0x1000ULL ||
	    plan.host_dst != slice_base + 0x2000ULL)
		return -EFAULT;

	rc = vgpu_allowlist_decide(VGPU_POLICY_ENFORCED, VGPU_ALLOW_KIND_RM_CONTROL,
				   0xdeadbeefu, &dec);
	if (rc != VGPU_OK || dec.action != VGPU_ACTION_DENY || !dec.would_deny)
		return -EACCES;

	return 0;
}

/* -------------------------------------------------------------------------
 * M3.1 Full GA102/GA106 570.144 GSP-RM Boot & Clean Teardown
 * ------------------------------------------------------------------------- */

/*
 * Program the host GPU sysmem flush buffer, as OGKM 570.144 does for GA10x
 * under GSP (kmemsysInitFlushSysmemBuffer_GA100 /
 * kmemsysProgramSysmemFlushBuffer_GA100).  Without it the GPU's periodic flush
 * targets IOVA 0 and faults continuously under a translated IOMMU domain.
 *
 * NV_PFB_NISO_FLUSH_SYSMEM_ADDR   (0x100c10) value = (dma >> 8) & 0xffffffff
 * NV_PFB_NISO_FLUSH_SYSMEM_ADDR_HI (0x100c40) value = (dma >> 40) & 0x7f
 * HI must be programmed before LO.  SHIFT=8, so the buffer is at least
 * 256-byte aligned (a page is fine).  GA102/GA106 only; GB202 programs its own
 * FBHUB0_PCIE_FLUSH_SYSMEM_ADDR registers on the GSP side.
 */
static int program_flush_sysmem_buffer(struct vgpu_rs_dev *d)
{
	u64 aligned;
	u32 lo, hi, rlo, rhi;

	d->flush_va = dma_alloc_coherent(&d->pdev->dev, PAGE_SIZE,
					 &d->flush_dma, GFP_KERNEL);
	if (!d->flush_va)
		return -ENOMEM;
	memset(d->flush_va, 0, PAGE_SIZE);

	aligned = d->flush_dma >> 8;
	lo = (u32)(aligned & 0xffffffffu);
	hi = (u32)((aligned >> 32) & 0x7fu);

	/* HI must be programmed before LO (OGKM writes _HI then _LO). */
	kmod_mmio_write32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, hi);
	kmod_mmio_write32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR, lo);

	rhi = kmod_mmio_read32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI);
	rlo = kmod_mmio_read32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR);
	if (rhi != hi || rlo != lo) {
		pr_err("vgpu_rs: sysmem flush buffer readback mismatch "
		       "(LO=0x%08x/0x%08x HI=0x%08x/0x%08x)\n",
		       rlo, lo, rhi, hi);
		dma_free_coherent(&d->pdev->dev, PAGE_SIZE, d->flush_va,
				  d->flush_dma);
		d->flush_va = NULL;
		return -EIO;
	}
	pr_info("vgpu_rs: sysmem flush buffer dma=0x%llx (LO=0x%08x HI=0x%08x)\n",
		(u64)d->flush_dma, rlo, rhi);
	return 0;
}

/* De-program (LO then HI) before releasing the page: free only when GSP is not
 * running, otherwise a still-running GSP would read a freed buffer. */
static void free_flush_sysmem_buffer(struct vgpu_rs_dev *d)
{
	if (!d || !d->flush_va)
		return;
	kmod_mmio_write32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0);
	kmod_mmio_write32(d, REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0);
	dma_free_coherent(&d->pdev->dev, PAGE_SIZE, d->flush_va, d->flush_dma);
	d->flush_va = NULL;
}

static void free_boot_staging(struct vgpu_rs_dev *d)
{
	if (!d || !d->pdev || d->boot_leaked)
		return;

	kvfree(d->fbheap);
	d->fbheap = NULL;
	kvfree(d->hmap);
	d->hmap = NULL;
	kvfree(d->tmap);
	d->tmap = NULL;
	vfree(d->vbios_rom);
	d->vbios_rom = NULL;
	kvfree(d->static_info_raw);
	d->static_info_raw = NULL;
	kvfree(d->rpc_tx_buf);
	d->rpc_tx_buf = NULL;
	kvfree(d->rpc_rx_buf);
	d->rpc_rx_buf = NULL;

	free_flush_sysmem_buffer(d);

	if (d->rusd_va) {
		dma_free_coherent(&d->pdev->dev, 4096, d->rusd_va, d->rusd_dma);
		d->rusd_va = NULL;
	}
	if (d->booter_unload_va) {
		dma_free_coherent(&d->pdev->dev, d->booter_unload_size,
				  d->booter_unload_va, d->booter_unload_dma);
		d->booter_unload_va = NULL;
	}
	if (d->booter_load_va) {
		dma_free_coherent(&d->pdev->dev, d->booter_load_size,
				  d->booter_load_va, d->booter_load_dma);
		d->booter_load_va = NULL;
	}
	if (d->fwsec_sb_va) {
		dma_free_coherent(&d->pdev->dev, d->fwsec_sb_size,
				  d->fwsec_sb_va, d->fwsec_sb_dma);
		d->fwsec_sb_va = NULL;
	}
	if (d->fwsec_frts_va) {
		dma_free_coherent(&d->pdev->dev, d->fwsec_frts_size,
				  d->fwsec_frts_va, d->fwsec_frts_dma);
		d->fwsec_frts_va = NULL;
	}
	radix3_free(d->pdev, &d->radix3);
	chunk_free(d->pdev, &d->queue);
	chunk_free(d->pdev, &d->notify_op_surf);
	chunk_free(d->pdev, &d->logkrnl);
	chunk_free(d->pdev, &d->logmnoc);
	chunk_free(d->pdev, &d->logrm);
	chunk_free(d->pdev, &d->logintr);
	chunk_free(d->pdev, &d->login);
	chunk_free(d->pdev, &d->signature);
	chunk_free(d->pdev, &d->frts_sysmem);
	chunk_free(d->pdev, &d->fmc_boot_params);
	chunk_free(d->pdev, &d->fmc_image);
	chunk_free(d->pdev, &d->fmc);
	chunk_free(d->pdev, &d->gsp_args);
	chunk_free(d->pdev, &d->libos_args);
	chunk_free(d->pdev, &d->wpr_meta);
}

static int stage_booter_dma(struct vgpu_rs_dev *d, const struct firmware *fw,
			    void **va_out, dma_addr_t *dma_out, u32 *size_out,
			    struct vgpu_brom_params *brom_out, u32 *sig_idx_out)
{
	u32 aligned_sz = 0, ucode_id = 0, fuse_raw;
	int32_t rc;

	rc = vgpu_fw_booter_info(fw->data, fw->size, &aligned_sz, &ucode_id);
	if (rc != VGPU_OK || ucode_id < 1 || ucode_id > 16)
		return rc ? rc : -EINVAL;

	*va_out = dma_alloc_coherent(&d->pdev->dev, aligned_sz, dma_out, GFP_KERNEL);
	if (!*va_out)
		return -ENOMEM;
	*size_out = aligned_sz;

	fuse_raw = kmod_mmio_read32(d, d->chip.reg_sec2_ucode_fuse0 + 4u * (ucode_id - 1u));
	rc = vgpu_fw_stage_booter(fw->data, fw->size, fuse_raw,
				  *va_out, aligned_sz, brom_out, sig_idx_out);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_fw_stage_booter failed rc=%d (ucode=%u fuse_raw=0x%08x)\n",
		       rc, ucode_id, fuse_raw);
		return rc;
	}
	return 0;
}

/* -------------------------------------------------------------------------
 * Exported host GPU helpers for vgpu_rs_mdev.c
 * ------------------------------------------------------------------------- */

u32 vgpu_rs_phys_read32(struct vgpu_rs_dev *d, u32 off)
{
	return kmod_mmio_read32(d, off);
}

void vgpu_rs_phys_write32(struct vgpu_rs_dev *d, u32 off, u32 val)
{
	kmod_mmio_write32(d, off, val);
}

int vgpu_rs_phys_vram_rw(struct vgpu_rs_dev *d, u64 phys_fb_off,
			 void *buf, size_t len, bool write)
{
	u8 *p = buf;
	size_t done = 0;

	if (!d || !d->chip_detected || !d->bar0_lo || !d->pramin_wc || !buf)
		return -EINVAL;
	if (len == 0)
		return 0;
	if (phys_fb_off + len < phys_fb_off)
		return -EINVAL;
	if (d->fb_bytes && phys_fb_off + len > d->fb_bytes)
		return -ERANGE;

	/* Bound pramin_lock hold to at most 4 KiB per acquire so large copies
	 * never disable host IRQs for extended durations (Astra #25).
	 * Cache the 1 MiB BAR0 PRAMIN window register under pramin_lock to avoid
	 * redundant PCIe BAR0_WINDOW write+readback stalls on nearby accesses, and
	 * use 64-bit readq/writeq on aligned runs to halve PCIe transactions. */
	while (done < len) {
		unsigned long flags;
		u64 addr = phys_fb_off + done;
		u64 win_base = addr & ~0xfffffULL;
		u32 win_off = (u32)(addr - win_base);
		u32 win_off_start = win_off;
		u32 reg_val = (u32)(win_base >> 16);
		size_t win_avail = 0x100000u - win_off;
		size_t chunk = min_t(size_t, len - done, min_t(size_t, win_avail, 4096u));
		size_t remain = chunk;

		spin_lock_irqsave(&d->pramin_lock, flags);
		if (!d->pramin_win_valid || d->pramin_win_cur != reg_val) {
			u32 win_reg = d->chip.reg_pbus_bar0_window;
			u32 rd_win;
			mb();
			writel(reg_val, d->bar0_lo + win_reg);
			rd_win = readl(d->bar0_lo + win_reg);
			rmb();
			if (rd_win != reg_val) {
				d->pramin_win_valid = false;
				spin_unlock_irqrestore(&d->pramin_lock, flags);
				return -EIO;
			}
			d->pramin_win_cur = reg_val;
			d->pramin_win_valid = true;
			atomic64_inc(&d->pramin_window_moves);
		}

		while (remain > 0) {
			if (remain >= 8 && (win_off & 7u) == 0) {
				if (write) {
					u64 v = get_unaligned_le64(p + done);
					writeq(v, d->pramin_wc + win_off);
				} else {
					u64 v = readq(d->pramin_wc + win_off);
					put_unaligned_le64(v, p + done);
				}
				done += 8;
				win_off += 8;
				remain -= 8;
			} else if (remain >= 4 && (win_off & 3u) == 0) {
				if (write) {
					u32 v = get_unaligned_le32(p + done);
					writel(v, d->pramin_wc + win_off);
				} else {
					u32 v = readl(d->pramin_wc + win_off);
					put_unaligned_le32(v, p + done);
				}
				done += 4;
				win_off += 4;
				remain -= 4;
			} else {
				u32 aligned = win_off & ~3u;
				u32 shift = (win_off & 3u) * 8u;
				u32 cur = readl(d->pramin_wc + aligned);

				if (write) {
					cur = (cur & ~(0xffu << shift)) |
					      ((u32)p[done] << shift);
					writel(cur, d->pramin_wc + aligned);
				} else {
					p[done] = (u8)((cur >> shift) & 0xffu);
				}
				done += 1;
				win_off += 1;
				remain -= 1;
			}
		}
		if (write) {
			/* Full mfence (mb) before WC readback prevents x86_64 load/store
			 * reordering; rmb after ensures PCIe posted writes land in GA102
			 * PRAMIN before pramin_lock drops (Astra T3 #10). */
			u32 flush_off = (win_off_start + (u32)chunk - 1u) & ~3u;
			mb();
			(void)readl(d->pramin_wc + flush_off);
			rmb();
		}
		spin_unlock_irqrestore(&d->pramin_lock, flags);
	}
	return 0;
}

/* Real physical VRAM zero-fill over PRAMIN WC window + hardware readback verification.
 * Used before marking FbHeap blocks FreeClean at boot and on slice release (Astra #1). */
int vgpu_rs_phys_vram_zero(struct vgpu_rs_dev *d, u64 phys_fb_off, u64 len)
{
	u64 done = 0;
	u32 first_dw = 0xdeadbeefu, last_dw = 0xdeadbeefu;

	if (!d || !d->chip_detected || !d->bar0_lo || !d->pramin_wc || len == 0 ||
	    (phys_fb_off & 3u) || (len & 3u))
		return -EINVAL;
	if (phys_fb_off + len < phys_fb_off)
		return -EINVAL;
	if (d->fb_bytes && phys_fb_off + len > d->fb_bytes)
		return -ERANGE;

	while (done < len) {
		unsigned long flags;
		u64 addr = phys_fb_off + done;
		u64 win_base = addr & ~0xfffffULL;
		u32 win_off = (u32)(addr - win_base);
		u32 reg_val = (u32)(win_base >> 16);
		u64 win_avail = 0x100000ULL - win_off;
		u32 chunk = (u32)min_t(u64, len - done, min_t(u64, win_avail, 65536ULL));
		u32 rb;
		u64 t_chunk, hw_ns;

		spin_lock_irqsave(&d->pramin_lock, flags);
		t_chunk = ktime_get_ns();
		if (!d->pramin_win_valid || d->pramin_win_cur != reg_val) {
			u32 win_reg = d->chip.reg_pbus_bar0_window;
			mb();
			writel(reg_val, d->bar0_lo + win_reg);
			(void)readl(d->bar0_lo + win_reg);
			rmb();
			d->pramin_win_cur = reg_val;
			d->pramin_win_valid = true;
		}
		memset_io(d->pramin_wc + win_off, 0, chunk);
		mb();
		rb = readl(d->pramin_wc + ((win_off + chunk - 1u) & ~3u));
		rmb();
		hw_ns = ktime_get_ns() - t_chunk;
		spin_unlock_irqrestore(&d->pramin_lock, flags);

		/* Fail fast & quarantine if GPU FBHUB/PRI is wedged instead of spinning 65k slow chunks.
		 * Measure hardware elapsed time strictly inside pramin_lock so host scheduling/lock
		 * contention never causes spurious slice quarantine (Astra H6). */
		if (rb != 0u || hw_ns > 50000000ULL) {
			pr_err("vgpu_rs: phys_vram_zero abort at +0x%llx rb=0x%08x chunk_ms=%llu\n",
			       done, rb, hw_ns / 1000000ULL);
			return -EIO;
		}

		done += chunk;
		if ((done & 0xfffffULL) == 0)
			cond_resched();
	}

	/* Verify hardware completion via MMIO readback of first and last dwords. */
	vgpu_rs_phys_vram_rw(d, phys_fb_off, &first_dw, sizeof(first_dw), false);
	vgpu_rs_phys_vram_rw(d, phys_fb_off + len - 4ULL, &last_dw, sizeof(last_dw), false);
	if (first_dw != 0u || last_dw != 0u) {
		pr_err("vgpu_rs: physical VRAM scrub verify FAILED [0x%llx..0x%llx) first=0x%08x last=0x%08x\n",
		       phys_fb_off, phys_fb_off + len, first_dw, last_dw);
		return -EIO;
	}
	return 0;
}

static void kmod_init_boot_ops(struct vgpu_rs_dev *d,
			       struct vgpu_mmio_ops *mmio,
			       struct vgpu_clock_ops *clk,
			       struct vgpu_queue_ops *qops)
{
	mmio->ctx = d;
	mmio->read32 = kmod_mmio_read32;
	mmio->write32 = kmod_mmio_write32;
	clk->ctx = d;
	clk->wall_time_ns = kmod_wall_time_ns;
	clk->mono_us = kmod_mono_us;
	clk->delay_us = kmod_delay_us;
	qops->ctx = d;
	qops->submit = kmod_queue_submit;
	qops->poll_status = kmod_queue_poll_status;
}

static int alloc_log_chunk(struct pci_dev *pdev, struct dma_chunk *c, bool contig)
{
	int rc = chunk_alloc(pdev, c, VGPU_LOG_PAGES, contig);

	if (rc == 0)
		log_chunk_fill_pa_table(c);
	return rc;
}

static int kmod_wait_gsp_init_done(struct vgpu_rs_dev *d,
				   const struct vgpu_mmio_ops *mmio,
				   const struct vgpu_clock_ops *clk,
				   const struct vgpu_queue_ops *qops,
				   u32 app_version)
{
	u8 *rx_buf;
	int32_t rc;

	rx_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	if (!rx_buf)
		return -ENOMEM;
	WRITE_ONCE(d->boot_in_progress, true);
	rc = vgpu_boot_wait_init_done(&d->boot, mmio, clk, qops,
				      app_version, d->libos_args.dma,
				      rx_buf, VGPU_RX_BUF_SIZE);
	WRITE_ONCE(d->boot_in_progress, false);
	kvfree(rx_buf);
	return rc;
}

int vgpu_rs_host_raw_rpc(struct vgpu_rs_dev *d, u32 function,
			 const void *req, size_t req_len,
			 u32 *out_rpc_result,
			 void *out_reply, size_t out_cap,
			 size_t *out_reply_len)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	uint32_t res = 0;
	size_t rlen = 0;
	int32_t rc;

	if (!d || !d->gsp_booted || READ_ONCE(d->pf_fatal_reset) ||
	    !d->rpc_tx_buf || !d->rpc_rx_buf)
		return -ENODEV;
	kmod_init_boot_ops(d, &mmio, &clk, &qops);

	mutex_lock(&d->rpc_lock);
	if (READ_ONCE(d->pf_fatal_reset) || !d->gsp_booted) {
		mutex_unlock(&d->rpc_lock);
		return -ENODEV;
	}
	rc = vgpu_rm_raw_rpc(&d->boot, &mmio, &clk, &qops,
			     function, req, req_len,
			     d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
			     d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
			     &res, &rlen);
	if (rc == VGPU_OK) {
		if (out_rpc_result)
			*out_rpc_result = res;
		if (out_reply && out_cap > 0 && rlen > 0) {
			size_t copy_n = min_t(size_t, rlen, out_cap);
			memcpy(out_reply, d->rpc_rx_buf + 0x50u, copy_n);
			rlen = copy_n;
		}
		if (out_reply_len)
			*out_reply_len = rlen;
	}
	mutex_unlock(&d->rpc_lock);
	return rc;
}

int vgpu_rs_host_alloc_client(struct vgpu_rs_dev *d, u32 h_client,
			      u32 h_dev, u32 h_subdev)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	int rc;

	kmod_init_boot_ops(d, &mmio, &clk, &qops);
	mutex_lock(&d->rpc_lock);
	rc = vgpu_rm_alloc_host_client(&d->boot, &mmio, &clk, &qops,
				       d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
				       d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
				       h_client, h_dev, h_subdev);
	mutex_unlock(&d->rpc_lock);
	return rc;
}

int vgpu_rs_host_free_object(struct vgpu_rs_dev *d, u32 h_root,
			     u32 h_parent, u32 h_object)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	int rc;

	if (!d || !d->gsp_booted || READ_ONCE(d->pf_fatal_reset))
		return -ENODEV;
	kmod_init_boot_ops(d, &mmio, &clk, &qops);
	mutex_lock(&d->rpc_lock);
	if (READ_ONCE(d->pf_fatal_reset) || !d->gsp_booted) {
		mutex_unlock(&d->rpc_lock);
		return -ENODEV;
	}
	rc = vgpu_rm_free_object(&d->boot, &mmio, &clk, &qops,
				 d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
				 d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
				 h_root, h_parent, h_object);
	mutex_unlock(&d->rpc_lock);
	return rc;
}

/* Catastrophic hardware-backed DMA-stop escalation (Astra R9/R10 #10 & #11):
 * Called by the single PF stop leader after all siblings are quarantined & drained.
 * Disables PCIe Bus Master Enable, waits for PCI_EXP_DEVSTA_TRPND, executes PCIe
 * function reset, and records confirmed vs failed stop in d->pf_stop_state BEFORE
 * waking waiting siblings via d->pf_stop_done. On failure, sets d->boot_leaked=true
 * and leaves golden/boot staging protected (never authorizes forced #11 release). */
bool vgpu_rs_pf_emergency_stop_and_reset(struct vgpu_rs_dev *d, bool all_siblings_drained)
{
	int trpnd_ok, rst_rc;
	bool confirmed;
	unsigned long flags;

	if (!d || !d->pdev)
		return false;
	WRITE_ONCE(d->pf_fatal_reset, true);
	mutex_lock(&d->rpc_lock);
	pci_clear_master(d->pdev);
	trpnd_ok = pci_wait_for_pending_transaction(d->pdev);
	rst_rc = pci_reset_function(d->pdev);
	pci_clear_master(d->pdev);
	confirmed = (all_siblings_drained && trpnd_ok != 0 && rst_rc == 0);
	spin_lock_irqsave(&d->pf_stop_lock, flags);
	if (confirmed) {
		d->gsp_booted = false;
		d->pf_stop_state = VGPU_PF_STOP_CONFIRMED;
	} else {
		d->boot_leaked = true;
		d->pf_stop_state = VGPU_PF_STOP_FAILED;
	}
	complete_all(&d->pf_stop_done);
	spin_unlock_irqrestore(&d->pf_stop_lock, flags);
	mutex_unlock(&d->rpc_lock);
	pr_crit("vgpu_rs: EMERGENCY PF PCIe stop+reset finished (drained=%d trpnd_ok=%d rst_rc=%d confirmed=%d)\n",
		all_siblings_drained ? 1 : 0, trpnd_ok, rst_rc, confirmed ? 1 : 0);
	return confirmed;
}

static int run_teardown_if_needed(struct vgpu_rs_dev *d)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	int32_t rc;
	u32 wpr2_hi, rv;

	if (!d)
		return 0;
	kmod_init_boot_ops(d, &mmio, &clk, &qops);
	if (READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_FAILED) {
		d->boot_leaked = true;
		return -EIO;
	}
	if (READ_ONCE(d->pf_stop_state) == VGPU_PF_STOP_CONFIRMED || !d->gsp_booted)
		return 0;

	if (d->host_client && d->rpc_tx_buf && d->rpc_rx_buf) {
		int32_t frc = vgpu_rm_free_object(&d->boot, &mmio, &clk, &qops,
						  d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
						  d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
						  d->host_client, d->host_client,
						  d->host_client);
		pr_info("vgpu_rs: M4 pre-unload freed host client 0x%08x rc=%d\n",
			d->host_client, frc);
		d->host_client = 0;
		d->host_device = 0;
		d->host_subdevice = 0;
	}

	pr_info("vgpu_rs: M3.1 teardown starting (proto=%u state=%u)...\n",
		d->chip.boot_protocol, vgpu_boot_state(&d->boot));
	if (d->chip.boot_protocol == VGPU_BOOT_PROTO_BLACKWELL_FMC) {
		u8 *td_rx = d->rpc_rx_buf;
		u8 *tmp_rx = NULL;

		if (!td_rx) {
			tmp_rx = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
			td_rx = tmp_rx;
		}
		if (!td_rx) {
			rc = -ENOMEM;
		} else {
			rc = vgpu_boot_teardown_gb202(&d->boot, &mmio, &clk, &qops,
						      td_rx, VGPU_RX_BUF_SIZE);
		}
		kvfree(tmp_rx);
		wpr2_hi = kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi);
		rv = kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl);
		if (rc != VGPU_OK || ((wpr2_hi >> 4) & 0x0fffffffu) != 0 ||
		    (rv & BIT(7))) {
			pr_err("vgpu_rs: M3.1 GB202 teardown FAILED rc=%d WPR2_HI=0x%08x RISCV_CPUCTL=0x%08x; clearing master & leaking DMA\n",
			       rc, wpr2_hi, rv);
			pci_clear_master(d->pdev);
			d->boot_leaked = true;
			return rc ? rc : -EIO;
		}
		pr_info("vgpu_rs: M3.1 GB202 teardown CLEAN (WPR2_HI=0x%08x RISCV_CPUCTL=0x%08x state=%u)\n",
			wpr2_hi, rv, vgpu_boot_state(&d->boot));
		d->gsp_booted = false;
		/* GSP is no longer running, so it is safe to release the sysmem
		 * flush buffer (no-op on GB202, which never programs it). */
		free_flush_sysmem_buffer(d);
		return 0;
	}

	rc = vgpu_boot_teardown_dma(&d->boot, &mmio, &clk, &qops,
				    d->fwsec_sb_dma, d->fwsec_sb_size,
				    &d->fwsec_sb_brom,
				    d->booter_unload_dma, d->booter_unload_size,
				    &d->booter_unload_brom);
	wpr2_hi = kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi);
	rv = kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl);
	if (rc != VGPU_OK || ((wpr2_hi >> 4) & 0x0fffffffu) != 0 || (rv & BIT(7))) {
		pr_err("vgpu_rs: M3.1 teardown FAILED rc=%d WPR2_HI=0x%08x RISCV_CPUCTL=0x%08x; clearing master & leaking DMA to prevent UAF\n",
		       rc, wpr2_hi, rv);
		pci_clear_master(d->pdev);
		d->boot_leaked = true;
		return rc ? rc : -EIO;
	}

	pr_info("vgpu_rs: M3.1 teardown CLEAN (WPR2_HI=0x%08x RISCV_CPUCTL=0x%08x state=%u)\n",
		wpr2_hi, rv, vgpu_boot_state(&d->boot));
	d->gsp_booted = false;
	/* WPR2 is down and booter_unload succeeded: GSP is no longer running, so
	 * it is safe to release the sysmem flush buffer. */
	free_flush_sysmem_buffer(d);
	return 0;
}

static int run_m4_post_init(struct vgpu_rs_dev *d, u64 fb_bytes,
			    u64 wpr_nonwpr_hint)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	u64 wpr_nonwpr_start;
	u64 wpr_top;
	u64 usable_base = 0;
	u64 usable_size = 0;
	u32 r;
	struct vgpu_scrub_ticket t0;
	uint64_t f0 = 0;
	int32_t rc;

	kmod_init_boot_ops(d, &mmio, &clk, &qops);

	d->rpc_tx_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	d->rpc_rx_buf = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	if (!d->rpc_tx_buf || !d->rpc_rx_buf)
		return -ENOMEM;

	rc = vgpu_rm_probe_static_info(&d->boot, &mmio, &clk, &qops,
				       d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
				       d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
				       &d->static_info);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: M4 vgpu_rm_probe_static_info FAILED rc=%d\n", rc);
		return rc;
	}
	pr_info("vgpu_rs: M4 static info: gpu='%s' fb=%llu MiB bus=%ub l2=%u KiB bar1_pde=0x%llx bar2_pde=0x%llx rsvd=0x%llx int=0x%x/0x%x/0x%x\n",
		d->static_info.gpu_name, d->static_info.fb_length >> 20,
		d->static_info.fb_bus_width, d->static_info.l2_cache_size >> 10,
		d->static_info.bar1_pde_base, d->static_info.bar2_pde_base,
		d->static_info.fw_wpr_nonwpr_start,
		d->static_info.h_internal_client,
		d->static_info.h_internal_device,
		d->static_info.h_internal_subdevice);

	/* Cache raw fn 65 GspStaticConfigInfo reply for guest GET_GSP_STATIC_INFO patching */
	d->static_info_raw = kvzalloc(VGPU_RX_BUF_SIZE, GFP_KERNEL);
	if (d->static_info_raw) {
		u32 rres = 0;
		size_t rlen = 0;
		u8 *zreq = kvzalloc(4096, GFP_KERNEL);

		if (zreq) {
			if (vgpu_rs_host_raw_rpc(d, 65u, zreq, 1656u, &rres,
						 d->static_info_raw, VGPU_RX_BUF_SIZE - 0x100u,
						 &rlen) == VGPU_OK && rres == 0) {
				d->static_info_raw_len = rlen;
				pr_info("vgpu_rs: M6 cached raw GspStaticConfigInfo (%zu B)\n", rlen);
			}
			kvfree(zreq);
		}
	}

	rc = vgpu_rm_alloc_host_client(&d->boot, &mmio, &clk, &qops,
				       d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
				       d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
				       0xc1d00001u, 0x00800001u, 0x20800001u);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: M4 vgpu_rm_alloc_host_client FAILED rc=%d\n", rc);
		return rc;
	}
	d->host_client = 0xc1d00001u;
	d->host_device = 0x00800001u;
	d->host_subdevice = 0x20800001u;

	rc = vgpu_rm_get_fb_regions(&d->boot, &mmio, &clk, &qops,
				    d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
				    d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
				    d->host_client, d->host_subdevice,
				    &d->fb_regions);
	if (rc != VGPU_OK && d->static_info.h_internal_client &&
	    d->static_info.h_internal_subdevice) {
		pr_info("vgpu_rs: M4 FB_GET_FB_REGION_INFO on host client rc=%d, retrying on internal client 0x%x/0x%x\n",
			rc, d->static_info.h_internal_client,
			d->static_info.h_internal_subdevice);
		rc = vgpu_rm_get_fb_regions(&d->boot, &mmio, &clk, &qops,
					    d->rpc_tx_buf, VGPU_RX_BUF_SIZE,
					    d->rpc_rx_buf, VGPU_RX_BUF_SIZE,
					    d->static_info.h_internal_client,
					    d->static_info.h_internal_subdevice,
					    &d->fb_regions);
	}
	if (rc != VGPU_OK || d->fb_regions.num_regions == 0) {
		memset(&d->fb_regions, 0, sizeof(d->fb_regions));
		if (d->static_info_raw && d->static_info_raw_len >= 344u + 776u) {
			u32 num = get_unaligned_le32(d->static_info_raw + 344u);

			if (num > 16u)
				num = 16u;
			d->fb_regions.num_regions = num;
			for (r = 0; r < num; r++) {
				const u8 *e = d->static_info_raw + 344u + 8u + (size_t)r * 48u;
				d->fb_regions.regions[r].base = get_unaligned_le64(e + 0);
				d->fb_regions.regions[r].limit = get_unaligned_le64(e + 8);
				d->fb_regions.regions[r].reserved = get_unaligned_le64(e + 16);
				d->fb_regions.regions[r].support_compressed = e[28];
				d->fb_regions.regions[r].support_iso = e[29];
				d->fb_regions.regions[r].is_protected = e[30];
			}
		}
	}
	if (d->fb_regions.num_regions == 0) {
		pr_err("vgpu_rs: M4 FB region discovery returned 0 regions — refusing unsafe VRAM admission\n");
		return -EIO;
	}

	wpr_nonwpr_start = wpr_nonwpr_hint ? wpr_nonwpr_hint : d->static_info.fw_wpr_nonwpr_start;
	if (!wpr_nonwpr_start && d->wpr_meta.va)
		wpr_nonwpr_start = get_unaligned_le64((const u8 *)d->wpr_meta.va + 0x60u);
	if (!wpr_nonwpr_start || wpr_nonwpr_start >= fb_bytes) {
		pr_err("vgpu_rs: M4 invalid wpr_nonwpr_start=0x%llx (fb=0x%llx)\n",
		       wpr_nonwpr_start, fb_bytes);
		return -EIO;
	}
	wpr_top = wpr_nonwpr_start & ~((2ULL << 20) - 1ULL);

	pr_info("vgpu_rs: M4 FB regions (%u entries, wpr_nonwpr_start=0x%llx):\n",
		d->fb_regions.num_regions, wpr_nonwpr_start);
	for (r = 0; r < d->fb_regions.num_regions; r++) {
		const struct vgpu_fb_region *reg = &d->fb_regions.regions[r];
		u64 reg_end = (reg->limit < U64_MAX) ? reg->limit + 1ULL : reg->limit;

		pr_info("vgpu_rs:   region[%u]: [0x%llx..0x%llx] rsvd=0x%llx prot=%u comp=%u\n",
			r, reg->base, reg->limit, reg->reserved,
			reg->is_protected, reg->support_compressed);

		if (!reg->is_protected && reg_end > reg->base) {
			u64 cand_base = max_t(u64, reg->base, 2ULL << 20);
			u64 cand_end = min_t(u64, reg_end, wpr_top);

			cand_base = ALIGN(cand_base, 2ULL << 20);
			cand_end &= ~((2ULL << 20) - 1ULL);
			if (cand_end > cand_base && (cand_end - cand_base) > usable_size) {
				usable_base = cand_base;
				usable_size = cand_end - cand_base;
			}
		}
	}
	if (usable_size == 0) {
		pr_err("vgpu_rs: M4 no usable non-protected FB region below WPR 0x%llx\n",
		       wpr_top);
		return -ENOMEM;
	}

	d->fb_bytes = fb_bytes;
	d->usable_base = usable_base;
	d->usable_size = usable_size;

	d->fbheap = kvzalloc(vgpu_fbheap_storage_size(), GFP_KERNEL);
	d->hmap = kvzalloc(vgpu_handlemap_storage_size(), GFP_KERNEL);
	d->tmap = kvzalloc(vgpu_tokenmap_storage_size(), GFP_KERNEL);
	if (!d->fbheap || !d->hmap || !d->tmap)
		return -ENOMEM;

	rc = vgpu_fbheap_init(d->fbheap);
	if (rc == VGPU_OK)
		rc = vgpu_handlemap_init(d->hmap);
	if (rc == VGPU_OK)
		rc = vgpu_tokenmap_init(d->tmap);
	if (rc != VGPU_OK)
		return rc;

	rc = vgpu_fbheap_note_rm_alloc(d->fbheap, wpr_nonwpr_start,
				       fb_bytes - wpr_nonwpr_start);
	if (rc != VGPU_OK)
		return rc;
	for (r = 0; r < d->fb_regions.num_regions; r++) {
		const struct vgpu_fb_region *reg = &d->fb_regions.regions[r];
		u64 reg_end = (reg->limit < U64_MAX) ? reg->limit + 1ULL : reg->limit;

		if (reg->is_protected && reg_end > reg->base && reg->base < fb_bytes) {
			u64 rlen = min_t(u64, reg_end, fb_bytes) - reg->base;

			if (rlen > 0) {
				rc = vgpu_fbheap_note_rm_alloc(d->fbheap, reg->base, rlen);
				if (rc != VGPU_OK)
					return rc;
			}
		}
	}
	{
		u64 want_pool = (pci_resource_len(d->pdev, 1) >= (4ULL << 30) &&
				 usable_size >= (32ULL << 20))
				? (16ULL << 20)
				: (2ULL << 20);
		if (usable_size >= want_pool + (2ULL << 20)) {
			d->bar1_vram_pt_pool = usable_base + usable_size - want_pool;
			d->bar1_vram_pt_pool_size = want_pool;
			usable_size -= want_pool;
			rc = vgpu_fbheap_note_rm_alloc(d->fbheap, d->bar1_vram_pt_pool, want_pool);
			if (rc != VGPU_OK)
				return rc;
			if (vgpu_rs_phys_vram_zero(d, d->bar1_vram_pt_pool, want_pool) != 0) {
				pr_err("vgpu_rs: BAR1 VRAM PT pool (%llu MiB) scrub FAILED\n",
				       want_pool >> 20);
				return -EIO;
			}
		}
		if (usable_size >= (8ULL << 20)) {
			u64 gpool = 6ULL << 20;

			d->golden_vram_pa = usable_base + usable_size - gpool;
			d->golden_vram_size = gpool;
			usable_size -= gpool;
			rc = vgpu_fbheap_note_rm_alloc(d->fbheap, d->golden_vram_pa, gpool);
			if (rc != VGPU_OK)
				return rc;
			if (vgpu_rs_phys_vram_zero(d, d->golden_vram_pa, gpool) != 0) {
				pr_err("vgpu_rs: PF golden VRAM pool scrub FAILED\n");
				return -EIO;
			}
		}
	}
	d->usable_size = usable_size;
	d->rusd_va = dma_alloc_coherent(&d->pdev->dev, 4096, &d->rusd_dma, GFP_KERNEL);
	if (!d->rusd_va)
		return -ENOMEM;
	memset(d->rusd_va, 0, 4096);
	rc = vgpu_fbheap_build(d->fbheap, d->static_info.fb_length,
			       usable_base, usable_size);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: M4 vgpu_fbheap_build FAILED rc=%d\n", rc);
		return rc;
	}
	{
		u32 first = (u32)(usable_base >> 21);
		u32 rem = (u32)(usable_size >> 21);
		u32 scrubbed = 0;
		ktime_t t_start = ktime_get();

		while (rem > 0) {
			u32 batch = min_t(u32, rem, 2048u);
			u64 phys_off = (u64)first << 21;
			u64 byte_len = (u64)batch << 21;
			int zrc;

			rc = vgpu_fbheap_scrub_begin(d->fbheap, first, batch, &t0);
			if (rc == VGPU_OK)
				rc = vgpu_fbheap_scrub_submit(d->fbheap, &t0, &f0);
			if (rc != VGPU_OK) {
				pr_err("vgpu_rs: M4 FbHeap scrub begin/submit first=%u cnt=%u FAILED rc=%d\n",
				       first, batch, rc);
				return rc;
			}
			zrc = vgpu_rs_phys_vram_zero(d, phys_off, byte_len);
			rc = vgpu_fbheap_scrub_done(d->fbheap, &t0, f0,
						    zrc == 0 ? 1 : 0,
						    zrc == 0 ? 1 : 0);
			if (zrc != 0 || rc != VGPU_OK) {
				pr_err("vgpu_rs: M4 FbHeap physical scrub chunk first=%u cnt=%u FAILED zrc=%d rc=%d\n",
				       first, batch, zrc, rc);
				return zrc ? zrc : rc;
			}
			first += batch;
			rem -= batch;
			scrubbed += batch;
		}
		pr_info("vgpu_rs: M4 VERUS FbHeap READY: usable=%llu MiB (%u physically-zeroed 2 MiB blocks in %lld ms)\n",
			usable_size >> 20, scrubbed,
			ktime_ms_delta(ktime_get(), t_start));
	}

	if (d->chip.profile_id == VGPU_PROFILE_GA102_RTX3090 ||
	    d->chip.profile_id == VGPU_PROFILE_GA106_RTX3060 ||
	    d->chip.profile_id == VGPU_PROFILE_GB202_RTX5090) {
		rc = vgpu_rs_mdev_init(d);
		if (rc)
			return rc;
	} else {
		pr_info("vgpu_rs: host GSP-RM + Verus FbHeap READY on %s (unsupported mdev profile=%u)\n",
			pci_name(d->pdev), d->chip.profile_id);
	}
	return 0;
}

static int run_m3_1_gb202_boot(struct vgpu_rs_dev *d,
			       const struct firmware *fw_gsp,
			       const struct firmware *fw_bl,
			       const struct firmware *fw_fmc,
			       u64 fb_bytes)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	struct vgpu_elf_sections elf;
	struct vgpu_riscv_boot_desc bl_desc;
	struct vgpu_fmc_elf_sections fmc_sec;
	struct vgpu_system_info_params sys_params;
	u8 *sys_info_buf = NULL, *reg_buf = NULL;
	size_t sys_info_len = 0, reg_len = 0;
	u64 gsp_fw_heap_size = 135ULL << 20; /* 135 MiB for 32 GiB GB202 */
	u32 frts_sysmem_size = 0x100000u;    /* 1 MiB contiguous sysmem FRTS */
	int32_t rc;

	kmod_init_boot_ops(d, &mmio, &clk, &qops);

	/* 1. Parse GSP ELF (.fwsignature_gb20x), RISC-V bootloader, and ELF32 GSP-FMC. */
	rc = vgpu_fw_parse_elf_profile(d->chip.profile_id, fw_gsp->data, fw_gsp->size, &elf);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 vgpu_fw_parse_elf_profile failed rc=%d\n", rc);
		return rc;
	}
	rc = vgpu_fw_parse_bootloader(fw_bl->data, fw_bl->size, &bl_desc);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 vgpu_fw_parse_bootloader failed rc=%d\n", rc);
		return rc;
	}
	rc = vgpu_fw_parse_fmc_elf(fw_fmc->data, fw_fmc->size, &fmc_sec);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 vgpu_fw_parse_fmc_elf failed rc=%d\n", rc);
		return rc;
	}
	pr_info("vgpu_rs: GB202 M1 ELF .fwimage=0x%llx sig=0x%llx | BL v%u size=0x%x appVer=%u | FMC img=0x%x hash=%u pk=%u sig=%u\n",
		elf.fwimage_size, elf.sig_size, bl_desc.version, bl_desc.image_size,
		bl_desc.app_version, fmc_sec.image_size, fmc_sec.hash_size,
		fmc_sec.pubkey_size, fmc_sec.sig_size);

	/* 2. Allocate contiguous DMA buffers: wpr_meta, fmc_boot_params, libos_args,
	 *    gsp_args, bootloader, fmc_image, frts_sysmem, signature, radix3, logs, queue. */
	rc = chunk_alloc(d->pdev, &d->wpr_meta, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->fmc_boot_params, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->libos_args, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->gsp_args, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->fmc,
			 DIV_ROUND_UP(bl_desc.image_size, VGPU_PAGE_SIZE), true);
	if (rc)
		goto out_tmp;
	memcpy(d->fmc.va, fw_bl->data + bl_desc.image_off, bl_desc.image_size);

	rc = chunk_alloc(d->pdev, &d->fmc_image,
			 DIV_ROUND_UP(fmc_sec.image_size, VGPU_PAGE_SIZE), true);
	if (rc)
		goto out_tmp;
	memcpy(d->fmc_image.va, fw_fmc->data + fmc_sec.image_off, fmc_sec.image_size);

	rc = chunk_alloc(d->pdev, &d->frts_sysmem,
			 DIV_ROUND_UP(frts_sysmem_size, VGPU_PAGE_SIZE), true);
	if (rc)
		goto out_tmp;

	rc = chunk_alloc(d->pdev, &d->signature, 1, true);
	if (rc)
		goto out_tmp;
	memcpy(d->signature.va, fw_gsp->data + elf.sig_off, (size_t)elf.sig_size);

	rc = radix3_build(d->pdev, &d->radix3, fw_gsp->data + elf.fwimage_off,
			  elf.fwimage_size);
	if (rc)
		goto out_tmp;

	rc = alloc_log_chunk(d->pdev, &d->login, true);
	if (rc)
		goto out_tmp;
	rc = alloc_log_chunk(d->pdev, &d->logintr, true);
	if (rc)
		goto out_tmp;
	rc = alloc_log_chunk(d->pdev, &d->logrm, true);
	if (rc)
		goto out_tmp;
	rc = alloc_log_chunk(d->pdev, &d->logmnoc, true);
	if (rc)
		goto out_tmp;
	rc = alloc_log_chunk(d->pdev, &d->logkrnl, true);
	if (rc)
		goto out_tmp;

	rc = chunk_alloc(d->pdev, &d->notify_op_surf, 1, true);
	if (rc)
		goto out_tmp;

	rc = queue_init(d->pdev, &d->queue);
	if (rc)
		goto out_tmp;

	/* 3. Encode LibosArgs (all 5 LibOS3 log regions + RMARGS), GspArgs, GB202 WprMeta, FMC BootParams. */
	rc = vgpu_wpr_encode_libos_args_v3(chunk_page_dma(&d->login, 0),
					   chunk_page_dma(&d->logintr, 0),
					   chunk_page_dma(&d->logrm, 0),
					   chunk_page_dma(&d->logmnoc, 0),
					   chunk_page_dma(&d->logkrnl, 0),
					   d->gsp_args.dma,
					   d->libos_args.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;
	rc = vgpu_wpr_encode_gsp_args(chunk_page_dma(&d->queue, 0),
				      d->gsp_args.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;
	rc = vgpu_gb202_encode_wpr_meta(chunk_page_dma(&d->radix3.table, 0),
					elf.fwimage_size,
					d->fmc.dma, bl_desc.image_size,
					d->signature.dma, elf.sig_size,
					bl_desc.monitor_code_off,
					bl_desc.monitor_data_off,
					bl_desc.manifest_off,
					gsp_fw_heap_size,
					d->frts_sysmem.dma, VGPU_PAGE_SIZE,
					d->wpr_meta.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;
	rc = vgpu_gb202_encode_fmc_boot_params(d->wpr_meta.dma,
					      d->libos_args.dma,
					      d->fmc_boot_params.va,
					      VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;

	/* 4. Pre-boot RPCs: fn 72 (GB202 NV_EP_PCFGM = 0x92000 + NotifyOpSurf + SCI timer) + fn 73. */
	sys_info_buf = kzalloc(1024, GFP_KERNEL);
	reg_buf = kzalloc(2048, GFP_KERNEL);
	if (!sys_info_buf || !reg_buf) {
		rc = -ENOMEM;
		goto out_tmp;
	}
	fill_system_info_params(&sys_params, d->pdev);
	{
		struct vgpu_gb202_system_info_ext ext;
		u32 s_hi = kmod_mmio_read32(d, 0x00118f58u);
		u32 s_lo = kmod_mmio_read32(d, 0x00118f54u);
		u64 sec_ns = ((u64)s_hi << 32) | s_lo;
		u64 wall_ns = kmod_wall_time_ns(d);
		u64 tmr_off = (wall_ns > sec_ns) ? (wall_ns - sec_ns) : 0ULL;
		u32 devcap2 = 0;

		memset(&ext, 0, sizeof(ext));
		ext.notify_op_surf_dma = d->notify_op_surf.dma;
		if (!pcie_capability_read_dword(d->pdev, PCI_EXP_DEVCAP2, &devcap2)) {
			if (devcap2 & PCI_EXP_DEVCAP2_ATOMIC_COMP32)
				ext.pcie_atomics_cpl_cap_mask |= 0x03u;
			if (devcap2 & PCI_EXP_DEVCAP2_ATOMIC_COMP64)
				ext.pcie_atomics_cpl_cap_mask |= 0x0cu;
			if (devcap2 & PCI_EXP_DEVCAP2_ATOMIC_COMP128)
				ext.pcie_atomics_cpl_cap_mask |= 0x30u;
		}
		if (boot_cpu_has(X86_FEATURE_HYPERVISOR)) {
			ext.hypervisor_type = 3u; /* OS_HYPERVISOR_KVM */
			ext.b_is_passthru = 1u;
		}
		ext.b_clock_boost_supported = 0u;
		rc = vgpu_wpr_encode_gb202_system_info(&sys_params, tmr_off, &ext,
						       sys_info_buf, 1024, &sys_info_len);
		if (rc != VGPU_OK)
			goto err_hw;
	}
	rc = vgpu_wpr_encode_gb202_registry(reg_buf, 2048, &reg_len);
	if (rc != VGPU_OK)
		goto err_hw;

	rc = vgpu_boot_preboot_rpcs(&d->boot, &mmio, &clk, &qops,
				    sys_info_buf, sys_info_len,
				    reg_buf, reg_len);
	kfree(sys_info_buf);
	kfree(reg_buf);
	sys_info_buf = NULL;
	reg_buf = NULL;
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 preboot RPCs FAILED rc=%d\n", rc);
		goto out_tmp;
	}
	pr_info("vgpu_rs: GB202 preboot SCI timer + fn72 (%zu B, pcfgm=0x92000) + fn73 (%zu B) queued\n",
		sys_info_len, reg_len);

	/* 5. Stage 3d: FSP Chain-of-Trust -> GSP-FMC boot!
	 * Linux OpenRM sets PDB_PROP_KFSP_DISABLE_FRTS_SYSMEM = NV_TRUE (vidmem FRTS only). */
	d->gsp_booted = true;
	dma_wmb();
	rc = vgpu_boot_gb202_fsp_cot(&d->boot, &mmio, &clk,
				     d->fmc_image.dma,
				     0ULL, 0u,
				     d->fmc_boot_params.dma,
				     bl_desc.app_version,
				     fw_fmc->data + fmc_sec.hash_off, fmc_sec.hash_size,
				     fw_fmc->data + fmc_sec.pubkey_off, fmc_sec.pubkey_size,
				     fw_fmc->data + fmc_sec.sig_off, fmc_sec.sig_size);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 FSP-COT boot FAILED rc=%d MB0=0x%08x HWCFG2=0x%08x RISCV=0x%08x WPR2_LO=0x%08x WPR2_HI=0x%08x\n",
		       rc, kmod_mmio_read32(d, 0x110040u),
		       kmod_mmio_read32(d, 0x1100f4u),
		       kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl),
		       kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		       kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));
		goto err_hw;
	}
	pr_info("vgpu_rs: GB202 FSP-COT PASS! RISCV_CPUCTL=0x%08x WPR2_LO=0x%08x WPR2_HI=0x%08x\n",
		kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));

	/* Ring GSP command queue doorbell now that PRIV target mask is unlocked
	 * so GSP-RM drains the pre-queued fn72 + fn73 messages. */
	kmod_mmio_write32(d, 0x00110c00u, 0u);

	/* 6. Stage 3e: Wait for GSP-RM EV_INIT_DONE! */
	rc = kmod_wait_gsp_init_done(d, &mmio, &clk, &qops, bl_desc.app_version);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: GB202 Stage 3e INIT_DONE FAILED rc=%d state=%u RISCV=0x%08x MB0=0x%08x\n",
		       rc, vgpu_boot_state(&d->boot),
		       kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl),
		       kmod_mmio_read32(d, 0x110040u));
		goto err_hw;
	}
	pr_info("vgpu_rs: M1 GB202 570.144 GSP-RM INIT_DONE PASS on %s (state=%u WPR2_LO=0x%08x WPR2_HI=0x%08x)\n",
		pci_name(d->pdev), vgpu_boot_state(&d->boot),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));

	/* 7. M4: Static info, host client, FB regions, Verus FbHeap! */
	rc = run_m4_post_init(d, fb_bytes, 0ULL);
	if (rc)
		goto err_hw;
	return 0;

err_hw:
	kfree(sys_info_buf);
	kfree(reg_buf);
	run_teardown_if_needed(d);
out_tmp:
	free_boot_staging(d);
	return rc;
}

static int run_m3_1_full_boot(struct vgpu_rs_dev *d,
			      const struct firmware *fw_gsp,
			      const struct firmware *fw_bl,
			      const struct firmware *fw_load,
			      const struct firmware *fw_unload,
			      u64 fb_bytes)
{
	struct vgpu_mmio_ops mmio;
	struct vgpu_clock_ops clk;
	struct vgpu_queue_ops qops;
	struct vgpu_elf_sections elf;
	struct vgpu_riscv_boot_desc bl_desc;
	struct vgpu_wpr_layout wpr;
	struct vgpu_fwsec_v3_desc fwsec_desc;
	struct vgpu_system_info_params sys_params;
	u8 *rom_buf = NULL;
	u8 *sys_info_buf = NULL, *reg_buf = NULL;
	u32 rom_len = 0, gsp_fuse_raw, gsp_fuse_ver = 0, sec2_fuse_ver = 0;
	u32 load_sig_idx = 0, unload_sig_idx = 0;
	size_t sys_info_len = 0, reg_len = 0;
	int32_t rc;

	kmod_init_boot_ops(d, &mmio, &clk, &qops);

	/* 1. Parse ELF (.fwimage + .fwsignature_ga10x) & bootloader desc in Rust. */
	rc = vgpu_fw_parse_elf(fw_gsp->data, fw_gsp->size, &elf);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_fw_parse_elf failed rc=%d\n", rc);
		return rc;
	}
	rc = vgpu_fw_parse_bootloader(fw_bl->data, fw_bl->size, &bl_desc);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_fw_parse_bootloader failed rc=%d\n", rc);
		return rc;
	}
	rc = vgpu_boot_wpr_layout(&d->boot, fb_bytes, bl_desc.image_size,
				  elf.fwimage_size, &wpr);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_boot_wpr_layout failed rc=%d\n", rc);
		return rc;
	}
	pr_info("vgpu_rs: M3.1 ELF .fwimage=0x%llx sig=0x%llx | BL v%u size=0x%x appVer=%u (code=0x%x data=0x%x man=0x%x)\n",
		elf.fwimage_size, elf.sig_size, bl_desc.version,
		bl_desc.image_size, bl_desc.app_version,
		bl_desc.monitor_code_off, bl_desc.monitor_data_off,
		bl_desc.manifest_off);
	pr_info("vgpu_rs: M3.1 WPR2=[0x%llx..0x%llx) heap=0x%llx (%llu MiB) fw=0x%llx bl=0x%llx frts=0x%llx\n",
		wpr.wpr_start, wpr.wpr_end, wpr.wpr_heap_size,
		wpr.wpr_heap_size >> 20, wpr.fwimage_offset,
		wpr.bootloader_offset, wpr.frts_offset);

	/* 1b. Program the host GPU sysmem flush buffer BEFORE any GSP start (bus
	 * mastering is already enabled; this is before FWSEC-FRTS / booter load).
	 * GA102/GA106 GSP-RM normally programs these registers itself; without it
	 * the GPU's periodic flush reads IOVA 0 and faults under a translated
	 * IOMMU domain.  GB202 programs its own FBHUB flush regs, so this is
	 * GA10x-only (run_m3_1_full_boot is never reached on GB202). */
	rc = program_flush_sysmem_buffer(d);
	if (rc)
		goto out_tmp;

	/* 2. Read VBIOS PROM & locate FWSEC V3 in Rust. */
	rom_buf = vzalloc(VGPU_PROM_MAX_BYTES);
	if (!rom_buf)
		return -ENOMEM;
	rc = vgpu_fw_read_vbios_fwsec(&mmio, rom_buf, VGPU_PROM_MAX_BYTES,
				      &rom_len, &fwsec_desc);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_fw_read_vbios_fwsec failed rc=%d\n", rc);
		goto out_tmp;
	}
	pr_info("vgpu_rs: M3.1 VBIOS PROM len=0x%x FWSEC V3 app=0x%x img=0x%x ucode=%u engMask=0x%x sigs=%u vers=0x%x\n",
		rom_len, fwsec_desc.app_id, fwsec_desc.image_size,
		fwsec_desc.ucode_id, fwsec_desc.engine_id_mask,
		fwsec_desc.sig_count, fwsec_desc.sig_versions);

	/* 3. Stage FWSEC-FRTS and FWSEC-SB in DMA coherent memory. */
	if (fwsec_desc.ucode_id < 1 || fwsec_desc.ucode_id > 16) {
		rc = -EINVAL;
		goto out_tmp;
	}
	gsp_fuse_raw = kmod_mmio_read32(d, d->chip.reg_gsp_ucode_fuse0 +
					4u * (fwsec_desc.ucode_id - 1u));
	d->fwsec_frts_size = fwsec_desc.image_size;
	d->fwsec_frts_va = dma_alloc_coherent(&d->pdev->dev, d->fwsec_frts_size,
					      &d->fwsec_frts_dma, GFP_KERNEL);
	d->fwsec_sb_size = fwsec_desc.image_size;
	d->fwsec_sb_va = dma_alloc_coherent(&d->pdev->dev, d->fwsec_sb_size,
					    &d->fwsec_sb_dma, GFP_KERNEL);
	if (!d->fwsec_frts_va || !d->fwsec_sb_va) {
		rc = -ENOMEM;
		goto out_tmp;
	}
	rc = vgpu_fw_stage_fwsec_v3(rom_buf, rom_len, &fwsec_desc, gsp_fuse_raw,
				    wpr.frts_offset, 0, d->fwsec_frts_va,
				    d->fwsec_frts_size, &d->fwsec_frts_brom);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: stage FWSEC-FRTS failed rc=%d (fuse_raw=0x%08x)\n",
		       rc, gsp_fuse_raw);
		goto out_tmp;
	}
	rc = vgpu_fw_stage_fwsec_v3(rom_buf, rom_len, &fwsec_desc, gsp_fuse_raw,
				    wpr.frts_offset, 1, d->fwsec_sb_va,
				    d->fwsec_sb_size, &d->fwsec_sb_brom);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: stage FWSEC-SB failed rc=%d\n", rc);
		goto out_tmp;
	}
	d->vbios_rom = rom_buf;
	d->vbios_len = rom_len;
	rom_buf = NULL;

	/* 4. Stage Booter Load & Booter Unload HS images in DMA coherent memory. */
	rc = stage_booter_dma(d, fw_load, &d->booter_load_va,
			      &d->booter_load_dma, &d->booter_load_size,
			      &d->booter_load_brom, &load_sig_idx);
	if (rc)
		goto out_tmp;
	rc = stage_booter_dma(d, fw_unload, &d->booter_unload_va,
			      &d->booter_unload_dma, &d->booter_unload_size,
			      &d->booter_unload_brom, &unload_sig_idx);
	if (rc)
		goto out_tmp;
	pr_info("vgpu_rs: M3.1 staged booter_load (sig[%u]) & booter_unload (sig[%u])\n",
		load_sig_idx, unload_sig_idx);

	/* 5. Allocate boot args, FMC, signature, Radix3, logs, and 129-page queue. */
	rc = chunk_alloc(d->pdev, &d->wpr_meta, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->libos_args, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->gsp_args, 1, true);
	if (rc)
		goto out_tmp;
	rc = chunk_alloc(d->pdev, &d->fmc,
			 DIV_ROUND_UP(bl_desc.image_size, VGPU_PAGE_SIZE), true);
	if (rc)
		goto out_tmp;
	memcpy(d->fmc.va, fw_bl->data + bl_desc.image_off, bl_desc.image_size);

	rc = chunk_alloc(d->pdev, &d->signature, 1, true);
	if (rc)
		goto out_tmp;
	memcpy(d->signature.va, fw_gsp->data + elf.sig_off, (size_t)elf.sig_size);

	rc = radix3_build(d->pdev, &d->radix3, fw_gsp->data + elf.fwimage_off,
			  elf.fwimage_size);
	if (rc)
		goto out_tmp;

	rc = alloc_log_chunk(d->pdev, &d->login, false);
	if (rc)
		goto out_tmp;
	rc = alloc_log_chunk(d->pdev, &d->logrm, false);
	if (rc)
		goto out_tmp;

	rc = queue_init(d->pdev, &d->queue);
	if (rc)
		goto out_tmp;

	/* 6. Encode GspFwWprMeta, LibosArgs, and GspArgs in Rust. */
	rc = vgpu_wpr_encode_libos_args(chunk_page_dma(&d->login, 0),
					chunk_page_dma(&d->logrm, 0),
					d->gsp_args.dma,
					d->libos_args.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;
	rc = vgpu_wpr_encode_gsp_args(chunk_page_dma(&d->queue, 0),
				      d->gsp_args.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;
	rc = vgpu_wpr_encode_meta(&wpr,
				  chunk_page_dma(&d->radix3.table, 0),
				  elf.fwimage_size,
				  d->fmc.dma, bl_desc.image_size,
				  d->signature.dma, elf.sig_size,
				  bl_desc.monitor_code_off,
				  bl_desc.monitor_data_off,
				  bl_desc.manifest_off,
				  d->wpr_meta.va, VGPU_PAGE_SIZE);
	if (rc != VGPU_OK)
		goto out_tmp;

	/* 7. Stage 3c: FWSEC-FRTS (brings WPR2 up). */
	d->gsp_booted = true;
	rc = vgpu_boot_fwsec_frts_dma(&d->boot, &mmio, &clk,
				      d->fwsec_frts_dma, d->fwsec_frts_size,
				      &d->fwsec_frts_brom, &gsp_fuse_ver);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: Stage 3c FWSEC-FRTS FAILED rc=%d WPR2_LO=0x%08x WPR2_HI=0x%08x\n",
		       rc, kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		       kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));
		goto err_hw;
	}
	pr_info("vgpu_rs: Stage 3c FWSEC-FRTS PASS (gsp_fuse=%u WPR2_LO=0x%08x WPR2_HI=0x%08x)\n",
		gsp_fuse_ver, kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));

	/* 8. Pre-boot PTIMER + fn 72 (GspSystemInfo) + fn 73 (SET_REGISTRY). */
	sys_info_buf = kzalloc(1024, GFP_KERNEL);
	reg_buf = kzalloc(2048, GFP_KERNEL);
	if (!sys_info_buf || !reg_buf) {
		rc = -ENOMEM;
		goto err_hw;
	}
	fill_system_info_params(&sys_params, d->pdev);
	rc = vgpu_wpr_encode_system_info(&sys_params, sys_info_buf, 1024,
					 &sys_info_len);
	if (rc != VGPU_OK)
		goto err_hw;
	rc = vgpu_wpr_encode_default_registry(reg_buf, 2048, &reg_len);
	if (rc != VGPU_OK)
		goto err_hw;

	rc = vgpu_boot_preboot_rpcs(&d->boot, &mmio, &clk, &qops,
				    sys_info_buf, sys_info_len,
				    reg_buf, reg_len);
	kfree(sys_info_buf);
	kfree(reg_buf);
	sys_info_buf = NULL;
	reg_buf = NULL;
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: preboot RPCs FAILED rc=%d\n", rc);
		goto err_hw;
	}
	pr_info("vgpu_rs: preboot PTIMER + fn72 (%zu B) + fn73 (%zu B) queued\n",
		sys_info_len, reg_len);

	/* 9. Stage 3d: Booter Load on SEC2 -> GSP RISC-V active. */
	rc = vgpu_boot_booter_load_dma(&d->boot, &mmio, &clk,
				       bl_desc.app_version,
				       d->libos_args.dma, d->wpr_meta.dma,
				       d->booter_load_dma, d->booter_load_size,
				       &d->booter_load_brom, &sec2_fuse_ver);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: Stage 3d Booter Load FAILED rc=%d RISCV=0x%08x\n",
		       rc, kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl));
		goto err_hw;
	}
	pr_info("vgpu_rs: Stage 3d Booter Load PASS (sec2_fuse=%u RISCV_CPUCTL=0x%08x)\n",
		sec2_fuse_ver, kmod_mmio_read32(d, d->chip.reg_gsp_riscv_cpuctl));

	/* 10. Stage 3e: RUN_CPU_SEQUENCER + CORE_RESUME -> INIT_DONE. */
	rc = kmod_wait_gsp_init_done(d, &mmio, &clk, &qops, bl_desc.app_version);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: Stage 3e INIT_DONE FAILED rc=%d state=%u\n",
		       rc, vgpu_boot_state(&d->boot));
		goto err_hw;
	}

	pr_info("vgpu_rs: M3.1 %s 570.144 GSP-RM INIT_DONE PASS on %s (state=%u WPR2_LO=0x%08x WPR2_HI=0x%08x)\n",
		kmod_chip_name(d->chip.profile_id),
		pci_name(d->pdev), vgpu_boot_state(&d->boot),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_lo),
		kmod_mmio_read32(d, d->chip.reg_wpr2_addr_hi));

	/* 11. M4: Live host RM probe + root client + FB region discovery + Verus FbHeap. */
	rc = run_m4_post_init(d, fb_bytes, wpr.non_wpr_heap_offset);
	if (rc)
		goto err_hw;
	return 0;

err_hw:
	kfree(sys_info_buf);
	kfree(reg_buf);
	run_teardown_if_needed(d);
out_tmp:
	vfree(rom_buf);
	free_boot_staging(d);
	return rc;
}

/* -------------------------------------------------------------------------
 * PCI claim / probe / release
 * ------------------------------------------------------------------------- */

static void power_lock_dev(struct pci_dev *p)
{
	if (!p)
		return;
	pci_d3cold_disable(p);
	pm_runtime_get_sync(&p->dev);
	pci_set_power_state(p, PCI_D0);
}

static void power_unlock_dev(struct pci_dev *p)
{
	if (!p)
		return;
	pm_runtime_put_sync(&p->dev);
	pci_d3cold_enable(p);
}

static int parse_bdf(const char *s, int *dom, unsigned int *bus,
		     unsigned int *dev, unsigned int *fn)
{
	if (!s || !s[0])
		return -EINVAL;
	if (sscanf(s, "%x:%x:%x.%x", dom, bus, dev, fn) == 4)
		return 0;
	*dom = 0;
	if (sscanf(s, "%x:%x.%x", bus, dev, fn) == 3)
		return 0;
	return -EINVAL;
}

/* Attempt native Linux PCIe Resizable BAR expansion of PF BAR1 from 256 MiB
 * to 8 GiB (order 13, supporting 24 x 256 MiB full-BAR1 EPT slots) with clean
 * fallback to 4 GiB (order 12, 14 x 256 MiB) or existing 256 MiB. Runs BEFORE
 * pci_enable_device() while memory decoding is off. */
static void vgpu_rs_try_rebar_bar1(struct pci_dev *pdev)
{
	static const int target_orders[] = { 13, 12 }; /* 8 GiB, 4 GiB */
	resource_size_t cur_len;
	u64 sizes_mask;
	u16 cmd = 0;
	int i;

	if (!rebar_bar1 || !pdev)
		return;

	cur_len = pci_resource_len(pdev, 1);
	if (cur_len >= (8ULL << 30)) {
		pr_info("vgpu_rs: %s PF BAR1 already %llu MiB (native ReBAR active)\n",
			pci_name(pdev), (u64)cur_len >> 20);
		return;
	}

	sizes_mask = pci_rebar_get_possible_sizes(pdev, 1);
	if (!sizes_mask) {
		pr_info("vgpu_rs: %s PF BAR1 does not advertise PCIe Resizable BAR — keeping %llu MiB\n",
			pci_name(pdev), (u64)cur_len >> 20);
		return;
	}

	for (i = 0; i < ARRAY_SIZE(target_orders); i++) {
		int order = target_orders[i];
		resource_size_t want_len = (resource_size_t)1ULL << (order + 20);
		int rc;

		if (cur_len >= want_len)
			return;
		if (!(sizes_mask & BIT_ULL(order)))
			continue;

		pci_read_config_word(pdev, PCI_COMMAND, &cmd);
		if (cmd & PCI_COMMAND_MEMORY)
			pci_write_config_word(pdev, PCI_COMMAND, cmd & ~PCI_COMMAND_MEMORY);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		rc = pci_resize_resource(pdev, 1, order, 0);
#else
		if (pdev->resource[1].parent)
			pci_release_resource(pdev, 1);
		if (pdev->resource[3].parent &&
		    (pci_resource_flags(pdev, 3) & IORESOURCE_PREFETCH))
			pci_release_resource(pdev, 3);
		rc = pci_resize_resource(pdev, 1, order);
		pci_assign_unassigned_bus_resources(pdev->bus);
#endif
		if (cmd & PCI_COMMAND_MEMORY)
			pci_write_config_word(pdev, PCI_COMMAND, cmd);

		if (rc == 0 && pci_resource_len(pdev, 1) >= want_len) {
			pr_info("vgpu_rs: %s native PF ReBAR resized BAR1 %llu MiB -> %llu MiB (order=%d, phys=%pa)\n",
				pci_name(pdev), (u64)cur_len >> 20,
				(u64)pci_resource_len(pdev, 1) >> 20,
				order, &pdev->resource[1].start);
			return;
		}
		pr_warn("vgpu_rs: %s native PF ReBAR order=%d (%llu MiB) failed rc=%d (cur=%llu MiB), trying fallback\n",
			pci_name(pdev), order, (u64)want_len >> 20, rc,
			(u64)pci_resource_len(pdev, 1) >> 20);
	}
}

/* Side-effect-free identity check: config space / pci_dev fields only, no BAR
 * access, no power or driver state changes. Runs BEFORE the power-lock and
 * driver detach so a wrong or busy target is refused without touching it. */
static void snapshot_bound_driver(struct pci_dev *pdev, char *drvname,
				  size_t len)
{
	const struct device_driver *drv;

	drvname[0] = '\0';
	device_lock(&pdev->dev);
	drv = pdev->dev.driver;
	if (drv && drv->name)
		strscpy(drvname, drv->name, len);
	device_unlock(&pdev->dev);
}

static int check_target_identity(struct pci_dev *pdev)
{
	char drvname[16];

	if (pdev->vendor != PCI_VENDOR_ID_NVIDIA) {
		pr_err("vgpu_rs: %s vendor 0x%04x is not NVIDIA (0x10de)\n",
		       pci_name(pdev), pdev->vendor);
		return -ENODEV;
	}
	if (pdev->device != 0x2204 && pdev->device != 0x2504 &&
	    pdev->device != 0x2b85) {
		pr_err("vgpu_rs: %s device 0x%04x unsupported (need GA102 0x2204, GA106 0x2504, or GB202 0x2b85)\n",
		       pci_name(pdev), pdev->device);
		return -ENODEV;
	}
	if (PCI_FUNC(pdev->devfn) != 0) {
		pr_err("vgpu_rs: %s is function %u; only function 0 is claimable\n",
		       pci_name(pdev), PCI_FUNC(pdev->devfn));
		return -ENODEV;
	}
	if (pci_num_vf(pdev) != 0) {
		pr_err("vgpu_rs: %s has %u SR-IOV VFs enabled; disable SR-IOV first\n",
		       pci_name(pdev), pci_num_vf(pdev));
		return -EBUSY;
	}
	snapshot_bound_driver(pdev, drvname, sizeof(drvname));
	if (drvname[0] && strcmp(drvname, "vfio-pci") != 0) {
		pr_err("vgpu_rs: %s bound to %s; stop the %s stack first\n",
		       pci_name(pdev), drvname, drvname);
		return -EBUSY;
	}
	return 0;
}

static int probe_target_gpu(struct vgpu_rs_dev *d)
{
	struct vgpu_mmio_ops mmio = {
		.ctx = d,
		.read32 = kmod_mmio_read32,
		.write32 = kmod_mmio_write32,
	};
	const struct firmware *fw_gsp = NULL, *fw_bl = NULL;
	const struct firmware *fw_load = NULL, *fw_unload = NULL, *fw_fmc = NULL;
	struct vgpu_chip_probe_v1 cprobe;
	struct vgpu_chip_info_v1 cinfo;
	struct vgpu_chip_fw_paths_v1 fw_paths;
	struct vgpu_wpr_layout wpr;
	void __iomem *id_map = NULL;
	resource_size_t bar0_phys = 0;
	resource_size_t bar0_len = 0;
	uint32_t boot0 = 0;
	uint32_t fb_mb, lmr, gfw, dbg, gsp_fuse, sec2_fuse;
	uint64_t fb_bytes;
	int rc;

	/* PR #5: Temporarily enable memory decoding and map ONLY the 4 KiB
	 * BAR0 identity page to read BOOT_0 + BOOT_42, then immediately
	 * unmap, release, and disable BEFORE any BAR1 ReBAR resize, permanent
	 * BAR0 mapping, DMA mask setup, bus mastering, or firmware loads. */
	bar0_len = pci_resource_len(d->pdev, 0);
	if (bar0_len < VGPU_BAR0_ID_PROBE_LEN) {
		pr_err("vgpu_rs: %s BAR0 length 0x%llx too small for identity probe\n",
		       pci_name(d->pdev), (u64)bar0_len);
		return -EINVAL;
	}
	rc = pci_enable_device(d->pdev);
	if (rc)
		return rc;
	rc = pci_request_region(d->pdev, 0, "vgpu_rs_bar0_id");
	if (rc) {
		pci_disable_device(d->pdev);
		return rc;
	}
	id_map = ioremap(pci_resource_start(d->pdev, 0), VGPU_BAR0_ID_PROBE_LEN);
	if (!id_map) {
		pci_release_region(d->pdev, 0);
		pci_disable_device(d->pdev);
		return -ENOMEM;
	}
	memset(&cprobe, 0, sizeof(cprobe));
	memset(&cinfo, 0, sizeof(cinfo));
	memset(&fw_paths, 0, sizeof(fw_paths));
	cprobe.pci_vendor = d->pdev->vendor;
	cprobe.pci_device = d->pdev->device;
	cprobe.boot0_state = VGPU_REG_STATE_VALID;
	cprobe.boot0_raw = ioread32(id_map + REG_PMC_BOOT_0_PROBE);
	cprobe.boot42_state = VGPU_REG_STATE_VALID;
	cprobe.boot42_raw = ioread32(id_map + REG_PMC_BOOT_42_PROBE);
	iounmap(id_map);
	pci_release_region(d->pdev, 0);
	pci_disable_device(d->pdev);

	rc = vgpu_chip_detect_v1(&cprobe, &cinfo);
	if (rc != VGPU_OK || cinfo.profile_id == VGPU_PROFILE_NONE) {
		pr_err("vgpu_rs: %s silicon identity rejected (pci=%04x:%04x boot0=0x%08x boot42=0x%08x rc=%d)\n",
		       pci_name(d->pdev), cprobe.pci_vendor, cprobe.pci_device,
		       cprobe.boot0_raw, cprobe.boot42_raw, rc);
		return rc != VGPU_OK ? rc : -EOPNOTSUPP;
	}
	if (bar0_len < cinfo.bar0_min_size ||
	    cinfo.reg_pramin_base < 4u ||
	    cinfo.pramin_size < 0x100000u ||
	    cinfo.reg_pbus_bar0_window > cinfo.reg_pramin_base - 4u ||
	    cinfo.reg_pramin_base >= cinfo.bar0_min_size ||
	    cinfo.pramin_size >= cinfo.bar0_min_size - cinfo.reg_pramin_base ||
	    cinfo.reg_pramin_base >= bar0_len ||
	    cinfo.pramin_size >= bar0_len - cinfo.reg_pramin_base) {
		pr_err("vgpu_rs: %s BAR0 length 0x%llx incompatible with descriptor (min=0x%x pramin=0x%x+0x%x)\n",
		       pci_name(d->pdev), (u64)bar0_len, cinfo.bar0_min_size,
		       cinfo.reg_pramin_base, cinfo.pramin_size);
		return -EINVAL;
	}
	rc = vgpu_chip_fw_paths_v1(cinfo.fw_manifest_id, &fw_paths);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: %s firmware manifest %u unsupported rc=%d\n",
		       pci_name(d->pdev), cinfo.fw_manifest_id, rc);
		return rc;
	}
	/* Publish validated static chip descriptor once after detection succeeds. */
	d->chip = cinfo;
	d->chip_detected = true;

	/* Only an accepted descriptor with ReBAR support advances to BAR1 resize. */
	if (d->chip.supports_rebar_bar1)
		vgpu_rs_try_rebar_bar1(d->pdev);

	rc = pci_enable_device(d->pdev);
	if (rc)
		return rc;
	d->dev_enabled = true;

	rc = pci_request_region(d->pdev, 0, "vgpu_rs_bar0");
	if (rc)
		return rc;
	d->region_req = true;

	bar0_phys = pci_resource_start(d->pdev, 0);
	bar0_len = pci_resource_len(d->pdev, 0);
	if (bar0_len < d->chip.bar0_min_size ||
	    d->chip.reg_pramin_base >= bar0_len ||
	    d->chip.pramin_size >= bar0_len - d->chip.reg_pramin_base) {
		pr_err("vgpu_rs: %s unexpected post-ReBAR BAR0 length 0x%llx\n",
		       pci_name(d->pdev), (u64)bar0_len);
		return -EINVAL;
	}
	d->bar0_lo = ioremap(bar0_phys, d->chip.reg_pramin_base);
	d->pramin_wc = ioremap_wc(bar0_phys + d->chip.reg_pramin_base,
				  d->chip.pramin_size);
	if (!d->pramin_wc)
		d->pramin_wc = ioremap(bar0_phys + d->chip.reg_pramin_base,
				       d->chip.pramin_size);
	d->bar0_hi = ioremap(bar0_phys + d->chip.reg_pramin_base + d->chip.pramin_size,
			     bar0_len - (d->chip.reg_pramin_base + d->chip.pramin_size));
	if (!d->bar0_lo || !d->pramin_wc || !d->bar0_hi)
		return -ENOMEM;

	/* Constrain IOMMU IOVAs to profile dma_mask_bits (40 bits on GA102): fits
	 * inside every 40-bit (GP_BASE/PB/RAMIN) and 47-bit (GMMU V2 SYS_MEM)
	 * hardware field under multi-VM load. */
	rc = dma_set_mask_and_coherent(&d->pdev->dev, DMA_BIT_MASK(d->chip.dma_mask_bits));
	if (rc)
		return rc;

	/* Rule #2: check clean board via Rust FSM BEFORE pci_set_master(). */
	rc = vgpu_boot_init_profile(&d->boot, d->chip.profile_id);
	if (rc != VGPU_OK)
		return rc;
	rc = vgpu_boot_check_clean(&d->boot, &mmio, &boot0);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: vgpu_boot_check_clean FAILED rc=%d\n", rc);
		return rc;
	}

	/* Rule #5: restore bus mastering after clean-board check. */
	pci_set_master(d->pdev);

	lmr = d->chip.reg_local_memory_range ? kmod_mmio_read32(d, d->chip.reg_local_memory_range) : 0;
	fb_mb = kmod_mmio_read32(d, d->chip.reg_usable_fb_size_mb);
	gfw = kmod_mmio_read32(d, d->chip.reg_gfw_boot_progress);
	dbg = kmod_mmio_read32(d, d->chip.reg_fuse_gsp_debug_dis);
	gsp_fuse = d->chip.reg_gsp_ucode_fuse0 ? kmod_mmio_read32(d, d->chip.reg_gsp_ucode_fuse0) : 0;
	sec2_fuse = d->chip.reg_sec2_ucode_fuse0 ? kmod_mmio_read32(d, d->chip.reg_sec2_ucode_fuse0) : 0;
	fb_bytes = (uint64_t)fb_mb << 20;

	pr_info("vgpu_rs: %s CLEAN chip=0x%x series=%u profile=%u boot0=0x%08x boot42=0x%08x fb=%u MiB (lmr=0x%08x) gfw=0x%08x dbg_fuse=0x%x gsp_fuse=0x%x sec2_fuse=0x%x\n",
		pci_name(d->pdev), d->chip.chip_id, d->chip.series, d->chip.profile_id,
		boot0, cprobe.boot42_raw, fb_mb, lmr, gfw, dbg, gsp_fuse, sec2_fuse);

	rc = request_firmware(&fw_gsp, fw_paths.gsp, &d->pdev->dev);
	if (rc)
		return rc;
	rc = request_firmware(&fw_bl, fw_paths.bootloader, &d->pdev->dev);
	if (rc)
		goto out_fw;
	if (fw_paths.has_booter_load) {
		rc = request_firmware(&fw_load, fw_paths.booter_load, &d->pdev->dev);
		if (rc)
			goto out_fw;
	}
	if (fw_paths.has_booter_unload) {
		rc = request_firmware(&fw_unload, fw_paths.booter_unload, &d->pdev->dev);
		if (rc)
			goto out_fw;
	}
	if (fw_paths.has_fmc) {
		rc = request_firmware(&fw_fmc, fw_paths.fmc, &d->pdev->dev);
		if (rc)
			goto out_fw;
	}

	rc = run_verified_core_selftest();
	if (rc) {
		pr_err("vgpu_rs: verified core selftest failed rc=%d\n", rc);
		goto out_fw;
	}

	if (boot_gsp) {
		if (d->chip.boot_protocol == VGPU_BOOT_PROTO_BLACKWELL_FMC) {
			if (!fw_fmc) {
				rc = -EOPNOTSUPP;
				goto out_fw;
			}
			rc = run_m3_1_gb202_boot(d, fw_gsp, fw_bl, fw_fmc, fb_bytes);
		} else {
			if (!fw_load || !fw_unload) {
				rc = -EOPNOTSUPP;
				goto out_fw;
			}
			rc = run_m3_1_full_boot(d, fw_gsp, fw_bl, fw_load, fw_unload,
						fb_bytes);
		}
	} else {
		rc = vgpu_boot_wpr_layout(&d->boot, fb_bytes, fw_bl->size,
					  fw_gsp->size, &wpr);
		if (rc == VGPU_OK)
			pr_info("vgpu_rs: M3.0 HARDWARE PROBE PASS on %s (state=%u wpr_heap=%llu MiB)\n",
				pci_name(d->pdev), vgpu_boot_state(&d->boot),
				wpr.wpr_heap_size >> 20);
	}

out_fw:
	release_firmware(fw_fmc);
	release_firmware(fw_unload);
	release_firmware(fw_load);
	release_firmware(fw_bl);
	release_firmware(fw_gsp);
	return rc;
}

static void cleanup_dev(struct vgpu_rs_dev *d)
{
	if (!d)
		return;
	vgpu_rs_mdev_exit(d);
	run_teardown_if_needed(d);
	/* If the BAR1 direct-map pool teardown could not clear its PD1 claims or
	 * invalidate the MMU, mdev_dm_pool_fini deliberately retained the bitmap and
	 * pool metadata (it never frees on failure) and latched bar1_dm_fini_failed,
	 * so the PD1 base/count state must survive for a later reset.  Mirror the
	 * GSP-teardown fail-safe (boot_leaked) exactly: log, then follow the same
	 * handoff behavior (skip pci_disable_device / power unlock / golden-DMA
	 * release) so the GPU is left for a full reset before reuse.  This must be
	 * evaluated AFTER vgpu_rs_mdev_exit() (which runs vgpu_hw_bar1_fini() ->
	 * mdev_dm_pool_fini()) and run_teardown_if_needed(). */
	if (d->bar1_dm_fini_failed) {
		pr_err("vgpu_rs: BAR1 direct-map teardown failed - retaining device state; GPU needs reset before reuse\n");
		d->boot_leaked = true;
	}
	/* Dispose PF-owned golden capture DMA ONLY after GSP teardown or emergency PF
	 * stop confirms hardware is halted; retain quarantined DMA if either failed
	 * so live firmware can never DMA into freed host pages (Astra R4/R10 #11). */
	vgpu_rs_mdev_release_golden(d, !d->boot_leaked && !d->gsp_booted &&
				       READ_ONCE(d->pf_stop_state) != VGPU_PF_STOP_FAILED);
	free_boot_staging(d);
	if (d->bar0_hi)
		iounmap(d->bar0_hi);
	if (d->pramin_wc)
		iounmap(d->pramin_wc);
	if (d->bar0_lo)
		iounmap(d->bar0_lo);
	if (d->region_req)
		pci_release_region(d->pdev, 0);
	if (d->dev_enabled && !d->boot_leaked)
		pci_disable_device(d->pdev);
	if (d->pm_locked && !d->boot_leaked) {
		power_unlock_dev(d->pdev);
		power_unlock_dev(d->sibling);
		power_unlock_dev(d->bridge);
		/* Runtime-PM symmetry (Astra #26): releasing our hold is not
		 * enough.  When vfio-pci unbinds it leaves the GPU
		 * pm_runtime_forbid()'d plus one pm_runtime_get_noresume()
		 * reference (vfio_pci_core_unregister_device), so the device
		 * stays permanently active regardless of our put_sync.  Lift the
		 * forbid for the GPU (which vfio-pci itself forbid); the bridge
		 * and sibling were only ever ours (get_sync/put_sync), never
		 * forbidden, so leave them alone.  pm_runtime_allow() is a no-op
		 * if the device was already allowed (e.g. it was unbound rather
		 * than vfio-pci owned), and it drops the forbid's usage increment
		 * so a later vfio-pci register (pm_runtime_allow +
		 * pm_runtime_put) restores a clean, idlable state. */
		pm_runtime_allow(&d->pdev->dev);
	}
	pci_dev_put(d->sibling);
	pci_dev_put(d->bridge);
	pci_dev_put(d->pdev);
	kfree(d);
}

static int __init vgpu_rs_init(void)
{
	struct vgpu_rs_dev *d;
	char drvname[16];
	int dom = 0, rc;
	unsigned int bus = 0, dev = 0, fn = 0;

	if (!hazard_ack) {
		pr_err("vgpu_rs: refusing load without hazard_ack=1\n");
		return -EPERM;
	}
	rc = parse_bdf(bdf, &dom, &bus, &dev, &fn);
	if (rc) {
		pr_err("vgpu_rs: invalid bdf='%s'\n", bdf);
		return rc;
	}

	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return -ENOMEM;

	mutex_init(&d->rpc_lock);
	spin_lock_init(&d->pf_stop_lock);
	init_completion(&d->pf_stop_done);
	init_waitqueue_head(&d->drain_readers_wq);
	d->pf_stop_state = VGPU_PF_STOP_RUNNING;
	mutex_init(&d->heap_lock);
	mutex_init(&d->mmu_inv_lock);
	spin_lock_init(&d->pramin_lock);
	mutex_init(&d->bar1_dm_lock);
	atomic64_set(&d->pramin_window_moves, 0);

	d->pdev = pci_get_domain_bus_and_slot(dom, bus, PCI_DEVFN(dev, fn));
	if (!d->pdev) {
		kfree(d);
		return -ENODEV;
	}
	/* PR #5: Pure PCI prefilter BEFORE power management, driver unbind, or
	 * BAR1 resize so unsupported GPUs are left completely untouched. */
	rc = vgpu_pci_candidate_v1(d->pdev->vendor, d->pdev->device);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs: %s PCI %04x:%04x is not a supported GPU profile (rc=%d) — leaving bound driver untouched\n",
		       pci_name(d->pdev), d->pdev->vendor, d->pdev->device, rc);
		pci_dev_put(d->pdev);
		kfree(d);
		return rc;
	}
	d->sibling = pci_get_domain_bus_and_slot(dom, bus, PCI_DEVFN(dev, 1));
	if (d->pdev->bus && d->pdev->bus->self)
		d->bridge = pci_dev_get(d->pdev->bus->self);

	/* Rule #0: side-effect-free identity gate BEFORE power-lock / unbind so
	 * a wrong or busy target is refused without touching power or the driver. */
	rc = check_target_identity(d->pdev);
	if (rc) {
		pci_dev_put(d->pdev);
		pci_dev_put(d->sibling);
		pci_dev_put(d->bridge);
		kfree(d);
		return rc;
	}

	/* Rule #1: power-lock root port + sibling + GPU BEFORE unbinding driver. */
	power_lock_dev(d->bridge);
	power_lock_dev(d->sibling);
	power_lock_dev(d->pdev);
	d->pm_locked = true;

	/* Re-check the binding now that the GPU is power-locked: it must still be
	 * unbound or bound to vfio-pci.  The lock is dropped before calling
	 * device_release_driver(), which takes the device mutex itself. */
	snapshot_bound_driver(d->pdev, drvname, sizeof(drvname));
	if (drvname[0] && strcmp(drvname, "vfio-pci") != 0) {
		pr_err("vgpu_rs: %s bound to %s after power-lock; aborting takeover\n",
		       pci_name(d->pdev), drvname);
		rc = -EBUSY;
		goto err_pm;
	}

	device_release_driver(&d->pdev->dev);

	rc = probe_target_gpu(d);
	if (rc) {
		cleanup_dev(d);
		return rc;
	}

	g_dev = d;
	(void)vgpu_fault_test_init();
	return 0;

err_pm:
	cleanup_dev(d);
	return rc;
}

static void __exit vgpu_rs_exit(void)
{
	vgpu_fault_test_exit();
	cleanup_dev(g_dev);
	g_dev = NULL;
	pr_info("vgpu_rs: unloaded cleanly\n");
}

module_init(vgpu_rs_init);
module_exit(vgpu_rs_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("open-iov-lab-rs");
MODULE_DESCRIPTION("Verus-verified GA102 VRAM-only vGPU (M3.1 GSP-RM boot)");
