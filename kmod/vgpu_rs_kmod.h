/* SPDX-License-Identifier: MIT */
/*
 * vgpu_rs_kmod.h - Shared internal declarations between vgpu_rs_kmod.c
 * (physical GA102 GSP-RM host bring-up) and vgpu_rs_mdev.c (VFIO-mdev
 * guest virtualization & real-VRAM slice proxy).
 */
#ifndef VGPU_RS_KMOD_H
#define VGPU_RS_KMOD_H

#include <linux/list.h>
#include <linux/mdev.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "vgpu_rs.h"

#define VGPU_PAGE_SIZE          0x1000u
#define VGPU_QUEUE_PTE_COUNT    129u
#define VGPU_QUEUE_CMD_PAGE     1u
#define VGPU_QUEUE_STAT_PAGE    65u
#define VGPU_QUEUE_CMD_SIZE     0x40000u
#define VGPU_QUEUE_STAT_SIZE    0x40000u
#define VGPU_LOG_PAGES          16u
#define VGPU_RADIX3_CHUNK_PAGES 256u
#define VGPU_RADIX3_MAX_CHUNKS  128u
#define VGPU_PROM_MAX_BYTES     0x100000u
#define VGPU_RX_BUF_SIZE        (16u * VGPU_PAGE_SIZE)

struct dma_chunk {
	void *va;
	dma_addr_t dma;
	void **page_va;
	dma_addr_t *page_dma;
	u32 pages;
};

struct radix3_buf {
	struct dma_chunk table;
	struct dma_chunk chunks[VGPU_RADIX3_MAX_CHUNKS];
	u32 nr_chunks;
	u32 data_pages;
	u32 l2_pages;
};

struct msgq_tx_hdr {
	__le32 version;
	__le32 size;
	__le32 msg_size;
	__le32 msg_count;
	__le32 write_ptr;
	__le32 flags;
	__le32 rx_hdr_off;
	__le32 entry_off;
};

enum vgpu_pf_stop_state {
	VGPU_PF_STOP_RUNNING = 0,
	VGPU_PF_STOP_IN_PROGRESS = 1,
	VGPU_PF_STOP_CONFIRMED = 2,
	VGPU_PF_STOP_FAILED = 3,
};

struct vgpu_rs_dev {
	struct pci_dev *pdev;
	struct pci_dev *bridge;
	struct pci_dev *sibling;
	void __iomem *bar0_lo;   /* BAR0 [0x000000 .. 0x700000) UC */
	void __iomem *pramin_wc; /* BAR0 [0x700000 .. 0x800000) WC for fast VRAM scrub/copy */
	void __iomem *bar0_hi;   /* BAR0 [0x800000 .. 0x1000000) UC */
	struct vgpu_chip_info_v1 chip;
	bool chip_detected;
	struct vgpu_host_boot boot;
	bool region_req;
	bool dev_enabled;
	bool pm_locked;
	bool gsp_booted;
	bool boot_in_progress;
	bool boot_leaked;

	/* Cached physical GPU VBIOS PROM image (for guest PROM reads) */
	u8 *vbios_rom;
	u32 vbios_len;

	/* M3.1 DMA staging buffers */
	struct dma_chunk wpr_meta;
	struct dma_chunk libos_args;
	struct dma_chunk gsp_args;
	struct dma_chunk fmc;
	struct dma_chunk fmc_image;
	struct dma_chunk fmc_boot_params;
	struct dma_chunk frts_sysmem;
	struct dma_chunk signature;
	struct dma_chunk login;
	struct dma_chunk logintr;
	struct dma_chunk logrm;
	struct dma_chunk logmnoc;
	struct dma_chunk logkrnl;
	struct dma_chunk notify_op_surf;
	struct dma_chunk queue;
	struct radix3_buf radix3;

	/* Staged HS ucode buffers (kept for clean teardown) */
	void *fwsec_frts_va;
	dma_addr_t fwsec_frts_dma;
	u32 fwsec_frts_size;
	struct vgpu_brom_params fwsec_frts_brom;

	void *fwsec_sb_va;
	dma_addr_t fwsec_sb_dma;
	u32 fwsec_sb_size;
	struct vgpu_brom_params fwsec_sb_brom;

	void *booter_load_va;
	dma_addr_t booter_load_dma;
	u32 booter_load_size;
	struct vgpu_brom_params booter_load_brom;

	void *booter_unload_va;
	dma_addr_t booter_unload_dma;
	u32 booter_unload_size;
	struct vgpu_brom_params booter_unload_brom;

	/* Host GPU sysmem flush buffer targeted by NV_PFB_NISO_FLUSH_SYSMEM_ADDR
	 * and _HI (GA102/GA106).  GSP-RM normally programs these itself; we do it
	 * so the GPU's periodic flush never reads IOVA 0 under a translated IOMMU
	 * domain.  Free only after a clean GSP teardown (retained on failure). */
	void *flush_va;
	dma_addr_t flush_dma;

	/* Status queue cursor */
	bool stat_linked;
	u32 stat_msg_count;
	u32 stat_entry_off;
	u32 stat_rp;

	/* M4/M6 host RM client, Verus-verified FbHeap/HandleMap/TokenMap & locks */
	struct mutex rpc_lock;
	struct mutex heap_lock;
	struct mutex mmu_inv_lock;
	spinlock_t pramin_lock;
	u32 pramin_win_cur;
	bool pramin_win_valid;
	u8 *rpc_tx_buf;
	u8 *rpc_rx_buf;
	struct vgpu_gsp_static_info static_info;
	u8 *static_info_raw;
	size_t static_info_raw_len;
	struct vgpu_fb_region_info fb_regions;
	struct vgpu_fbheap *fbheap;
	struct vgpu_handlemap *hmap;
	struct vgpu_tokenmap *tmap;
	u32 host_client;
	u32 host_device;
	u32 host_subdevice;
	u64 fb_bytes;
	u64 usable_base;
	u64 usable_size;

	/* M6 VFIO-mdev parent state */
	struct mdev_parent mdev_parent;
	bool mdev_parent_registered;
	bool mdev_driver_registered;
	struct mutex mdev_lock;
	struct list_head mdev_list;
	u32 next_vm_id;
	unsigned long vm_id_bitmap;     /* recycled VM IDs 1..24 (bits 0..23) */
	unsigned long bar1_slot_bitmap; /* Phase C EPT BAR1 slots (up to 24 bits) */
	u64 next_generation;

	/* Phase C: Partitioned physical BAR1 hardware aperture:
	 * - Native PF ReBAR mode (bar1_phys_len >= 4 GiB): up to 24 x 256 MiB full-BAR1 EPT
	 *   slots across host-owned PD1[1..12] ([512 MiB..6.5 GiB)), leaving GSP-RM PD1[0]
	 *   ([0..512 MiB)) 100% untouched.
	 * - Legacy 256 MiB fallback: 3 x 64 MiB EPT slots inside GSP-RM PD0[32..127]. */
	phys_addr_t bar1_phys_base;
	resource_size_t bar1_phys_len;
	u64 bar1_vram_pd1_pa;      /* GSP-RM's live VRAM BAR1 PD1 (for wiring/clearing PD1[1..N]) */
	u64 bar1_vram_pd0_pa;      /* Legacy: GSP-RM PD0; ReBAR: host-only VRAM PD0[0..N-1] array */
	u64 bar1_vram_pt_pool;     /* Host-only VRAM pool for BAR1 PD0/PT_SMALL/PT_BIG (Verus RM-reserved) */
	u64 bar1_vram_pt_pool_size;/* 16 MiB in ReBAR mode, 2 MiB in legacy fallback */
	u64 golden_vram_pa;        /* Host-only 6 MiB VRAM pool (3 x 2 MiB) for PF-owned golden capture (Astra R2 #11) */
	u64 golden_vram_size;
	u64 bar1_mmap_size;        /* 256 MiB (ReBAR) or 64 MiB (legacy) */
	u32 bar1_pd0_slots;        /* 128 (ReBAR) or 32 (legacy) 2 MiB slots per VM */
	u32 bar1_max_slots;        /* up to 24 (8 GiB ReBAR), 14 (4 GiB ReBAR), or 3 (legacy) */
	u32 bar1_pd1_count;        /* number of host-wired PD1 entries (1..12 in ReBAR mode, 0 legacy) */
	struct vgpu_bar1_layout bar1_layout; /* Verus-verified single source of truth */
	bool bar1_rebar_mode;
	bool bar1_hw_ready;
	bool pf_fatal_reset; /* set when PF stop begins; blocks all new host/guest HW ops (Astra R9/R10 #10) */
	spinlock_t pf_stop_lock;
	enum vgpu_pf_stop_state pf_stop_state;
	struct completion pf_stop_done;
	wait_queue_head_t drain_readers_wq; /* PF-owned wait queue for mdev drain_readers (Astra R12 #10) */
	void *rusd_va;
	dma_addr_t rusd_dma;

	/* Opt-in host-only linear BAR1 direct map of each VM's VRAM slice
	 * (slice_direct_map).  A per-parent bitmap VA allocator over the free
	 * host VA above the EPT slot region in native ReBAR BAR1, wiring extra
	 * host-only PD1 entries (never PD1[0]) and 2 MiB leaves so a small
	 * ioremap_wc window can service slice-internal host VRAM accesses without
	 * the 1 MiB PRAMIN BAR0 window moves in vgpu_rs_phys_vram_rw.  All state
	 * below is guarded by bar1_dm_lock (a process-context mutex: every caller
	 * is sleepable); the bitmap and PD1/leaf programming are never done with
	 * IRQs off. */
	struct mutex bar1_dm_lock;
	bool bar1_dm_init_done;
	bool bar1_dm_fini_failed; /* latched if the direct-map pool teardown could not clear/flush: leave PD1 base/count as-is, device needs a reset */
	u64 bar1_dm_pool_start;   /* BAR1 VA offset of the first host-direct byte */
	u64 bar1_dm_pool_len;     /* bytes of host-direct VA pool (2 MiB aligned) */
	u64 bar1_dm_pd0_base_pa;  /* PA of the first fresh host-only PD0 page (past the ones wired in vgpu_hw_bar1_init) */
	u32 bar1_dm_high_pd1_count;/* count of host-wired high PD1 entries (indices bar1_pd1_count+1 ..) */
	unsigned long *bar1_dm_bitmap; /* 2 MiB-unit bitmap: 1 = allocated, 0 = free (pre-allocated) */
	u32 bar1_dm_nbits;        /* number of 2 MiB units in the pool (pool_len >> 21) */
	u32 bar1_dm_free_units;   /* current count of free units (maintained under bar1_dm_lock) */
	atomic64_t pramin_window_moves; /* # of BAR0 PRAMIN window reprogrammings (per-parent, PROF) */
};

/* Host GPU helpers implemented in vgpu_rs_kmod.c */
u32 vgpu_rs_phys_read32(struct vgpu_rs_dev *d, u32 off);
void vgpu_rs_phys_write32(struct vgpu_rs_dev *d, u32 off, u32 val);
int vgpu_rs_phys_vram_rw(struct vgpu_rs_dev *d, u64 phys_fb_off,
			 void *buf, size_t len, bool write);
int vgpu_rs_phys_vram_zero(struct vgpu_rs_dev *d, u64 phys_fb_off, u64 len);
int vgpu_rs_host_raw_rpc(struct vgpu_rs_dev *d, u32 function,
			 const void *req, size_t req_len,
			 u32 *out_rpc_result,
			 void *out_reply, size_t out_cap,
			 size_t *out_reply_len);
int vgpu_rs_host_alloc_client(struct vgpu_rs_dev *d, u32 h_client,
			      u32 h_dev, u32 h_subdev);
int vgpu_rs_host_free_object(struct vgpu_rs_dev *d, u32 h_root,
			     u32 h_parent, u32 h_object);
bool vgpu_rs_pf_emergency_stop_and_reset(struct vgpu_rs_dev *d, bool all_siblings_drained);

/* VFIO-mdev lifecycle implemented in vgpu_rs_mdev.c */
int vgpu_rs_mdev_init(struct vgpu_rs_dev *d);
void vgpu_rs_mdev_exit(struct vgpu_rs_dev *d);
void vgpu_rs_mdev_release_golden(struct vgpu_rs_dev *d, bool hw_stopped_clean);

/* Module `profiles` parameter (implemented in vgpu_rs_kmod.c).  Returns the
 * raw string supplied at module load, or "" when not given. */
const char *vgpu_rs_profiles_param(void);

#endif /* VGPU_RS_KMOD_H */
