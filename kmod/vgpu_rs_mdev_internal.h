// SPDX-License-Identifier: MIT
#ifndef _VGPU_RS_MDEV_INTERNAL_H_
#define _VGPU_RS_MDEV_INTERNAL_H_

/*
 * vgpu_rs_mdev_internal.h - Internal shared definitions & cross-TU prototypes
 * for the split VFIO-mdev implementation (mdev_vfio.c, mdev_mmu.c, mdev_ce.c,
 * mdev_rpc.c, mdev_bar.c).
 */

// SPDX-License-Identifier: MIT
/*
 * vgpu_rs_mdev.c - Linux 7.0 VFIO-mdev mediated device & Guest GSP-RM proxy
 * for open-iov-lab-rs (GA102 RTX 3090, 570.144).
 *
 * Every mdev owns a disjoint real RTX 3090 VRAM slice allocated from the
 * Verus-verified FbHeap (`vgpu_fbheap_alloc_slice`), a pure-Rust GA102
 * GuestBar0Model (`vgpu_guest_bar0_*`), and isolated Verus HandleMap/TokenMap
 * namespaces. Guest PRAMIN (BAR0+0x700000) and BAR1 accesses land directly in
 * real RTX 3090 VRAM inside `[slice.base .. slice.base + slice.size)`.
 */

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/eventfd.h>
#include <linux/highmem.h>
#include <linux/iommu.h>
#include <linux/iommufd.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mdev.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include <linux/version.h>
#include <linux/vfio.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "vgpu_rs_kmod.h"
#include "vgpu_rs_ce_shadow.h"
#include "vgpu_rs_fault_test.h"

#define VGPU_MDEV_BAR0_SIZE             (16ULL << 20)
#define VGPU_MDEV_BAR1_SIZE             (256ULL << 20) /* full 256 MiB PCI BAR1 required by Windows WDDM */
#define VGPU_MDEV_BAR1_MAX_PD0_SLOTS    128u /* 256 MiB / 2 MiB (full BAR1 in ReBAR mode) */
#define VGPU_MDEV_BAR1_MAX_SLOTS_CAP    24u  /* up to 24 x 256 MiB = 6 GiB in 8 GiB PF BAR1 */
#define VGPU_MDEV_BAR1_LEGACY_MMAP_SIZE (64ULL << 20) /* 256 MiB PF fallback: [0..64 MiB) per VM */
#define VGPU_MDEV_BAR1_LEGACY_PD0_SLOTS 32u  /* 64 MiB / 2 MiB */
#define VGPU_MDEV_BAR1_LEGACY_BASE_SLOT 32u  /* reserve phys [0..64 MiB) untouched for GSP-RM */
#define VGPU_MDEV_BAR1_LEGACY_MAX_SLOTS 3u   /* 3 x 64 MiB disjoint EPT windows in phys [64M..256M) */
#define VGPU_MDEV_BAR1_REBAR_PD1_BASE   1u   /* leave GSP-RM PD1[0] ([0..512 MiB)) 100% untouched */
#define VGPU_MDEV_BAR1_REBAR_MAX_PD1    12u  /* PD1[1..12] = 6 GiB = 24 x 256 MiB inside [512M..6.5G) */
#define VGPU_MDEV_BAR1_REBAR_SLOT_STRIDE (544ULL << 10) /* 512 KiB PT_SMALL + 32 KiB PT_BIG per VM */
#define VGPU_MDEV_BAR1_REBAR_PD0_OFF     (13ULL << 20)  /* 12 x 4 KiB host VRAM PD0 pages */
#define VGPU_MDEV_BAR1_REBAR_SCRATCH_OFF (14ULL << 20)  /* 2 MiB-aligned self-test scratch */
/* On Blackwell GB202 (GMMU v3), BLACKWELL_USERMODE_A maps pBar1VF (64 KiB
 * SMSKED_MESSAGE doorbell + PTIMER pages) bottom-up in guest BAR1 on Linux
 * (pd0[0]) and top-down on Windows WDDM (pd0[127]). Keep both the lowest 8 MiB
 * (pd0[0..3]) and highest 8 MiB (pd0[124..127]) trapped to mdev_bar_aperture_rw
 * while EPT-mmapping [8 MiB .. bar1_mmap_size - 8 MiB) (240 MiB at 8 GiB ReBAR)
 * directly to physical PF ReBAR BAR1. */
#define VGPU_GB202_BAR1_TRAP_PREFIX     (8ULL << 20)
#define VGPU_GB202_BAR1_TRAP_SUFFIX     (8ULL << 20)
#define VGPU_MDEV_BAR3_SIZE             (32ULL << 20)
#define VGPU_MDEV_MAX_CHANS             256u
#define VGPU_FBHEAP_MAX_SLICES          16u
#define VGPU_MDEV_CFG_SIZE         4096u
#define VGPU_MDEV_MAX_IRQS         32u

#define VGPU_MDEV_MSIX_TBL_OFF     0x002000u
#define VGPU_MDEV_MSIX_TBL_SIZE    (VGPU_MDEV_MAX_IRQS * 16u)
#define VGPU_MDEV_MSIX_PBA_OFF     0x003000u
#define VGPU_MDEV_MSIX_PBA_SIZE    8u
#define VGPU_MDEV_PCFG_OFF         0x088000u
#define VGPU_MDEV_PCFG_OFF_GB202   0x092000u
#define VGPU_MDEV_PCFG_SIZE        0x001000u
#define VGPU_MDEV_PROM_OFF         0x300000u
#define VGPU_MDEV_PROM_SIZE        0x100000u
#define VGPU_MDEV_PRAMIN_OFF       0x700000u
#define VGPU_MDEV_PRAMIN_SIZE      0x100000u

/* Guest GSP message queue ABI constants (570.144) */
#define GSPRM_LIBOS_ID_RMARGS      0x524D41524753ULL
#define GSPRM_MAX_LIBOS_REGIONS    32u
#define GSPRM_ELEM_SIZE            0x1000u
#define GSPRM_MSGQ_VERSION         0u
#define GSPRM_MSGQ_FLAGS_SWAP_RX   1u
#define GSPRM_RECORD_PAYLOAD_OFF   0x50u
/* Queue element seqNum (GspMsgQueueSendCommand, message_queue_cpu.c:470): the
 * transport sequence the guest assigns to a whole record.  It is the only
 * per-record sequence that is reliably contiguous across a split, unlike the
 * VRPC header `sequence` field which only `_rpcSendMessage_VGPUGSP` writes. */
#define GSPRM_ELEM_SEQ_OFF         0x24u

#define RPC_FN_SET_GUEST_SYS_INFO  1u
#define RPC_FN_ALLOC_MEMORY        4u
#define RPC_FN_FREE                10u
#define RPC_FN_DUP_OBJECT          21u
#define RPC_FN_UNLOAD_GUEST        47u
#define RPC_FN_SET_PAGE_DIR        54u
#define RPC_FN_GET_GSP_STATIC_INFO 65u
#define RPC_FN_UPDATE_BAR_PDE      70u
#define RPC_FN_CONTINUATION        71u
#define RPC_FN_GSP_SET_SYS_INFO    72u
#define RPC_FN_SET_REGISTRY        73u
#define RPC_FN_GSP_RM_CONTROL      76u
#define RPC_FN_UNSET_PAGE_DIR      79u
#define RPC_FN_GSP_RM_ALLOC        103u
#define RPC_EVT_GSP_INIT_DONE      0x1001u

struct gsprm_libos_region {
	u64 id8;
	u64 pa;
	u64 size;
	u8 kind;
	u8 loc;
	u8 pad[6];
};

struct gsprm_mq_init_args {
	u64 shared_mem_pa;
	u32 pte_count;
	u32 pad0;
	u64 cmd_queue_off;
	u64 stat_queue_off;
	u64 elem_hdr_size;
	u64 elem_size_min;
	u64 elem_size_max;
	u32 hdr_align;
	u32 elem_align;
};

struct gsprm_tx_hdr {
	u32 version;
	u32 size;
	u32 msg_size;
	u32 msg_count;
	u32 write_ptr;
	u32 flags;
	u32 rx_hdr_off;
	u32 entry_off;
};

struct vgpu_mdev_type_desc {
	struct mdev_type mtype;
	u64 vram_bytes;
	u32 max_instances;
};

struct vgpu_rs_mdev {
	struct vfio_device vdev;
	struct mdev_device *mdev;
	struct vgpu_rs_dev *parent;
	struct list_head list;
	struct vgpu_mdev_type_desc *type_desc;

	u32 vm_id;
	u64 generation;
	struct vgpu_slice_handle slice;
	bool slice_valid;

	/* Opt-in host-only linear BAR1 direct map of this VM's VRAM slice
	 * (slice_direct_map module param).  slice_va is the ioremap_wc host CPU
	 * window over [slice_map_va .. +slice.size) of physical BAR1; the PTEs
	 * behind it map that VA back to [slice.base .. +slice.size) so slice
	 * accesses bypass the 1 MiB PRAMIN BAR0 window moves.  Both are stable
	 * for the mdev's whole active lifetime (set at create, cleared at remove). */
	void __iomem *slice_va;
	u64 slice_map_va;
	bool had_direct_map;
	bool slice_dm_quarantine; /* set if the direct-map revoke failed: quarantine the slice from reuse */
	atomic64_t prof_direct_ops;
	atomic64_t prof_direct_ns;
	atomic64_t prof_pramin_rw_ops; /* fallback physical VRAM rw via PRAMIN window */
	atomic64_t prof_pramin_rw_ns;

	/* Pure-Rust GA102 guest BAR0 state machine */
	struct vgpu_guest_bar0 *bar0_model;
	spinlock_t bar0_lock;

	/* Emulated PCI config space & MSI-X table */
	u8 pci_cfg[VGPU_MDEV_CFG_SIZE];
	u32 msix_table[VGPU_MDEV_MAX_IRQS * 4];
	u64 msix_pba;

	/* VFIO open state & IRQ eventfds */
	atomic_t open_count;
	bool vfio_registered;
	spinlock_t irq_lock;
	struct eventfd_ctx *intx_efd;
	struct eventfd_ctx *msi_efd;
	struct eventfd_ctx *msix_efds[VGPU_MDEV_MAX_IRQS];
	bool msix_enabled;
	bool msi_enabled;

	/* Guest GSP queue & proxy thread */
	struct task_struct *gsp_thread;
	wait_queue_head_t gsp_wq;
	atomic_t gsp_kick;
	u64 reset_req_gen;
	u64 reset_done_gen;
	u64 reset_ok_gen;
	bool reset_quarantined;
	wait_queue_head_t reset_wq;
	u64 pending_rmargs_gpa;
	bool pending_gb202_cot;
	bool queue_linked;
	u64 *q_ptes;
	u32 q_pte_count;
	u64 q_cmd_off;
	u64 q_stat_off;
	u32 q_cmd_size;
	u32 q_stat_size;
	u32 q_cmd_mc;
	u32 q_stat_mc;
	u32 q_entry_off;
	u32 q_cmd_rp;
	u32 q_stat_wp;
	u32 q_stat_seq;

	/* Guest BAR1/BAR2 PDE3[0] latched from UPDATE_BAR_PDE (fn 70) */
	u64 bar1_pd3e;
	u64 bar2_pd3e;
	u32 bar1_slot;       /* disjoint hardware BAR1 EPT slot (0..d->bar1_max_slots-1) */
	u64 bar1_hw_off;     /* ReBAR: 512 MiB + slot*256 MiB; legacy: 64 MiB + slot*64 MiB */
	u64 bar1_pd0_cache[VGPU_MDEV_BAR1_MAX_PD0_SLOTS * 2u];
	u64 bar1_pt_hash[VGPU_MDEV_BAR1_MAX_PD0_SLOTS * 2u];
	DECLARE_BITMAP(bar1_pt_bloom, 65536);
	DECLARE_BITMAP(bar1_4k_bloom, 65536);
	u64 bar1_2m_pa[VGPU_MDEV_BAR1_MAX_PD0_SLOTS];
	u64 bar1_new_2m_pa[VGPU_MDEV_BAR1_MAX_PD0_SLOTS]; /* scratch under pt_lock (off stack) */
	u32 bar1_2m_cnt;
	bool bar1_has_mapped_vram;
	bool bar1_has_pt_overlap; /* pt_lock writer / acquire-release reader: skips pt_list scan on doorbell when false */
	bool bar1_revoked;
	spinlock_t bar_root_lock;  /* atomic BAR1/BAR2 root + revocation + epoch (Astra R9 #3) */
	u32 bar_root_epoch;
	u32 xp_cya1;
	bool xp_cya1_init;
	spinlock_t bar1_sync_lock;
	struct vgpu_bar1_sync_state bar1_sync;
	atomic_t doorbell_seen;

	/* Per-VM pinned guest sysmem pages (O(1) hash table, IOMMU dma_map_page safe) */
	struct mutex pin_lock;
	struct hlist_head pin_ht[1024];
	struct list_head pin_list;
	u32 pin_count;
	struct hlist_head run_ht[256];
	struct list_head run_list;
	u32 run_count;
	/* Dedicated read-only 4 KiB external VFIO pins for guest SYS PT metadata
	 * (no GPU DMA mapping, refcounted per mirror PT node, Astra PR4 R5 #2/#3). */
	struct hlist_head meta_pin_ht[256];
	struct list_head meta_pin_list;
	u32 meta_pin_count;

	/* Per-VM handle namespace base, Verus HandleMap/TokenMap, & tracked root clients */
	u32 handle_prefix;
	struct mutex map_lock;
	void *hmap;
	void *tmap;
	u32 root_clients[256];
	u32 root_client_count;
	bool teardown_quarantined;
	struct vgpu_release_fsm *rel_fsm;
	struct vgpu_fence_queue *fence_q;
	u64 fence_overlay_seq[16]; /* exact overlay owner_seq per fence_q slot (Astra R6 #8) */
	bool fence_unapplied_pt[16]; /* unapplied-PT obligation per fence_q slot (Astra PR4 R4) */
	bool rpc_alloc_inflight;   /* pin_lock-protected: active RPC_FN_GSP_RM_ALLOC (Astra R7/R8 #10) */
	bool rpc_alloc_canceled;   /* pin_lock-protected: canceled by overlapping unmap before submit */
	bool rpc_alloc_submitted;  /* pin_lock-protected: ALLOC currently in host_raw_rpc */
	bool rpc_alloc_committed;  /* pin_lock-protected: channel published via alloc_chan_commit */
	bool rpc_alloc_definitely_rejected; /* pin_lock-protected: firmware explicitly rejected ALLOC */
	bool rpc_alloc_ambiguous_reply; /* pin_lock-protected: ALLOC transport error or truncated <20B reply */
	bool rpc_alloc_untracked;  /* pin_lock-protected: submitted ALLOC ended ambiguously (transport err / short reply) */
	bool root_alloc_ambiguous; /* pin_lock-protected: ALLOC_ROOT itself ended ambiguously (PR #4 M2) */
	u64 rpc_alloc_tx_id;       /* pin_lock-protected: monotonic ALLOC transaction ID for scoped wait (Astra R9 #10) */
	u32 rpc_alloc_host_hc;
	u32 rpc_alloc_hp;
	u32 rpc_alloc_ho;
	u64 rpc_alloc_pin_lo[16];
	u64 rpc_alloc_pin_hi[16];
	u32 rpc_alloc_pin_cnt;
	bool rpc_alloc_pin_ovf;
	u64 unmap_inval_lo;        /* pin_lock-protected: active VFIO unmap invalidation window (Astra R8 #10) */
	u64 unmap_inval_hi;
	bool unmap_inval_active;
	wait_queue_head_t alloc_wq;
	wait_queue_head_t reconcile_wq;
	u32 ce_reconcile_pending;  /* chan_lock-protected: active post-CE overlay-detach reconciliations (Astra R8 #8) */
	struct vgpu_bar1_scratch *bar1_scratch;
	struct vgpu_vas_scratch *vas_scratch;
	struct vgpu_ce_batch_state *ce_batch_state;
	u64 inst_snap[VGPU_MDEV_MAX_CHANS];
	u64 ce_inst_snap[VGPU_MDEV_MAX_CHANS];
	u64 rpc_inst_snap[VGPU_MDEV_MAX_CHANS];
	struct {
		u64 pa[64];
		u64 dma[64];
		u64 priv_dma[64];
		u64 mirror_gen[64];
		bool is_sys[64];
		bool shadow_synced[64];
	} vas_sync_done; /* chan_lock-protected scratch for mdev_sync_all_vas() */
	u64 chan_inc_gen;
	u64 mirror_epoch;
	bool mmu_flush_pending;
	u64 submit_seq;
	u64 dma_unmap_gen; /* bumped under chan_lock on VFIO DMA unmap (Astra R3 #10) */
	u32 active_doorbells; /* in-flight doorbells including BAR1/VAS sync (Astra R4 #4) */
	wait_queue_head_t doorbell_wq;
	atomic_t drain_readers; /* driver-owned refcount for PF-stop sibling drain; wakes d->drain_readers_wq (Astra R12 #10) */
	bool in_mdev_list;
	u32 *ce_orig_scratch; /* reusable under chan_lock; avoids alloc on clean PBs (Astra R4) */
	size_t ce_orig_scratch_dw;
	u64 rpc_count;
	u8 *rpc_req_buf;
	u8 *rpc_tx_host_buf;
	u8 *rpc_rsp_buf;
	u8 *rpc_frame_buf;
	u32 split_fn;
	u32 split_seq;
	u32 split_qseq;      /* lead queue-element seqNum (GSPRM_ELEM_SEQ_OFF) */
	u32 split_obs_qseq;  /* last observed continuation seqNum for abort logs */
	size_t split_filled; /* bytes reassembled for the current transaction */
	u8 split_hdr[32];
	/* Denied >64K split RPC echo: reassemble the guest's full request payload
	 * so we can reply with a correctly framed LARGE response.  Lazy kvmalloc,
	 * freed at mdev release.  `split_filled` counts the bytes actually written
	 * for the current transaction; a split completes only when split_filled ==
	 * split_total (any short/excess continuation is malformed). */
	u8 *split_buf;
	size_t split_cap;
	size_t split_total;
	u32 split_cont;
	u32 split_cmd;
	bool split_overflow;

	/* Per-mdev channel & SET_PAGE_DIR lock (protects chans[] and set_pd3[] across RPC + VFIO) */
	struct mutex chan_lock;
	spinlock_t pdb_lock; /* leaf spinlock for inst+0x200 PDB & inst-overlap checks */
	/* Tracked guest channels (physical CE + virtual user channels) */
	struct vgpu_guest_chan {
		bool active;
		bool is_phys_ce;
		u32 hc;
		u32 hp;
		u32 h_dev;
		u32 ho;
		u32 flags;
		u32 h_vaspace;
		u32 cid;
		u32 eng_type;
		u32 guest_token;
		u32 work_token;
		bool token_bound;
		u64 gp_offset;
		u64 gp_pb_ext_base; /* Hopper/Blackwell 57-bit PB upper VA bits [56:40] */
		u32 gp_entries;
		u64 inst_base;
		bool inst_is_sys;
		u64 errn_base;
		bool errn_is_sys;
		u64 userd_base;
		u64 userd_alt;
		u64 userd_active;
		bool userd_is_sys;
		u32 last_gp_put;
		u32 carry_non_ce_skip;
		u32 ce_src_pm;
		u32 ce_dst_pm;
		u32 ce_in_hi;
		u32 ce_in_lo;
		u32 ce_out_hi;
		u32 ce_out_lo;
		u32 ce_pitch_in;
		u32 ce_pitch_out;
		u32 ce_line_len;
		u32 ce_line_cnt;
		u32 ce_remap_ca;
		u32 ce_remap_cb;
		u32 ce_remap_comp;
		u32 ce_sem_hi;
		u32 ce_sem_lo;
		u32 ce_sem_pay;
		u32 host_sem_hi;
		u32 host_sem_lo;
		u32 host_sem_pay;
		u32 host_sem_pay_hi;
		u32 host_sem_hi2;
		u32 host_sem_lo2;
		u32 host_sem_pay2;
		u32 ce_dst_blk_size;
		u32 ce_dst_width;
		u32 ce_dst_height;
		u32 ce_dst_depth;
		u32 ce_dst_layer;
		u32 ce_dst_origin;
		u32 ce_src_blk_size;
		u32 ce_src_width;
		u32 ce_src_height;
		u32 ce_src_depth;
		u32 ce_src_layer;
		u32 ce_src_origin;
		bool is_ce_chan;
		bool has_gr_obj;
		bool is_nvdec_chan;
		bool is_nvenc_chan;
		bool runlist_locked;
		u8 ce_subch_mask;
		u8 ce_addr_domain_flags; /* relocated OFFSET_IN/OUT domain bits (Astra PR4 R3 #1) */
		u8 ce_dirty_state; /* 0=idle, 1=in-flight CE PT write waiting completion */
		u32 ce_dirty_put;
		u64 ce_dirty_seq;
		u64 ce_dirty_overlay_seq; /* exact overlay owner_seq bound to ce_dirty_state (Astra R6 #8) */
		bool ce_dirty_unapplied_pt;
		u64 pending_submit_seq;
		bool pending_submit_canceled; /* set by dma_unmap; owner retains lock until rollback (Astra R4 #10) */
		bool rescan_requested; /* latched if a second doorbell arrives during pending_submit_seq (Astra PR4 R2 #9) */
		bool ce_ever_rung;
		bool ce_sem_valid;
		u64 ce_sem_va;
		u32 ce_sem_val;
		bool ce_dirty_bar;
		bool ce_dirty_full;
		u32 ce_dirty_cnt;
		u64 ce_dirty_pages[32];
		bool guest_pdb_valid;
		bool mirror_installed;
		bool inst_protected;
		bool is_golden_emul;
		bool is_shadowed;
		bool shadow_sem_restore_pending; /* emit 5-dw sticky host_sem prefix on next shadow batch (Astra PR4 R5 #1) */
		struct vgpu_ce_shadow_chan *shadow;
		struct vgpu_chan_submit_state submit;
		struct {
			u64 lo;
			u64 hi;
		} phys_sys_ranges[256]; /* coalesced physical-SYS DMA ranges pinned by this channel (Astra R6/R7 #10) */
		u32 phys_sys_cnt;
		bool phys_sys_overflow;
		struct {
			u64 lo;
			u64 hi;
		} ctrl_sys_ranges[16]; /* actual multi-page sysmem descriptor ranges from alloc_chan (Astra R6 #10) */
		u32 ctrl_sys_cnt;
		bool ctrl_sys_overflow;
		u8 guest_pdb[8];
		u32 pdb_epoch;         /* pdb_lock-protected authoritative PDB change epoch (Astra R8 #3) */
		u64 mirror_pd3_dma;
		u64 pd3_cache[4];
		u32 pd3_cache_gen;
		u32 pd3_cache_pdb_epoch;
	} chans[VGPU_MDEV_MAX_CHANS];
	u32 chan_hi_water;                  /* pdb_lock & chan_lock monotonic high-water slot bound (<= ARRAY_SIZE(chans)) */
	DECLARE_BITMAP(inst_pdb_bloom, 4096); /* pdb_lock monotonic bloom of 4K VRAM pages containing channel inst+0x200 */
	struct {
		bool active;
		u32 hc;
		u32 hp;
		u32 ho;
		u32 eng_type;
	} tsgs[128];
	u32 emul_golden_hc;
	u32 emul_golden_ho;
	struct work_struct shadow_rescan_work;
	bool rescan_work_stop;

	/* Tracked SET_PAGE_DIRECTORY VAS roots (UVM / user VASes populated after SET_PAGE_DIR) */
	struct {
		bool active;
		u32 hc;
		u32 hd;
		u32 hvas;
		u64 gpa;
		bool is_sys;
		u64 mirror_dma;
	} set_pd3[64];

	/* Verus-verified host GMMU v2 mirror page table pool (stable heap nodes, O(1) hash) */
	struct mutex pt_lock;
	struct hlist_head pt_ht[256];
	struct list_head pt_list;
	struct list_head ce_pre_overlays; /* host-exclusive monotonic PT overlays during pre-sync (Astra R4 #8) */
	u32 pt_node_count;
	atomic_t pt_vram_dirty;
	bool has_sys_pt;
	bool pt_any_changed;
	u64 pt_mirror_gen;
	DECLARE_BITMAP(pt_page_bloom, 65536);
	u64 *shadow_pd0_cpu;                      /* pt_lock: shared 256-slot PD0 for all VM shadow channels */
	dma_addr_t shadow_pd0_dma;
	struct vgpu_contig_entry *shadow_pd0_qnode; /* pre-allocated quarantine wrapper for shadow_pd0_cpu */
	DECLARE_BITMAP(shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);

	/* Per-page dirty tracker for VRAM page tables (avoids re-reading clean PTs over PRAMIN) */
	spinlock_t dirty_pt_lock;
	u64 dirty_pt_pages[512];
	u64 drain_pt_pages[512]; /* scratch buffer under pt_lock (keeps kernel stack tiny) */
	u32 dirty_pt_cnt;
	bool pt_full_resync;
	u64 ce_batch_dirty_pages[32]; /* scratch under chan_lock (keeps kernel stack <1024B) */
	u64 ce_batch_miss_vas[16];

	/* Unified direct-mapped software VA->PA TLB for BAR1, BAR3, and CE GPFIFO/PB walks */
	spinlock_t va_tlb_lock;
	atomic_t va_tlb_gen;
	atomic_t bar_tlb_gen;
	DECLARE_BITMAP(bar_pt_bloom, 65536);
	struct {
		u64 pd3e;
		u64 va_pg;
		u64 pa_pg;
		u32 gen;
		bool is_sys;
		bool is_msg_kind;
		bool is_bar;
	} va_tlb[256];

	/* Contiguous host DMA scratch buffers for multi-page non-contiguous guest buffers */
	struct list_head contig_list;
	u32 contig_buf_count;

	/* PR #4: Host-owned physical-CE shadow channels & lifetime tracking */
	atomic_t shadow_chan_cnt;
	struct list_head shadow_confirmed_free;  /* protected by chan_lock: confirmed destroyed in FW */
	struct list_head shadow_unresolved_free; /* protected by chan_lock: ambiguous FW ownership */
	u32 rpc_alloc_guest_hc;                  /* protected by pin_lock: guest root of active ALLOC */
	struct vgpu_db_lat_hist prof_db_lat;
	u64 prof_shadow_copied_bytes;
	u64 prof_shadow_stalls;
	u32 prof_shadow_peak_pb_dw;
	u32 prof_shadow_peak_gpe;
	size_t prof_shadow_max_retained_bytes;

	/* Lightweight per-VM lock-free microsecond profiler counters (printed on VFIO close) */
	atomic64_t prof_bar1_ops;
	atomic64_t prof_bar1_ns;
	atomic64_t prof_bar3_ops;
	atomic64_t prof_bar3_ns;
	atomic64_t prof_pramin_ops;
	atomic64_t prof_pramin_ns;
	atomic64_t prof_db_ops;
	atomic64_t prof_db_ns;
	atomic64_t prof_vas_fast;
	atomic64_t prof_vas_slow;
	atomic64_t prof_vas_slow_ns;
	atomic64_t prof_full_resync;
	atomic64_t prof_ce_ops;
	atomic64_t prof_ce_ns;
	atomic64_t prof_mmu_ops;
	atomic64_t prof_mmu_ns;
	atomic64_t prof_large_sys_ok;
	atomic64_t prof_large_sys_fallback;

	/* BAR1 PT dirty-marking policy state (see vgpu_bar1_mark.h). */
	u64 bar1_pt_last_mark_ns;         /* ktime_get_ns() at last BAR1 PT mark (WRITE_ONCE) */
	atomic_t bar1_pt_inval_seen;      /* 1 = a guest TLB/MMU invalidate was observed (latch) */
	atomic64_t prof_bar1_marks;       /* total number of BAR1 PT marks applied */
	atomic64_t prof_bar1_mark_change;    /* marks triggered by BAR1 mapping change */
	atomic64_t prof_bar1_mark_invalidate; /* marks triggered by guest invalidate */
	atomic64_t prof_bar1_mark_period;     /* marks triggered by periodic safety net */
	atomic64_t prof_bar1_mark_always;     /* marks triggered by mode-2 always */
};

struct vgpu_run_entry {
	struct hlist_node hnode;
	struct list_head lnode;
	u64 iova;
	u32 npages;
	struct page **pages;
	struct sg_table sgt;
	dma_addr_t dma;
};

struct vgpu_contig_entry {
	struct list_head lnode;
	void *cpu;
	dma_addr_t dma;
	size_t size;
};

struct vgpu_pin_entry {
	struct hlist_node hnode;
	struct list_head lnode;
	u64 iova;
	struct page *page;
	dma_addr_t dma;
};

struct vgpu_meta_pin_entry {
	struct hlist_node hnode;
	struct list_head lnode;
	u64 iova;
	struct page *page;
	u32 refcnt;
};

struct vgpu_pt_node {
	struct hlist_node hnode;
	struct list_head lnode;
	struct vgpu_pt_node *parent;
	struct vgpu_meta_pin_entry *meta_pin; /* read-only 4 KiB VFIO pin when guest_sys */
	u64 guest_pa;
	bool guest_sys;
	u8 level; /* 3=PD3, 2=PD2, 1=PD1, 0=PD0, 4=PT_SMALL, 5=PT_BIG */
	void *cpu;
	dma_addr_t dma;
	void *gcopy;      /* cached host RAM copy of guest VRAM PT (zero PRAMIN reads when clean) */
	bool gcopy_valid;
	bool dirty;
	bool child_dirty;
	bool has_sys_desc;
	bool multi_parent;
	s32 reserved_slot; /* >= 0: slot index owned by GSP-RM via 0x90f10106 */
	bool hash_valid;
	u64 last_hash;
	/* Shared per-VAS shadow overlay (root PD4/PD3 nodes only) so sibling
	 * shadowed channels in the same TSG share one identical hardware PDB. */
	bool priv_vas_installed;
	bool priv_is_v3;
	u64 *priv_pd4_cpu;
	dma_addr_t priv_pd4_dma;
	u64 *priv_pd3_cpu;
	dma_addr_t priv_pd3_dma;
	u64 *priv_pd2_cpu;
	dma_addr_t priv_pd2_dma;
	u64 *priv_pd1_cpu;
	dma_addr_t priv_pd1_dma;
	u64 priv_last_pd3_e;
	u64 priv_last_pd2_e;
	u64 priv_last_pd1_e;
	u64 priv_last_gen;
};

struct vgpu_ce_staged_pre {
	struct list_head lnode;
	u64 owner_seq;
	u32 chan_idx;
	u64 chan_incarnation;
	u64 h_pa;
	size_t len;
	u8 *data;
	u8 *old_data; /* VRAM snapshot at validation time for monotonic 0->valid check (Astra R4 #8) */
};

#define VGPU_PT_MAX_NODES 16384u

enum vgpu_singleton_state {
	VGPU_SGL_UNCLAIMED = 0,
	VGPU_SGL_PENDING = 1,
	VGPU_SGL_ACTIVE = 2,
	VGPU_SGL_QUARANTINED = 3,
};

struct vgpu_singleton_slot {
	enum vgpu_singleton_state state;
	u32 owner_vm_id;
	u64 owner_gen;
};


/* -------------------------------------------------------------------------
 * Cross-TU shared state & prototypes
 * ------------------------------------------------------------------------- */

/* Defined in mdev_rpc.c */
void vgpu_split_state_reset(struct vgpu_rs_mdev *m);
void vgpu_split_release(struct vgpu_rs_mdev *m);

/* Defined in mdev_vfio.c */
void mdev_inject_irq(struct vgpu_rs_mdev *m, u32 vector);
bool mdev_hw_admitted_locked(struct vgpu_rs_mdev *m);
int mdev_pin_gpa_ex(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma,
			   bool *out_in_2m_run, bool record_alloc);
int mdev_pin_gpa(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma);
int mdev_pin_gpa_alloc(struct vgpu_rs_mdev *m, u64 gpa, u64 *out_dma);
int mdev_pin_contig_or_dma(struct vgpu_rs_mdev *m, u64 gpa, u64 size,
				  const char *tag, bool record_alloc, u64 *out_dma);
bool mdev_quiesce_and_unpin(struct vgpu_rs_mdev *m, bool restart_session);
bool mdev_restart_admission_after_reset(struct vgpu_rs_mdev *m);

/* Defined in mdev_mmu.c */
struct vgpu_pt_node *mdev_pt_get_or_alloc(struct vgpu_rs_mdev *m,
						 u64 guest_pa, bool guest_sys, u8 level);
void mdev_mark_pt_page_dirty(struct vgpu_rs_mdev *m, u64 pg);
void mdev_mark_pt_full_resync(struct vgpu_rs_mdev *m);
bool mdev_propagate_child_dirty(struct vgpu_pt_node *node);
const u64 *mdev_pt_find_cpu_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level);
struct vgpu_pt_node *mdev_pt_find_node_by_dma_locked(struct vgpu_rs_mdev *m, u64 dma_pa, u8 level);
int mdev_pt_sync_shared_shadow_root_locked(struct vgpu_rs_mdev *m,
					   struct vgpu_pt_node *root,
					   bool is_v3,
					   bool force_refresh);
void mdev_pt_free_shadow_root(struct vgpu_rs_dev *d, struct vgpu_pt_node *pt);
int mdev_protect_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base);
void mdev_invalidate_inst_base_ptes(struct vgpu_rs_mdev *m, u64 inst_base);
u32 mdev_snapshot_inst_bases(struct vgpu_rs_mdev *m, u64 *dst, u32 cap);
u64 mdev_encode_sys_pde4k(u64 guest_pde, dma_addr_t child_dma);
int mdev_flush_phys_mmu(struct vgpu_rs_dev *d);
int mdev_mirror_pd3_root(struct vgpu_rs_mdev *m, u64 gpa, bool pdb_sys,
				u64 *out_dma, u32 *vid_cnt, u32 *sys_cnt);
int mdev_sync_all_vas(struct vgpu_rs_mdev *m);
int mdev_chan_gmmu_walk(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
			       u64 va, u64 *out_pa, bool *out_sys);
void mdev_mark_va_path_dirty(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch, u64 va);
int mdev_guest_mem_rw(struct vgpu_rs_mdev *m, u64 pa, bool is_sys,
			     void *buf, size_t len, bool write);
int mdev_gmmu_v2_walk_once(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
				  bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
				  bool *out_gen_changed);
int mdev_gmmu_v2_walk_once_ex(struct vgpu_rs_mdev *m, u64 pd3e, u64 va,
			      bool is_bar, u32 gen, u64 *out_pa, bool *out_sys,
			      bool *out_gen_changed, bool *out_msg_kind);
int mdev_bar_gmmu_walk(struct vgpu_rs_mdev *m, bool is_bar2, u64 va,
			      u64 *out_pa, bool *out_sys);
u64 mdev_ensure_bar1_pd3e(struct vgpu_rs_mdev *m);
void vgpu_hw_bar1_fini(struct vgpu_rs_dev *d);
void vgpu_hw_bar1_init(struct vgpu_rs_dev *d);
bool mdev_revoke_bar1_hw(struct vgpu_rs_mdev *m);
void mdev_mark_bar1_mapped_pts_dirty(struct vgpu_rs_mdev *m);
int mdev_sync_bar1_hw(struct vgpu_rs_mdev *m, bool *changed);
int mdev_update_bar1_root_and_sync(struct vgpu_rs_mdev *m, u64 entry);

/* BAR1 PT dirty-marking policy helpers (defined in mdev_bar.c). */
void mdev_bar1_note_invalidate(struct vgpu_rs_mdev *m);
unsigned int mdev_bar1_apply_mark(struct vgpu_rs_mdev *m, unsigned int reasons);
void mdev_bar1_maybe_mark(struct vgpu_rs_mdev *m, bool bar1_changed);

struct vgpu_ce_retry_sem {
	bool needed;
	bool is_va_miss;
	u64 pa;
	bool is_sys;
	u32 val;
	u32 miss_va_cnt;
	u64 miss_vas[8];
};

/* Defined in mdev_ce.c */
bool mdev_push_pending_fence(struct vgpu_rs_mdev *m, u32 chan_idx,
				    u64 chan_incarnation, u64 uaddr,
				    bool userd_sys, u32 entries, u32 put_target,
				    bool sem_valid, u64 sem_pa, bool sem_sys,
				    u32 sem_val, bool dirty_full,
				    const u64 *pages, u32 page_cnt,
				    u64 overlay_seq, bool unapplied_pt);
void mdev_shadow_clear_hw_maps(struct vgpu_ce_shadow_chan *sc);
void mdev_note_unresolved_shadow_stats_locked(struct vgpu_rs_mdev *m);
void mdev_detach_chan_shadow_locked(struct vgpu_rs_mdev *m,
					   struct vgpu_guest_chan *ch,
					   bool fw_confirmed);
void mdev_revoke_shadows_locked(struct vgpu_rs_mdev *m, bool revoke_active_shadows);
void mdev_dispose_confirmed_shadows_locked(struct vgpu_rs_mdev *m,
						  bool allow_dma_release,
						  bool owner_ok);
void mdev_dispose_all_shadows_locked(struct vgpu_rs_mdev *m,
					    bool allow_dma_release,
					    bool owner_ok);
bool mdev_has_any_shadow_locked(struct vgpu_rs_mdev *m);
bool mdev_consume_completed_dirty_owner_locked(struct vgpu_rs_mdev *m,
						      struct vgpu_guest_chan *ch,
						      bool extra_unapplied_pt);
bool mdev_drain_inflight_ce_pt(struct vgpu_rs_mdev *m, u32 *out_reconcile_claims);
bool mdev_retire_completed_fences_locked(struct vgpu_rs_mdev *m);
void mdev_free_staged_pres(struct list_head *pres);
void mdev_detach_ce_pre_overlays(struct vgpu_rs_mdev *m, u64 owner_seq);
void mdev_detach_ce_pre_overlays_chan(struct vgpu_rs_mdev *m, u32 chan_idx,
					     u64 chan_incarnation);
void mdev_rpc_note_alloc_sys_range_locked(struct vgpu_rs_mdev *m, u64 gpa, u64 len);
bool mdev_interval_overlaps(u64 lo, u64 hi, u64 u_lo, u64 u_hi);
bool mdev_rpc_alloc_overlaps_locked(const struct vgpu_rs_mdev *m, u64 u_lo, u64 u_hi);
bool mdev_page_range_overlaps(u64 base, u64 len, u64 u_lo, u64 u_hi);
bool mdev_chan_overlaps_unmap(const struct vgpu_guest_chan *ch, u64 u_lo, u64 u_hi);
void mdev_free_staged_pbs(struct list_head *pbs);
bool mdev_commit_staged_pbs(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				   struct list_head *pbs);
void mdev_ce_load_init_regs(const struct vgpu_guest_chan *ch,
			    struct vgpu_ce_chan_regs *init_regs,
			    bool carry_skip);
void mdev_ce_restore_regs(struct vgpu_guest_chan *ch,
			  const struct vgpu_ce_chan_regs *regs);
bool mdev_translate_ce_gpfifo(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				     bool *out_touched_pt, bool *out_did_phys,
				     bool *out_pre_copied, bool *out_unapplied_pt,
				     struct vgpu_ce_retry_sem *retry_sem,
				     struct list_head *out_staged_pbs,
				     struct list_head *out_staged_pres);
void mdev_reap_all_shadows(struct vgpu_rs_mdev *m);
void mdev_finish_ce_reconcile(struct vgpu_rs_mdev *m, u32 pending_claims);
bool mdev_is_shadow_token(struct vgpu_rs_mdev *m, u32 host_tok);
void mdev_handle_shadow_ce_doorbell(struct vgpu_rs_mdev *m, u32 host_tok,
					   bool pinned_target, u32 target_ci,
					   u64 target_incarnation, u64 target_gen);
void mdev_shadow_rescan_work_fn(struct work_struct *work);

/* Defined in mdev_rpc.c */
extern struct mutex g_singleton_lock;
extern struct vgpu_singleton_slot g_sgl_0afe;
extern struct vgpu_singleton_slot g_sgl_0a9f;
extern bool g_golden_ctx_done;
extern bool g_golden_quarantined;
extern u32 g_golden_owner_vm_id;
extern struct mutex g_golden_lock;
struct vgpu_golden_buf {
	u16 bid;
	bool is_sys;
	u64 gpa;
	u64 host_dma;
	u64 sz;
	void *pf_cpu;      /* PF-owned coherent buffer for SYS golden capture (never mapped to VM) */
	dma_addr_t pf_dma;
	u64 pf_vram_pa;    /* PF-owned VRAM capture address outside FbHeap (never mapped to VM) */
	size_t pf_sz;
	bool fw_visible;   /* true once sent to GSP-RM; never freed until confirmed FW stop (Astra R4 #11) */
	u32 nz_dw;         /* non-zero dword count; 0 means leave guest buffer intact */
	size_t snap_len;   /* immutable allocated byte length of data (Astra #7) */
	void *data;
};
extern struct vgpu_golden_buf g_golden_bufs[3];
bool guest_free_all_root_clients(struct vgpu_rs_mdev *m);
void mdev_query_all_unbound_tokens(struct vgpu_rs_mdev *m);
int vgpu_rs_gsp_thread(void *data);

/* Defined in mdev_bar.c */
void mdev_init_pci_cfg(struct vgpu_rs_mdev *m);
void mdev_cfg_write_bytes(struct vgpu_rs_mdev *m, loff_t off,
				 const u8 *src, size_t len);
void mdev_bar0_read(struct vgpu_rs_mdev *m, u32 off, void *dst, size_t count);
void mdev_bar0_write(struct vgpu_rs_mdev *m, u32 off, const void *src, size_t count);
void mdev_bar_aperture_rw(struct vgpu_rs_mdev *m, bool is_bar1, u64 off,
				 void *buf, size_t count, bool write,
				 atomic64_t *ops_cnt, atomic64_t *ns_cnt);

/* Opt-in host-only slice direct map (slice_direct_map).  See vgpu_rs_kmod.h
 * for the per-parent VA pool and mdev_mmu.c for the implementation. */
int vgpu_rs_vram_rw_m(struct vgpu_rs_mdev *m, u64 phys_fb_off,
		     void *buf, size_t len, bool write);
int mdev_dm_map_slice(struct vgpu_rs_mdev *m);
/* Returns 0 on a clean revoke; <0 (and sets m->slice_dm_quarantine) if the
 * MMU invalidation failed so the caller quarantines the slice instead of
 * releasing its VA back to the pool. */
int mdev_dm_unmap_slice(struct vgpu_rs_mdev *m);

/* Self-test result: the direct-map self-test wrote a canary into a guest VRAM
 * dword and then failed to restore the original (the restore write itself or
 * its read-back verification failed), so the guest VRAM content is now
 * untrusted.  The caller must revoke the mapping, quarantine the slice
 * (m->slice_dm_quarantine) regardless of the revoke outcome, and unwind mdev
 * creation rather than silently continue through the PRAMIN path. */
#define VGPU_DM_ST_RESTORE_FAILED (-EUCLEAN)


/* Small inline helpers shared across mdev translation units */
/* Synchronized wrapper around Verus FbHeap in_slice (Astra #14: Rust &/&mut soundness) */
static inline bool mdev_fbheap_in_slice(struct vgpu_rs_dev *d, const struct vgpu_slice_handle *slice,
				 u64 phys_addr, u64 len)
{
	bool ok;

	if (!d || !d->fbheap || !slice || len == 0 || phys_addr + len < phys_addr)
		return false;
	mutex_lock(&d->heap_lock);
	ok = vgpu_fbheap_in_slice(d->fbheap, slice, phys_addr, len);
	mutex_unlock(&d->heap_lock);
	return ok;
}

static inline void mdev_bar1_mark_dirty(struct vgpu_rs_mdev *m)
{
	unsigned long flags;

	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
}

static inline bool mdev_bar1_needs_sync(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	bool need;

	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	need = vgpu_bar1_sync_needs(&m->bar1_sync) != 0u;
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
	return need;
}

static inline bool mdev_bar1_is_synced(struct vgpu_rs_mdev *m)
{
	unsigned long flags;
	bool synced;

	spin_lock_irqsave(&m->bar1_sync_lock, flags);
	synced = (m->bar1_sync.synced != 0u);
	spin_unlock_irqrestore(&m->bar1_sync_lock, flags);
	return synced;
}

static inline bool mdev_bar1_slot_info(const struct vgpu_rs_dev *d, u32 slot,
				struct vgpu_bar1_slot *out)
{
	if (!d || !d->bar1_hw_ready || !out)
		return false;
	return vgpu_bar1_slot_v1(&d->bar1_layout, slot, d->bar1_vram_pd0_pa,
				 d->bar1_vram_pt_pool, out) == VGPU_OK;
}

static inline bool mdev_slice_lease_valid(struct vgpu_rs_mdev *m)
{
	if (!m || !m->parent || !m->slice.size)
		return false;
	return mdev_fbheap_in_slice(m->parent, &m->slice, m->slice.base, m->slice.size);
}

static inline bool dev_is_v3(const struct vgpu_rs_dev *d)
{
	return d && d->chip_detected && d->chip.mmu_format == VGPU_MMU_FORMAT_GMMU_V3;
}

static inline bool mdev_is_v3(const struct vgpu_rs_mdev *m)
{
	return m && dev_is_v3(m->parent);
}

static inline u64 mdev_bar0_size(const struct vgpu_rs_mdev *m)
{
	if (m && m->parent && m->parent->chip_detected && m->parent->chip.bar0_min_size)
		return (u64)m->parent->chip.bar0_min_size;
	return VGPU_MDEV_BAR0_SIZE;
}

static inline u32 mdev_pcfg_off(const struct vgpu_rs_mdev *m)
{
	return mdev_is_v3(m) ? VGPU_MDEV_PCFG_OFF_GB202 : VGPU_MDEV_PCFG_OFF;
}

extern bool vgpu_gb202_bar1_ept;
/* BAR1 PT dirty-marking policy (module params bar1_pt_dirty_mode /
 * bar1_pt_dirty_period_us; declared in mdev_vfio.c, read with READ_ONCE). */
extern int vgpu_bar1_pt_dirty_mode;
extern int vgpu_bar1_pt_dirty_period_us;

static inline bool mdev_gb202_eng_to_runlist(u32 eng_type, bool allow_null_gr0,
					     u32 *out_rl)
{
	u32 rl;

	switch (eng_type) {
	case 0x00u: /* NULL (only mapped to GR0 when caller confirms GR0) */
		if (!allow_null_gr0)
			return false;
		rl = 0u;
		break;
	case 0x01u: /* GR0 */
	case 0x09u: /* COPY0 / GRCE0 */
		rl = 0u;
		break;
	case 0x0au: /* COPY1 / LCE1 */
		rl = 1u;
		break;
	case 0x0bu: /* COPY2 / LCE2 */
		rl = 2u;
		break;
	case 0x0cu: /* COPY3 / LCE3 */
		rl = 3u;
		break;
	case 0x1cu: /* NVENC1 */
		rl = 6u;
		break;
	case 0x1du: /* NVENC2 */
		rl = 7u;
		break;
	case 0x3fu: /* NVENC3 */
		rl = 8u;
		break;
	case 0x13u: /* NVDEC0 */
		rl = 9u;
		break;
	case 0x14u: /* NVDEC1 */
		rl = 10u;
		break;
	case 0x15u: /* NVDEC2 */
		rl = 11u;
		break;
	case 0x16u: /* NVDEC3 */
		rl = 12u;
		break;
	case 0x0du: /* COPY4 / LCE4 */
		rl = 13u;
		break;
	case 0x0eu: /* COPY5 / LCE5 */
		rl = 14u;
		break;
	case 0x0fu: /* COPY6 / LCE6 */
		rl = 15u;
		break;
	case 0x10u: /* COPY7 / LCE7 */
		rl = 16u;
		break;
	default:
		return false;
	}
	*out_rl = rl;
	return true;
}

static inline bool mdev_bar1_sparse_mmap_supported(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	return true;
#else
	return false;
#endif
}

static inline u64 mdev_bar1_mmap_start(const struct vgpu_rs_mdev *m)
{
	return mdev_is_v3(m) ? VGPU_GB202_BAR1_TRAP_PREFIX : 0ULL;
}

static inline u64 mdev_bar1_mmap_end(const struct vgpu_rs_mdev *m,
				     const struct vgpu_rs_dev *d)
{
	if (!d || !mdev_bar1_sparse_mmap_supported())
		return 0ULL;
	if (!mdev_is_v3(m))
		return d->bar1_mmap_size;
	if (!vgpu_gb202_bar1_ept || d->bar1_mmap_size <= VGPU_GB202_BAR1_TRAP_SUFFIX)
		return 0ULL;
	return d->bar1_mmap_size - VGPU_GB202_BAR1_TRAP_SUFFIX;
}


#endif /* _VGPU_RS_MDEV_INTERNAL_H_ */
