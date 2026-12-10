/* SPDX-License-Identifier: MIT */
/*
 * vgpu_rs.h - C ABI for vgpu-core (Verus-verified isolation guards) and
 *             vgpu-hw (GA102 570.144 host bring-up FSM).
 *
 * Compatible with both Linux kernel modules (__KERNEL__) and userspace C.
 */
#ifndef VGPU_RS_H
#define VGPU_RS_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Return codes (Linux negative errno compatible)
 * ------------------------------------------------------------------------- */
#define VGPU_OK                 0
#define VGPU_ERR_INVAL          (-22)  /* -EINVAL */
#define VGPU_ERR_DIRTY_BOARD    (-16)  /* -EBUSY */
#define VGPU_ERR_UNSUPPORTED    (-95)  /* -EOPNOTSUPP */
#define VGPU_ERR_PRI            (-5)   /* -EIO */
#define VGPU_ERR_TIMEOUT        (-110) /* -ETIMEDOUT */
#define VGPU_ERR_GSP_STATUS     (-71)  /* -EPROTO */
#define VGPU_ERR_BUF_TOO_SMALL  (-28)  /* -ENOSPC */
#define VGPU_ERR_BAD_PROTOCOL   (-74)  /* -EBADMSG */
#define VGPU_ERR_STALE_OWNER    (-116) /* -ESTALE */
#define VGPU_ERR_DENIED         (-13)  /* -EACCES */
#define VGPU_ERR_QUARANTINE     (-131) /* -ENOTRECOVERABLE */
#define VGPU_ERR_AGAIN          (-11)  /* -EAGAIN */
#define VGPU_ERR_PRE_SUBMIT_CANCELED (-125) /* -ECANCELED: canceled strictly before firmware submission */

/* -------------------------------------------------------------------------
 * Policy & enum constants
 * ------------------------------------------------------------------------- */
#define VGPU_VOL_GUEST          0u
#define VGPU_VOL_FORCE1         1u
#define VGPU_VOL_FORCE0         2u

#define VGPU_CE_MODE_INC        0u
#define VGPU_CE_MODE_NON_INC    1u
#define VGPU_CE_MODE_ONE_INC    2u

#define VGPU_CE_VERDICT_OK          0u
#define VGPU_CE_VERDICT_PHYS_LAUNCH 1u
#define VGPU_CE_VERDICT_BAD_HEADER  2u
#define VGPU_CE_VERDICT_COND_OPEN   3u
#define VGPU_CE_VERDICT_TAIL_OPEN   4u

#define VGPU_POLICY_PASSTHROUGH_RECORD 0u
#define VGPU_POLICY_SHADOW_VERIFY      1u
#define VGPU_POLICY_ENFORCED           2u

#define VGPU_ALLOW_KIND_RPC_FN      0u
#define VGPU_ALLOW_KIND_ALLOC_CLASS 1u
#define VGPU_ALLOW_KIND_RM_CONTROL  2u

#define VGPU_ACTION_FORWARD     0u
#define VGPU_ACTION_EMULATE     1u
#define VGPU_ACTION_DENY        2u

#define VGPU_BOOT_STATE_UNCHECKED          0u
#define VGPU_BOOT_STATE_BOARD_CLEAN        1u
#define VGPU_BOOT_STATE_FWSEC_FRTS_DONE    2u
#define VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED 3u
#define VGPU_BOOT_STATE_BOOTER_LOADED      4u
#define VGPU_BOOT_STATE_RM_INIT_DONE       5u
#define VGPU_BOOT_STATE_TORN_DOWN          6u
#define VGPU_BOOT_STATE_FAULTED            7u
#define VGPU_BOOT_STATE_INVALID            0xffffffffu

#define VGPU_HOST_BOOT_STORAGE_WORDS 32

/* -------------------------------------------------------------------------
 * C ABI structs
 * ------------------------------------------------------------------------- */

struct vgpu_ce_guard {
    uint32_t left;
    uint32_t addr;
    uint8_t  subch;
    uint8_t  mode;
    uint8_t  maybe_ce;
    uint8_t  seg_end;
};

struct vgpu_ce_hit {
    uint32_t verdict;
    uint8_t  subch;
    uint8_t  reserved[3];
    uint32_t addr;
    uint32_t data;
};

struct vgpu_phys_ce_plan {
    uint64_t host_src;
    uint64_t host_dst;
};

struct vgpu_allowlist_decision {
    uint8_t action;
    uint8_t strict_action;
    uint8_t log;
    uint8_t would_deny;
};

struct vgpu_wpr_layout {
    uint64_t fb_bytes;
    uint64_t non_wpr_heap_offset;
    uint64_t non_wpr_heap_size;
    uint64_t wpr_start;
    uint64_t wpr_end;
    uint64_t wpr_heap_offset;
    uint64_t wpr_heap_size;
    uint64_t fwimage_offset;
    uint64_t fwimage_size;
    uint64_t bootloader_offset;
    uint64_t bootloader_size;
    uint64_t frts_offset;
    uint64_t frts_size;
    uint64_t vga_workspace_offset;
    uint64_t vga_workspace_size;
};

struct vgpu_host_boot {
    uint64_t magic;
    uint64_t storage[VGPU_HOST_BOOT_STORAGE_WORDS];
};

struct vgpu_mmio_ops {
    void     *ctx;
    uint32_t (*read32)(void *ctx, uint32_t off);
    void     (*write32)(void *ctx, uint32_t off, uint32_t val);
};

struct vgpu_clock_ops {
    void     *ctx;
    uint64_t (*wall_time_ns)(void *ctx);
    uint64_t (*mono_us)(void *ctx);
    void     (*delay_us)(void *ctx, uint64_t us);
};

struct vgpu_queue_ops {
    void    *ctx;
    int32_t (*submit)(void *ctx, const uint8_t *data, size_t len);
    ssize_t (*poll_status)(void *ctx, uint8_t *out, size_t cap);
};

/* -------------------------------------------------------------------------
 * Pure Verus-verified isolation core exports
 * ------------------------------------------------------------------------- */

bool vgpu_range_ok(uint64_t off, uint64_t len, uint64_t cap);
int32_t vgpu_page_span_count(
    uint64_t  gpa,
    uint64_t  size,
    uint64_t *out_first_page,
    uint64_t *out_page_count
);
bool vgpu_slice_ok(uint64_t base, uint64_t size);
bool vgpu_window_in_host_va_hole(uint64_t va_2m);
bool vgpu_vid_leaf_in_slice(uint64_t slice_base, uint64_t slice_size, uint64_t hpte);

int32_t vgpu_vid_leaf_build(
    uint64_t  slice_base,
    uint64_t  slice_size,
    uint64_t  gpte,
    uint32_t  vol_policy,
    uint64_t *out_hpte
);

uint8_t vgpu_sanitize_kind(
    uint8_t  raw_kind,
    uint8_t *out_changed,
    uint8_t *out_unknown
);

int32_t vgpu_ce_guard_init(struct vgpu_ce_guard *guard);

int32_t vgpu_ce_guard_step(
    struct vgpu_ce_guard *guard,
    uint32_t              dword,
    struct vgpu_ce_hit   *out_hit
);

int32_t vgpu_phys_ce_plan(
    uint64_t                  slice_base,
    uint64_t                  slice_size,
    uint64_t                  guest_src,
    uint64_t                  guest_dst,
    uint64_t                  len,
    struct vgpu_phys_ce_plan *out_plan
);

int32_t vgpu_allowlist_decide(
    uint32_t                        mode,
    uint32_t                        kind,
    uint32_t                        id,
    struct vgpu_allowlist_decision *out_decision
);

/* -------------------------------------------------------------------------
 * GA102 (570.144) HostBootFsm callback-driven exports
 * ------------------------------------------------------------------------- */

int32_t  vgpu_boot_init(struct vgpu_host_boot *ctx);
int32_t  vgpu_boot_init_profile(struct vgpu_host_boot *ctx, uint32_t profile_id);
uint32_t vgpu_boot_state(const struct vgpu_host_boot *ctx);

int32_t vgpu_boot_check_clean(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    uint32_t                    *out_boot0
);

int32_t vgpu_boot_wpr_layout(
    struct vgpu_host_boot  *ctx,
    uint64_t                fb_bytes,
    uint64_t                bootloader_size,
    uint64_t                fwimage_size,
    struct vgpu_wpr_layout *out_layout
);

int32_t vgpu_boot_fwsec_frts(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    uint32_t                     ucode_id,
    uint8_t                     *out_sig_idx
);

int32_t vgpu_boot_preboot_rpcs(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    const uint8_t               *sys_info,
    size_t                       sys_info_len,
    const uint8_t               *registry,
    size_t                       registry_len
);

int32_t vgpu_boot_booter_load(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    uint32_t                     app_version,
    uint64_t                     libos_args_dma,
    uint32_t                     sec2_ucode_id,
    uint8_t                     *out_sig_idx
);

int32_t vgpu_boot_wait_init_done(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint32_t                     app_version,
    uint64_t                     libos_args_dma,
    uint8_t                     *rx_buf,
    size_t                       rx_buf_len
);

int32_t vgpu_boot_teardown(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue
);

/* -------------------------------------------------------------------------
 * GA102 (570.144) Firmware/VBIOS parsers, WPR/ABI encoders & BROM DMA boot
 * ------------------------------------------------------------------------- */

struct vgpu_brom_params {
    uint32_t code_off;
    uint32_t imem_size;
    uint32_t imem_pa;
    uint32_t imem_va;
    uint32_t data_off;
    uint32_t dmem_size;
    uint32_t dmem_pa;
    uint32_t dmem_va;
    uint32_t sig_dmem_addr;
    uint32_t ucode_id;
    uint32_t engine_id_mask;
};

struct vgpu_elf_sections {
    uint64_t fwimage_off;
    uint64_t fwimage_size;
    uint64_t sig_off;
    uint64_t sig_size;
};

struct vgpu_riscv_boot_desc {
    uint32_t version;
    uint32_t app_version;
    uint32_t manifest_off;
    uint32_t monitor_data_off;
    uint32_t monitor_code_off;
    uint32_t image_off;
    uint32_t image_size;
};

struct vgpu_fwsec_v3_desc {
    uint32_t app_id;
    uint32_t target_id;
    uint32_t desc_offset;
    uint32_t desc_size;
    uint32_t stored_size;
    uint32_t image_size;
    uint32_t pkc_data_off;
    uint32_t interface_off;
    uint32_t imem_phys_base;
    uint32_t imem_load_size;
    uint32_t imem_virt_base;
    uint32_t dmem_phys_base;
    uint32_t dmem_load_size;
    uint32_t sig_offset;
    uint32_t sig_total;
    uint16_t engine_id_mask;
    uint16_t sig_versions;
    uint8_t  ucode_id;
    uint8_t  sig_count;
    uint8_t  reserved[2];
};

struct vgpu_system_info_params {
    uint64_t gpu_phys_addr;
    uint64_t gpu_phys_fb_addr;
    uint64_t gpu_phys_inst_addr;
    uint64_t nv_domain_bus_device_func;
    uint64_t max_user_va;
    uint64_t cl_pdb_properties;
    uint64_t host_page_size;
    uint32_t pci_device_id;
    uint32_t pci_sub_device_id;
    uint32_t pci_revision_id;
    uint32_t chipset_l1ss_enable;
    uint32_t pcie_config_reg_link_cap;
    uint8_t  b_gpu_behind_bridge;
    uint8_t  b_flr_supported;
    uint8_t  b_upstream_l0s_unsupported;
    uint8_t  b_upstream_l1_unsupported;
    uint8_t  upstream_address_valid;
    uint8_t  b_is_primary;
    uint8_t  fhb_bus_info[10];
    uint8_t  chipset_id_info[10];
    uint8_t  reserved[2];
};

int32_t vgpu_fw_parse_elf(
    const uint8_t            *elf,
    size_t                    elf_len,
    struct vgpu_elf_sections *out
);

int32_t vgpu_fw_parse_bootloader(
    const uint8_t               *blob,
    size_t                       blob_len,
    struct vgpu_riscv_boot_desc *out
);

int32_t vgpu_fw_booter_info(
    const uint8_t *blob,
    size_t         blob_len,
    uint32_t      *out_aligned_size,
    uint32_t      *out_ucode_id
);

int32_t vgpu_fw_stage_booter(
    const uint8_t           *blob,
    size_t                   blob_len,
    uint32_t                 fuse_reg_val,
    uint8_t                 *dst,
    size_t                   dst_cap,
    struct vgpu_brom_params *out_brom,
    uint32_t                *out_sig_idx
);

int32_t vgpu_fw_read_vbios_fwsec(
    const struct vgpu_mmio_ops *mmio,
    uint8_t                    *rom_buf,
    size_t                      rom_cap,
    uint32_t                   *out_rom_len,
    struct vgpu_fwsec_v3_desc  *out_desc
);

int32_t vgpu_fw_stage_fwsec_v3(
    const uint8_t                   *rom,
    size_t                           rom_len,
    const struct vgpu_fwsec_v3_desc *desc_ptr,
    uint32_t                         fuse_reg_val,
    uint64_t                         frts_offset,
    uint32_t                         is_sb,
    uint8_t                         *dst,
    size_t                           dst_cap,
    struct vgpu_brom_params         *out_brom
);

int32_t vgpu_wpr_encode_meta(
    const struct vgpu_wpr_layout *layout,
    uint64_t                      radix3_dma,
    uint64_t                      radix3_size,
    uint64_t                      bl_dma,
    uint64_t                      bl_size,
    uint64_t                      sig_dma,
    uint64_t                      sig_size,
    uint32_t                      bl_code_off,
    uint32_t                      bl_data_off,
    uint32_t                      bl_manifest_off,
    uint8_t                      *out,
    size_t                        out_cap
);

int32_t vgpu_wpr_encode_libos_args(
    uint64_t  login_pa,
    uint64_t  logrm_pa,
    uint64_t  gsp_args_pa,
    uint8_t  *out,
    size_t    out_cap
);

int32_t vgpu_wpr_encode_gsp_args(
    uint64_t  queue_pt_pa,
    uint8_t  *out,
    size_t    out_cap
);

int32_t vgpu_wpr_encode_system_info(
    const struct vgpu_system_info_params *params,
    uint8_t                              *out,
    size_t                                out_cap,
    size_t                               *out_len
);

int32_t vgpu_wpr_encode_default_registry(
    uint8_t *out,
    size_t   out_cap,
    size_t  *out_len
);

int32_t vgpu_boot_fwsec_frts_dma(
    struct vgpu_host_boot          *ctx,
    const struct vgpu_mmio_ops     *mmio,
    const struct vgpu_clock_ops    *clock,
    uint64_t                        image_dma,
    uint32_t                        image_size,
    const struct vgpu_brom_params  *brom,
    uint32_t                       *out_fuse_ver
);

int32_t vgpu_boot_booter_load_dma(
    struct vgpu_host_boot          *ctx,
    const struct vgpu_mmio_ops     *mmio,
    const struct vgpu_clock_ops    *clock,
    uint32_t                        app_version,
    uint64_t                        libos_args_dma,
    uint64_t                        wpr_meta_dma,
    uint64_t                        image_dma,
    uint32_t                        image_size,
    const struct vgpu_brom_params  *brom,
    uint32_t                       *out_fuse_ver
);

int32_t vgpu_boot_teardown_dma(
    struct vgpu_host_boot          *ctx,
    const struct vgpu_mmio_ops     *mmio,
    const struct vgpu_clock_ops    *clock,
    const struct vgpu_queue_ops    *queue,
    uint64_t                        fwsec_sb_dma,
    uint32_t                        fwsec_sb_size,
    const struct vgpu_brom_params  *fwsec_sb_brom,
    uint64_t                        unload_dma,
    uint32_t                        unload_size,
    const struct vgpu_brom_params  *unload_brom
);

int32_t vgpu_rpc_decode_record(
    const uint8_t *raw,
    size_t         raw_len,
    uint32_t      *out_func,
    uint32_t      *out_result,
    size_t        *out_payload_len
);

/* -------------------------------------------------------------------------
 * M4: Verus-verified FbHeap VRAM slice allocator & host RM discovery RPCs
 *
 * EXTERNAL LOCKING CONTRACT (REQUIRED FOR ALL vgpu_fbheap_* CALLS):
 * `struct vgpu_fbheap` is NOT internally synchronized. Every FFI entry point
 * taking `struct vgpu_fbheap *` or `const struct vgpu_fbheap *` — INCLUDING
 * read-only queries such as `vgpu_fbheap_in_slice` — constructs a Rust `&` or
 * `&mut` reference for the duration of the call. Callers MUST serialize all
 * accesses to a given `struct vgpu_fbheap` instance with an external lock
 * (e.g. a kernel `mutex`, or an `rwsem` ensuring no writer runs concurrently
 * with any reader or writer). Concurrent unsynchronized access is undefined
 * behavior.
 * ------------------------------------------------------------------------- */

struct vgpu_fbheap;

struct vgpu_slice_handle {
    uint32_t slot;
    uint32_t vm_id;
    uint64_t generation;
    uint64_t epoch;
    uint64_t base;
    uint64_t size;
};

struct vgpu_scrub_ticket {
    uint32_t slot;
    uint32_t first_block;
    uint32_t block_count;
    uint32_t reserved;
    uint64_t ticket;
    uint64_t epoch;
};

struct vgpu_gsp_static_info {
    uint64_t fb_length;
    uint64_t bar1_pde_base;
    uint64_t bar2_pde_base;
    uint64_t fw_wpr_nonwpr_start;
    uint64_t fw_wpr_frts_offset;
    uint32_t fb_bus_width;
    uint32_t fb_ram_type;
    uint32_t l2_cache_size;
    uint32_t h_internal_client;
    uint32_t h_internal_device;
    uint32_t h_internal_subdevice;
    uint8_t  gpu_name[64];
};

struct vgpu_fb_region {
    uint64_t base;
    uint64_t limit;
    uint64_t reserved;
    uint32_t performance;
    uint8_t  support_compressed;
    uint8_t  support_iso;
    uint8_t  is_protected;
    uint8_t  pad;
};

struct vgpu_fb_region_info {
    uint32_t              num_regions;
    uint32_t              reserved;
    struct vgpu_fb_region regions[16];
};

size_t  vgpu_fbheap_storage_size(void);
int32_t vgpu_fbheap_init(struct vgpu_fbheap *storage);
int32_t vgpu_fbheap_note_rm_alloc(struct vgpu_fbheap *h, uint64_t base, uint64_t size);
int32_t vgpu_fbheap_build(struct vgpu_fbheap *h, uint64_t fb_length, uint64_t usable_base, uint64_t usable_size);
int32_t vgpu_fbheap_scrub_begin(struct vgpu_fbheap *h, uint32_t first_block, uint32_t count, struct vgpu_scrub_ticket *out_ticket);
int32_t vgpu_fbheap_scrub_submit(struct vgpu_fbheap *h, const struct vgpu_scrub_ticket *ticket, uint64_t *out_fence);
int32_t vgpu_fbheap_scrub_done(struct vgpu_fbheap *h, const struct vgpu_scrub_ticket *ticket, uint64_t fence, uint8_t ok, uint8_t trusted);
int32_t vgpu_fbheap_alloc_slice(struct vgpu_fbheap *h, uint32_t vm_id, uint64_t generation, uint64_t size_bytes, struct vgpu_slice_handle *out_handle);
uint8_t vgpu_fbheap_in_slice(const struct vgpu_fbheap *h, const struct vgpu_slice_handle *handle, uint64_t addr, uint64_t len);
int32_t vgpu_fbheap_release_slice(struct vgpu_fbheap *h, const struct vgpu_slice_handle *handle, uint8_t clean);
uint32_t vgpu_fbheap_avail_slices_v1(const struct vgpu_fbheap *h, uint64_t slice_bytes);

int32_t vgpu_rm_probe_static_info(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint8_t                     *tx_buf,
    size_t                       tx_cap,
    uint8_t                     *rx_buf,
    size_t                       rx_cap,
    struct vgpu_gsp_static_info *out_info
);

int32_t vgpu_rm_alloc_host_client(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint8_t                     *tx_buf,
    size_t                       tx_cap,
    uint8_t                     *rx_buf,
    size_t                       rx_cap,
    uint32_t                     h_client,
    uint32_t                     h_device,
    uint32_t                     h_subdevice
);

int32_t vgpu_rm_get_fb_regions(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint8_t                     *tx_buf,
    size_t                       tx_cap,
    uint8_t                     *rx_buf,
    size_t                       rx_cap,
    uint32_t                     h_client,
    uint32_t                     h_subdevice,
    struct vgpu_fb_region_info  *out_regions
);

int32_t vgpu_rm_free_object(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint8_t                     *tx_buf,
    size_t                       tx_cap,
    uint8_t                     *rx_buf,
    size_t                       rx_cap,
    uint32_t                     h_root,
    uint32_t                     h_parent,
    uint32_t                     h_object
);

/* -------------------------------------------------------------------------
 * M6: VFIO-mdev guest BAR0 virtualization, HandleMap/TokenMap, raw RPC proxy
 *
 * EXTERNAL LOCKING CONTRACT (REQUIRED FOR ALL STATEFUL FFI OBJECTS):
 * `struct vgpu_guest_bar0`, `struct vgpu_handlemap`, `struct vgpu_tokenmap`,
 * and `struct vgpu_host_boot` are NOT internally synchronized. Every call
 * taking a pointer to one of these objects — INCLUDING read-only lookups and
 * queries (`vgpu_guest_bar0_read32`, `vgpu_guest_bar0_state`,
 * `vgpu_guest_bar0_window`, `vgpu_handlemap_lookup`, `vgpu_tokenmap_lookup`,
 * `vgpu_boot_state`) — constructs a Rust `&` or `&mut` reference for the
 * duration of the call. Callers MUST hold external mutex synchronization
 * around every call on a shared instance; concurrent access with any mutating
 * call is undefined behavior.
 * ------------------------------------------------------------------------- */

#define VGPU_ERR_NOT_FOUND     (-2)

#define VGPU_TRAP_NONE            0u
#define VGPU_TRAP_RAISE_MSIX0     1u
#define VGPU_TRAP_MMU_INVALIDATE  2u
#define VGPU_TRAP_DOORBELL        3u
#define VGPU_TRAP_BOOTER_LOADED   4u
#define VGPU_TRAP_BOOTER_UNLOADED 5u
#define VGPU_TRAP_GSP_QUEUE_KICK  6u
#define VGPU_TRAP_GB202_COT_BOOT  7u

struct vgpu_guest_bar0;
struct vgpu_handlemap;
struct vgpu_tokenmap;

struct vgpu_guest_trap_action {
    uint32_t kind;
    uint32_t arg_u32;
    uint64_t arg_u64;
};

size_t  vgpu_guest_bar0_storage_size(void);
int32_t vgpu_guest_bar0_init_profile(struct vgpu_guest_bar0 *storage, uint64_t fb_bytes, uint32_t profile_id);
int32_t vgpu_guest_bar0_mark_gb202_halted(struct vgpu_guest_bar0 *g);
int32_t vgpu_guest_bar0_reset(struct vgpu_guest_bar0 *g);
int32_t vgpu_guest_bar0_read32(const struct vgpu_guest_bar0 *g, uint32_t off, uint64_t now_ns, uint32_t *out_val);
int32_t vgpu_guest_bar0_write32(struct vgpu_guest_bar0 *g, uint32_t off, uint32_t val, struct vgpu_guest_trap_action *out_action);
int32_t vgpu_guest_bar0_mark_queue_ready(struct vgpu_guest_bar0 *g);
int32_t vgpu_guest_bar0_raise_gsp_irq(struct vgpu_guest_bar0 *g);
int32_t vgpu_guest_bar0_raise_nonstall(struct vgpu_guest_bar0 *g, uint32_t leaf0_mask, uint32_t leaf1_mask);
uint32_t vgpu_guest_bar0_window(const struct vgpu_guest_bar0 *g);

size_t  vgpu_handlemap_storage_size(void);
int32_t vgpu_handlemap_init(struct vgpu_handlemap *storage);
int32_t vgpu_handlemap_insert(struct vgpu_handlemap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_handle, uint32_t host_handle, uint32_t class_id);
int32_t vgpu_handlemap_lookup(const struct vgpu_handlemap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_handle, uint32_t *out_host, uint32_t *out_class);
int32_t vgpu_handlemap_remove(struct vgpu_handlemap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_handle, uint32_t *out_host);
size_t  vgpu_handlemap_purge_owner(struct vgpu_handlemap *m, uint32_t vm_id, uint64_t generation);

size_t  vgpu_tokenmap_storage_size(void);
int32_t vgpu_tokenmap_init(struct vgpu_tokenmap *storage);
int32_t vgpu_tokenmap_insert(struct vgpu_tokenmap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_token, uint32_t host_token);
int32_t vgpu_tokenmap_lookup(const struct vgpu_tokenmap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_token, uint32_t *out_host_token);
int32_t vgpu_tokenmap_remove(struct vgpu_tokenmap *m, uint32_t vm_id, uint64_t generation, uint32_t guest_token);
size_t  vgpu_tokenmap_remove_by_host(struct vgpu_tokenmap *m, uint32_t host_token);
size_t  vgpu_tokenmap_purge_owner(struct vgpu_tokenmap *m, uint32_t vm_id, uint64_t generation);

int32_t vgpu_rm_raw_rpc(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint32_t                     function,
    const uint8_t               *req_payload,
    size_t                       req_len,
    uint8_t                     *tx_buf,
    size_t                       tx_cap,
    uint8_t                     *rx_buf,
    size_t                       rx_cap,
    uint32_t                    *out_rpc_result,
    size_t                      *out_reply_len
);

int32_t vgpu_rpc_encode_reply(
    uint32_t       seq_num,
    uint32_t       function,
    uint32_t       rpc_result,
    uint32_t       rpc_seq,
    const uint8_t *payload,
    size_t         payload_len,
    uint8_t       *out_buf,
    size_t         out_cap,
    size_t        *out_total_len
);

/* -------------------------------------------------------------------------
 * Phase 1-2 C-TCB shrink exports: ReleaseMachine, Ticketed Doorbell Commit,
 * Per-Submission Pending CE Fence Queue, BAR1 Sync Epochs, ReBAR Geometry
 * ------------------------------------------------------------------------- */

#define VGPU_REL_OP_CLOSE_ADMISSION     0u
#define VGPU_REL_OP_CONFIRM_PREEMPT     1u
#define VGPU_REL_OP_MARK_LEAVES_CLEARED 2u
#define VGPU_REL_OP_CONFIRM_INVALIDATE  3u
#define VGPU_REL_OP_CONFIRM_VAS_FREED   4u
#define VGPU_REL_OP_MARK_SYS_UNPINNED   5u
#define VGPU_REL_OP_CONFIRM_SCRUB       6u
#define VGPU_REL_OP_QUARANTINE          7u

struct vgpu_release_fsm;

size_t   vgpu_release_storage_size(void);
int32_t  vgpu_release_init(struct vgpu_release_fsm *storage, uint32_t vm_id, uint64_t generation, uint64_t slice_base, uint64_t slice_size);
int32_t  vgpu_release_step(struct vgpu_release_fsm *rel, uint32_t op, uint32_t ok);
#define VGPU_REL_STATE_ACTIVE            0u
#define VGPU_REL_STATE_ADMISSION_CLOSED  1u
#define VGPU_REL_STATE_PREEMPT_CONFIRMED 2u
#define VGPU_REL_STATE_LEAVES_CLEARED    3u
#define VGPU_REL_STATE_TLB_INVALIDATED   4u
#define VGPU_REL_STATE_VAS_FREED         5u
#define VGPU_REL_STATE_SYS_UNPINNED      6u
#define VGPU_REL_STATE_SCRUBBED          7u
#define VGPU_REL_STATE_QUARANTINED       8u

uint32_t vgpu_release_is_reusable(const struct vgpu_release_fsm *rel);
uint32_t vgpu_release_is_quarantined(const struct vgpu_release_fsm *rel);
uint32_t vgpu_release_can_restart_same_owner(const struct vgpu_release_fsm *rel);
uint32_t vgpu_release_state(const struct vgpu_release_fsm *rel);

#define VGPU_CHAN_LC_INACTIVE    0u
#define VGPU_CHAN_LC_PREPARING   1u
#define VGPU_CHAN_LC_ACTIVE      2u
#define VGPU_CHAN_LC_QUARANTINED 3u

struct vgpu_chan_submit_state {
    uint32_t lifecycle;
    uint32_t reserved;
    uint64_t incarnation;
    uint64_t mirror_epoch;
    uint64_t last_committed_seq;
};

struct vgpu_doorbell_ticket {
    uint64_t incarnation;
    uint64_t seq;
    uint64_t required_mirror_epoch;
    uint32_t pre_sync_ok;
    uint32_t vm_quarantined;
};

int32_t  vgpu_chan_submit_begin_prepare(struct vgpu_chan_submit_state *st, uint64_t next_incarnation);
int32_t  vgpu_chan_submit_publish_active(struct vgpu_chan_submit_state *st, uint32_t inst_protected, uint32_t mirror_installed, uint32_t flush_ok);
int32_t  vgpu_chan_submit_note_flushed(struct vgpu_chan_submit_state *st, uint64_t new_epoch);
int32_t  vgpu_chan_submit_deactivate(struct vgpu_chan_submit_state *st);
int32_t  vgpu_chan_submit_quarantine(struct vgpu_chan_submit_state *st);
uint32_t vgpu_chan_submit_commit_doorbell(struct vgpu_chan_submit_state *st, const struct vgpu_doorbell_ticket *ticket);

#define VGPU_FENCE_PENDING   0u
#define VGPU_FENCE_COMPLETED 1u
#define VGPU_FENCE_UNKNOWN   2u
#define VGPU_FENCE_MAX_DIRTY_PAGES 8u

struct vgpu_pending_fence {
    uint32_t active;
    uint32_t chan_idx;
    uint64_t chan_incarnation;
    uint64_t uaddr;
    uint32_t userd_is_sys;
    uint32_t gp_entries;
    uint32_t put_target;
    uint32_t sem_valid;
    uint64_t sem_pa;
    uint32_t sem_is_sys;
    uint32_t sem_val;
    uint32_t dirty_full;
    uint32_t dirty_cnt;
    uint64_t dirty_pages[VGPU_FENCE_MAX_DIRTY_PAGES];
    uint32_t age;
    uint32_t reserved;
};

struct vgpu_fence_queue;

size_t   vgpu_fence_queue_storage_size(void);
uint32_t vgpu_fence_queue_capacity(void);
int32_t  vgpu_fence_queue_init(struct vgpu_fence_queue *storage);
int32_t  vgpu_fence_queue_reset(struct vgpu_fence_queue *q);
int32_t  vgpu_fence_queue_push(struct vgpu_fence_queue *q, const struct vgpu_pending_fence *fence, uint32_t *out_slot);
int32_t  vgpu_fence_queue_get(const struct vgpu_fence_queue *q, uint32_t idx, struct vgpu_pending_fence *out_fence);
int32_t  vgpu_fence_queue_retire(struct vgpu_fence_queue *q, uint32_t idx);
uint32_t vgpu_fence_queue_has_pending(const struct vgpu_fence_queue *q);
uint32_t vgpu_fence_queue_has_free_slot(const struct vgpu_fence_queue *q);
uint32_t vgpu_fence_queue_take_overflow(struct vgpu_fence_queue *q, uint32_t clear);
uint32_t vgpu_fence_eval_progress(
    uint32_t has_uaddr, uint32_t gp_read_ok, uint32_t gp_get, uint32_t put_target, uint32_t gp_entries,
    uint32_t sem_valid, uint32_t sem_read_ok, uint32_t sem_cur, uint32_t sem_target
);

struct vgpu_bar1_sync_state {
    uint64_t dirty_gen;
    uint64_t synced_gen;
    uint32_t synced;
    uint32_t quarantined;
};

int32_t  vgpu_bar1_sync_init(struct vgpu_bar1_sync_state *st);
int32_t  vgpu_bar1_sync_mark_dirty(struct vgpu_bar1_sync_state *st);
uint32_t vgpu_bar1_sync_needs(const struct vgpu_bar1_sync_state *st);
int32_t  vgpu_bar1_sync_begin(const struct vgpu_bar1_sync_state *st, uint64_t *out_target_gen);
int32_t  vgpu_bar1_sync_finish(struct vgpu_bar1_sync_state *st, uint64_t target_gen, uint32_t alloc_ok, uint32_t pd0_read_ok, uint32_t flush_ok);
int32_t  vgpu_bar1_sync_mark_revoked(struct vgpu_bar1_sync_state *st, uint32_t flush_ok);

#define VGPU_BAR1_MODE_CAP_TRAPPED 0u
#define VGPU_BAR1_MODE_CAP_LEGACY  1u
#define VGPU_BAR1_MODE_CAP_FULL    2u

struct vgpu_bar1_layout {
    uint64_t bar1_phys_len;
    uint64_t pool_bytes;
    uint32_t rebar_mode;
    uint32_t pd1_count;
    uint32_t max_slots;
    uint32_t pd0_slots_per_vm;
    uint64_t mmap_size_per_vm;
    uint64_t gsp_reserved_bytes;
    uint64_t pd0_pool_off;
    uint64_t scratch_off;
};

struct vgpu_bar1_slot {
    uint64_t hw_bar1_off;
    uint64_t mmap_size;
    uint64_t pd0_pa;
    uint64_t pd0_bytes;
    uint64_t pt_small_pa;
    uint64_t pt_big_pa;
    uint64_t pt_big_stride;
    uint32_t pd1_index;
    uint32_t pd0_slots;
};

int32_t vgpu_bar1_layout_v1(uint64_t bar1_phys_len, uint64_t pool_bytes, uint32_t mode_cap, struct vgpu_bar1_layout *out);
int32_t vgpu_bar1_slot_v1(const struct vgpu_bar1_layout *layout, uint32_t slot, uint64_t pd0_base_pa, uint64_t pool_base_pa, struct vgpu_bar1_slot *out);

uint32_t vgpu_policy_foreign_root_v1(uint32_t gh, uint32_t is_internal, uint32_t host_client, uint32_t owned_in_map);
uint32_t vgpu_profile_engine_runlist_v1(uint32_t profile_id, uint32_t req_runlist, uint32_t has_work_token, uint32_t is_ce, uint32_t has_gr, uint32_t is_nvdec, uint32_t is_nvenc);

/* -------------------------------------------------------------------------
 * Phase 3 C-TCB shrink exports: GA102 5-level GMMU V2 Walker, Physical BAR1
 * VRAM-PT Mirror Engine, and Channel VAS 5-Level Mirror Engine
 * ------------------------------------------------------------------------- */

#define VGPU_WALK_ROOT_SINGLE_PD3E 0u
#define VGPU_WALK_ROOT_CHAN_PDB    1u
#define VGPU_WALK_ROOT_SINGLE_PD4E 2u
#define VGPU_MAX_WALK_VID_PTS      8u

typedef int32_t (*vgpu_read_guest_mem_fn)(void *ctx, uint64_t pa, uint32_t is_sys, uint8_t *dst, size_t len);
typedef int32_t (*vgpu_write_vram_fn)(void *ctx, uint64_t vram_pa, const uint8_t *src, size_t len);
typedef void    (*vgpu_note_addr_fn)(void *ctx, uint64_t addr);

struct vgpu_walk_result {
    uint32_t found;
    uint32_t is_sys;
    uint32_t all_pt_vid;
    uint32_t vid_pt_cnt;
    uint32_t is_msg_kind;
    uint32_t pad_msg;
    uint64_t pa_pg;
    uint64_t vid_pt_pages[VGPU_MAX_WALK_VID_PTS];
};

int32_t  vgpu_gmmu_walk_v1(uint32_t root_kind, uint64_t root_val, uint32_t root_is_sys, uint64_t va, uint32_t dirty_path_only, void *ctx, vgpu_read_guest_mem_fn read_fn, struct vgpu_walk_result *out_res);
uint32_t vgpu_gmmu_decode_pde_v1(uint64_t entry, uint32_t is_big_pt, uint64_t *out_pa);

struct vgpu_bar1_mirror_ops {
    void                  *ctx;
    vgpu_read_guest_mem_fn read_guest;
    vgpu_write_vram_fn     write_vram;
    vgpu_note_addr_fn      note_pt_bloom;
    vgpu_note_addr_fn      note_mapped_4k;
    vgpu_note_addr_fn      note_mapped_2m;
};

struct vgpu_bar1_mirror_stats {
    uint32_t changed;
    uint32_t has_mapped_vram;
    uint32_t vid_cnt;
    uint32_t sys_cnt;
};

struct vgpu_bar1_scratch;
size_t  vgpu_bar1_scratch_size(void);
int32_t vgpu_bar1_mirror_pd0_v1(
    const struct vgpu_bar1_mirror_ops *ops,
    uint64_t slice_base, uint64_t slice_size,
    const uint64_t *g_pd0, uint32_t pd0_slots,
    uint64_t pt_small_base, uint64_t pt_big_base, uint64_t pt_big_stride,
    const uint64_t *insts, uint32_t inst_cnt,
    uint64_t *pd0_cache, uint64_t *pt_hash,
    struct vgpu_bar1_scratch *scratch,
    struct vgpu_bar1_mirror_stats *out_stats
);

struct vgpu_vas_pt_info {
    uint64_t hdl;
    uint64_t host_dma;
    uint32_t dirty;
    uint32_t child_dirty;
    uint32_t has_sys_desc;
    uint32_t gcopy_valid;
    uint32_t hash_valid;
    int32_t  reserved_slot;
    uint64_t last_hash;
};

typedef int32_t  (*vgpu_vas_acquire_fn)(void *ctx, uint64_t guest_pa, uint32_t is_sys, uint8_t level, uint64_t parent_hdl, struct vgpu_vas_pt_info *out_info);
typedef int32_t  (*vgpu_vas_read_guest_fn)(void *ctx, uint64_t hdl, uint64_t *dst_u64, size_t count_u64);
typedef uint64_t (*vgpu_vas_read_host_fn)(void *ctx, uint64_t hdl, size_t idx);
typedef void     (*vgpu_vas_write_host_fn)(void *ctx, uint64_t hdl, size_t idx, uint64_t val);
typedef void     (*vgpu_vas_finish_fn)(void *ctx, uint64_t hdl, uint64_t parent_hdl, uint32_t is_sys_node, uint32_t has_sys_desc, uint32_t set_hash, uint64_t new_hash, uint32_t hash_valid, uint32_t clear_child_dirty, uint32_t barrier);
typedef int32_t  (*vgpu_vas_pin_gpa_fn)(void *ctx, uint64_t gpa, uint64_t *out_dma, uint32_t *out_in_2m);
typedef void     (*vgpu_vas_cond_resched_fn)(void *ctx);

struct vgpu_vas_mirror_ops {
    void                    *ctx;
    vgpu_vas_acquire_fn      pt_acquire;
    vgpu_vas_read_guest_fn   pt_read_guest;
    vgpu_vas_read_host_fn    pt_read_host;
    vgpu_vas_write_host_fn   pt_write_host;
    vgpu_vas_finish_fn       pt_finish;
    vgpu_vas_pin_gpa_fn      pin_gpa;
    vgpu_vas_cond_resched_fn cond_resched;
};

struct vgpu_vas_mirror_result {
    uint32_t ok;
    uint32_t vid_cnt;
    uint32_t sys_cnt;
    uint32_t reserved;
    uint64_t pd3_dma;
};

struct vgpu_vas_scratch;
size_t   vgpu_vas_scratch_size(void);
int32_t  vgpu_vas_mirror_pd3_v1(
    const struct vgpu_vas_mirror_ops *ops,
    uint64_t slice_base, uint64_t slice_size,
    uint64_t pdb_pa, uint32_t pdb_sys,
    const uint64_t *g_pd3,
    const uint64_t *insts, uint32_t inst_cnt,
    struct vgpu_vas_scratch *scratch,
    struct vgpu_vas_mirror_result *out_res
);
uint8_t  vgpu_vas_mirror_node_level_v1(uint64_t va, uint8_t geom_level);

/* GB202 6-level 57-bit GMMU V3 Walker, BAR1 Mirror, & Channel VAS Mirror */
int32_t  vgpu_gmmu_walk_v3(uint32_t root_kind, uint64_t root_val, uint32_t root_is_sys, uint64_t va, uint32_t dirty_path_only, void *ctx, vgpu_read_guest_mem_fn read_fn, struct vgpu_walk_result *out_res);
uint32_t vgpu_gmmu_decode_pde_v3(uint64_t entry, uint32_t is_big_pt, uint64_t *out_pa);
uint64_t vgpu_gmmu_encode_vram_pde4k_v3(uint64_t vram_pa);
uint64_t vgpu_gmmu_encode_vram_pde_big_v3(uint64_t vram_pa);
int32_t  vgpu_bar1_mirror_pd0_v3_ept(
    const struct vgpu_bar1_mirror_ops *ops,
    uint64_t slice_base, uint64_t slice_size,
    const uint64_t *g_pd0, uint32_t pd0_slots,
    uint32_t ept_slot_lo, uint32_t ept_slot_hi,
    uint64_t pt_small_base, uint64_t pt_big_base, uint64_t pt_big_stride,
    const uint64_t *insts, uint32_t inst_cnt,
    uint64_t *pd0_cache, uint64_t *pt_hash,
    struct vgpu_bar1_scratch *scratch,
    struct vgpu_bar1_mirror_stats *out_stats
);
int32_t  vgpu_vas_mirror_pd4_v3(
    const struct vgpu_vas_mirror_ops *ops,
    uint64_t slice_base, uint64_t slice_size,
    uint64_t pdb_pa, uint32_t pdb_sys,
    const uint64_t *g_pd4,
    const uint64_t *insts, uint32_t inst_cnt,
    struct vgpu_vas_scratch *scratch,
    struct vgpu_vas_mirror_result *out_res
);
uint8_t  vgpu_vas_mirror_node_level_v3(uint64_t va, uint8_t geom_level);

/* -------------------------------------------------------------------------
 * Phase 4 C-TCB shrink exports: Unified CE Pushbuffer Scanner, Physical
 * VID/SYS Relocator, and Whole-Batch Pre-Copy Safety (Astra Finding #2)
 * ------------------------------------------------------------------------- */

#define VGPU_CE_BLOOM_PT  (1u << 0)
#define VGPU_CE_BLOOM_BAR (1u << 1)

struct vgpu_ce_chan_regs {
    uint32_t carry_non_ce_skip;
    uint8_t  subch_mask;
    uint8_t  addr_domain_flags; /* bit0:in_hi, bit1:in_lo, bit2:out_hi, bit3:out_lo relocated */
    uint8_t  _pad[2];
    uint32_t src_pm;
    uint32_t dst_pm;
    uint32_t in_hi;
    uint32_t in_lo;
    uint32_t out_hi;
    uint32_t out_lo;
    uint32_t pitch_in;
    uint32_t pitch_out;
    uint32_t line_len;
    uint32_t line_cnt;
    uint32_t remap_ca;
    uint32_t remap_cb;
    uint32_t remap_comp;
    uint32_t ce_sem_hi;
    uint32_t ce_sem_lo;
    uint32_t ce_sem_pay;
    uint32_t host_sem_hi;
    uint32_t host_sem_lo;
    uint32_t host_sem_pay;
    uint32_t host_sem_pay_hi;
    uint32_t host_sem_hi2;
    uint32_t host_sem_lo2;
    uint32_t host_sem_pay2;
    uint32_t dst_blk_size;
    uint32_t dst_width;
    uint32_t dst_height;
    uint32_t dst_depth;
    uint32_t dst_layer;
    uint32_t dst_origin;
    uint32_t src_blk_size;
    uint32_t src_width;
    uint32_t src_height;
    uint32_t src_depth;
    uint32_t src_layer;
    uint32_t src_origin;
};

typedef int32_t  (*vgpu_ce_pin_gpa_fn)(void *ctx, uint64_t gpa, uint64_t *out_hdma);
typedef uint32_t (*vgpu_ce_wait_acq_fn)(void *ctx, uint64_t sva, uint32_t want);
typedef int32_t  (*vgpu_ce_walk_va_fn)(void *ctx, uint64_t va, uint64_t *out_pa, uint32_t *out_is_sys);
typedef uint32_t (*vgpu_ce_test_bloom_fn)(void *ctx, uint64_t gpa);
typedef uint32_t (*vgpu_ce_vram_zero_fn)(void *ctx, uint64_t h_pa, size_t len);
typedef uint32_t (*vgpu_ce_stage_sys_fn)(void *ctx, uint64_t g_src_pa, uint64_t h_pa, size_t len);
typedef uint32_t (*vgpu_ce_stage_va_fn)(void *ctx, uint64_t src_va, uint64_t h_pa, size_t len);
typedef uint32_t (*vgpu_ce_stage_fill_fn)(void *ctx, uint8_t kind, uint32_t ca, uint32_t cb, uint64_t h_pa, size_t len);
typedef uint32_t (*vgpu_ce_note_invalidate_fn)(void *ctx);

struct vgpu_ce_scan_ops {
    void                          *ctx;
    vgpu_ce_pin_gpa_fn             pin_gpa;
    vgpu_ce_wait_acq_fn            wait_acquire_sem;
    vgpu_ce_walk_va_fn             walk_chan_va;
    vgpu_ce_test_bloom_fn          test_bloom;
    vgpu_ce_vram_zero_fn           is_host_vram_zero;
    vgpu_ce_stage_sys_fn           stage_precopy_sys;
    vgpu_ce_stage_va_fn            stage_precopy_va;
    vgpu_ce_stage_fill_fn          stage_precopy_fill;
    vgpu_ce_note_invalidate_fn     note_mmu_invalidate;
};

struct vgpu_ce_batch_summary {
    struct vgpu_ce_chan_regs regs;
    uint32_t batch_sem_valid;
    uint32_t batch_sem_val;
    uint64_t batch_sem_va;
    uint32_t batch_unsat_acq;
    uint32_t unsat_want;
    uint64_t unsat_sva;
    uint32_t batch_pre_copied;
    uint32_t batch_unapplied_pt;
    uint32_t batch_touched_pt;
    uint32_t batch_did_phys;
    uint32_t batch_dirty_bar;
    uint32_t batch_dirty_full;
    uint32_t dirty_cnt;
    uint32_t miss_va_cnt;
    uint32_t fail_reason;
    uint32_t _pad;
    uint64_t fail_word0;
    uint64_t fail_word1;
};

struct vgpu_ce_batch_state;
uint32_t vgpu_ce_precopy_monotonic_valid_v1(const uint8_t *old_data, const uint8_t *new_data, size_t len);
size_t   vgpu_ce_batch_size_v1(void);
int32_t  vgpu_ce_batch_init_v1(struct vgpu_ce_batch_state *storage, const struct vgpu_ce_chan_regs *regs, uint32_t is_ce_chan, uint32_t fence_pending, uint64_t slice_base, uint64_t slice_size, const uint64_t *insts, uint32_t inst_cnt);
int32_t  vgpu_ce_batch_set_profile_v1(struct vgpu_ce_batch_state *storage, uint32_t profile_id);
uint32_t vgpu_ce_batch_carry_skip_v1(const struct vgpu_ce_batch_state *storage);
uint32_t vgpu_ce_batch_try_skip_dw_v1(struct vgpu_ce_batch_state *storage, uint32_t dw);
int32_t  vgpu_ce_scan_pb_v1(struct vgpu_ce_batch_state *storage, const struct vgpu_ce_scan_ops *ops, uint32_t *pb, uint32_t dw, uint32_t *out_dirty);
int32_t  vgpu_ce_batch_finish_v1(const struct vgpu_ce_batch_state *storage, struct vgpu_ce_batch_summary *out_summary, uint64_t *out_dirty_pages, uint32_t dirty_cap, uint64_t *out_miss_vas, uint32_t miss_cap);

/* -------------------------------------------------------------------------
 * Phase 5 C-TCB shrink exports: Verus-backed GSP-RM RPC Mediator
 * ------------------------------------------------------------------------- */

#define VGPU_RPC_ENGINE_FORWARD         0u
#define VGPU_RPC_ENGINE_EMULATED_GOLDEN 1u
#define VGPU_RPC_SGL_EMULATE_OK         0u
#define VGPU_RPC_SGL_CLAIMED            1u
#define VGPU_RPC_SGL_FAIL_BUSY          2u
#define VGPU_RPC_GOLDEN_PROCEED         0u
#define VGPU_RPC_GOLDEN_EMULATED_OK     1u
#define VGPU_RPC_GOLDEN_TIMEOUT         2u

struct vgpu_rpc_vm_cfg {
    uint32_t vm_id;
    uint32_t handle_prefix;
    uint64_t slice_base;
    uint64_t slice_size;
    uint64_t guest_bar1_bytes;
    uint64_t rusd_dma;
    uint32_t has_rusd;
    uint32_t profile_id;
};

struct vgpu_chan_shadow_prep {
    uint64_t shadow_hdl;
    uint64_t gp_offset;
    uint32_t gp_entries;
    uint32_t pad;
    uint64_t userd_dma;
    uint64_t userd_size;
    uint64_t mthdbuf_dma;
    uint64_t mthdbuf_size;
    uint64_t inst_dma;
    uint64_t inst_size;
    uint64_t gpfifo_bytes;
};

struct vgpu_chan_alloc_commit {
    uint32_t hc;
    uint32_t hp;
    uint32_t ho;
    uint32_t host_hc;
    uint32_t flags;
    uint32_t h_vaspace;
    uint32_t cid;
    uint32_t gp_entries;
    uint32_t eng_type;
    uint32_t inst_is_sys;
    uint32_t errn_is_sys;
    uint32_t userd_is_sys;
    uint64_t gp_offset;
    uint64_t inst_base;
    uint64_t errn_base;
    uint64_t userd_base;
    uint32_t is_shadowed;
    uint32_t pad2;
    uint64_t shadow_hdl;
};

struct vgpu_vas_reserve_level {
    uint64_t pa;
    uint32_t ap;
    uint8_t  page_shift;
    uint8_t  pad[3];
};

struct vgpu_promote_entry_meta {
    uint64_t gpa;
    uint64_t esz;
    uint32_t pattr;
    uint16_t bid;
    uint16_t pad;
};

struct vgpu_rpc_med_ops {
    void     *ctx;
    void     (*post_reply)(void *ctx, uint32_t fn_num, uint32_t rpc_res, uint32_t rpc_seq, const uint8_t *payload, size_t len);
    int32_t  (*host_raw_rpc)(void *ctx, uint32_t fn_num, const uint8_t *tx, size_t tx_len, uint8_t *rsp, size_t rsp_cap, uint32_t *out_rpc_res, size_t *out_rsp_len);
    int32_t  (*copy_static_info_snapshot)(void *ctx, uint8_t *rsp, size_t rsp_cap, size_t *out_len);
    uint32_t (*remap_handle_in)(void *ctx, uint32_t guest_h);
    uint32_t (*is_internal_handle)(void *ctx, uint32_t h);
    int32_t  (*pin_gpa)(void *ctx, uint64_t gpa, uint64_t *out_hdma);
    int32_t  (*pin_contig_or_dma)(void *ctx, uint64_t gpa, uint64_t sz, uint64_t *out_hdma);
    uint32_t (*snapshot_insts)(void *ctx, uint64_t *out_insts, uint32_t cap);
    void     (*on_update_bar_pde)(void *ctx, uint32_t bar_type, uint64_t entry, uint64_t shift);
    uint32_t (*on_unload_guest)(void *ctx);
    uint32_t (*alloc_root_has_slot)(void *ctx);
    uint32_t (*alloc_root_commit)(void *ctx, uint32_t guest_hc, uint32_t host_hc, uint32_t hcls);
    uint32_t (*alloc_chan_has_slot)(void *ctx);
    void     (*alloc_chan_commit)(void *ctx, const struct vgpu_chan_alloc_commit *info);
    void     (*alloc_tsg_commit)(void *ctx, uint32_t hc, uint32_t hp, uint32_t ho, uint32_t eng_type);
    uint32_t (*alloc_engine_pre)(void *ctx, uint32_t hc, uint32_t hp, uint32_t ho, uint32_t hcls);
    void     (*alloc_engine_post)(void *ctx, uint32_t hc, uint32_t hp, uint32_t host_hc, uint32_t hcls);
    uint32_t (*ctrl_singleton_acquire)(void *ctx, uint32_t cmd);
    void     (*ctrl_singleton_finish)(void *ctx, uint32_t cmd, uint32_t transport_ok, uint32_t ctrl_status);
    uint32_t (*ctrl_vas_copy_reserved_pdes)(void *ctx, uint64_t va_lo, struct vgpu_vas_reserve_level *levels, uint32_t cnt);
    uint32_t (*ctrl_golden_promote_try)(void *ctx, uint32_t ch_ho, const struct vgpu_promote_entry_meta *entries, uint32_t cnt);
    int32_t  (*ctrl_golden_promote_record)(void *ctx, uint16_t bid, uint32_t is_sys, uint64_t gpa, uint64_t hdma, uint64_t sz, uint64_t *out_pf_pa);
    void     (*ctrl_golden_promote_abort)(void *ctx, uint32_t firmware_visible);
    void     (*ctrl_sync_vas)(void *ctx, uint32_t mark_bar1_pts_dirty);
    void     (*ctrl_query_unbound_tokens)(void *ctx);
    uint32_t (*ctrl_bind_work_token)(void *ctx, uint32_t hc, uint32_t ho, uint32_t host_tok, uint32_t *out_guest_tok);
    uint32_t (*free_check_emul_golden)(void *ctx, uint32_t hr, uint32_t ho);
    void     (*free_commit)(void *ctx, uint32_t hr, uint32_t hp, uint32_t ho, uint32_t host_hr);
    int32_t  (*set_pd_prepare_and_mirror)(void *ctx, uint32_t hc, uint32_t hvas, uint64_t gpa, uint32_t pdb_sys, int32_t *out_slot, uint64_t *out_mirror_dma);
    void     (*set_pd_commit)(void *ctx, int32_t slot_idx, uint32_t hc, uint32_t hd, uint32_t hvas, uint64_t gpa, uint32_t pdb_sys, uint64_t mirror_dma);
    void     (*unset_pd_commit)(void *ctx, uint32_t hc, uint32_t hvas);
    int32_t  (*alloc_chan_prep_shadow)(void *ctx, uint32_t guest_gp_entries, uint64_t guest_inst_base, uint32_t guest_inst_is_sys, uint64_t guest_mthdbuf_sz, struct vgpu_chan_shadow_prep *out_prep);
    void     (*alloc_chan_abort_shadow)(void *ctx, uint64_t shadow_hdl, uint32_t definitely_rejected);
    uint32_t (*is_shadowed_chan)(void *ctx, uint32_t hc, uint32_t chan_ho);
    uint32_t (*lookup_tsg_eng_type)(void *ctx, uint32_t hc, uint32_t hp);
    uint32_t (*alloc_tsg_has_slot)(void *ctx);
};

typedef uint32_t (*vgpu_rpc_update_bar_pde_checked_fn)(void *ctx, uint32_t bar_type, uint64_t entry, uint64_t shift);
int32_t  vgpu_mdev_handle_rpc_v2(
    const struct vgpu_rpc_vm_cfg *cfg,
    const struct vgpu_rpc_med_ops *ops,
    vgpu_rpc_update_bar_pde_checked_fn on_update_bar_pde_checked,
    uint64_t *inst_snap,
    uint32_t inst_cap,
    uint32_t fn_num,
    uint32_t rpc_seq,
    const uint8_t *req,
    size_t req_len,
    uint8_t *tx,
    size_t tx_cap,
    uint8_t *rsp,
    size_t rsp_cap
);
uint32_t vgpu_rpc_guest_work_token_v1(uint32_t flags, uint32_t host_tok);
uint32_t vgpu_profile_is_tracked_alloc_v1(uint32_t profile_id, uint32_t hcls);
#define VGPU_ALLOC_KIND_OTHER        0u
#define VGPU_ALLOC_KIND_ENGINE_GR    1u
#define VGPU_ALLOC_KIND_ENGINE_CE    2u
#define VGPU_ALLOC_KIND_ENGINE_NVDEC 3u
#define VGPU_ALLOC_KIND_ENGINE_NVENC 4u
#define VGPU_ALLOC_KIND_ROOT         5u
#define VGPU_ALLOC_KIND_CHANNEL      6u
uint32_t vgpu_profile_alloc_kind_v1(uint32_t profile_id, uint32_t hcls);

/* PR #4: Host-owned immutable physical-CE shadow command ring FFI */
#define VGPU_CE_SHADOW_DEFAULT_PB_DW  262144u
#define VGPU_CE_SHADOW_MAX_LEASES     64u
#define VGPU_CE_SHADOW_COMP_PB_DW     9u
#define VGPU_CE_SHADOW_RESTORE_PB_DW  5u
#define VGPU_CE_SHADOW_VA_HOLE_BASE   0x00FFE0000000ULL
#define VGPU_CE_SHADOW_VA_HOLE_END    0x010000000000ULL
#define VGPU_CE_SHADOW_GPFIFO_VA      0x00FFE0000000ULL
#define VGPU_CE_SHADOW_PB_VA          0x00FFE0010000ULL
#define VGPU_CE_SHADOW_COMP_VA        0x00FFE01FF000ULL

struct vgpu_ce_shadow_reservation {
    uint64_t res_id;
    uint32_t pb_start_dw;
    uint32_t pb_len_dw;
    uint32_t pb_consumed_dw;
    uint32_t gpe_start;
    uint32_t gpe_cnt;
    uint32_t guest_put_after;
};

struct vgpu_ce_shadow_retire {
    uint32_t retired_count;
    uint32_t new_guest_gp_get;
    uint32_t remaining_leases;
    uint32_t pad;
};

struct vgpu_ce_shadow_stats {
    uint32_t pb_used_dw;
    uint32_t gpe_used;
    uint32_t lease_count;
    uint32_t peak_pb_used_dw;
    uint32_t peak_gpe_used;
    uint32_t guest_gp_get;
    uint64_t total_stalls;
    uint64_t total_copied_bytes;
};

size_t   vgpu_ce_shadow_size_v1(void);
int32_t  vgpu_ce_shadow_init_v1(void *storage, uint32_t pb_cap_dw, uint32_t gpe_cap, uint32_t guest_gpe_cap);
int32_t  vgpu_ce_shadow_reserve_v1(void *storage, uint32_t need_dw, uint32_t need_gpes, uint32_t guest_put_after, struct vgpu_ce_shadow_reservation *out_res);
int32_t  vgpu_ce_shadow_seal_v1(void *storage);
int32_t  vgpu_ce_shadow_abort_unpublished_v1(void *storage);
int32_t  vgpu_ce_shadow_publish_v1(void *storage, uint64_t vm_gen, uint64_t chan_inc, uint64_t submit_seq, uint32_t *out_hw_put);
int32_t  vgpu_ce_shadow_retire_v1(void *storage, uint64_t vm_gen, uint64_t chan_inc, uint64_t completed_seq, struct vgpu_ce_shadow_retire *out_summary);
int32_t  vgpu_ce_shadow_reset_isolated_v1(void *storage, uint32_t hw_isolated);
int32_t  vgpu_ce_shadow_stats_v1(const void *storage, struct vgpu_ce_shadow_stats *out_stats);
int32_t  vgpu_ce_shadow_rebuild_gpe_slot_v1(const void *storage, uint64_t res_id, uint32_t slot, uint32_t guest_gpe0, uint32_t guest_gpe1, uint32_t rel_off_dw, uint32_t host_dw, uint32_t *out_gpe0, uint32_t *out_gpe1);
int32_t  vgpu_ce_shadow_build_comp_pb_slot_v1(uint32_t *out_pb, uint32_t out_cap_dw, uint64_t submit_seq, uint32_t slot, uint32_t *out_written_dw);
int32_t  vgpu_ce_shadow_build_restore_pb_v1(uint32_t *out_pb, uint32_t out_cap_dw, uint32_t restore_sem_lo, uint32_t restore_sem_hi, uint32_t restore_sem_pay_lo, uint32_t restore_sem_pay_hi, uint32_t *out_written_dw);

/* PR #5+: Multi-GPU early admission, silicon identity detection, & fixed manifests */
#define VGPU_PROFILE_NONE             0u
#define VGPU_PROFILE_GA102_RTX3090    1u
#define VGPU_PROFILE_GB202_RTX5090    2u
#define VGPU_PROFILE_GA106_RTX3060    3u

#define VGPU_MMU_FORMAT_NONE          0u
#define VGPU_MMU_FORMAT_GMMU_V2       2u
#define VGPU_MMU_FORMAT_GMMU_V3       3u

#define VGPU_BOOT_PROTO_NONE          0u
#define VGPU_BOOT_PROTO_AMPERE_HS     2u
#define VGPU_BOOT_PROTO_BLACKWELL_FMC 4u

#define VGPU_REG_STATE_UNREAD         0u
#define VGPU_REG_STATE_FAILED         1u
#define VGPU_REG_STATE_VALID          2u

#define VGPU_FW_MANIFEST_NONE          0u
#define VGPU_FW_MANIFEST_GA102_570_144 1u
#define VGPU_FW_MANIFEST_GB202_570_144 2u

struct vgpu_chip_probe_v1 {
    uint16_t pci_vendor;
    uint16_t pci_device;
    uint32_t boot0_state;
    uint32_t boot0_raw;
    uint32_t boot42_state;
    uint32_t boot42_raw;
};

struct vgpu_chip_info_v1 {
    uint32_t profile_id;
    uint32_t chip_id;
    uint32_t series;
    uint32_t mmu_format;
    uint32_t boot_protocol;
    uint32_t rpc_abi;
    uint32_t fw_manifest_id;
    uint32_t bar0_min_size;
    uint8_t  gpu_va_bits;
    uint8_t  gpfifo_va_bits;
    uint8_t  dma_mask_bits;
    uint8_t  supports_rebar_bar1;
    uint32_t reg_pmc_boot_0;
    uint32_t reg_pmc_boot_42;
    uint32_t reg_pbus_bar0_window;
    uint32_t reg_pramin_base;
    uint32_t pramin_size;
    uint32_t reg_local_memory_range;
    uint32_t reg_usable_fb_size_mb;
    uint32_t reg_wpr2_addr_lo;
    uint32_t reg_wpr2_addr_hi;
    uint32_t reg_gfw_boot_progress;
    uint32_t reg_fuse_gsp_debug_dis;
    uint32_t reg_gsp_ucode_fuse0;
    uint32_t reg_sec2_ucode_fuse0;
    uint32_t reg_gsp_riscv_cpuctl;
    uint32_t reg_vf_doorbell;
    uint32_t reg_mmu_inv_lo;
    uint32_t reg_mmu_inv_hi;
    uint32_t reg_mmu_inv_trigger;
    uint32_t mmu_inv_trigger_val;
    uint16_t guest_pci_vendor;
    uint16_t guest_pci_device;
    uint16_t guest_pci_subsys_vendor;
    uint16_t guest_pci_subsys_device;
    uint8_t  guest_pci_rev;
    uint8_t  pad0[3];
};

struct vgpu_chip_fw_paths_v1 {
    char     gsp[64];
    char     bootloader[64];
    char     booter_load[64];
    char     booter_unload[64];
    char     fmc[64];
    uint32_t has_booter_load;
    uint32_t has_booter_unload;
    uint32_t has_fmc;
};

struct vgpu_fmc_elf_sections {
    uint32_t image_off;
    uint32_t image_size;
    uint32_t hash_off;
    uint32_t hash_size;
    uint32_t sig_off;
    uint32_t sig_size;
    uint32_t pubkey_off;
    uint32_t pubkey_size;
};

int32_t  vgpu_pci_candidate_v1(uint16_t pci_vendor, uint16_t pci_device);
int32_t  vgpu_chip_detect_v1(const struct vgpu_chip_probe_v1 *in_probe, struct vgpu_chip_info_v1 *out_info);
int32_t  vgpu_chip_fw_paths_v1(uint32_t fw_manifest_id, struct vgpu_chip_fw_paths_v1 *out_paths);

int32_t  vgpu_fw_parse_elf_profile(
    uint32_t                  profile_id,
    const uint8_t            *elf,
    size_t                    elf_len,
    struct vgpu_elf_sections *out
);
int32_t  vgpu_fw_parse_fmc_elf(
    const uint8_t                *blob,
    size_t                        blob_len,
    struct vgpu_fmc_elf_sections *out
);
struct vgpu_gb202_system_info_ext {
    uint64_t notify_op_surf_dma;
    uint64_t vf_bar0;
    uint64_t vf_bar1;
    uint64_t vf_bar2;
    uint32_t pcie_atomics_cpl_cap_mask;
    uint32_t hypervisor_type;
    uint32_t vf_total;
    uint32_t vf_first_offset;
    uint8_t  b_is_passthru;
    uint8_t  b_clock_boost_supported;
    uint8_t  vf_bar_64bit[3];
    uint8_t  reserved[3];
};

int32_t  vgpu_gb202_encode_wpr_meta(
    uint64_t  radix3_dma,
    uint64_t  radix3_size,
    uint64_t  bl_dma,
    uint64_t  bl_size,
    uint64_t  sig_dma,
    uint64_t  sig_size,
    uint32_t  bl_code_off,
    uint32_t  bl_data_off,
    uint32_t  bl_manifest_off,
    uint64_t  gsp_fw_heap_size,
    uint64_t  crash_queue_dma,
    uint32_t  crash_queue_size,
    uint8_t  *out,
    size_t    out_cap
);
int32_t  vgpu_gb202_encode_fmc_boot_params(
    uint64_t  wpr_meta_dma,
    uint64_t  libos_args_dma,
    uint8_t  *out,
    size_t    out_cap
);
int32_t  vgpu_wpr_encode_libos_args_v3(
    uint64_t  login_pa,
    uint64_t  logintr_pa,
    uint64_t  logrm_pa,
    uint64_t  logmnoc_pa,
    uint64_t  logkrnl_pa,
    uint64_t  gsp_args_pa,
    uint8_t  *out,
    size_t    out_cap
);
int32_t  vgpu_wpr_encode_gb202_system_info(
    const struct vgpu_system_info_params     *params,
    uint64_t                                  sys_timer_offset_ns,
    const struct vgpu_gb202_system_info_ext  *ext,
    uint8_t                                  *out,
    size_t                                    out_cap,
    size_t                                   *out_len
);
int32_t  vgpu_wpr_encode_gb202_registry(
    uint8_t *out,
    size_t   out_cap,
    size_t  *out_len
);
int32_t  vgpu_boot_gb202_fsp_cot(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    uint64_t                     fmc_image_dma,
    uint64_t                     frts_sysmem_dma,
    uint32_t                     frts_sysmem_size,
    uint64_t                     boot_args_dma,
    uint32_t                     bl_app_version,
    const uint8_t               *hash,
    size_t                       hash_len,
    const uint8_t               *pubkey,
    size_t                       pubkey_len,
    const uint8_t               *sig,
    size_t                       sig_len
);
int32_t  vgpu_boot_teardown_gb202(
    struct vgpu_host_boot       *ctx,
    const struct vgpu_mmio_ops  *mmio,
    const struct vgpu_clock_ops *clock,
    const struct vgpu_queue_ops *queue,
    uint8_t                     *rx_buf,
    size_t                       rx_buf_len
);

#ifdef __cplusplus
}
#endif

#endif /* VGPU_RS_H */
