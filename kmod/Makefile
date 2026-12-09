# Out-of-tree Linux kernel module build for open-iov-lab-rs (Proxmox 7.0 x86_64).
KDIR ?= /lib/modules/$(shell uname -r)/build
RUSTFLAGS_KMOD := -Crelocation-model=static -Ccode-model=kernel \
	-Zretpoline-external-thunk -Zfunction-return=thunk-extern \
	-Cforce-frame-pointers=yes -Cpanic=abort -Cdebuginfo=0 -Zplt=yes \
	-Cdebug-assertions=no -Coverflow-checks=yes

A := ../target/x86_64-unknown-none/release/libvgpu_staticlib.a

SYMS := \
	vgpu_range_ok vgpu_slice_ok vgpu_window_in_host_va_hole vgpu_page_span_count \
	vgpu_vid_leaf_in_slice vgpu_vid_leaf_build vgpu_sanitize_kind \
	vgpu_ce_guard_init vgpu_ce_guard_step vgpu_phys_ce_plan \
	vgpu_allowlist_decide vgpu_boot_init vgpu_boot_init_profile vgpu_boot_state \
	vgpu_boot_check_clean vgpu_boot_wpr_layout vgpu_boot_fwsec_frts \
	vgpu_boot_preboot_rpcs vgpu_boot_booter_load \
	vgpu_boot_wait_init_done vgpu_boot_teardown \
	vgpu_fw_parse_elf vgpu_fw_parse_bootloader vgpu_fw_booter_info \
	vgpu_fw_stage_booter vgpu_fw_read_vbios_fwsec vgpu_fw_stage_fwsec_v3 \
	vgpu_wpr_encode_meta vgpu_wpr_encode_libos_args vgpu_wpr_encode_gsp_args \
	vgpu_wpr_encode_system_info vgpu_wpr_encode_default_registry \
	vgpu_boot_fwsec_frts_dma vgpu_boot_booter_load_dma \
	vgpu_boot_teardown_dma vgpu_rpc_decode_record \
	vgpu_fbheap_storage_size vgpu_fbheap_init \
	vgpu_fbheap_note_rm_alloc vgpu_fbheap_build vgpu_fbheap_scrub_begin \
	vgpu_fbheap_scrub_submit vgpu_fbheap_scrub_done vgpu_fbheap_alloc_slice \
	vgpu_fbheap_in_slice vgpu_fbheap_release_slice vgpu_fbheap_avail_slices_v1 \
	vgpu_rm_probe_static_info vgpu_rm_alloc_host_client \
	vgpu_rm_get_fb_regions vgpu_rm_free_object \
	vgpu_guest_bar0_storage_size \
	vgpu_guest_bar0_init_profile vgpu_guest_bar0_mark_gb202_halted \
	vgpu_guest_bar0_reset vgpu_guest_bar0_read32 vgpu_guest_bar0_write32 \
	vgpu_guest_bar0_mark_queue_ready vgpu_guest_bar0_raise_gsp_irq \
	vgpu_guest_bar0_raise_nonstall \
	vgpu_guest_bar0_window \
	vgpu_handlemap_storage_size vgpu_handlemap_init \
	vgpu_handlemap_insert vgpu_handlemap_lookup \
	vgpu_handlemap_remove vgpu_handlemap_purge_owner \
	vgpu_tokenmap_storage_size \
	vgpu_tokenmap_init vgpu_tokenmap_insert \
	vgpu_tokenmap_lookup vgpu_tokenmap_remove vgpu_tokenmap_remove_by_host \
	vgpu_tokenmap_purge_owner \
	vgpu_rm_raw_rpc vgpu_rpc_encode_reply \
	vgpu_release_storage_size \
	vgpu_release_init vgpu_release_step \
	vgpu_release_is_reusable vgpu_release_is_quarantined \
	vgpu_release_can_restart_same_owner vgpu_release_state \
	vgpu_chan_submit_begin_prepare \
	vgpu_chan_submit_publish_active vgpu_chan_submit_note_flushed \
	vgpu_chan_submit_deactivate vgpu_chan_submit_quarantine \
	vgpu_chan_submit_commit_doorbell \
	vgpu_fence_queue_storage_size \
	vgpu_fence_queue_capacity vgpu_fence_queue_init vgpu_fence_queue_reset \
	vgpu_fence_queue_push vgpu_fence_queue_get vgpu_fence_queue_retire \
	vgpu_fence_queue_has_pending vgpu_fence_queue_has_free_slot \
	vgpu_fence_queue_take_overflow \
	vgpu_fence_eval_progress \
	vgpu_bar1_sync_init vgpu_bar1_sync_mark_dirty vgpu_bar1_sync_needs \
	vgpu_bar1_sync_begin vgpu_bar1_sync_finish vgpu_bar1_sync_mark_revoked \
	vgpu_bar1_layout_v1 vgpu_bar1_slot_v1 \
	vgpu_policy_foreign_root_v1 vgpu_profile_engine_runlist_v1 \
	vgpu_gmmu_walk_v1 vgpu_gmmu_decode_pde_v1 \
	vgpu_bar1_scratch_size vgpu_bar1_mirror_pd0_v1 \
	vgpu_vas_scratch_size vgpu_vas_mirror_pd3_v1 \
	vgpu_vas_mirror_node_level_v1 \
	vgpu_gmmu_walk_v3 vgpu_gmmu_decode_pde_v3 \
	vgpu_gmmu_encode_vram_pde4k_v3 vgpu_gmmu_encode_vram_pde_big_v3 \
	vgpu_bar1_mirror_pd0_v3_ept \
	vgpu_vas_mirror_pd4_v3 vgpu_vas_mirror_node_level_v3 \
	vgpu_ce_precopy_monotonic_valid_v1 \
	vgpu_ce_batch_size_v1 vgpu_ce_batch_init_v1 \
	vgpu_ce_batch_set_profile_v1 \
	vgpu_ce_batch_carry_skip_v1 vgpu_ce_batch_try_skip_dw_v1 \
	vgpu_ce_scan_pb_v1 vgpu_ce_batch_finish_v1 \
	vgpu_ce_shadow_size_v1 vgpu_ce_shadow_init_v1 \
	vgpu_ce_shadow_reserve_v1 vgpu_ce_shadow_seal_v1 \
	vgpu_ce_shadow_abort_unpublished_v1 vgpu_ce_shadow_publish_v1 \
	vgpu_ce_shadow_retire_v1 vgpu_ce_shadow_reset_isolated_v1 \
	vgpu_ce_shadow_stats_v1 \
	vgpu_ce_shadow_rebuild_gpe_slot_v1 \
	vgpu_ce_shadow_build_comp_pb_slot_v1 \
	vgpu_ce_shadow_build_restore_pb_v1 \
	vgpu_mdev_handle_rpc_v2 vgpu_rpc_guest_work_token_v1 \
	vgpu_profile_is_tracked_alloc_v1 vgpu_profile_alloc_kind_v1 \
	vgpu_pci_candidate_v1 vgpu_chip_detect_v1 vgpu_chip_fw_paths_v1 \
	vgpu_fw_parse_elf_profile vgpu_fw_parse_fmc_elf \
	vgpu_gb202_encode_wpr_meta vgpu_gb202_encode_fmc_boot_params \
	vgpu_wpr_encode_libos_args_v3 \
	vgpu_wpr_encode_gb202_system_info vgpu_wpr_encode_gb202_registry \
	vgpu_boot_gb202_fsp_cot vgpu_boot_teardown_gb202

TCB_SYMS := \
	vgpu_range_ok vgpu_slice_ok vgpu_window_in_host_va_hole vgpu_page_span_count \
	vgpu_vid_leaf_in_slice vgpu_vid_leaf_build vgpu_sanitize_kind \
	vgpu_ce_guard_init vgpu_ce_guard_step vgpu_phys_ce_plan \
	vgpu_allowlist_decide vgpu_fbheap_avail_slices_v1 \
	vgpu_release_storage_size \
	vgpu_release_init vgpu_release_step \
	vgpu_release_is_reusable vgpu_release_is_quarantined \
	vgpu_release_can_restart_same_owner vgpu_release_state \
	vgpu_chan_submit_begin_prepare \
	vgpu_chan_submit_publish_active vgpu_chan_submit_note_flushed \
	vgpu_chan_submit_deactivate vgpu_chan_submit_quarantine \
	vgpu_chan_submit_commit_doorbell \
	vgpu_fence_queue_storage_size \
	vgpu_fence_queue_capacity vgpu_fence_queue_init vgpu_fence_queue_reset \
	vgpu_fence_queue_push vgpu_fence_queue_get vgpu_fence_queue_retire \
	vgpu_fence_queue_has_pending vgpu_fence_queue_has_free_slot \
	vgpu_fence_queue_take_overflow \
	vgpu_fence_eval_progress \
	vgpu_bar1_sync_init vgpu_bar1_sync_mark_dirty vgpu_bar1_sync_needs \
	vgpu_bar1_sync_begin vgpu_bar1_sync_finish vgpu_bar1_sync_mark_revoked \
	vgpu_bar1_layout_v1 vgpu_bar1_slot_v1 \
	vgpu_policy_foreign_root_v1 vgpu_profile_engine_runlist_v1 \
	vgpu_gmmu_walk_v1 vgpu_gmmu_decode_pde_v1 \
	vgpu_bar1_scratch_size vgpu_bar1_mirror_pd0_v1 \
	vgpu_vas_scratch_size vgpu_vas_mirror_pd3_v1 \
	vgpu_vas_mirror_node_level_v1 \
	vgpu_gmmu_walk_v3 vgpu_gmmu_decode_pde_v3 \
	vgpu_gmmu_encode_vram_pde4k_v3 vgpu_gmmu_encode_vram_pde_big_v3 \
	vgpu_bar1_mirror_pd0_v3_ept \
	vgpu_vas_mirror_pd4_v3 vgpu_vas_mirror_node_level_v3 \
	vgpu_ce_precopy_monotonic_valid_v1 \
	vgpu_ce_batch_size_v1 vgpu_ce_batch_init_v1 \
	vgpu_ce_batch_set_profile_v1 \
	vgpu_ce_batch_carry_skip_v1 vgpu_ce_batch_try_skip_dw_v1 \
	vgpu_ce_scan_pb_v1 vgpu_ce_batch_finish_v1 \
	vgpu_ce_shadow_size_v1 vgpu_ce_shadow_init_v1 \
	vgpu_ce_shadow_reserve_v1 vgpu_ce_shadow_seal_v1 \
	vgpu_ce_shadow_abort_unpublished_v1 vgpu_ce_shadow_publish_v1 \
	vgpu_ce_shadow_retire_v1 vgpu_ce_shadow_reset_isolated_v1 \
	vgpu_ce_shadow_stats_v1 \
	vgpu_ce_shadow_rebuild_gpe_slot_v1 \
	vgpu_ce_shadow_build_comp_pb_slot_v1 \
	vgpu_ce_shadow_build_restore_pb_v1 \
	vgpu_mdev_handle_rpc_v2 vgpu_rpc_guest_work_token_v1 \
	vgpu_profile_is_tracked_alloc_v1 vgpu_profile_alloc_kind_v1 \
	vgpu_pci_candidate_v1 vgpu_chip_detect_v1 vgpu_chip_fw_paths_v1

rust-obj:
	cd .. && RUSTFLAGS="$(RUSTFLAGS_KMOD)" cargo +nightly build --release \
		-p vgpu-staticlib --no-default-features --features panic-handler \
		--target x86_64-unknown-none -Zbuild-std=core
	ld -r --gc-sections $(addprefix -u ,$(SYMS)) --whole-archive $(A) -o vgpu_rs_rust.o_shipped
	objcopy --remove-section=.llvmbc --remove-section=.llvmcmd \
		$(addprefix --keep-global-symbol=,$(SYMS)) vgpu_rs_rust.o_shipped
	@echo "=== undefined symbols required by Rust staticlib ==="
	nm -u vgpu_rs_rust.o_shipped

# Explicitly allowed kernel/compiler extern symbols for panic-never link gate
# (Astra Review Finding #13: reject any unexpected undefined symbol, including
# panic markers, formatting/alloc stubs, or missing TCB_SYMS roots).
ALLOWED_EXTERNS := ^(memcpy|memmove|memset|memcmp|bcmp|__udivti3|__umodti3|__divti3|__modti3|__muloti4|__stack_chk_fail|_printk|__x86_indirect_thunk_[a-z0-9]+|__x86_return_thunk)$$

# Check retained symbols & relocations via relocatable link (`ld -r --gc-sections`)
# BEFORE final executable resolution so BOTH strong (`U`) and weak (`w`) undefined
# symbols referenced by retained relocations are caught (Astra Round-2 #13).
rust-obj-check:
	cd .. && RUSTFLAGS="$(RUSTFLAGS_KMOD)" cargo +nightly build --release \
		-p vgpu-staticlib --no-default-features --features panic-never \
		--target x86_64-unknown-none -Zbuild-std=core
	ld -r --gc-sections $(addprefix -u ,$(TCB_SYMS)) $(A) -o vgpu_rs_rust.check.o
	@set -eu; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp" vgpu_rs_rust.check.o' EXIT; \
	missing=0; \
	defined=$$(nm --defined-only -g vgpu_rs_rust.check.o | awk '{print $$3}'); \
	for sym in $(TCB_SYMS); do \
		if ! printf '%s\n' "$$defined" | grep -qx "$$sym"; then \
			echo "ERROR: TCB_SYMS root '$$sym' is NOT defined in vgpu_rs_rust.check.o!" >&2; \
			missing=1; \
		fi; \
	done; \
	if [ "$$missing" -ne 0 ]; then \
		exit 1; \
	fi; \
	nm -u vgpu_rs_rust.check.o | awk '{print $$NF}' | sort -u > "$$tmp/undefs"; \
	readelf -rW vgpu_rs_rust.check.o | awk '/^[0-9a-f]+[[:space:]]+[0-9a-f]+[[:space:]]+R_/ && NF>=5 {print $$5}' | sort -u > "$$tmp/relocs"; \
	active_undefs=$$(comm -12 "$$tmp/undefs" "$$tmp/relocs"); \
	if printf '%s\n' "$$active_undefs" | grep -qx "vgpu_core_panic_is_reachable"; then \
		echo "ERROR: panic path survived optimization in TCB_SYMS!" >&2; \
		exit 1; \
	fi; \
	bad_undef=$$(printf '%s\n' "$$active_undefs" | grep -v '^$$' | grep -Ev '$(ALLOWED_EXTERNS)' || true); \
	if [ -n "$$bad_undef" ]; then \
		echo "ERROR: unexpected referenced undefined symbols (strong or weak) in TCB_SYMS:" >&2; \
		printf '%s\n' "$$bad_undef" >&2; \
		exit 1; \
	fi; \
	cnt=$$(printf '%s\n' $(TCB_SYMS) | wc -w | tr -d ' '); \
	echo "=== panic-never check PASS: $$cnt/$$cnt TCB_SYMS defined, 0 unexpected reloc undefs (strong+weak) ==="; \
	printf '%s\n' "$$active_undefs"
	@$(MAKE) --no-print-directory rust-obj-check-negatives

# Three isolated x86-64 ELF negative controls verifying the gate catches:
# (1) a missing root definition, (2) a strong panic marker, and (3) a referenced
# weak undefined symbol that final executable linking would silently resolve to 0
# (Astra Round-2 #13).
rust-obj-check-negatives:
	@set -eu; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	printf '.globl root_ok\n.type root_ok,@function\nroot_ok:\n  ret\n' > "$$tmp/ok.s"; \
	printf '.globl root_panic\n.type root_panic,@function\nroot_panic:\n  call vgpu_core_panic_is_reachable\n  ret\n' > "$$tmp/panic.s"; \
	printf '.weak weak_escape_sym\n.globl root_weak\n.type root_weak,@function\nroot_weak:\n  movabsq $$weak_escape_sym, %%rax\n  ret\n' > "$$tmp/weak.s"; \
	as --64 "$$tmp/ok.s" -o "$$tmp/ok.o"; \
	as --64 "$$tmp/panic.s" -o "$$tmp/panic.o"; \
	as --64 "$$tmp/weak.s" -o "$$tmp/weak.o"; \
	ar rcs "$$tmp/libneg.a" "$$tmp/ok.o" "$$tmp/panic.o" "$$tmp/weak.o"; \
	ld -r --gc-sections -u root_ok -u missing_root "$$tmp/libneg.a" -o "$$tmp/c1.o"; \
	if nm --defined-only -g "$$tmp/c1.o" | awk '{print $$3}' | grep -qx "missing_root"; then \
		echo "NEG1 FAIL: missing root not detected!" >&2; exit 1; \
	fi; \
	ld -r --gc-sections -u root_panic "$$tmp/libneg.a" -o "$$tmp/c2.o"; \
	nm -u "$$tmp/c2.o" | awk '{print $$NF}' | sort -u > "$$tmp/u2"; \
	readelf -rW "$$tmp/c2.o" | awk '/^[0-9a-f]+[[:space:]]+[0-9a-f]+[[:space:]]+R_/ && NF>=5 {print $$5}' | sort -u > "$$tmp/r2"; \
	if ! comm -12 "$$tmp/u2" "$$tmp/r2" | grep -qx "vgpu_core_panic_is_reachable"; then \
		echo "NEG2 FAIL: strong panic marker not detected in relocs!" >&2; exit 1; \
	fi; \
	ld -r --gc-sections -u root_weak "$$tmp/libneg.a" -o "$$tmp/c3.o"; \
	nm -u "$$tmp/c3.o" | awk '{print $$NF}' | sort -u > "$$tmp/u3"; \
	readelf -rW "$$tmp/c3.o" | awk '/^[0-9a-f]+[[:space:]]+[0-9a-f]+[[:space:]]+R_/ && NF>=5 {print $$5}' | sort -u > "$$tmp/r3"; \
	if ! comm -12 "$$tmp/u3" "$$tmp/r3" | grep -qx "weak_escape_sym"; then \
		echo "NEG3 FAIL: referenced weak undefined symbol escaped!" >&2; exit 1; \
	fi; \
	echo "=== panic-never negative controls PASS (3/3: missing root, strong panic, weak undef) ==="

MDEV_OBJS := mdev_vfio.o mdev_mmu.o mdev_ce.o mdev_rpc.o mdev_bar.o

modules: rust-obj
	rm -f vgpu_rs_kmod.o $(MDEV_OBJS) vgpu_rs_ce_shadow.o vgpu_rs_fault_hooks.o vgpu_rs.o vgpu_rs.ko
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

# Build only the thin C shim, linking the prebuilt vgpu_rs_rust.o_shipped that
# must already exist.  No Rust toolchain is required - this is the target the
# packaging/DKMS flow uses to rebuild vgpu_rs.ko on a host that only has kernel
# headers + gcc + dkms (and no cargo/nightly).
modules-shipped:
	@test -f vgpu_rs_rust.o_shipped || { \
		echo "ERROR: vgpu_rs_rust.o_shipped missing; run 'make rust-obj' first" >&2; exit 1; }
	rm -f vgpu_rs_rust.o .vgpu_rs_rust.o.cmd vgpu_rs_kmod.o $(MDEV_OBJS) \
		vgpu_rs_ce_shadow.o vgpu_rs_fault_hooks.o vgpu_rs.o vgpu_rs.ko
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

fault-test-modules: rust-obj
	rm -f vgpu_rs_kmod.o $(MDEV_OBJS) vgpu_rs_ce_shadow.o vgpu_rs_fault_hooks.o vgpu_rs_fault_test.o vgpu_rs_fault_test.ko
	$(MAKE) -C $(KDIR) M=$(CURDIR) VGPU_FAULT_TEST=1 modules

elf-audit:
	@test -f vgpu_rs.ko || { echo "ERROR: vgpu_rs.ko missing; run 'make modules' first" >&2; exit 1; }
	@if readelf -sW vgpu_rs.ko | grep -Eiq 'vgpu_fault_|fault_test|fault_inject'; then \
		echo "ELF AUDIT FAIL: fault-injection symbol found in production vgpu_rs.ko!" >&2; \
		readelf -sW vgpu_rs.ko | grep -Ei 'vgpu_fault_|fault_test|fault_inject' >&2; \
		exit 1; \
	fi
	@if readelf -p .modinfo vgpu_rs.ko 2>/dev/null | grep -Eiq 'fault_test|fault_inject|vgpu_fault|\<fault\>'; then \
		echo "ELF AUDIT FAIL: fault parameter/modinfo found in production vgpu_rs.ko!" >&2; \
		readelf -p .modinfo vgpu_rs.ko 2>/dev/null | grep -Ei 'fault_test|fault_inject|vgpu_fault|\<fault\>' >&2; \
		exit 1; \
	fi
	@if readelf -p .rodata -p .rodata.str1.1 -p .rodata.str1.8 vgpu_rs.ko 2>/dev/null | grep -Eiq 'vgpu_rs_fault_test|post_seal_toctou|pf_stop_suppress|shadow_exhaust|unmap_during_prep|scrub_readback_fail|force_quarantine_close|ring_pressure|reconcile_fail|ambig_chan_alloc|pre_submit_cancel_alloc|partial_unmap_survived|unrelated_obj_frees|unrelated_root_frees'; then \
		echo "ELF AUDIT FAIL: fault-injection string found in production vgpu_rs.ko .rodata!" >&2; \
		exit 1; \
	fi
	@echo "=== ELF AUDIT PASS: production vgpu_rs.ko has 0 fault symbols, 0 fault params, 0 fault .rodata strings ==="
	@if [ -f vgpu_rs_fault_test.ko ]; then \
		if ! readelf -sW vgpu_rs_fault_test.ko | grep -q 'vgpu_fault_test_init'; then \
			echo "ELF AUDIT FAIL: positive control failed (vgpu_fault_test_init missing in vgpu_rs_fault_test.ko)!" >&2; \
			exit 1; \
		fi; \
		echo "=== ELF AUDIT POSITIVE CONTROL PASS: vgpu_rs_fault_test.ko contains vgpu_fault_test_init ==="; \
	fi

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f vgpu_rs_rust.o_shipped vgpu_rs_rust.check.o .vgpu_rs_rust.o.cmd vgpu_rs_fault_test.ko

.PHONY: rust-obj rust-obj-check rust-obj-check-negatives modules modules-shipped fault-test-modules elf-audit clean
