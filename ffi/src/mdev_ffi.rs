//! C FFI bindings for VFIO-mdev guest BAR0 virtualization, Verus-verified
//! `HandleMap` / `TokenMap` isolation, and raw GSP-RM RPC forwarding.

#![allow(unsafe_code)]

use core::mem::size_of;
use core::ptr;

use vgpu_core::arch::{SupportedProfile, profile_from_id};
use vgpu_core::handles::{HandleMap, MapError, TokenMap};
use vgpu_core::types::{Generation, OwnerKey, VmId};
use vgpu_hw::guest_boot::{GuestBar0Model, GuestTrapAction};
use vgpu_hw::rpc_codec::{RpcHeader, encode_record};

use crate::{
    CClock, CMmio, CQueue, VGPU_ERR_BUF_TOO_SMALL, VGPU_ERR_DIRTY_BOARD, VGPU_ERR_INVAL, VGPU_OK,
    VgpuClockOps, VgpuHostBoot, VgpuMmioOps, VgpuQueueOps, fsm_mut, map_hw_error,
};

// ---------------------------------------------------------------------------
// Magic sentinels & error mapping
// ---------------------------------------------------------------------------

const VGPU_GUEST_BAR0_MAGIC: u32 = 0x5647_4230; // "VGB0"
const VGPU_HANDLEMAP_MAGIC: u32 = 0x5647_484d; // "VGHM"
const VGPU_TOKENMAP_MAGIC: u32 = 0x5647_544d; // "VGTM"
const RAW_RPC_TIMEOUT_US: u64 = 30_000_000;

/// Not found (`-ENOENT`).
pub const VGPU_ERR_NOT_FOUND: i32 = -2;

fn map_handles_err(e: MapError) -> i32 {
    match e {
        MapError::InvalidOwner => VGPU_ERR_INVAL,
        MapError::Duplicate => VGPU_ERR_DIRTY_BOARD,
        MapError::Full => VGPU_ERR_BUF_TOO_SMALL,
    }
}

// ---------------------------------------------------------------------------
// C ABI structs & constants for GuestBar0Model
// ---------------------------------------------------------------------------

/// `VgpuGuestTrapAction.kind` values.
pub const VGPU_TRAP_NONE: u32 = 0;
/// Signal MSI-X vector 0 to the guest.
pub const VGPU_TRAP_RAISE_MSIX0: u32 = 1;
/// Guest triggered `MMU_INVALIDATE`.
pub const VGPU_TRAP_MMU_INVALIDATE: u32 = 2;
/// Guest rang a channel doorbell (`arg_u32 = token`).
pub const VGPU_TRAP_DOORBELL: u32 = 3;
/// SEC2 Booter Load completed (`arg_u64 = rmargs_gpa`).
pub const VGPU_TRAP_BOOTER_LOADED: u32 = 4;
/// SEC2 Booter Unload completed.
pub const VGPU_TRAP_BOOTER_UNLOADED: u32 = 5;
/// Guest kicked GSP command queue head (`arg_u32 = head`).
pub const VGPU_TRAP_GSP_QUEUE_KICK: u32 = 6;
/// Blackwell GB202 guest sent FSP COT (`arg_u64 = fmc_boot_params_gpa`).
pub const VGPU_TRAP_GB202_COT_BOOT: u32 = 7;

/// C ABI representation of [`GuestTrapAction`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuGuestTrapAction {
    /// One of `VGPU_TRAP_*`.
    pub kind: u32,
    /// Auxiliary 32-bit payload (`token` or `head`).
    pub arg_u32: u32,
    /// Auxiliary 64-bit payload (`rmargs_gpa`).
    pub arg_u64: u64,
}

impl VgpuGuestTrapAction {
    fn from_hw(a: GuestTrapAction) -> Self {
        match a {
            GuestTrapAction::None => Self {
                kind: VGPU_TRAP_NONE,
                arg_u32: 0,
                arg_u64: 0,
            },
            GuestTrapAction::RaiseMsix0 => Self {
                kind: VGPU_TRAP_RAISE_MSIX0,
                arg_u32: 0,
                arg_u64: 0,
            },
            GuestTrapAction::MmuInvalidate => Self {
                kind: VGPU_TRAP_MMU_INVALIDATE,
                arg_u32: 0,
                arg_u64: 0,
            },
            GuestTrapAction::Doorbell { token } => Self {
                kind: VGPU_TRAP_DOORBELL,
                arg_u32: token,
                arg_u64: 0,
            },
            GuestTrapAction::BooterLoaded { rmargs_gpa } => Self {
                kind: VGPU_TRAP_BOOTER_LOADED,
                arg_u32: 0,
                arg_u64: rmargs_gpa,
            },
            GuestTrapAction::BooterUnloaded => Self {
                kind: VGPU_TRAP_BOOTER_UNLOADED,
                arg_u32: 0,
                arg_u64: 0,
            },
            GuestTrapAction::GspQueueKick { head } => Self {
                kind: VGPU_TRAP_GSP_QUEUE_KICK,
                arg_u32: head,
                arg_u64: 0,
            },
            GuestTrapAction::Gb202CotBoot {
                fmc_boot_params_gpa,
            } => Self {
                kind: VGPU_TRAP_GB202_COT_BOOT,
                arg_u32: 0,
                arg_u64: fmc_boot_params_gpa,
            },
        }
    }
}

/// Opaque storage for a per-mdev [`GuestBar0Model`].
#[repr(C)]
pub struct VgpuGuestBar0 {
    magic: u32,
    model: GuestBar0Model,
}

unsafe fn bar0_mut<'a>(p: *mut VgpuGuestBar0) -> Result<&'a mut VgpuGuestBar0, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid initialized pointer; checked non-null and aligned.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_GUEST_BAR0_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn bar0_ref<'a>(p: *const VgpuGuestBar0) -> Result<&'a VgpuGuestBar0, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid initialized pointer; checked non-null and aligned.
    let s = unsafe { &*p };
    if s.magic != VGPU_GUEST_BAR0_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

/// Returns required byte size for [`VgpuGuestBar0`].
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_guest_bar0_storage_size() -> usize {
    size_of::<VgpuGuestBar0>()
}

/// Initializes a caller-allocated [`VgpuGuestBar0`] for a VM with `fb_bytes` VRAM
/// using the validated `profile_id` (`VGPU_PROFILE_GA102_RTX3090` or `VGPU_PROFILE_GB202_RTX5090`).
///
/// # Safety
/// `storage` must point to at least [`vgpu_guest_bar0_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_init_profile(
    storage: *mut VgpuGuestBar0,
    fb_bytes: u64,
    profile_id: u32,
) -> i32 {
    if storage.is_null() || !storage.is_aligned() || fb_bytes == 0 {
        return VGPU_ERR_INVAL;
    }
    let model = match profile_from_id(profile_id) {
        Some(SupportedProfile::Ga102Rtx3090) => GuestBar0Model::new(fb_bytes),
        Some(SupportedProfile::Ga106Rtx3060) => GuestBar0Model::new_ga106(fb_bytes),
        Some(SupportedProfile::Gb202Rtx5090) => GuestBar0Model::new_gb202(fb_bytes),
        None => return VGPU_ERR_INVAL,
    };
    let val = VgpuGuestBar0 {
        magic: VGPU_GUEST_BAR0_MAGIC,
        model,
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuGuestBar0`.
    unsafe {
        ptr::write(storage, val);
    }
    VGPU_OK
}

/// Mark Blackwell GB202 guest GSP halted & WPR2 down after guest unload RPC.
///
/// # Safety
/// `g` must be initialized by [`vgpu_guest_bar0_init`] or [`vgpu_guest_bar0_init_profile`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_mark_gb202_halted(g: *mut VgpuGuestBar0) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    s.model.mark_gb202_halted();
    VGPU_OK
}

/// Cold-resets a [`VgpuGuestBar0`] back to `Idle`.
///
/// # Safety
/// `g` must be initialized by [`vgpu_guest_bar0_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_reset(g: *mut VgpuGuestBar0) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    s.model.reset();
    VGPU_OK
}

/// Reads a 32-bit BAR0 register. Returns `1` if modeled (`*out_val` written),
/// `0` if unmodeled, or `< 0` on invalid pointers.
///
/// # Safety
/// `g` must be initialized; `out_val` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_read32(
    g: *const VgpuGuestBar0,
    off: u32,
    now_ns: u64,
    out_val: *mut u32,
) -> i32 {
    if out_val.is_null() || !out_val.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `bar0_ref` validates null, alignment, and magic.
    let s = match unsafe { bar0_ref(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match s.model.mmio_read32_opt(off, now_ns) {
        Some(v) => {
            #[allow(unsafe_code)]
            // SAFETY: `out_val` checked non-null and aligned.
            unsafe {
                ptr::write(out_val, v);
            }
            1
        }
        None => 0,
    }
}

/// Writes a 32-bit BAR0 register and fills `out_action`.
///
/// # Safety
/// `g` must be initialized; `out_action` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_write32(
    g: *mut VgpuGuestBar0,
    off: u32,
    val: u32,
    out_action: *mut VgpuGuestTrapAction,
) -> i32 {
    if out_action.is_null() || !out_action.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let act = VgpuGuestTrapAction::from_hw(s.model.mmio_write32(off, val));
    #[allow(unsafe_code)]
    // SAFETY: `out_action` checked non-null and aligned.
    unsafe {
        ptr::write(out_action, act);
    }
    VGPU_OK
}

/// Marks the guest BAR0 model `QueueReady` after posting `GSP_INIT_DONE`.
///
/// # Safety
/// `g` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_mark_queue_ready(g: *mut VgpuGuestBar0) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    s.model.mark_queue_ready();
    VGPU_OK
}

/// Sets GSP event IRQ bits (vector 155 + SWGEN0) in the guest BAR0 model.
///
/// # Safety
/// `g` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_raise_gsp_irq(g: *mut VgpuGuestBar0) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let _ = s.model.raise_gsp_event_irq();
    VGPU_OK
}

/// Raises GA102 Subtree 0 (`LEAF[0..1]`, vectors `0..63`) non-stall engine
/// notification bits masked by the guest's `LEAF_EN[0..1]`.
/// Returns `1` if MSI-X vector 0 should be injected, `0` if masked/empty, or `< 0` on error.
///
/// # Safety
/// `g` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_raise_nonstall(
    g: *mut VgpuGuestBar0,
    leaf0_mask: u32,
    leaf1_mask: u32,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_mut` validates null, alignment, and magic.
    let s = match unsafe { bar0_mut(g) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    i32::from(s.model.raise_nonstall_mask(leaf0_mask, leaf1_mask))
}

/// Returns current `PBUS_BAR0_WINDOW` (`0x1700`) value.
///
/// # Safety
/// `g` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_guest_bar0_window(g: *const VgpuGuestBar0) -> u32 {
    #[allow(unsafe_code)]
    // SAFETY: `bar0_ref` validates null, alignment, and magic.
    let Ok(s) = (unsafe { bar0_ref(g) }) else {
        return 0;
    };
    s.model.bar0_window()
}

// ---------------------------------------------------------------------------
// Verus-verified HandleMap & TokenMap C FFI
// ---------------------------------------------------------------------------

/// Opaque storage for Verus-verified [`HandleMap`].
#[repr(C)]
pub struct VgpuHandleMap {
    magic: u32,
    map: HandleMap,
}

unsafe fn hmap_mut<'a>(p: *mut VgpuHandleMap) -> Result<&'a mut VgpuHandleMap, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid initialized pointer.
    let s = unsafe { &mut *p };
    if s.magic != VGPU_HANDLEMAP_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

unsafe fn hmap_ref<'a>(p: *const VgpuHandleMap) -> Result<&'a VgpuHandleMap, i32> {
    if p.is_null() || !p.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees valid initialized pointer.
    let s = unsafe { &*p };
    if s.magic != VGPU_HANDLEMAP_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    Ok(s)
}

/// Returns required byte size for [`VgpuHandleMap`].
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_handlemap_storage_size() -> usize {
    size_of::<VgpuHandleMap>()
}

/// Initializes a caller-allocated [`VgpuHandleMap`] in place.
///
/// # Safety
/// `storage` must point to at least [`vgpu_handlemap_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_handlemap_init(storage: *mut VgpuHandleMap) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuHandleMap`.
    let magic_ptr = unsafe { &raw mut (*storage).magic };
    #[allow(unsafe_code)]
    // SAFETY: Writing magic word in place.
    unsafe {
        magic_ptr.write(VGPU_HANDLEMAP_MAGIC);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuHandleMap`.
    let map_ptr = unsafe { &raw mut (*storage).map };
    let empty = HandleMap::new();
    #[allow(unsafe_code)]
    // SAFETY: Writing initialized `HandleMap` in place.
    unsafe {
        map_ptr.write(empty);
    }
    VGPU_OK
}

/// Inserts `(vm_id, generation, guest_handle) -> (host_handle, class_id)` into Verus [`HandleMap`].
///
/// # Safety
/// `m` must be initialized by [`vgpu_handlemap_init`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_handlemap_insert(
    m: *mut VgpuHandleMap,
    vm_id: u32,
    generation: u64,
    guest_handle: u32,
    host_handle: u32,
    class_id: u32,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `hmap_mut` validates null, alignment, and magic.
    let s = match unsafe { hmap_mut(m) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.insert(owner, guest_handle, host_handle, class_id) {
        Ok(()) => VGPU_OK,
        Err(e) => map_handles_err(e),
    }
}

/// Looks up `(vm_id, generation, guest_handle)` in Verus [`HandleMap`].
///
/// # Safety
/// `m` must be initialized; `out_host` and `out_class` (if non-null) must be aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_handlemap_lookup(
    m: *const VgpuHandleMap,
    vm_id: u32,
    generation: u64,
    guest_handle: u32,
    out_host: *mut u32,
    out_class: *mut u32,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `hmap_ref` validates null, alignment, and magic.
    let s = match unsafe { hmap_ref(m) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.lookup(owner, guest_handle) {
        Some((hh, cid)) => {
            if !out_host.is_null() {
                if !out_host.is_aligned() {
                    return VGPU_ERR_INVAL;
                }
                #[allow(unsafe_code)]
                // SAFETY: `out_host` validated non-null and aligned.
                unsafe {
                    ptr::write(out_host, hh);
                }
            }
            if !out_class.is_null() {
                if !out_class.is_aligned() {
                    return VGPU_ERR_INVAL;
                }
                #[allow(unsafe_code)]
                // SAFETY: `out_class` validated non-null and aligned.
                unsafe {
                    ptr::write(out_class, cid);
                }
            }
            VGPU_OK
        }
        None => VGPU_ERR_NOT_FOUND,
    }
}

/// Removes `(vm_id, generation, guest_handle)` from Verus [`HandleMap`].
///
/// # Safety
/// `m` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_handlemap_remove(
    m: *mut VgpuHandleMap,
    vm_id: u32,
    generation: u64,
    guest_handle: u32,
    out_host: *mut u32,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `hmap_mut` validates null, alignment, and magic.
    let s = match unsafe { hmap_mut(m) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.remove(owner, guest_handle) {
        Some(hh) => {
            if !out_host.is_null() && out_host.is_aligned() {
                #[allow(unsafe_code)]
                // SAFETY: `out_host` validated non-null and aligned.
                unsafe {
                    ptr::write(out_host, hh);
                }
            }
            VGPU_OK
        }
        None => VGPU_ERR_NOT_FOUND,
    }
}

/// Purges all handles belonging to `(vm_id, generation)`.
///
/// # Safety
/// `m` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_handlemap_purge_owner(
    m: *mut VgpuHandleMap,
    vm_id: u32,
    generation: u64,
) -> usize {
    #[allow(unsafe_code)]
    // SAFETY: `hmap_mut` validates null, alignment, and magic.
    let Ok(s) = (unsafe { hmap_mut(m) }) else {
        return 0;
    };
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    s.map.purge_owner(owner)
}

/// Opaque storage for Verus-verified [`TokenMap`].
#[repr(C)]
pub struct VgpuTokenMap {
    magic: u32,
    map: TokenMap,
}

#[cfg(kani)]
impl VgpuTokenMap {
    pub(crate) fn uninit_for_kani() -> Self {
        Self {
            magic: 0,
            map: TokenMap::new(),
        }
    }
}

/// Returns required byte size for [`VgpuTokenMap`].
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_tokenmap_storage_size() -> usize {
    size_of::<VgpuTokenMap>()
}

/// Initializes a caller-allocated [`VgpuTokenMap`].
///
/// # Safety
/// `storage` must point to at least [`vgpu_tokenmap_storage_size`] aligned writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_init(storage: *mut VgpuTokenMap) -> i32 {
    if storage.is_null() || !storage.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuTokenMap`.
    let magic_ptr = unsafe { &raw mut (*storage).magic };
    #[allow(unsafe_code)]
    // SAFETY: Writing magic word in place.
    unsafe {
        magic_ptr.write(VGPU_TOKENMAP_MAGIC);
    }
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable aligned storage for `VgpuTokenMap`.
    let map_ptr = unsafe { &raw mut (*storage).map };
    let empty = TokenMap::new();
    #[allow(unsafe_code)]
    // SAFETY: Writing initialized `TokenMap` in place.
    unsafe {
        map_ptr.write(empty);
    }
    VGPU_OK
}

/// Inserts `(vm_id, generation, guest_token) -> host_token` into Verus [`TokenMap`].
///
/// # Safety
/// `m` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_insert(
    m: *mut VgpuTokenMap,
    vm_id: u32,
    generation: u64,
    guest_token: u32,
    host_token: u32,
) -> i32 {
    if m.is_null() || !m.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let s = unsafe { &mut *m };
    if s.magic != VGPU_TOKENMAP_MAGIC {
        return VGPU_ERR_INVAL;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.insert(owner, guest_token, host_token) {
        Ok(()) => VGPU_OK,
        Err(e) => map_handles_err(e),
    }
}

/// Looks up `(vm_id, generation, guest_token)` in Verus [`TokenMap`].
///
/// # Safety
/// `m` must be initialized; `out_host_token` must be non-null and aligned.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_lookup(
    m: *const VgpuTokenMap,
    vm_id: u32,
    generation: u64,
    guest_token: u32,
    out_host_token: *mut u32,
) -> i32 {
    if m.is_null() || !m.is_aligned() || out_host_token.is_null() || !out_host_token.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let s = unsafe { &*m };
    if s.magic != VGPU_TOKENMAP_MAGIC {
        return VGPU_ERR_INVAL;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.lookup(owner, guest_token) {
        Some(ht) => {
            #[allow(unsafe_code)]
            // SAFETY: `out_host_token` validated non-null and aligned.
            unsafe {
                ptr::write(out_host_token, ht);
            }
            VGPU_OK
        }
        None => VGPU_ERR_NOT_FOUND,
    }
}

/// Removes `(vm_id, generation, guest_token)` from Verus [`TokenMap`].
///
/// # Safety
/// `m` must be initialized. Caller must hold exclusive external synchronization
/// on `m` (no concurrent reads or writes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_remove(
    m: *mut VgpuTokenMap,
    vm_id: u32,
    generation: u64,
    guest_token: u32,
) -> i32 {
    if m.is_null() || !m.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let s = unsafe { &mut *m };
    if s.magic != VGPU_TOKENMAP_MAGIC {
        return VGPU_ERR_INVAL;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    match s.map.remove(owner, guest_token) {
        Some(_) => VGPU_OK,
        None => VGPU_ERR_NOT_FOUND,
    }
}

/// Removes every entry across all owners whose `host_token == host_token`,
/// returning the number of aliases purged (or `0` on invalid/uninitialized `m`).
///
/// Call this when freeing a physical channel so every guest alias pointing to
/// `host_token` is guaranteed to be purged.
///
/// # Safety
/// `m` must be initialized. Caller must hold exclusive external synchronization
/// on `m` (no concurrent reads or writes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_remove_by_host(
    m: *mut VgpuTokenMap,
    host_token: u32,
) -> usize {
    if m.is_null() || !m.is_aligned() {
        return 0;
    }
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let s = unsafe { &mut *m };
    if s.magic != VGPU_TOKENMAP_MAGIC {
        return 0;
    }
    s.map.remove_by_host(host_token)
}

/// Purges all tokens belonging to `(vm_id, generation)`.
///
/// # Safety
/// `m` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_tokenmap_purge_owner(
    m: *mut VgpuTokenMap,
    vm_id: u32,
    generation: u64,
) -> usize {
    if m.is_null() || !m.is_aligned() {
        return 0;
    }
    #[allow(unsafe_code)]
    // SAFETY: Checked non-null and aligned.
    let s = unsafe { &mut *m };
    if s.magic != VGPU_TOKENMAP_MAGIC {
        return 0;
    }
    let owner = OwnerKey {
        vm: VmId(vm_id),
        generation: Generation(generation),
    };
    s.map.purge_owner(owner)
}

// ---------------------------------------------------------------------------
// Generic raw GSP-RM RPC forwarder & guest reply encoder
// ---------------------------------------------------------------------------

/// Submits an arbitrary RPC `(function, req_payload[..req_len])` to the live
/// physical GSP-RM and waits for its reply.
///
/// On success (`VGPU_OK`), `*out_rpc_result` holds the VRPC `rpc_result` word,
/// `*out_reply_len` holds the reply payload length, and the reply payload bytes
/// reside in `rx_buf[0x50 .. 0x50 + *out_reply_len]`.
///
/// # Safety
/// All callback and buffer pointers must be valid.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_rm_raw_rpc(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
    function: u32,
    req_payload: *const u8,
    req_len: usize,
    tx_buf: *mut u8,
    tx_cap: usize,
    rx_buf: *mut u8,
    rx_cap: usize,
    out_rpc_result: *mut u32,
    out_reply_len: *mut usize,
) -> i32 {
    if tx_buf.is_null()
        || tx_cap < 4096
        || rx_buf.is_null()
        || rx_cap < 4096
        || out_rpc_result.is_null()
        || !out_rpc_result.is_aligned()
        || out_reply_len.is_null()
        || !out_reply_len.is_aligned()
        || (req_len > 0 && req_payload.is_null())
    {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates null, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    let req_slice: &[u8] = if req_len == 0 {
        &[]
    } else {
        #[allow(unsafe_code)]
        // SAFETY: Caller guarantees `req_payload` is readable for `req_len` bytes.
        unsafe {
            core::slice::from_raw_parts(req_payload, req_len)
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable TX buffer.
    let tx_slice = unsafe { core::slice::from_raw_parts_mut(tx_buf, tx_cap) };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees writable RX buffer.
    let rx_slice = unsafe { core::slice::from_raw_parts_mut(rx_buf, rx_cap) };

    if let Err(e) = fsm.submit_rpc_with_buf(&mut c_mmio, &mut c_queue, function, req_slice, tx_slice)
    {
        return map_hw_error(e);
    }
    let (res, plen) = match fsm.wait_rpc_reply(
        &mut c_clock,
        &mut c_queue,
        function,
        RAW_RPC_TIMEOUT_US,
        rx_slice,
    ) {
        Ok(v) => v,
        Err(e) => return map_hw_error(e),
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_rpc_result` validated non-null and aligned.
    unsafe {
        ptr::write(out_rpc_result, res);
    }
    #[allow(unsafe_code)]
    // SAFETY: `out_reply_len` validated non-null and aligned.
    unsafe {
        ptr::write(out_reply_len, plen);
    }
    VGPU_OK
}

/// Encodes a framed VRPC 3.0 reply/event record (48-byte element header +
/// checksum32 + 32-byte VRPC header + payload, padded to 4 KiB elements) into
/// `out_buf`, writing total encoded bytes to `*out_total_len`.
///
/// # Safety
/// `out_buf` must be writable for `out_cap` bytes; `payload` must be readable
/// for `payload_len` bytes when `payload_len > 0`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn vgpu_rpc_encode_reply(
    seq_num: u32,
    function: u32,
    rpc_result: u32,
    rpc_seq: u32,
    payload: *const u8,
    payload_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_total_len: *mut usize,
) -> i32 {
    if out_buf.is_null()
        || out_cap < 4096
        || out_total_len.is_null()
        || !out_total_len.is_aligned()
        || (payload_len > 0 && payload.is_null())
    {
        return VGPU_ERR_INVAL;
    }
    let Ok(plen_u32) = u32::try_from(payload_len) else {
        return VGPU_ERR_BUF_TOO_SMALL;
    };
    let Some(mut hdr) = RpcHeader::new(function, plen_u32, rpc_seq) else {
        return VGPU_ERR_BUF_TOO_SMALL;
    };
    hdr.rpc_result = rpc_result;
    hdr.rpc_result_private = rpc_result;

    let payload_slice: &[u8] = if payload_len == 0 {
        &[]
    } else {
        #[allow(unsafe_code)]
        // SAFETY: Caller guarantees `payload` readable for `payload_len` bytes.
        unsafe {
            core::slice::from_raw_parts(payload, payload_len)
        }
    };
    #[allow(unsafe_code)]
    // SAFETY: Caller guarantees `out_buf` writable for `out_cap` bytes.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out_buf, out_cap) };

    let total = match encode_record(seq_num, &hdr, payload_slice, out_slice) {
        Ok(n) => n,
        Err(e) => return map_hw_error(e),
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_total_len` validated non-null and aligned.
    unsafe {
        ptr::write(out_total_len, total);
    }
    VGPU_OK
}
