//! Audited `#![no_std]` C ABI exporting Verus-verified isolation guards from
//! `vgpu-core` and the GA102 (`570.144`) host bring-up FSM from `vgpu-hw`.
//!
//! All `unsafe` operations are confined to explicit, single-operation blocks
//! that validate nullity, alignment, enum tags, and initialization magic
//! before crossing into safe Rust.
#![no_std]
#![deny(unsafe_code)]
#![allow(clippy::doc_markdown)]

use core::ffi::c_void;
use core::mem::{align_of, size_of};
use core::ptr;

use vgpu_core::allowlist::{
    Action, EffectiveDecision, PolicyMode, decide_alloc_class, decide_rm_control, decide_rpc_fn,
};
use vgpu_core::ce_guard::{CeGuard, CeHit, CeMode, CeVerdict, plan_phys_ce_vid_copy};
use vgpu_core::kind::sanitize_kind;
use vgpu_core::leaf::{VolPolicy, build_vid_leaf, vid_leaf_in_slice};
use vgpu_core::range::{page_span_count, range_ok};
use vgpu_core::types::{VramSlice, slice_ok, window_in_host_va_hole};

use vgpu_hw::ga102::{WprLayout, compute_wpr_layout};
use vgpu_hw::host_boot::{HostBootFsm, HostBootState, InitDoneCtx};
use vgpu_hw::traits::{Clock, GspQueue, HwError, Mmio};

mod boot_ffi;
pub use boot_ffi::*;
mod ce_ffi;
pub use ce_ffi::*;
mod chip_ffi;
pub use chip_ffi::*;
mod heap_ffi;
pub use heap_ffi::*;
mod mdev_ffi;
pub use mdev_ffi::*;
mod mmu_ffi;
pub use mmu_ffi::*;
mod rpc_ffi;
pub use rpc_ffi::*;
mod tcb_ffi;
pub use tcb_ffi::*;

#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod direct_map_tests;

// ---------------------------------------------------------------------------
// Error codes (Linux negative errno compatible)
// ---------------------------------------------------------------------------

/// Operation succeeded.
pub const VGPU_OK: i32 = 0;
/// Invalid parameter, null/misaligned pointer, or invalid FSM state (`-EINVAL`).
pub const VGPU_ERR_INVAL: i32 = -22;
/// Board is dirty (`WPR2_HI != 0` or RISC-V active before claim) (`-EBUSY`).
pub const VGPU_ERR_DIRTY_BOARD: i32 = -16;
/// Non-GA102 silicon or debug-fused board (`-EOPNOTSUPP`).
pub const VGPU_ERR_UNSUPPORTED: i32 = -95;
/// PRI error sentinel (`0xbadfxxxx`) observed on MMIO read (`-EIO`).
pub const VGPU_ERR_PRI: i32 = -5;
/// Hardware poll or status queue timed out (`-ETIMEDOUT`).
pub const VGPU_ERR_TIMEOUT: i32 = -110;
/// Firmware or GSP-RM returned a non-zero error status (`-EPROTO`).
pub const VGPU_ERR_GSP_STATUS: i32 = -71;
/// Caller-supplied buffer or queue element too small (`-ENOSPC`).
pub const VGPU_ERR_BUF_TOO_SMALL: i32 = -28;
/// Queue framing, signature, or checksum error (`-EBADMSG`).
pub const VGPU_ERR_BAD_PROTOCOL: i32 = -74;
/// Resource belongs to a stale VM/generation (`-ESTALE`).
pub const VGPU_ERR_STALE_OWNER: i32 = -116;
/// Denied by isolation guard, slice bounds, or allow-list (`-EACCES`).
pub const VGPU_ERR_DENIED: i32 = -13;
/// Unconfirmed teardown; board/slice must be quarantined (`-ENOTRECOVERABLE`).
pub const VGPU_ERR_QUARANTINE: i32 = -131;
/// Temporary resource exhaustion; caller should wait for retirement and retry (`-EAGAIN`).
pub const VGPU_ERR_AGAIN: i32 = -11;
/// Canceled strictly before firmware submission (`-ECANCELED`, distinct from `-EBUSY`).
pub const VGPU_ERR_PRE_SUBMIT_CANCELED: i32 = -125;

// ---------------------------------------------------------------------------
// Enum discriminants for the C ABI
// ---------------------------------------------------------------------------

/// `VolPolicy::Guest`: preserve guest PTE `VOL` bit.
pub const VGPU_VOL_GUEST: u32 = 0;
/// `VolPolicy::Force1`: force `VOL = 1` on host VID leaf.
pub const VGPU_VOL_FORCE1: u32 = 1;
/// `VolPolicy::Force0`: force `VOL = 0` on host VID leaf.
pub const VGPU_VOL_FORCE0: u32 = 2;

/// `CeMode::Inc` (`INC_METHOD`).
pub const VGPU_CE_MODE_INC: u8 = 0;
/// `CeMode::NonInc` (`NON_INC_METHOD`).
pub const VGPU_CE_MODE_NON_INC: u8 = 1;
/// `CeMode::OneInc` (`ONE_INC`).
pub const VGPU_CE_MODE_ONE_INC: u8 = 2;

/// `CeVerdict::Ok`.
pub const VGPU_CE_VERDICT_OK: u32 = 0;
/// `CeVerdict::PhysLaunch`.
pub const VGPU_CE_VERDICT_PHYS_LAUNCH: u32 = 1;
/// `CeVerdict::BadHeader`.
pub const VGPU_CE_VERDICT_BAD_HEADER: u32 = 2;
/// `CeVerdict::CondOpen`.
pub const VGPU_CE_VERDICT_COND_OPEN: u32 = 3;
/// `CeVerdict::TailOpen`.
pub const VGPU_CE_VERDICT_TAIL_OPEN: u32 = 4;

/// `PolicyMode::PassthroughRecord`.
pub const VGPU_POLICY_PASSTHROUGH_RECORD: u32 = 0;
/// `PolicyMode::ShadowVerify`.
pub const VGPU_POLICY_SHADOW_VERIFY: u32 = 1;
/// `PolicyMode::Enforced`.
pub const VGPU_POLICY_ENFORCED: u32 = 2;

/// Allow-list target kind: guest RPC function number.
pub const VGPU_ALLOW_KIND_RPC_FN: u32 = 0;
/// Allow-list target kind: `GSP_RM_ALLOC` class id.
pub const VGPU_ALLOW_KIND_ALLOC_CLASS: u32 = 1;
/// Allow-list target kind: `GSP_RM_CONTROL` command id.
pub const VGPU_ALLOW_KIND_RM_CONTROL: u32 = 2;

/// `Action::Forward`.
pub const VGPU_ACTION_FORWARD: u8 = 0;
/// `Action::Emulate`.
pub const VGPU_ACTION_EMULATE: u8 = 1;
/// `Action::Deny`.
pub const VGPU_ACTION_DENY: u8 = 2;

/// `HostBootState::Unchecked`.
pub const VGPU_BOOT_STATE_UNCHECKED: u32 = 0;
/// `HostBootState::BoardClean`.
pub const VGPU_BOOT_STATE_BOARD_CLEAN: u32 = 1;
/// `HostBootState::FwsecFrtsDone`.
pub const VGPU_BOOT_STATE_FWSEC_FRTS_DONE: u32 = 2;
/// `HostBootState::PrebootRpcsQueued`.
pub const VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED: u32 = 3;
/// `HostBootState::BooterLoaded`.
pub const VGPU_BOOT_STATE_BOOTER_LOADED: u32 = 4;
/// `HostBootState::RmInitDone`.
pub const VGPU_BOOT_STATE_RM_INIT_DONE: u32 = 5;
/// `HostBootState::TornDown`.
pub const VGPU_BOOT_STATE_TORN_DOWN: u32 = 6;
/// `HostBootState::Faulted`.
pub const VGPU_BOOT_STATE_FAULTED: u32 = 7;
/// Sentinel returned by [`vgpu_boot_state`] on null/uninitialized context.
pub const VGPU_BOOT_STATE_INVALID: u32 = u32::MAX;

// ---------------------------------------------------------------------------
// C ABI structs
// ---------------------------------------------------------------------------

/// C-layout mirror of [`CeGuard`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeGuard {
    /// Remaining data words owed to an open method run (`<= 0x1fff`).
    pub left: u32,
    /// Next method byte address (`<= 0x3ffc`, 4-byte aligned).
    pub addr: u32,
    /// Active subchannel (`0..=7`).
    pub subch: u8,
    /// Addressing mode (`VGPU_CE_MODE_*`).
    pub mode: u8,
    /// Bitmask of subchannels that may currently hold a DMA_COPY (`xxB5`) class.
    pub maybe_ce: u8,
    /// Non-zero after `END_PB_SEGMENT` until the next GP entry.
    pub seg_end: u8,
}

/// C-layout mirror of [`CeHit`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuCeHit {
    /// Verdict (`VGPU_CE_VERDICT_*`).
    pub verdict: u32,
    /// Offending subchannel (`0..=7`).
    pub subch: u8,
    /// Explicit padding for C ABI stability.
    pub reserved: [u8; 3],
    /// Offending method byte address.
    pub addr: u32,
    /// Offending data word, header dword, or open count.
    pub data: u32,
}

/// Relocated host physical-mode CE VID->VID copy endpoints.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuPhysCePlan {
    /// Host FB physical source address (`slice.base + guest_src`).
    pub host_src: u64,
    /// Host FB physical destination address (`slice.base + guest_dst`).
    pub host_dst: u64,
}

/// C-layout mirror of [`EffectiveDecision`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuAllowlistDecision {
    /// Action to execute (`VGPU_ACTION_*`).
    pub action: u8,
    /// Underlying strict allow-list action (`VGPU_ACTION_*`).
    pub strict_action: u8,
    /// Non-zero if this call should be logged.
    pub log: u8,
    /// Non-zero if the strict allow-list classified this call as `Deny`.
    pub would_deny: u8,
}

/// C-layout mirror of [`WprLayout`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VgpuWprLayout {
    /// Total framebuffer size in bytes.
    pub fb_bytes: u64,
    /// Non-WPR heap base offset (1 MiB below WPR2).
    pub non_wpr_heap_offset: u64,
    /// Non-WPR heap size in bytes.
    pub non_wpr_heap_size: u64,
    /// Start of WPR2 (128 KiB aligned).
    pub wpr_start: u64,
    /// End of WPR2 (128 KiB aligned).
    pub wpr_end: u64,
    /// WPR heap base offset.
    pub wpr_heap_offset: u64,
    /// WPR heap size in bytes.
    pub wpr_heap_size: u64,
    /// `.fwimage` base offset inside WPR2.
    pub fwimage_offset: u64,
    /// `.fwimage` size in bytes.
    pub fwimage_size: u64,
    /// FMC bootloader base offset inside WPR2.
    pub bootloader_offset: u64,
    /// FMC bootloader size in bytes.
    pub bootloader_size: u64,
    /// FRTS base offset inside WPR2.
    pub frts_offset: u64,
    /// FRTS size in bytes.
    pub frts_size: u64,
    /// VGA workspace base offset.
    pub vga_workspace_offset: u64,
    /// VGA workspace size in bytes.
    pub vga_workspace_size: u64,
}

/// Number of `u64` words reserved inside [`VgpuHostBoot`] for opaque FSM state.
pub const VGPU_HOST_BOOT_STORAGE_WORDS: usize = 32;

/// Initialization magic written by [`vgpu_boot_init`].
const VGPU_HOST_BOOT_MAGIC: u64 = 0x5647_5055_424f_4f54;

const _: () = assert!(
    size_of::<HostBootFsm>() <= VGPU_HOST_BOOT_STORAGE_WORDS * size_of::<u64>()
        && align_of::<HostBootFsm>() <= align_of::<u64>(),
    "HostBootFsm must fit inside VgpuHostBoot::storage with <= 8-byte alignment"
);

/// Caller-owned opaque storage for [`HostBootFsm`] (zero heap allocation).
///
/// Must be initialized via [`vgpu_boot_init`] before passing to any other
/// `vgpu_boot_*` function.
#[repr(C)]
pub struct VgpuHostBoot {
    /// Magic sentinel proving initialization (`VGPU_HOST_BOOT_MAGIC`).
    pub magic: u64,
    /// Opaque storage holding the Rust [`HostBootFsm`].
    pub storage: [u64; VGPU_HOST_BOOT_STORAGE_WORDS],
}

/// C callback table implementing [`Mmio`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgpuMmioOps {
    /// Opaque context pointer passed verbatim to every callback.
    pub ctx: *mut c_void,
    /// Read a 32-bit BAR0 register at byte offset `off`.
    pub read32: Option<unsafe extern "C" fn(ctx: *mut c_void, off: u32) -> u32>,
    /// Write a 32-bit BAR0 register at byte offset `off`.
    pub write32: Option<unsafe extern "C" fn(ctx: *mut c_void, off: u32, val: u32)>,
}

/// C callback table implementing [`Clock`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgpuClockOps {
    /// Opaque context pointer passed verbatim to every callback.
    pub ctx: *mut c_void,
    /// Current wall-clock timestamp in nanoseconds (for PTIMER seeding).
    pub wall_time_ns: Option<unsafe extern "C" fn(ctx: *mut c_void) -> u64>,
    /// Monotonic elapsed time in microseconds (for timeouts).
    pub mono_us: Option<unsafe extern "C" fn(ctx: *mut c_void) -> u64>,
    /// Delay / sleep `us` microseconds.
    pub delay_us: Option<unsafe extern "C" fn(ctx: *mut c_void, us: u64)>,
}

/// C callback table implementing [`GspQueue`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VgpuQueueOps {
    /// Opaque context pointer passed verbatim to every callback.
    pub ctx: *mut c_void,
    /// Submit one framed command queue record. Returns `0` on success or negative errno.
    pub submit: Option<unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize) -> i32>,
    /// Poll one status queue record into `out[..cap]`.
    ///
    /// Returns `> 0` for bytes written, `0` when empty, or `< 0` on error.
    pub poll_status:
        Option<unsafe extern "C" fn(ctx: *mut c_void, out: *mut u8, cap: usize) -> isize>,
}

// ---------------------------------------------------------------------------
// Internal conversion & callback adapters
// ---------------------------------------------------------------------------

pub(crate) const fn map_hw_error(err: HwError) -> i32 {
    match err {
        HwError::DirtyBoard => VGPU_ERR_DIRTY_BOARD,
        HwError::UnsupportedHardware => VGPU_ERR_UNSUPPORTED,
        HwError::PriError => VGPU_ERR_PRI,
        HwError::Timeout => VGPU_ERR_TIMEOUT,
        HwError::GspStatus(_) => VGPU_ERR_GSP_STATUS,
        HwError::BufferTooSmall => VGPU_ERR_BUF_TOO_SMALL,
        HwError::BadProtocol => VGPU_ERR_BAD_PROTOCOL,
        HwError::InvalidParam => VGPU_ERR_INVAL,
        HwError::StaleOwner => VGPU_ERR_STALE_OWNER,
        HwError::Denied => VGPU_ERR_DENIED,
        HwError::QuarantineRequired => VGPU_ERR_QUARANTINE,
    }
}

const fn map_boot_state(st: HostBootState) -> u32 {
    match st {
        HostBootState::Unchecked => VGPU_BOOT_STATE_UNCHECKED,
        HostBootState::BoardClean => VGPU_BOOT_STATE_BOARD_CLEAN,
        HostBootState::FwsecFrtsDone => VGPU_BOOT_STATE_FWSEC_FRTS_DONE,
        HostBootState::PrebootRpcsQueued => VGPU_BOOT_STATE_PREBOOT_RPCS_QUEUED,
        HostBootState::BooterLoaded => VGPU_BOOT_STATE_BOOTER_LOADED,
        HostBootState::RmInitDone => VGPU_BOOT_STATE_RM_INIT_DONE,
        HostBootState::TornDown => VGPU_BOOT_STATE_TORN_DOWN,
        HostBootState::Faulted => VGPU_BOOT_STATE_FAULTED,
    }
}

const fn map_vol_policy(raw: u32) -> Option<VolPolicy> {
    match raw {
        VGPU_VOL_GUEST => Some(VolPolicy::Guest),
        VGPU_VOL_FORCE1 => Some(VolPolicy::Force1),
        VGPU_VOL_FORCE0 => Some(VolPolicy::Force0),
        _ => None,
    }
}

const fn map_action(a: Action) -> u8 {
    match a {
        Action::Forward => VGPU_ACTION_FORWARD,
        Action::Emulate => VGPU_ACTION_EMULATE,
        Action::Deny => VGPU_ACTION_DENY,
    }
}

const fn map_decision(d: EffectiveDecision) -> VgpuAllowlistDecision {
    VgpuAllowlistDecision {
        action: map_action(d.action),
        strict_action: map_action(d.strict_action),
        log: if d.log { 1 } else { 0 },
        would_deny: if d.would_deny { 1 } else { 0 },
    }
}

const fn ce_guard_from_c(c: VgpuCeGuard) -> Option<CeGuard> {
    if c.left > 0x1fff || c.addr > 0x3ffc || (c.addr & 3) != 0 || c.subch >= 8 {
        return None;
    }
    let mode = match c.mode {
        VGPU_CE_MODE_INC => CeMode::Inc,
        VGPU_CE_MODE_NON_INC => CeMode::NonInc,
        VGPU_CE_MODE_ONE_INC => CeMode::OneInc,
        _ => return None,
    };
    Some(CeGuard {
        left: c.left,
        addr: c.addr,
        subch: c.subch,
        mode,
        maybe_ce: c.maybe_ce,
        seg_end: c.seg_end != 0,
    })
}

const fn ce_guard_to_c(g: CeGuard) -> VgpuCeGuard {
    VgpuCeGuard {
        left: g.left,
        addr: g.addr,
        subch: g.subch,
        mode: match g.mode {
            CeMode::Inc => VGPU_CE_MODE_INC,
            CeMode::NonInc => VGPU_CE_MODE_NON_INC,
            CeMode::OneInc => VGPU_CE_MODE_ONE_INC,
        },
        maybe_ce: g.maybe_ce,
        seg_end: if g.seg_end { 1 } else { 0 },
    }
}

const fn ce_hit_to_c(h: CeHit) -> VgpuCeHit {
    VgpuCeHit {
        verdict: match h.verdict {
            CeVerdict::Ok => VGPU_CE_VERDICT_OK,
            CeVerdict::PhysLaunch => VGPU_CE_VERDICT_PHYS_LAUNCH,
            CeVerdict::BadHeader => VGPU_CE_VERDICT_BAD_HEADER,
            CeVerdict::CondOpen => VGPU_CE_VERDICT_COND_OPEN,
            CeVerdict::TailOpen => VGPU_CE_VERDICT_TAIL_OPEN,
        },
        subch: h.subch,
        reserved: [0; 3],
        addr: h.addr,
        data: h.data,
    }
}

const fn wpr_layout_to_c(l: WprLayout) -> VgpuWprLayout {
    VgpuWprLayout {
        fb_bytes: l.fb_bytes,
        non_wpr_heap_offset: l.non_wpr_heap_offset,
        non_wpr_heap_size: l.non_wpr_heap_size,
        wpr_start: l.wpr_start,
        wpr_end: l.wpr_end,
        wpr_heap_offset: l.wpr_heap_offset,
        wpr_heap_size: l.wpr_heap_size,
        fwimage_offset: l.fwimage_offset,
        fwimage_size: l.fwimage_size,
        bootloader_offset: l.bootloader_offset,
        bootloader_size: l.bootloader_size,
        frts_offset: l.frts_offset,
        frts_size: l.frts_size,
        vga_workspace_offset: l.vga_workspace_offset,
        vga_workspace_size: l.vga_workspace_size,
    }
}

pub(crate) struct CMmio {
    ctx: *mut c_void,
    read32: unsafe extern "C" fn(ctx: *mut c_void, off: u32) -> u32,
    write32: unsafe extern "C" fn(ctx: *mut c_void, off: u32, val: u32),
}

impl CMmio {
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_ptr(ops: *const VgpuMmioOps) -> Result<Self, i32> {
        if ops.is_null() || !ops.is_aligned() {
            return Err(VGPU_ERR_INVAL);
        }
        #[allow(unsafe_code)]
        // SAFETY: Caller guarantees `ops` points to a valid `VgpuMmioOps`;
        // non-null and alignment were just checked.
        let v = unsafe { ptr::read(ops) };
        let (Some(read32), Some(write32)) = (v.read32, v.write32) else {
            return Err(VGPU_ERR_INVAL);
        };
        Ok(Self {
            ctx: v.ctx,
            read32,
            write32,
        })
    }
}

impl Mmio for CMmio {
    fn read32(&self, off: u32) -> u32 {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback provided by the caller with
        // its matching opaque context pointer.
        unsafe {
            (self.read32)(self.ctx, off)
        }
    }

    fn write32(&mut self, off: u32, val: u32) {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback provided by the caller with
        // its matching opaque context pointer.
        unsafe {
            (self.write32)(self.ctx, off, val);
        }
    }
}

pub(crate) struct CClock {
    ctx: *mut c_void,
    wall_time_ns: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    mono_us: unsafe extern "C" fn(ctx: *mut c_void) -> u64,
    delay_us: unsafe extern "C" fn(ctx: *mut c_void, us: u64),
}

impl CClock {
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_ptr(ops: *const VgpuClockOps) -> Result<Self, i32> {
        if ops.is_null() || !ops.is_aligned() {
            return Err(VGPU_ERR_INVAL);
        }
        #[allow(unsafe_code)]
        // SAFETY: Caller guarantees `ops` points to a valid `VgpuClockOps`;
        // non-null and alignment were just checked.
        let v = unsafe { ptr::read(ops) };
        let (Some(wall_time_ns), Some(mono_us), Some(delay_us)) =
            (v.wall_time_ns, v.mono_us, v.delay_us)
        else {
            return Err(VGPU_ERR_INVAL);
        };
        Ok(Self {
            ctx: v.ctx,
            wall_time_ns,
            mono_us,
            delay_us,
        })
    }
}

impl Clock for CClock {
    fn wall_time_ns(&self) -> u64 {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback provided by the caller.
        unsafe {
            (self.wall_time_ns)(self.ctx)
        }
    }

    fn mono_us(&self) -> u64 {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback provided by the caller.
        unsafe {
            (self.mono_us)(self.ctx)
        }
    }

    fn delay_us(&mut self, us: u64) {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback provided by the caller.
        unsafe {
            (self.delay_us)(self.ctx, us);
        }
    }
}

pub(crate) struct CQueue {
    ctx: *mut c_void,
    submit: unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize) -> i32,
    poll_status: unsafe extern "C" fn(ctx: *mut c_void, out: *mut u8, cap: usize) -> isize,
}

impl CQueue {
    #[allow(unsafe_code)]
    pub(crate) unsafe fn from_ptr(ops: *const VgpuQueueOps) -> Result<Self, i32> {
        if ops.is_null() || !ops.is_aligned() {
            return Err(VGPU_ERR_INVAL);
        }
        #[allow(unsafe_code)]
        // SAFETY: Caller guarantees `ops` points to a valid `VgpuQueueOps`;
        // non-null and alignment were just checked.
        let v = unsafe { ptr::read(ops) };
        let (Some(submit), Some(poll_status)) = (v.submit, v.poll_status) else {
            return Err(VGPU_ERR_INVAL);
        };
        Ok(Self {
            ctx: v.ctx,
            submit,
            poll_status,
        })
    }
}

impl GspQueue for CQueue {
    fn submit(&mut self, record: &[u8]) -> Result<(), HwError> {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback; `record` is a valid slice for
        // the duration of the call.
        let rc = unsafe { (self.submit)(self.ctx, record.as_ptr(), record.len()) };
        if rc == VGPU_OK {
            Ok(())
        } else if rc == VGPU_ERR_BUF_TOO_SMALL {
            Err(HwError::BufferTooSmall)
        } else if rc == VGPU_ERR_TIMEOUT {
            Err(HwError::Timeout)
        } else {
            Err(HwError::BadProtocol)
        }
    }

    fn poll_status(&mut self, out: &mut [u8]) -> Result<Option<usize>, HwError> {
        #[allow(unsafe_code)]
        // SAFETY: Validated non-null C callback; `out` is a valid writable
        // buffer of `out.len()` bytes for the duration of the call.
        let rc = unsafe { (self.poll_status)(self.ctx, out.as_mut_ptr(), out.len()) };
        if rc == 0 {
            Ok(None)
        } else if rc > 0 {
            let Ok(n) = usize::try_from(rc) else {
                return Err(HwError::BadProtocol);
            };
            if n > out.len() {
                return Err(HwError::BufferTooSmall);
            }
            Ok(Some(n))
        } else if rc == isize::try_from(VGPU_ERR_BUF_TOO_SMALL).unwrap_or(-28) {
            Err(HwError::BufferTooSmall)
        } else {
            Err(HwError::BadProtocol)
        }
    }
}

#[allow(unsafe_code)]
pub(crate) unsafe fn fsm_mut<'a>(ctx: *mut VgpuHostBoot) -> Result<&'a mut HostBootFsm, i32> {
    if ctx.is_null() || !ctx.is_aligned() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Non-null and aligned `ctx` was validated above; caller guarantees
    // exclusive mutable access for the duration of the FFI call.
    let wrapper = unsafe { &mut *ctx };
    if wrapper.magic != VGPU_HOST_BOOT_MAGIC {
        return Err(VGPU_ERR_INVAL);
    }
    let ptr_fsm = wrapper.storage.as_mut_ptr().cast::<HostBootFsm>();
    #[allow(unsafe_code)]
    // SAFETY: `magic == VGPU_HOST_BOOT_MAGIC` proves `vgpu_boot_init` wrote a
    // valid `HostBootFsm` into `storage`, and the compile-time assertion proves
    // size and alignment are sufficient.
    Ok(unsafe { &mut *ptr_fsm })
}

#[allow(unsafe_code)]
unsafe fn slice_from_raw_opt<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(VGPU_ERR_INVAL);
    }
    #[allow(unsafe_code)]
    // SAFETY: Non-null `ptr` with `len > 0`; caller guarantees `ptr[..len]` is
    // readable for the duration of this FFI call.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

// ---------------------------------------------------------------------------
// Pure Verus-verified core C ABI exports
// ---------------------------------------------------------------------------

/// Wrap-safe range check: returns `true` iff `off + len <= cap` in unbounded integers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_range_ok(off: u64, len: u64, cap: u64) -> bool {
    range_ok(off, len, cap)
}

/// Checked 4 KiB page-span calculation for an unaligned `[gpa, gpa + size)` range.
///
/// On `VGPU_OK`, writes the 4 KiB-aligned first page base (`gpa & !0xfff`) to
/// `*out_first_page` and the exact non-zero page count covering every byte in
/// `[gpa, gpa + size)` (including the final page when `gpa` is unaligned) to
/// `*out_page_count`.
///
/// Rejects `size == 0`, `gpa + size` overflow, or null/misaligned output
/// pointers with `VGPU_ERR_INVAL` (zeroing valid output pointers on failure).
///
/// # Safety
/// If `out_first_page` and `out_page_count` are non-null, they must be valid
/// for aligned writes of `u64`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_page_span_count(
    gpa: u64,
    size: u64,
    out_first_page: *mut u64,
    out_page_count: *mut u64,
) -> i32 {
    if out_first_page.is_null()
        || !out_first_page.is_aligned()
        || out_page_count.is_null()
        || !out_page_count.is_aligned()
    {
        return VGPU_ERR_INVAL;
    }
    let Some((first_page, page_count)) = page_span_count(gpa, size) else {
        #[allow(unsafe_code)]
        // SAFETY: `out_first_page` was checked non-null and aligned above.
        unsafe {
            ptr::write(out_first_page, 0);
        }
        #[allow(unsafe_code)]
        // SAFETY: `out_page_count` was checked non-null and aligned above.
        unsafe {
            ptr::write(out_page_count, 0);
        }
        return VGPU_ERR_INVAL;
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_first_page` was checked non-null and aligned above.
    unsafe {
        ptr::write(out_first_page, first_page);
    }
    #[allow(unsafe_code)]
    // SAFETY: `out_page_count` was checked non-null and aligned above.
    unsafe {
        ptr::write(out_page_count, page_count);
    }
    VGPU_OK
}

/// Validates that `[base, base + size)` is a non-zero, 2 MiB-aligned VRAM slice
/// wholly below `2^37` bytes (`FB_MAX_ADDR`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_slice_ok(base: u64, size: u64) -> bool {
    slice_ok(VramSlice { base, size })
}

/// Returns `true` iff the 2 MiB window at `va_2m` overlaps the host reserved VA
/// hole `[4 GiB, 4.5 GiB)` (SPEC I2).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_window_in_host_va_hole(va_2m: u64) -> bool {
    window_in_host_va_hole(va_2m)
}

/// Returns `true` iff `hpte` is a valid host 4 KiB VIDEO leaf lying wholly
/// inside `[slice_base, slice_base + slice_size)` with no forbidden bits (SPEC I1).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn vgpu_vid_leaf_in_slice(slice_base: u64, slice_size: u64, hpte: u64) -> bool {
    vid_leaf_in_slice(
        VramSlice {
            base: slice_base,
            size: slice_size,
        },
        hpte,
    )
}

/// Builds a relocated host 4 KiB VIDEO leaf from guest PTE `gpte` into
/// `[slice_base, slice_base + slice_size)` under `vol_policy` (`VGPU_VOL_*`).
///
/// Returns `VGPU_OK` on success and writes the host leaf to `*out_hpte`.
/// Returns `VGPU_ERR_INVAL` if `out_hpte` is null/misaligned or `vol_policy` is
/// invalid, or `VGPU_ERR_DENIED` if the slice or guest leaf is refused.
///
/// # Safety
/// If `out_hpte` is non-null, it must be valid for aligned writes of `u64`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_vid_leaf_build(
    slice_base: u64,
    slice_size: u64,
    gpte: u64,
    vol_policy: u32,
    out_hpte: *mut u64,
) -> i32 {
    if out_hpte.is_null() || !out_hpte.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Some(policy) = map_vol_policy(vol_policy) else {
        return VGPU_ERR_INVAL;
    };
    let sl = VramSlice {
        base: slice_base,
        size: slice_size,
    };
    let Some(hpte) = build_vid_leaf(sl, gpte, policy) else {
        return VGPU_ERR_DENIED;
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_hpte` was checked non-null and aligned above.
    unsafe {
        ptr::write(out_hpte, hpte);
    }
    VGPU_OK
}

/// Maps any raw 8-bit GMMU `KIND` to a verified uncompressed kind (`0x00..=0x06`).
///
/// If `out_changed` or `out_unknown` are non-null, writes `0` or `1` to each.
///
/// # Safety
/// Any non-null output pointer must be valid for writes of `u8`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_sanitize_kind(
    raw_kind: u8,
    out_changed: *mut u8,
    out_unknown: *mut u8,
) -> u8 {
    let res = sanitize_kind(raw_kind);
    if !out_changed.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `out_changed` was checked non-null and `u8` has alignment 1.
        unsafe {
            ptr::write(out_changed, u8::from(res.changed));
        }
    }
    if !out_unknown.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `out_unknown` was checked non-null and `u8` has alignment 1.
        unsafe {
            ptr::write(out_unknown, u8::from(res.unknown));
        }
    }
    res.kind
}

/// Initializes `*guard` to the fresh-channel state (`maybe_ce = 0xff`, `left = 0`).
///
/// # Safety
/// If `guard` is non-null, it must be valid for aligned writes of `VgpuCeGuard`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_guard_init(guard: *mut VgpuCeGuard) -> i32 {
    if guard.is_null() || !guard.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `guard` was checked non-null and aligned above.
    unsafe {
        ptr::write(guard, ce_guard_to_c(CeGuard::new()));
    }
    VGPU_OK
}

/// Steps the PBDMA pushbuffer CE guard by one 32-bit dword (SPEC I4).
///
/// Returns `VGPU_OK` if accepted, `VGPU_ERR_DENIED` if refused (writing
/// diagnostic details to `*out_hit` when non-null), or `VGPU_ERR_INVAL` if
/// `guard` is null/misaligned or carries an out-of-range state.
///
/// # Safety
/// `guard` (if non-null) must be valid for aligned reads/writes of `VgpuCeGuard`.
/// `out_hit` (if non-null) must be valid for aligned writes of `VgpuCeHit`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_ce_guard_step(
    guard: *mut VgpuCeGuard,
    dword: u32,
    out_hit: *mut VgpuCeHit,
) -> i32 {
    if guard.is_null() || !guard.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    if !out_hit.is_null() && !out_hit.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `guard` was checked non-null and aligned above.
    let raw = unsafe { ptr::read(guard) };
    let Some(mut g) = ce_guard_from_c(raw) else {
        return VGPU_ERR_INVAL;
    };
    let res = g.step_dword(dword);
    #[allow(unsafe_code)]
    // SAFETY: `guard` was checked non-null and aligned above.
    unsafe {
        ptr::write(guard, ce_guard_to_c(g));
    }
    match res {
        Ok(()) => {
            if !out_hit.is_null() {
                let ok_hit = VgpuCeHit {
                    verdict: VGPU_CE_VERDICT_OK,
                    subch: 0,
                    reserved: [0; 3],
                    addr: 0,
                    data: 0,
                };
                #[allow(unsafe_code)]
                // SAFETY: `out_hit` was checked non-null and aligned above.
                unsafe {
                    ptr::write(out_hit, ok_hit);
                }
            }
            VGPU_OK
        }
        Err(hit) => {
            if !out_hit.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `out_hit` was checked non-null and aligned above.
                unsafe {
                    ptr::write(out_hit, ce_hit_to_c(hit));
                }
            }
            VGPU_ERR_DENIED
        }
    }
}

/// Validates and relocates a guest physical-mode CE VID->VID copy snapshot
/// against `[slice_base, slice_base + slice_size)` (SPEC I4).
///
/// Returns `VGPU_OK` and writes `(host_src, host_dst)` to `*out_plan`,
/// `VGPU_ERR_INVAL` if `out_plan` is null/misaligned, or `VGPU_ERR_DENIED` if
/// the slice or either endpoint range is out of bounds.
///
/// # Safety
/// If `out_plan` is non-null, it must be valid for aligned writes of `VgpuPhysCePlan`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_phys_ce_plan(
    slice_base: u64,
    slice_size: u64,
    guest_src: u64,
    guest_dst: u64,
    len: u64,
    out_plan: *mut VgpuPhysCePlan,
) -> i32 {
    if out_plan.is_null() || !out_plan.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let sl = VramSlice {
        base: slice_base,
        size: slice_size,
    };
    let Some((host_src, host_dst)) = plan_phys_ce_vid_copy(sl, guest_src, guest_dst, len) else {
        return VGPU_ERR_DENIED;
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_plan` was checked non-null and aligned above.
    unsafe {
        ptr::write(out_plan, VgpuPhysCePlan { host_src, host_dst });
    }
    VGPU_OK
}

/// Evaluates the deny-by-default guest RPC / RM_ALLOC / RM_CONTROL allow-list
/// under `mode` (`VGPU_POLICY_*`) and `kind` (`VGPU_ALLOW_KIND_*`) (SPEC I6).
///
/// # Safety
/// If `out_decision` is non-null, it must be valid for aligned writes of
/// `VgpuAllowlistDecision`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_allowlist_decide(
    mode: u32,
    kind: u32,
    id: u32,
    out_decision: *mut VgpuAllowlistDecision,
) -> i32 {
    if out_decision.is_null() || !out_decision.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let policy_mode = match mode {
        VGPU_POLICY_PASSTHROUGH_RECORD => PolicyMode::PassthroughRecord,
        VGPU_POLICY_SHADOW_VERIFY => PolicyMode::ShadowVerify,
        VGPU_POLICY_ENFORCED => PolicyMode::Enforced,
        _ => return VGPU_ERR_INVAL,
    };
    let dec = match kind {
        VGPU_ALLOW_KIND_RPC_FN => decide_rpc_fn(policy_mode, id),
        VGPU_ALLOW_KIND_ALLOC_CLASS => decide_alloc_class(policy_mode, id),
        VGPU_ALLOW_KIND_RM_CONTROL => decide_rm_control(policy_mode, id),
        _ => return VGPU_ERR_INVAL,
    };
    #[allow(unsafe_code)]
    // SAFETY: `out_decision` was checked non-null and aligned above.
    unsafe {
        ptr::write(out_decision, map_decision(dec));
    }
    VGPU_OK
}

// ---------------------------------------------------------------------------
// GA102 HostBootFsm C ABI exports (callback-driven for Linux kmod)
// ---------------------------------------------------------------------------

/// Initializes a caller-owned [`VgpuHostBoot`] handle into `Unchecked` state.
///
/// # Safety
/// `ctx` (if non-null) must point to aligned writable storage for `VgpuHostBoot`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_init(ctx: *mut VgpuHostBoot) -> i32 {
    // SAFETY: Delegated with validated GA102 profile ID.
    unsafe { vgpu_boot_init_profile(ctx, vgpu_core::arch::VGPU_PROFILE_GA102_RTX3090) }
}

/// Initializes a caller-owned [`VgpuHostBoot`] handle bound to a validated
/// `profile_id` (`VGPU_PROFILE_GA102_RTX3090` or `VGPU_PROFILE_GB202_RTX5090`).
///
/// Fails closed with `VGPU_ERR_UNSUPPORTED` for any unknown or `NONE` profile.
///
/// # Safety
/// `ctx` (if non-null) must point to aligned writable storage for `VgpuHostBoot`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_init_profile(
    ctx: *mut VgpuHostBoot,
    profile_id: u32,
) -> i32 {
    if ctx.is_null() || !ctx.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Some(profile) = vgpu_core::arch::profile_from_id(profile_id) else {
        return VGPU_ERR_UNSUPPORTED;
    };
    #[allow(unsafe_code)]
    // SAFETY: `ctx` was checked non-null and aligned above; we overwrite the
    // whole struct without reading any potentially uninitialized bytes.
    unsafe {
        ptr::write(
            ctx,
            VgpuHostBoot {
                magic: 0,
                storage: [0; VGPU_HOST_BOOT_STORAGE_WORDS],
            },
        );
    }
    #[allow(unsafe_code)]
    // SAFETY: `ctx` was just initialized above with valid storage.
    let wrapper = unsafe { &mut *ctx };
    let dst = wrapper.storage.as_mut_ptr().cast::<HostBootFsm>();
    #[allow(unsafe_code)]
    // SAFETY: Compile-time assert guarantees `storage` has sufficient size and
    // alignment for `HostBootFsm`.
    unsafe {
        ptr::write(dst, HostBootFsm::for_profile(profile));
    }
    wrapper.magic = VGPU_HOST_BOOT_MAGIC;
    VGPU_OK
}

/// Returns the current `VGPU_BOOT_STATE_*` of `ctx`, or
/// [`VGPU_BOOT_STATE_INVALID`] if `ctx` is null, misaligned, or uninitialized.
///
/// # Safety
/// `ctx` (if non-null) must be valid for aligned reads of `VgpuHostBoot`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_state(ctx: *const VgpuHostBoot) -> u32 {
    if ctx.is_null() || !ctx.is_aligned() {
        return VGPU_BOOT_STATE_INVALID;
    }
    #[allow(unsafe_code)]
    // SAFETY: `ctx` was checked non-null and aligned above.
    let wrapper = unsafe { &*ctx };
    if wrapper.magic != VGPU_HOST_BOOT_MAGIC {
        return VGPU_BOOT_STATE_INVALID;
    }
    let src = wrapper.storage.as_ptr().cast::<HostBootFsm>();
    #[allow(unsafe_code)]
    // SAFETY: `magic == VGPU_HOST_BOOT_MAGIC` proves `storage` holds a valid
    // `HostBootFsm`.
    let fsm = unsafe { &*src };
    map_boot_state(fsm.state())
}

/// **Stage 1a:** Verifies clean GA102 (`0x172`) board before enabling PCI
/// bus-master (`WPR2_HI == 0`, RISC-V inactive).
///
/// # Safety
/// `ctx` must have been initialized by [`vgpu_boot_init`], `mmio` must point to
/// valid callbacks, and `out_boot0` (if non-null) must be aligned/writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_check_clean(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    out_boot0: *mut u32,
) -> i32 {
    if !out_boot0.is_null() && !out_boot0.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    match fsm.check_clean_board(&c_mmio) {
        Ok(boot0) => {
            if !out_boot0.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `out_boot0` was checked non-null and aligned above.
                unsafe {
                    ptr::write(out_boot0, boot0);
                }
            }
            VGPU_OK
        }
        Err(err) => map_hw_error(err),
    }
}

/// **Stage 1b:** Computes the GA102 top-down WPR2 layout, optionally attaching
/// it to `ctx` (if non-null) and writing it to `*out_layout` (if non-null).
///
/// # Safety
/// Any non-null `ctx` must be initialized by [`vgpu_boot_init`]; any non-null
/// `out_layout` must be valid for aligned writes of `VgpuWprLayout`.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_wpr_layout(
    ctx: *mut VgpuHostBoot,
    fb_bytes: u64,
    bootloader_size: u64,
    fwimage_size: u64,
    out_layout: *mut VgpuWprLayout,
) -> i32 {
    if ctx.is_null() && out_layout.is_null() {
        return VGPU_ERR_INVAL;
    }
    if !out_layout.is_null() && !out_layout.is_aligned() {
        return VGPU_ERR_INVAL;
    }
    let Some(layout) = compute_wpr_layout(fb_bytes, bootloader_size, fwimage_size) else {
        return VGPU_ERR_INVAL;
    };
    if !ctx.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
        let fsm = match unsafe { fsm_mut(ctx) } {
            Ok(f) => f,
            Err(rc) => return rc,
        };
        fsm.set_wpr_layout(layout);
    }
    if !out_layout.is_null() {
        #[allow(unsafe_code)]
        // SAFETY: `out_layout` was checked non-null and aligned above.
        unsafe {
            ptr::write(out_layout, wpr_layout_to_c(layout));
        }
    }
    VGPU_OK
}

/// **Stage 3c (FWSEC-FRTS):** Brings WPR2 up on the GSP falcon and verifies
/// `VBIOS_SCRATCH_0E` + `WPR2_HI`/`WPR2_LO`.
///
/// # Safety
/// `ctx` must be initialized by [`vgpu_boot_init`]; `mmio` and `clock` must
/// point to valid callback tables; `out_sig_idx` (if non-null) must be writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_fwsec_frts(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    ucode_id: u32,
    out_sig_idx: *mut u8,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    match fsm.step_fwsec_frts(&mut c_mmio, &mut c_clock, ucode_id) {
        Ok(sig_idx) => {
            if !out_sig_idx.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `out_sig_idx` was checked non-null and `u8` has alignment 1.
                unsafe {
                    ptr::write(out_sig_idx, sig_idx);
                }
            }
            VGPU_OK
        }
        Err(err) => map_hw_error(err),
    }
}

/// **Stage 3d (pre-boot RPCs):** Seeds PTIMER (`0x9410` hi then `0x9400` lo)
/// and queues fn 72 (`GSP_SET_SYSTEM_INFO`) + fn 73 (`SET_REGISTRY`) before
/// Booter Load.
///
/// # Safety
/// `ctx` must be initialized by [`vgpu_boot_init`]; callback pointers must be
/// valid; `sys_info[..sys_info_len]` and `registry[..registry_len]` must be
/// readable when their lengths are non-zero.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_preboot_rpcs(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
    sys_info: *const u8,
    sys_info_len: usize,
    registry: *const u8,
    registry_len: usize,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates nullity, alignment, and callbacks.
    let c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `slice_from_raw_opt` handles zero length and checks non-null.
    let sys_slice = match unsafe { slice_from_raw_opt(sys_info, sys_info_len) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `slice_from_raw_opt` handles zero length and checks non-null.
    let reg_slice = match unsafe { slice_from_raw_opt(registry, registry_len) } {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    match fsm.step_preboot_rpcs(
        &mut c_mmio,
        &c_clock,
        &mut c_queue,
        sys_slice,
        reg_slice,
    ) {
        Ok(()) => VGPU_OK,
        Err(err) => map_hw_error(err),
    }
}

/// **Stage 3d (Booter Load):** Resets GSP into RISC-V, programs `MAILBOX0/1`,
/// executes SEC2 BROM, verifies `SEC2 MB0 == 0`, writes `FALCON_OS`, and polls
/// `RISCV_CPUCTL` bit 7 active.
///
/// # Safety
/// `ctx` must be initialized by [`vgpu_boot_init`]; `mmio` and `clock` must be
/// valid callback tables; `out_sig_idx` (if non-null) must be writable.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_booter_load(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    app_version: u32,
    libos_args_dma: u64,
    sec2_ucode_id: u32,
    out_sig_idx: *mut u8,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    match fsm.step_booter_load(
        &mut c_mmio,
        &mut c_clock,
        app_version,
        libos_args_dma,
        sec2_ucode_id,
    ) {
        Ok(sig_idx) => {
            if !out_sig_idx.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `out_sig_idx` was checked non-null and `u8` has alignment 1.
                unsafe {
                    ptr::write(out_sig_idx, sig_idx);
                }
            }
            VGPU_OK
        }
        Err(err) => map_hw_error(err),
    }
}

/// **Stage 3e:** Polls the GSP status queue using caller-supplied scratch buffer
/// `rx_buf[..rx_buf_len]` (recommended >= 8192 bytes to avoid kernel stack
/// pressure), executing `RUN_CPU_SEQUENCER` until `INIT_DONE`.
///
/// # Safety
/// `ctx` must be initialized by [`vgpu_boot_init`]; callback pointers must be
/// valid; `rx_buf` must be non-null and writable for `rx_buf_len` bytes.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_wait_init_done(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
    app_version: u32,
    libos_args_dma: u64,
    rx_buf: *mut u8,
    rx_buf_len: usize,
) -> i32 {
    if rx_buf.is_null() || rx_buf_len == 0 {
        return VGPU_ERR_INVAL;
    }
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `rx_buf` was checked non-null and `rx_buf_len > 0`; caller
    // guarantees exclusive writable access for the duration of this call.
    let rx_slice = unsafe { core::slice::from_raw_parts_mut(rx_buf, rx_buf_len) };
    match fsm.step_status_until_init_done_with_buf(
        &mut c_mmio,
        &mut c_clock,
        &mut c_queue,
        rx_slice,
        InitDoneCtx {
            app_version,
            libos_args_dma,
        },
    ) {
        Ok(()) => VGPU_OK,
        Err(err) => map_hw_error(err),
    }
}

/// **Clean Teardown:** Suspends GSP-RM via fn 47 (waiting for `MB0 == 0x80000000`),
/// executes FWSEC-SB + Booter Unload, and confirms `WPR2_HI == 0` and RISC-V
/// inactive without ever resetting a running GSP.
///
/// # Safety
/// `ctx` must be initialized by [`vgpu_boot_init`]; callback pointers must be valid.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vgpu_boot_teardown(
    ctx: *mut VgpuHostBoot,
    mmio: *const VgpuMmioOps,
    clock: *const VgpuClockOps,
    queue: *const VgpuQueueOps,
) -> i32 {
    #[allow(unsafe_code)]
    // SAFETY: `fsm_mut` validates nullity, alignment, and magic.
    let fsm = match unsafe { fsm_mut(ctx) } {
        Ok(f) => f,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CMmio::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_mmio = match unsafe { CMmio::from_ptr(mmio) } {
        Ok(m) => m,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CClock::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_clock = match unsafe { CClock::from_ptr(clock) } {
        Ok(c) => c,
        Err(rc) => return rc,
    };
    #[allow(unsafe_code)]
    // SAFETY: `CQueue::from_ptr` validates nullity, alignment, and callbacks.
    let mut c_queue = match unsafe { CQueue::from_ptr(queue) } {
        Ok(q) => q,
        Err(rc) => return rc,
    };
    match fsm.teardown(&mut c_mmio, &mut c_clock, &mut c_queue) {
        Ok(()) => VGPU_OK,
        Err(err) => map_hw_error(err),
    }
}
