//! Explicit GA102 (`570.144`) host bring-up and clean teardown FSM.
//!
//! Drives the essential sequence from Inventory A §1a–§1e and §5 over the
//! [`Mmio`], [`Dma`], [`Clock`], and [`GspQueue`] traits:
//!
//! 1. [`HostBootFsm::check_clean_board`] — verify GA102 (`0x172`), `WPR2_HI == 0`,
//!    and RISC-V inactive **before** enabling PCI bus-master.
//! 2. [`HostBootFsm::stage_boot_args`] — allocate DMA-coherent `libos_args`,
//!    `gsp_args`, and `GspFwWprMeta` pages from a computed [`WprLayout`].
//! 3. [`HostBootFsm::step_fwsec_frts`] — GFW boot poll, production debug-fuse
//!    check, GSP ucode fuse read (refusing PRI sentinels), GSP BROM execution,
//!    and `VBIOS_SCRATCH_0E` + WPR2 verification.
//! 4. [`HostBootFsm::step_preboot_rpcs`] — seed PTIMER (`0x9410` hi then
//!    `0x9400` lo when `0x9430` bit 4 is set) and enqueue fn 72
//!    (`GSP_SET_SYSTEM_INFO`) + fn 73 (`SET_REGISTRY`) **before** Booter Load.
//! 5. [`HostBootFsm::step_booter_load`] — SEC2 ucode fuse read, GSP reset into
//!    RISC-V (`0x111668 = 0x111`), GSP `MAILBOX0/1`, SEC2 BROM execution,
//!    `SEC2 MB0 == 0`, `FALCON_OS = app_version`, and `0x111388` bit 7 active.
//! 6. [`HostBootFsm::step_status_until_init_done`] — execute `0x1002
//!    RUN_CPU_SEQUENCER` ops (`REG_WRITE`, `REG_MODIFY`, `REG_POLL`, `DELAY`,
//!    `REG_STORE`, `CORE_*`, `CORE_RESUME`) until `0x1001 INIT_DONE` (`res == 0`).
//! 7. [`HostBootFsm::teardown`] — send fn 47 (`UNLOADING_GUEST_DRIVER`), wait
//!    for `GSP MB0 == 0x8000_0000` (never resetting a running GSP), execute
//!    FWSEC-SB + Booter Unload, and confirm WPR2 down.

use vgpu_core::arch::SupportedProfile;

use crate::fw::BromParams;
use crate::ga102::{
    BAR0_SIZE, BSI_SCRATCH_14_BOOT_STAGE_3_HANDOFF, FALCON_BOOTVEC_OFF, FALCON_CPUCTL_ALIAS_EN,
    FALCON_CPUCTL_ALIAS_OFF, FALCON_CPUCTL_HALTED, FALCON_CPUCTL_OFF, FALCON_CPUCTL_STARTCPU,
    FALCON_DMACTL_OFF, FALCON_DMATRFBASE1_OFF, FALCON_DMATRFBASE_OFF, FALCON_DMATRFCMD_FULL,
    FALCON_DMATRFCMD_IDLE, FALCON_DMATRFCMD_IMEM, FALCON_DMATRFCMD_OFF, FALCON_DMATRFCMD_SEC,
    FALCON_DMATRFCMD_SET_DMTAG, FALCON_DMATRFCMD_SIZE_256B, FALCON_DMATRFFBOFFS_OFF,
    FALCON_DMATRFMOFFS_OFF, FALCON_ENGINE_OFF, FALCON_ENGINE_RESET,
    FALCON_FBIF_CTL_ALLOW_PHYS_NO_CTX, FALCON_FBIF_CTL_OFF, FALCON_FBIF_TRANSCFG0_OFF,
    FALCON_FBIF_TRANSCFG_MASK, FALCON_FBIF_TRANSCFG_SYS_COH, FALCON_HWCFG2_MEM_SCRUBBING,
    FALCON_HWCFG2_OFF, FALCON_HWCFG2_RISCV_PRESENT, FALCON_MAILBOX0_OFF, FALCON_MAILBOX1_OFF,
    FALCON_RM_OFF, FUSE_DEBUG_DIS_PROD_BIT, GFW_BOOT_PROGRESS_MASK, GFW_BOOT_PROGRESS_OK,
    GFW_BOOT_TIMEOUT_US, GFW_PLM_LEVEL0, GSP_FALCON_BASE, GSP_FW_WPR_META_FLAG_CLOCK_BOOST,
    GSP_FW_WPR_META_MAGIC, GSP_FW_WPR_META_REVISION, GSP_MAILBOX0_SUSPENDED, GSP_RISCV_BASE,
    PTIMER_PLM_WRITE_BIT, REG_BSI_SECURE_SCRATCH_14, REG_FUSE_GSP_DEBUG_DIS, REG_GFW_BOOT_PLM,
    REG_GFW_BOOT_PROGRESS, REG_GSP_CPUCTL, REG_GSP_FALCON_OS, REG_GSP_HWCFG2,
    REG_GSP_MAILBOX0, REG_GSP_MAILBOX1, REG_GSP_QUEUE_DOORBELL, REG_GSP_RISCV_BCR_CTRL,
    REG_GSP_RISCV_CPUCTL, REG_PMC_BOOT_0, REG_PTIMER_PLM, REG_PTIMER_TIME_0, REG_PTIMER_TIME_1,
    REG_SEC2_MAILBOX0, REG_VBIOS_SCRATCH_0E, REG_WPR2_ADDR_HI, REG_WPR2_ADDR_LO,
    RISCV_BCR_CTRL_BOOT_RISCV, RISCV_BCR_CTRL_CORE_RISCV, RISCV_BCR_CTRL_OFF, RISCV_BCR_CTRL_VALID,
    RISCV_BROM_CURR_UCODE_ID_OFF, RISCV_BROM_ENGIDMASK_OFF, RISCV_BROM_MOD_SEL_OFF,
    RISCV_BROM_MOD_SEL_RSA3K, RISCV_BROM_PARAADDR0_OFF, RISCV_CPUCTL_ACTIVE_STAT, SEC2_FALCON_BASE,
    SEC2_RISCV_BASE, WPR2_ADDR_VAL_MASK, WPR2_ADDR_VAL_SHIFT, WprLayout, decode_hsfw_fuse_version,
    gsp_ucode_fuse_reg, is_ga102_boot0, is_ga106_boot0, is_pri_error, sec2_ucode_fuse_reg,
    select_fuse_sig_idx,
};
use crate::fw::HSFW_FLCN_DMEM_VA_INVALID;
use crate::gb202::{
    GB202_ARCH_IMPL, GB202_FSP_BOOT_COMPLETE_OK, PRIV_ERR_TARGET_LOCKED,
    PRIV_ERR_TARGET_LOCKED_MASK, REG_GB202_THERM_I2CS_SCRATCH, fsp_boot_gsp_fmc,
    fsp_clear_frts_sysmem, gb202_wait_gsp_halt, seed_gb202_sys_timer,
};
use crate::rpc_codec::{
    EV_INIT_DONE, EV_RUN_CPU_SEQUENCER, FN_GSP_SET_SYSTEM_INFO, FN_SET_REGISTRY,
    FN_UNLOADING_GUEST_DRIVER, QUEUE_ELEM_SIZE, RpcHeader, decode_record, encode_record,
    read_le_u32,
};
use crate::traits::{Clock, Dma, DmaBuf, GspQueue, HwError, Mmio};

// ---------------------------------------------------------------------------
// Timeout and sequencer constants
// ---------------------------------------------------------------------------

/// Timeout for Falcon `HWCFG2.MEM_SCRUBBING` to clear after reset (50 ms).
pub const MEM_SCRUB_TIMEOUT_US: u64 = 50_000;

/// Timeout for Falcon BROM execution to halt (5 s).
pub const BROM_HALT_TIMEOUT_US: u64 = 5_000_000;

/// Timeout for GSP `RISCV_CPUCTL` bit 7 (`ACTIVE_STAT`) to assert (100 ms).
pub const RISCV_ACTIVE_TIMEOUT_US: u64 = 100_000;

/// Timeout for `CORE_RESUME` `BOOT_STAGE_3_HANDOFF` bit 26 (10 s).
pub const CORE_RESUME_TIMEOUT_US: u64 = 10_000_000;

/// Timeout for Stage-3e status queue walking until `INIT_DONE` (60 s).
pub const INIT_DONE_TIMEOUT_US: u64 = 60_000_000;

/// Poll interval while waiting on the Stage-3e status queue (20 ms).
pub const STATUS_POLL_INTERVAL_US: u64 = 20_000;

/// Timeout for `GSP MAILBOX0 == 0x8000_0000` suspend acknowledgement (10 s).
pub const SUSPEND_TIMEOUT_US: u64 = 10_000_000;

/// Default poll timeout when `SEQ_OP_REG_POLL` specifies `timeout_us == 0` (4 s).
pub const DEFAULT_SEQ_POLL_TIMEOUT_US: u64 = 4_000_000;

/// Byte size of the `rpc_run_cpu_sequencer_v17_00` header preceding `cmdBuf[]`
/// (`bufferSizeDword` + `cmdIndex` + `regSaveArea[8]` = `40` bytes).
pub const SEQ_HDR_SIZE: usize = 40;

/// Number of 32-bit slots in the sequencer `regSaveArea`.
pub const SEQ_REG_SAVE_SLOTS: usize = 8;

/// Sequencer opcode `0`: `REG_WRITE(addr, val)`.
pub const SEQ_OP_REG_WRITE: u32 = 0;

/// Sequencer opcode `1`: `REG_MODIFY(addr, mask, val)`.
pub const SEQ_OP_REG_MODIFY: u32 = 1;

/// Sequencer opcode `2`: `REG_POLL(addr, mask, val, timeout_us, error)`.
pub const SEQ_OP_REG_POLL: u32 = 2;

/// Sequencer opcode `3`: `DELAY_US(val_us)`.
pub const SEQ_OP_DELAY_US: u32 = 3;

/// Sequencer opcode `4`: `REG_STORE(addr, save_idx)`.
pub const SEQ_OP_REG_STORE: u32 = 4;

/// Sequencer opcode `5`: `CORE_RESET`.
pub const SEQ_OP_CORE_RESET: u32 = 5;

/// Sequencer opcode `6`: `CORE_START`.
pub const SEQ_OP_CORE_START: u32 = 6;

/// Sequencer opcode `7`: `CORE_WAIT_FOR_HALT`.
pub const SEQ_OP_CORE_WAIT_FOR_HALT: u32 = 7;

/// Sequencer opcode `8`: `CORE_RESUME`.
pub const SEQ_OP_CORE_RESUME: u32 = 8;

/// Payload size of `FN_UNLOADING_GUEST_DRIVER` (fn 47): `rpc_unloading_guest_driver_v1F_07` (8 bytes).
const UNLOAD_PAYLOAD_SIZE: usize = 8;

/// Timeout for Falcon DMA engine transfers (1 s).
pub const FALCON_DMA_TIMEOUT_US: u64 = 1_000_000;

/// Timeout for Falcon BCR core-switch acknowledge (100 ms).
pub const BCR_SWITCH_TIMEOUT_US: u64 = 100_000;

/// Maximum `bufferSizeDWord` accepted in a `RUN_CPU_SEQUENCER` header.
const SEQ_MAX_BUFFER_DWORDS: u32 = 0x40000;

/// Maximum clamped `DELAY_US` duration in a `RUN_CPU_SEQUENCER` stream (1 s).
const SEQ_DELAY_MAX_US: u32 = 1_000_000;

/// Maximum clamped `REG_POLL` timeout in a `RUN_CPU_SEQUENCER` stream (10 s).
const SEQ_POLL_TIMEOUT_MAX_US: u64 = 10_000_000;

/// Two coalesced 4 KiB queue elements (covers the ~6.3 KiB first sequencer msg).
const STATUS_RX_BUF_SIZE: usize = QUEUE_ELEM_SIZE * 2;

/// Page size used for DMA-coherent boot-argument allocations (4 KiB).
const DMA_PAGE_4K: u32 = 4096;

/// Serialized size of the leading `GspFwWprMeta` header fields written into DMA.
const WPR_META_HDR_BYTES: usize = 128;

// ---------------------------------------------------------------------------
// FSM state and staged DMA handles
// ---------------------------------------------------------------------------

/// Explicit lifecycle state of [`HostBootFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostBootState {
    /// Initial state before [`HostBootFsm::check_clean_board`].
    Unchecked,
    /// Board verified clean (`GA102 0x172`, `WPR2_HI == 0`, RISC-V inactive).
    /// PCI bus-master may now be enabled safely.
    BoardClean,
    /// Stage 3c (`FWSEC-FRTS`) completed and WPR2 is up.
    FwsecFrtsDone,
    /// PTIMER seeded and pre-boot fn 72 / fn 73 queued prior to Booter Load.
    PrebootRpcsQueued,
    /// Stage 3d (`Booter Load`) completed and GSP RISC-V core is active.
    BooterLoaded,
    /// Stage 3e (`RUN_CPU_SEQUENCER` + `INIT_DONE`) completed; GSP-RM is live.
    RmInitDone,
    /// Clean teardown confirmed (suspended, FWSEC-SB, Booter Unload, WPR2 down).
    TornDown,
    /// Unrecoverable or dirty state; host reboot / quarantine required.
    Faulted,
}

/// DMA-coherent boot argument pages staged during Stage 1b/3d.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedBootArgs {
    /// DMA-coherent `GspFwWprMeta` page (magic `0xdc3aae21371a60b3`, rev 1).
    pub wpr_meta: DmaBuf,
    /// DMA-coherent LibOS init-args page (address passed via GSP `MAILBOX0/1`).
    pub libos_args: DmaBuf,
    /// DMA-coherent GSP RM arguments page (`GSP_ARGUMENTS_CACHED`).
    pub gsp_args: DmaBuf,
}

/// Parameters controlling one Falcon BROM execution cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BromExecParams {
    sig_dmem_addr: u32,
    eng_id_mask: u32,
    ucode_id: u32,
    bootvec: u32,
    timeout_us: u64,
}

/// Maximum unrelated status-queue records drained inside a single
/// [`HostBootFsm::wait_rpc_reply`] wait before failing with timeout (guards
/// against continuous unrelated traffic or non-advancing clocks).
const MAX_UNRELATED_RPC_POLLS: u64 = 4_096;

/// Explicit GA102 (`570.144`) host bring-up and teardown state machine.
#[derive(Debug, Clone)]
pub struct HostBootFsm {
    profile: SupportedProfile,
    state: HostBootState,
    boot_0: u32,
    tx_seq: u32,
    gsp_ucode_id: u32,
    sec2_ucode_id: u32,
    gsp_sig_idx: Option<u8>,
    sec2_sig_idx: Option<u8>,
    wpr_layout: Option<WprLayout>,
    sequencer_ops_executed: u32,
    reg_save_area: [u32; SEQ_REG_SAVE_SLOTS],
    transport_desynced: bool,
}

impl Default for HostBootFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl HostBootFsm {
    /// Creates a fresh [`HostBootFsm`] bound to a validated [`SupportedProfile`]
    /// in [`HostBootState::Unchecked`], pairing boot and teardown together.
    #[must_use]
    pub const fn for_profile(profile: SupportedProfile) -> Self {
        Self {
            profile,
            state: HostBootState::Unchecked,
            boot_0: 0,
            tx_seq: 0,
            gsp_ucode_id: 1,
            sec2_ucode_id: 1,
            gsp_sig_idx: None,
            sec2_sig_idx: None,
            wpr_layout: None,
            sequencer_ops_executed: 0,
            reg_save_area: [0u32; SEQ_REG_SAVE_SLOTS],
            transport_desynced: false,
        }
    }

    /// Creates a fresh GA102 [`HostBootFsm`] in [`HostBootState::Unchecked`].
    #[must_use]
    pub const fn new() -> Self {
        Self::for_profile(SupportedProfile::Ga102Rtx3090)
    }

    /// Returns the validated [`SupportedProfile`] governing boot and teardown.
    #[must_use]
    pub const fn profile(&self) -> SupportedProfile {
        self.profile
    }

    /// Returns `true` if a prior [`Self::wait_rpc_reply`] timed out with an
    /// in-flight firmware RPC, leaving the transport desynchronized until reset.
    #[must_use]
    pub const fn is_transport_desynced(&self) -> bool {
        self.transport_desynced
    }

    /// Returns the current FSM state.
    #[must_use]
    pub const fn state(&self) -> HostBootState {
        self.state
    }

    /// Attaches a precomputed [`WprLayout`] so `step_fwsec_frts` verifies
    /// `WPR2_ADDR_LO` against `layout.expected_frts_wpr2_lo_val()`.
    pub fn set_wpr_layout(&mut self, layout: WprLayout) {
        self.wpr_layout = Some(layout);
    }

    /// Returns the attached [`WprLayout`], if any.
    #[must_use]
    pub const fn wpr_layout(&self) -> Option<WprLayout> {
        self.wpr_layout
    }

    /// Returns the GSP RSA3K signature index selected from the ucode fuse.
    #[must_use]
    pub const fn gsp_sig_idx(&self) -> Option<u8> {
        self.gsp_sig_idx
    }

    /// Returns the SEC2 RSA3K signature index selected from the ucode fuse.
    #[must_use]
    pub const fn sec2_sig_idx(&self) -> Option<u8> {
        self.sec2_sig_idx
    }

    /// Returns the total number of `RUN_CPU_SEQUENCER` operations executed.
    #[must_use]
    pub const fn sequencer_ops_executed(&self) -> u32 {
        self.sequencer_ops_executed
    }

    /// Returns the next host TX queue sequence number.
    #[must_use]
    pub const fn tx_seq(&self) -> u32 {
        self.tx_seq
    }

    /// **Stage 1a:** Verifies that the GPU is a clean board for the bound
    /// [`SupportedProfile`] before PCI bus-master is enabled.
    ///
    /// - `Ga102Rtx3090`: verifies `PMC_BOOT_0[28:20] == 0x172`, `WPR2_HI == 0`,
    ///   and GSP `RISCV_CPUCTL` bit 7 (`ACTIVE_STAT`) clear.
    /// - `Gb202Rtx5090`: verifies `PMC_BOOT_0[28:20] == 0x1b2`, `WPR2_HI == 0`,
    ///   `NV_THERM_I2CS_SCRATCH == 0xff` (FSP secure boot complete), and GSP
    ///   `RISCV_CPUCTL` either target-mask-locked to FSP (`0xbadf41xx`) or
    ///   inactive (`ACTIVE_STAT == 0`).
    pub fn check_clean_board<M: Mmio>(&mut self, mmio: &M) -> Result<u32, HwError> {
        if self.state != HostBootState::Unchecked {
            return Err(HwError::InvalidParam);
        }

        let boot0 = read_mmio_checked(mmio, REG_PMC_BOOT_0)?;
        match self.profile {
            SupportedProfile::Ga102Rtx3090 => {
                if !is_ga102_boot0(boot0) {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::UnsupportedHardware);
                }

                let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
                if (wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK) != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }

                let riscv_ctl = read_mmio_checked(mmio, REG_GSP_RISCV_CPUCTL)?;
                if (riscv_ctl & RISCV_CPUCTL_ACTIVE_STAT) != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }
            }
            SupportedProfile::Ga106Rtx3060 => {
                if !is_ga106_boot0(boot0) {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::UnsupportedHardware);
                }

                let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
                if (wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK) != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }

                let riscv_ctl = read_mmio_checked(mmio, REG_GSP_RISCV_CPUCTL)?;
                if (riscv_ctl & RISCV_CPUCTL_ACTIVE_STAT) != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }
            }
            SupportedProfile::Gb202Rtx5090 => {
                let arch_impl = (boot0.wrapping_shr(20) & 0x1ff)
                    | ((boot0.wrapping_shr(8) & 1).wrapping_shl(9));
                if arch_impl != GB202_ARCH_IMPL {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::UnsupportedHardware);
                }

                let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
                if (wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK) != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }

                let fsp_scratch = read_mmio_checked(mmio, REG_GB202_THERM_I2CS_SCRATCH)?;
                if fsp_scratch != GB202_FSP_BOOT_COMPLETE_OK {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::DirtyBoard);
                }

                // On GB202 out of reset, GSP PRIV target mask is locked to FSP (`0xbadf41xx`).
                // If unlocked already, ensure RISC-V is NOT active.
                let riscv_ctl = mmio.read32(REG_GSP_RISCV_CPUCTL);
                let target_locked =
                    (riscv_ctl & PRIV_ERR_TARGET_LOCKED_MASK) == PRIV_ERR_TARGET_LOCKED;
                if !target_locked {
                    if is_pri_error(riscv_ctl) {
                        self.state = HostBootState::Faulted;
                        return Err(HwError::PriError);
                    }
                    if (riscv_ctl & RISCV_CPUCTL_ACTIVE_STAT) != 0 {
                        self.state = HostBootState::Faulted;
                        return Err(HwError::DirtyBoard);
                    }
                }
            }
        }

        self.boot_0 = boot0;
        self.state = HostBootState::BoardClean;
        Ok(boot0)
    }

    /// **Stage 1b:** Allocates DMA-coherent `GspFwWprMeta`, `libos_args`, and
    /// `gsp_args` pages and populates the `GspFwWprMeta` header (magic
    /// `0xdc3a_ae21_371a_60b3`, rev `1`, `CLOCK_BOOST`, and layout offsets).
    pub fn stage_boot_args<D: Dma>(
        &mut self,
        dma: &mut D,
        layout: &WprLayout,
    ) -> Result<StagedBootArgs, HwError> {
        let wpr_meta = dma.alloc(DMA_PAGE_4K, DMA_PAGE_4K)?;
        let libos_args = match dma.alloc(DMA_PAGE_4K, DMA_PAGE_4K) {
            Ok(b) => b,
            Err(err) => {
                dma.free(wpr_meta);
                return Err(err);
            }
        };
        let gsp_args = match dma.alloc(DMA_PAGE_4K, DMA_PAGE_4K) {
            Ok(b) => b,
            Err(err) => {
                dma.free(libos_args);
                dma.free(wpr_meta);
                return Err(err);
            }
        };

        let meta_bytes = encode_wpr_meta_header(layout);
        if let Err(err) = dma.write(wpr_meta, 0, &meta_bytes) {
            dma.free(gsp_args);
            dma.free(libos_args);
            dma.free(wpr_meta);
            return Err(err);
        }

        self.wpr_layout = Some(*layout);
        Ok(StagedBootArgs {
            wpr_meta,
            libos_args,
            gsp_args,
        })
    }

    /// Frees DMA buffers previously allocated by [`Self::stage_boot_args`].
    pub fn free_boot_args<D: Dma>(dma: &mut D, args: StagedBootArgs) {
        dma.free(args.gsp_args);
        dma.free(args.libos_args);
        dma.free(args.wpr_meta);
    }

    /// **Stage 3c (FWSEC-FRTS):** Brings WPR2 up on the GSP falcon.
    ///
    /// Performs:
    /// 1. Precondition check (`WPR2_HI == 0`) and GFW boot poll (`0x118234 & 0xff == 0xff`,
    ///    PLM `0x118128`, 2050 ms timeout).
    /// 2. GSP `HWCFG2` bit 10 (`RISCV_PRESENT`) check.
    /// 3. Production debug-fuse check (`0x82074c` bit 0 set; debug boards refused).
    /// 4. GSP ucode fuse read (`0x8241c0 + 4*(ucode_id-1)`), refusing PRI error sentinels.
    /// 5. GSP reset into Falcon + BROM execution (wait halt up to 5 s).
    /// 6. Postcondition verification: `VBIOS_SCRATCH_0E >> 16 == 0`, `WPR2_HI != 0`,
    ///    and `WPR2_LO` non-zero (matching `frts_offset >> 12` when a layout is attached).
    pub fn step_fwsec_frts<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        ucode_id: u32,
    ) -> Result<u8, HwError> {
        if self.state != HostBootState::BoardClean {
            return Err(HwError::InvalidParam);
        }

        // Precondition: WPR2 must be down.
        let wpr2_hi_pre = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        if (wpr2_hi_pre.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK) != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::DirtyBoard);
        }

        // Wait for GFW boot completion (0x118234 low byte == 0xff; 0x118128 PLM bit 0 set; GSP halted).
        let gfw_start = clock.mono_us();
        let mut gfw_waited: u64 = 0;
        loop {
            let cpuctl = read_mmio_checked(mmio, REG_GSP_CPUCTL)?;
            let plm = read_mmio_checked(mmio, REG_GFW_BOOT_PLM)?;
            let prog = read_mmio_checked(mmio, REG_GFW_BOOT_PROGRESS)?;
            if (cpuctl & FALCON_CPUCTL_HALTED) != 0
                && (plm & GFW_PLM_LEVEL0) != 0
                && (prog & GFW_BOOT_PROGRESS_MASK) == GFW_BOOT_PROGRESS_OK
            {
                break;
            }
            let elapsed = clock.mono_us().saturating_sub(gfw_start);
            if elapsed >= GFW_BOOT_TIMEOUT_US || gfw_waited >= GFW_BOOT_TIMEOUT_US {
                return Err(HwError::Timeout);
            }
            clock.delay_us(1_000);
            gfw_waited = gfw_waited.saturating_add(1_000);
        }

        // GSP HWCFG2 must advertise RISC-V support (bit 10).
        let hwcfg2 = read_mmio_checked(mmio, REG_GSP_HWCFG2)?;
        if (hwcfg2 & FALCON_HWCFG2_RISCV_PRESENT) == 0 {
            return Err(HwError::UnsupportedHardware);
        }

        // Refuse debug-fused boards (0x82074c bit 0 clear).
        let dbg_fuse = read_mmio_checked(mmio, REG_FUSE_GSP_DEBUG_DIS)?;
        if (dbg_fuse & FUSE_DEBUG_DIS_PROD_BIT) == 0 {
            return Err(HwError::UnsupportedHardware);
        }

        // Read GSP ucode fuse and select RSA3K signature index (refusing PRI sentinels).
        let fuse_reg = gsp_ucode_fuse_reg(ucode_id).ok_or(HwError::InvalidParam)?;
        let fuse_val = read_mmio_checked(mmio, fuse_reg)?;
        let sig_idx = select_fuse_sig_idx(fuse_val).ok_or(HwError::PriError)?;

        // Reset GSP into Falcon and execute FWSEC-FRTS via BROM.
        reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0)?;
        exec_brom(
            mmio,
            clock,
            GSP_FALCON_BASE,
            GSP_RISCV_BASE,
            BromExecParams {
                sig_dmem_addr: 0,
                eng_id_mask: 1,
                ucode_id,
                bootvec: 0,
                timeout_us: BROM_HALT_TIMEOUT_US,
            },
        )?;

        // Verify VBIOS_SCRATCH_0E high 16 bits == 0 and WPR2 up.
        let scratch_0e = read_mmio_checked(mmio, REG_VBIOS_SCRATCH_0E)?;
        let frts_err = scratch_0e.wrapping_shr(16);
        if frts_err != 0 {
            return Err(HwError::GspStatus(frts_err));
        }

        let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        let wpr2_hi_val = wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        if wpr2_hi_val == 0 {
            return Err(HwError::GspStatus(wpr2_hi));
        }

        let wpr2_lo = read_mmio_checked(mmio, REG_WPR2_ADDR_LO)?;
        let wpr2_lo_val = wpr2_lo.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        if wpr2_lo_val == 0 {
            return Err(HwError::GspStatus(wpr2_lo));
        }
        if let Some(layout) = self.wpr_layout {
            let expected = layout.expected_frts_wpr2_lo_val();
            if u64::from(wpr2_lo_val) != expected {
                return Err(HwError::GspStatus(wpr2_lo));
            }
        }

        self.gsp_ucode_id = ucode_id;
        self.gsp_sig_idx = Some(sig_idx);
        self.state = HostBootState::FwsecFrtsDone;
        Ok(sig_idx)
    }

    /// **Stage 3c (real GA102 silicon FWSEC-FRTS via BROM DMA):**
    ///
    /// Waits for GFW boot completion, checks RISC-V present and production
    /// debug fuse, resets GSP into Falcon mode, DMAs the staged FWSEC V3 image
    /// (`image_dma`, `image_size`) into IMEM/DMEM via Falcon DMA, executes
    /// BROM RSA3K verification + FWSEC-FRTS, and verifies `VBIOS_SCRATCH_0E`
    /// and `WPR2_ADDR_HI/LO`.
    pub fn step_fwsec_frts_dma<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        image_dma: u64,
        image_size: u32,
        brom: &BromParams,
    ) -> Result<u32, HwError> {
        if self.state != HostBootState::BoardClean {
            return Err(HwError::InvalidParam);
        }

        let wpr2_hi_pre = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        if (wpr2_hi_pre.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK) != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::DirtyBoard);
        }

        let gfw_start = clock.mono_us();
        let mut gfw_waited: u64 = 0;
        loop {
            let cpuctl = read_mmio_checked(mmio, REG_GSP_CPUCTL)?;
            let plm = read_mmio_checked(mmio, REG_GFW_BOOT_PLM)?;
            let prog = read_mmio_checked(mmio, REG_GFW_BOOT_PROGRESS)?;
            if (cpuctl & FALCON_CPUCTL_HALTED) != 0
                && (plm & GFW_PLM_LEVEL0) != 0
                && (prog & GFW_BOOT_PROGRESS_MASK) == GFW_BOOT_PROGRESS_OK
            {
                break;
            }
            let elapsed = clock.mono_us().saturating_sub(gfw_start);
            if elapsed >= GFW_BOOT_TIMEOUT_US || gfw_waited >= GFW_BOOT_TIMEOUT_US {
                return Err(HwError::Timeout);
            }
            clock.delay_us(1_000);
            gfw_waited = gfw_waited.saturating_add(1_000);
        }

        let hwcfg2 = read_mmio_checked(mmio, REG_GSP_HWCFG2)?;
        if (hwcfg2 & FALCON_HWCFG2_RISCV_PRESENT) == 0 {
            return Err(HwError::UnsupportedHardware);
        }

        let dbg_fuse = read_mmio_checked(mmio, REG_FUSE_GSP_DEBUG_DIS)?;
        if (dbg_fuse & FUSE_DEBUG_DIS_PROD_BIT) == 0 {
            return Err(HwError::UnsupportedHardware);
        }

        let fuse_reg = gsp_ucode_fuse_reg(brom.ucode_id).ok_or(HwError::InvalidParam)?;
        let fuse_val = read_mmio_checked(mmio, fuse_reg)?;
        let fuse_ver = decode_hsfw_fuse_version(fuse_val).ok_or(HwError::PriError)?;

        reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0)?;
        ga10x_hs_exec_brom(
            mmio,
            clock,
            GSP_FALCON_BASE,
            GSP_RISCV_BASE,
            image_dma,
            image_size,
            brom,
            None,
            None,
            BROM_HALT_TIMEOUT_US,
        )?;

        let scratch_0e = read_mmio_checked(mmio, REG_VBIOS_SCRATCH_0E)?;
        let frts_err = scratch_0e.wrapping_shr(16);
        if frts_err != 0 {
            return Err(HwError::GspStatus(frts_err));
        }

        let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        let wpr2_hi_val = wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        if wpr2_hi_val == 0 {
            return Err(HwError::GspStatus(wpr2_hi));
        }

        let wpr2_lo = read_mmio_checked(mmio, REG_WPR2_ADDR_LO)?;
        let wpr2_lo_val = wpr2_lo.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        if wpr2_lo_val == 0 {
            return Err(HwError::GspStatus(wpr2_lo));
        }
        if let Some(layout) = self.wpr_layout {
            let expected = layout.expected_frts_wpr2_lo_val();
            if u64::from(wpr2_lo_val) != expected {
                return Err(HwError::GspStatus(wpr2_lo));
            }
        }

        self.gsp_ucode_id = brom.ucode_id;
        self.gsp_sig_idx = u8::try_from(fuse_ver).ok();
        self.state = HostBootState::FwsecFrtsDone;
        Ok(fuse_ver)
    }

    /// **Stage 3d (pre-boot RPCs):** Seeds PTIMER and queues fn 72
    /// (`GSP_SET_SYSTEM_INFO`) and fn 73 (`SET_REGISTRY`) **before** Booter Load.
    ///
    /// If `REG_PTIMER_PLM` (`0x9430`) bit 4 is set, writes `REG_PTIMER_TIME_1`
    /// (`0x9410`, high 32 bits) strictly before `REG_PTIMER_TIME_0` (`0x9400`,
    /// low 32 bits).
    pub fn step_preboot_rpcs<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &C,
        queue: &mut Q,
        sys_info_payload: &[u8],
        registry_payload: &[u8],
    ) -> Result<(), HwError> {
        let valid_state = match self.profile {
            SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060 => {
                self.state == HostBootState::FwsecFrtsDone
            }
            SupportedProfile::Gb202Rtx5090 => self.state == HostBootState::BoardClean,
        };
        if !valid_state {
            return Err(HwError::InvalidParam);
        }

        // Seed timer: GA102 writes PTIMER (0x9410/0x9400) if PLM bit 4 set;
        // GB202 programs SCI_SYS_TIMER_OFFSET (0x118df8/0x118df4).
        match self.profile {
            SupportedProfile::Ga102Rtx3090 | SupportedProfile::Ga106Rtx3060 => {
                let ptimer_plm = read_mmio_checked(mmio, REG_PTIMER_PLM)?;
                if (ptimer_plm & PTIMER_PLM_WRITE_BIT) != 0 {
                    let (lo, hi) = split_u64_le(clock.wall_time_ns());
                    mmio.write32(REG_PTIMER_TIME_1, hi);
                    mmio.write32(REG_PTIMER_TIME_0, lo);
                }
            }
            SupportedProfile::Gb202Rtx5090 => {
                let _ = seed_gb202_sys_timer(mmio, clock.wall_time_ns());
            }
        }

        // Queue fn 72 (GSP_SET_SYSTEM_INFO) and fn 73 (SET_REGISTRY) before Booter Load.
        self.submit_host_rpc(mmio, queue, FN_GSP_SET_SYSTEM_INFO, sys_info_payload)?;
        self.submit_host_rpc(mmio, queue, FN_SET_REGISTRY, registry_payload)?;

        self.state = HostBootState::PrebootRpcsQueued;
        Ok(())
    }

    /// **Stage 3d (Booter Load):** Resets GSP into RISC-V (`0x111668 = 0x111`),
    /// loads `libos_args_dma` into GSP `MAILBOX0/1`, runs SEC2 BROM exec
    /// (selecting signature from SEC2 ucode fuse `0x824140 + 4*(id-1)`),
    /// verifies `SEC2 MAILBOX0 == 0`, writes `GSP FALCON_OS = app_version`,
    /// and polls `0x111388` bit 7 (`RISCV_CPUCTL_ACTIVE_STAT`) for up to 100 ms.
    pub fn step_booter_load<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        app_version: u32,
        libos_args_dma: u64,
        sec2_ucode_id: u32,
    ) -> Result<u8, HwError> {
        if self.state != HostBootState::PrebootRpcsQueued {
            return Err(HwError::InvalidParam);
        }

        // Read SEC2 ucode fuse and select RSA3K signature index.
        let fuse_reg = sec2_ucode_fuse_reg(sec2_ucode_id).ok_or(HwError::InvalidParam)?;
        let fuse_val = read_mmio_checked(mmio, fuse_reg)?;
        let sig_idx = select_fuse_sig_idx(fuse_val).ok_or(HwError::PriError)?;

        // Reset GSP into RISC-V (`0x111668 = 0x111`) and program mailboxes.
        reset_gsp_into_riscv(mmio, clock, self.boot_0)?;
        let (mb_lo, mb_hi) = split_u64_le(libos_args_dma);
        mmio.write32(REG_GSP_MAILBOX0, mb_lo);
        mmio.write32(REG_GSP_MAILBOX1, mb_hi);

        // Reset SEC2 into Falcon and execute Booter Load via BROM.
        reset_falcon_core(mmio, clock, SEC2_FALCON_BASE, SEC2_RISCV_BASE, self.boot_0)?;
        exec_brom(
            mmio,
            clock,
            SEC2_FALCON_BASE,
            SEC2_RISCV_BASE,
            BromExecParams {
                sig_dmem_addr: 0,
                eng_id_mask: 1,
                ucode_id: sec2_ucode_id,
                bootvec: 0,
                timeout_us: BROM_HALT_TIMEOUT_US,
            },
        )?;

        // SEC2 MAILBOX0 must read 0.
        let sec2_mb0 = read_mmio_checked(mmio, REG_SEC2_MAILBOX0)?;
        if sec2_mb0 != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::GspStatus(sec2_mb0));
        }

        // Write GSP FALCON_OS = app_version and wait for RISC-V active bit 7.
        mmio.write32(REG_GSP_FALCON_OS, app_version);
        poll_reg(
            mmio,
            clock,
            REG_GSP_RISCV_CPUCTL,
            RISCV_ACTIVE_TIMEOUT_US,
            1_000,
            |v| (v & RISCV_CPUCTL_ACTIVE_STAT) != 0,
        )?;

        self.sec2_ucode_id = sec2_ucode_id;
        self.sec2_sig_idx = Some(sig_idx);
        self.state = HostBootState::BooterLoaded;
        Ok(sig_idx)
    }

    /// **Stage 3d (real GA102 silicon Booter Load via SEC2 BROM DMA):**
    ///
    /// Resets GSP into RISC-V (`0x111668 = 0x111`), writes `libos_args_dma` to
    /// GSP `MAILBOX0/1`, resets SEC2 into Falcon, DMAs and executes `booter_load`
    /// with `wpr_meta_dma` in SEC2 `MAILBOX0/1`, verifies `SEC2 MB0 == 0`, writes
    /// `GSP FALCON_OS = app_version`, and polls `0x111388` bit 7 (`ACTIVE_STAT`).
    #[allow(clippy::too_many_arguments)]
    pub fn step_booter_load_dma<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        app_version: u32,
        libos_args_dma: u64,
        wpr_meta_dma: u64,
        image_dma: u64,
        image_size: u32,
        brom: &BromParams,
    ) -> Result<u32, HwError> {
        if self.state != HostBootState::PrebootRpcsQueued {
            return Err(HwError::InvalidParam);
        }

        let fuse_reg = sec2_ucode_fuse_reg(brom.ucode_id).ok_or(HwError::InvalidParam)?;
        let fuse_val = read_mmio_checked(mmio, fuse_reg)?;
        let fuse_ver = decode_hsfw_fuse_version(fuse_val).ok_or(HwError::PriError)?;

        reset_gsp_into_riscv(mmio, clock, self.boot_0)?;
        let (libos_lo, libos_hi) = split_u64_le(libos_args_dma);
        mmio.write32(REG_GSP_MAILBOX0, libos_lo);
        mmio.write32(REG_GSP_MAILBOX1, libos_hi);

        reset_falcon_core(mmio, clock, SEC2_FALCON_BASE, SEC2_RISCV_BASE, self.boot_0)?;
        let (mut mb0, mut mb1) = split_u64_le(wpr_meta_dma);
        ga10x_hs_exec_brom(
            mmio,
            clock,
            SEC2_FALCON_BASE,
            SEC2_RISCV_BASE,
            image_dma,
            image_size,
            brom,
            Some(&mut mb0),
            Some(&mut mb1),
            BROM_HALT_TIMEOUT_US,
        )?;

        if mb0 != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::GspStatus(mb0));
        }

        mmio.write32(REG_GSP_FALCON_OS, app_version);
        poll_reg(
            mmio,
            clock,
            REG_GSP_RISCV_CPUCTL,
            RISCV_ACTIVE_TIMEOUT_US,
            1_000,
            |v| (v & RISCV_CPUCTL_ACTIVE_STAT) != 0,
        )?;

        self.sec2_ucode_id = brom.ucode_id;
        self.sec2_sig_idx = u8::try_from(fuse_ver).ok();
        self.state = HostBootState::BooterLoaded;
        Ok(fuse_ver)
    }

    /// **Stage 3d (GB202 Blackwell FSP Chain-of-Trust -> GSP-FMC boot):**
    ///
    /// Sends `NVDM_PAYLOAD_COT` (ECDSA P-384, v2) over FSP EMEM channel 0,
    /// waits for FSP OK response, waits for GSP PRIV target mask release and
    /// `RISCV_BR_PRIV_LOCKDOWN == UNLOCK`, writes `FALCON_OS = bl_app_version`,
    /// and confirms GSP RISC-V `ACTIVE_STAT`.
    #[allow(clippy::too_many_arguments)]
    pub fn step_gb202_fsp_cot<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        fmc_image_dma: u64,
        frts_sysmem_dma: u64,
        frts_sysmem_size: u32,
        boot_args_dma: u64,
        bl_app_version: u32,
        hash: &[u8],
        pubkey: &[u8],
        sig: &[u8],
    ) -> Result<(), HwError> {
        if self.profile != SupportedProfile::Gb202Rtx5090
            || self.state != HostBootState::PrebootRpcsQueued
        {
            return Err(HwError::InvalidParam);
        }
        if let Err(err) = fsp_boot_gsp_fmc(
            mmio,
            clock,
            fmc_image_dma,
            frts_sysmem_dma,
            frts_sysmem_size,
            boot_args_dma,
            bl_app_version,
            hash,
            pubkey,
            sig,
        ) {
            self.state = HostBootState::Faulted;
            return Err(err);
        }
        self.state = HostBootState::BooterLoaded;
        Ok(())
    }

    /// **Stage 3e:** Polls the GSP status queue (up to 60 s, 20 ms interval),
    /// executing `0x1002 RUN_CPU_SEQUENCER` operations until `0x1001 INIT_DONE`
    /// arrives with `rpc_result == 0`.
    pub fn step_status_until_init_done<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        queue: &mut Q,
        app_version: u32,
        libos_args_dma: u64,
    ) -> Result<(), HwError> {
        let mut rx_buf = [0u8; STATUS_RX_BUF_SIZE];
        self.step_status_until_init_done_with_buf(
            mmio,
            clock,
            queue,
            &mut rx_buf,
            InitDoneCtx {
                app_version,
                libos_args_dma,
            },
        )
    }

    /// Same as [`Self::step_status_until_init_done`] using a caller-supplied
    /// receive scratch buffer (recommended in stack-constrained kernel builds).
    pub fn step_status_until_init_done_with_buf<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        queue: &mut Q,
        rx_buf: &mut [u8],
        ctx: InitDoneCtx,
    ) -> Result<(), HwError> {
        if self.state != HostBootState::BooterLoaded {
            return Err(HwError::InvalidParam);
        }

        let start = clock.mono_us();
        let mut waited: u64 = 0;

        loop {
            if let Some(n) = queue.poll_status(rx_buf)? {
                let raw = rx_buf.get(..n).ok_or(HwError::BadProtocol)?;
                let (_elem, rpc, payload) = decode_record(raw)?;
                match rpc.function {
                    EV_RUN_CPU_SEQUENCER => {
                        self.execute_cpu_sequencer(mmio, clock, payload, ctx)?;
                    }
                    EV_INIT_DONE => {
                        if rpc.rpc_result != 0 {
                            self.state = HostBootState::Faulted;
                            return Err(HwError::GspStatus(rpc.rpc_result));
                        }
                        self.state = HostBootState::RmInitDone;
                        return Ok(());
                    }
                    _ => {
                        // EV_OS_ERROR_LOG (0x1006), EV_NOCAT (0x1020), etc.
                    }
                }
                let elapsed = clock.mono_us().saturating_sub(start);
                if elapsed >= INIT_DONE_TIMEOUT_US || waited >= INIT_DONE_TIMEOUT_US {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::Timeout);
                }
            } else {
                let elapsed = clock.mono_us().saturating_sub(start);
                if elapsed >= INIT_DONE_TIMEOUT_US || waited >= INIT_DONE_TIMEOUT_US {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::Timeout);
                }
                clock.delay_us(STATUS_POLL_INTERVAL_US);
                waited = waited.saturating_add(STATUS_POLL_INTERVAL_US);
            }
        }
    }

    /// **Clean Teardown:** Safely shuts down GSP-RM and drops WPR2 without ever
    /// resetting a running GSP.
    ///
    /// 1. When GSP-RM is running (`RmInitDone` or `BooterLoaded`), submits fn 47
    ///    (`UNLOADING_GUEST_DRIVER`) and waits for `GSP MAILBOX0 == 0x8000_0000`
    ///    (10 s timeout). If suspend fails, refuses to reset GSP and returns an
    ///    error so `DMACTL 0xbadf_6003` is never provoked.
    /// 2. Runs FWSEC-SB on GSP falcon and Booter Unload on SEC2 (`SEC2 MB0 == 0`).
    /// 3. Confirms `WPR2_ADDR_HI == 0` and RISC-V inactive; otherwise returns
    ///    [`HwError::QuarantineRequired`].
    pub fn teardown<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        queue: &mut Q,
    ) -> Result<(), HwError> {
        match self.state {
            HostBootState::TornDown => return Ok(()),
            HostBootState::Faulted => return Err(HwError::QuarantineRequired),
            HostBootState::Unchecked | HostBootState::BoardClean => {
                let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
                if wpr2_hi != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::QuarantineRequired);
                }
                self.state = HostBootState::TornDown;
                return Ok(());
            }
            HostBootState::RmInitDone | HostBootState::BooterLoaded => {
                // Rule #7: never reset GSP while GSP-RM is alive; send fn 47 and
                // wait for `GSP MAILBOX0 == 0x8000_0000` first.
                let unload_payload = [0u8; UNLOAD_PAYLOAD_SIZE];
                self.submit_host_rpc(mmio, queue, FN_UNLOADING_GUEST_DRIVER, &unload_payload)?;
                if let Err(err) = poll_reg(
                    mmio,
                    clock,
                    REG_GSP_MAILBOX0,
                    SUSPEND_TIMEOUT_US,
                    5_000,
                    |v| v == GSP_MAILBOX0_SUSPENDED,
                ) {
                    self.state = HostBootState::Faulted;
                    return Err(err);
                }
            }
            HostBootState::FwsecFrtsDone | HostBootState::PrebootRpcsQueued => {
                // WPR2 is up from FWSEC-FRTS but GSP RISC-V has not been started.
            }
        }

        // FWSEC-SB (cmd 0x19) on GSP falcon.
        reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0)?;
        exec_brom(
            mmio,
            clock,
            GSP_FALCON_BASE,
            GSP_RISCV_BASE,
            BromExecParams {
                sig_dmem_addr: 0,
                eng_id_mask: 1,
                ucode_id: self.gsp_ucode_id,
                bootvec: 0,
                timeout_us: BROM_HALT_TIMEOUT_US,
            },
        )?;

        // Booter Unload on SEC2 falcon.
        reset_falcon_core(mmio, clock, SEC2_FALCON_BASE, SEC2_RISCV_BASE, self.boot_0)?;
        exec_brom(
            mmio,
            clock,
            SEC2_FALCON_BASE,
            SEC2_RISCV_BASE,
            BromExecParams {
                sig_dmem_addr: 0,
                eng_id_mask: 1,
                ucode_id: self.sec2_ucode_id,
                bootvec: 0,
                timeout_us: BROM_HALT_TIMEOUT_US,
            },
        )?;
        let sec2_mb0 = read_mmio_checked(mmio, REG_SEC2_MAILBOX0)?;
        if sec2_mb0 != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::GspStatus(sec2_mb0));
        }

        // Confirm WPR2 is completely down and RISC-V is inactive.
        let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        let rv_ctl = read_mmio_checked(mmio, REG_GSP_RISCV_CPUCTL)?;
        if wpr2_hi != 0 || (rv_ctl & RISCV_CPUCTL_ACTIVE_STAT) != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::QuarantineRequired);
        }

        self.state = HostBootState::TornDown;
        Ok(())
    }

    /// **Real GA102 Silicon Clean Teardown (DMA BROM path):**
    ///
    /// 1. When GSP-RM is running (`RmInitDone`), submits `fn 47`
    ///    (`UNLOADING_GUEST_DRIVER`) and waits for `GSP MAILBOX0 == 0x8000_0000`.
    ///    Refuses to reset a live unsuspended GSP (Rule #7).
    /// 2. Quiesces GSP falcon (`reset_falcon_core`), runs FWSEC-SB (`0x19`) on
    ///    GSP via BROM DMA, and runs Booter Unload on SEC2 via BROM DMA with
    ///    `MAILBOX0 = MAILBOX1 = 0xff` (`SEC2 MB0 == 0` required).
    /// 3. Verifies `WPR2_ADDR_HI == 0` and RISC-V inactive.
    #[allow(clippy::too_many_arguments)]
    pub fn teardown_dma<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        queue: &mut Q,
        fwsec_sb_dma: u64,
        fwsec_sb_size: u32,
        fwsec_sb_brom: &BromParams,
        unload_dma: u64,
        unload_size: u32,
        unload_brom: &BromParams,
    ) -> Result<(), HwError> {
        match self.state {
            HostBootState::TornDown => return Ok(()),
            HostBootState::Faulted => return Err(HwError::QuarantineRequired),
            HostBootState::Unchecked | HostBootState::BoardClean => {
                let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
                if wpr2_hi != 0 {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::QuarantineRequired);
                }
                self.state = HostBootState::TornDown;
                return Ok(());
            }
            HostBootState::RmInitDone => {
                let unload_payload = [0u8; UNLOAD_PAYLOAD_SIZE];
                self.submit_host_rpc(mmio, queue, FN_UNLOADING_GUEST_DRIVER, &unload_payload)?;
                if let Err(err) = poll_reg(
                    mmio,
                    clock,
                    REG_GSP_MAILBOX0,
                    SUSPEND_TIMEOUT_US,
                    10_000,
                    |v| v == GSP_MAILBOX0_SUSPENDED,
                ) {
                    self.state = HostBootState::Faulted;
                    return Err(err);
                }
                // Quiesce GSP falcon after confirmed processor suspend.
                let _ = reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0);
            }
            HostBootState::BooterLoaded => {
                // If RISC-V is active and not suspended, never reset GSP!
                let rv = read_mmio_checked(mmio, REG_GSP_RISCV_CPUCTL)?;
                let mb0 = read_mmio_checked(mmio, REG_GSP_MAILBOX0)?;
                if (rv & RISCV_CPUCTL_ACTIVE_STAT) != 0 && mb0 != GSP_MAILBOX0_SUSPENDED {
                    self.state = HostBootState::Faulted;
                    return Err(HwError::QuarantineRequired);
                }
                let _ = reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0);
            }
            HostBootState::FwsecFrtsDone | HostBootState::PrebootRpcsQueued => {}
        }

        // FWSEC-SB (cmd 0x19) on GSP falcon (best-effort if WPR2 is still up).
        let wpr2_now = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        let wpr2_val = wpr2_now.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        if wpr2_val != 0 {
            if fwsec_sb_dma != 0 && fwsec_sb_size != 0 {
                let _ = reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0);
                let _ = ga10x_hs_exec_brom(
                    mmio,
                    clock,
                    GSP_FALCON_BASE,
                    GSP_RISCV_BASE,
                    fwsec_sb_dma,
                    fwsec_sb_size,
                    fwsec_sb_brom,
                    None,
                    None,
                    BROM_HALT_TIMEOUT_US,
                );
            }

            // Booter Unload on SEC2 falcon with MAILBOX0 = MAILBOX1 = 0xff.
            reset_falcon_core(mmio, clock, SEC2_FALCON_BASE, SEC2_RISCV_BASE, self.boot_0)?;
            let mut mb0: u32 = 0xff;
            let mut mb1: u32 = 0xff;
            ga10x_hs_exec_brom(
                mmio,
                clock,
                SEC2_FALCON_BASE,
                SEC2_RISCV_BASE,
                unload_dma,
                unload_size,
                unload_brom,
                Some(&mut mb0),
                Some(&mut mb1),
                BROM_HALT_TIMEOUT_US,
            )?;
            if mb0 != 0 {
                self.state = HostBootState::Faulted;
                return Err(HwError::GspStatus(mb0));
            }
        }

        let wpr2_hi = read_mmio_checked(mmio, REG_WPR2_ADDR_HI)?;
        let wpr2_hi_val = wpr2_hi.wrapping_shr(WPR2_ADDR_VAL_SHIFT) & WPR2_ADDR_VAL_MASK;
        let rv_ctl = read_mmio_checked(mmio, REG_GSP_RISCV_CPUCTL)?;
        if wpr2_hi_val != 0 || (rv_ctl & RISCV_CPUCTL_ACTIVE_STAT) != 0 {
            self.state = HostBootState::Faulted;
            return Err(HwError::QuarantineRequired);
        }

        self.state = HostBootState::TornDown;
        Ok(())
    }

    /// **Real GB202 Silicon Clean Teardown (`kgspTeardown_GH100`):**
    ///
    /// 1. When GSP-RM is running (`RmInitDone`), submits `fn 47`
    ///    (`UNLOADING_GUEST_DRIVER`), drains status-queue async events until
    ///    the `fn 47` completion reply arrives, and waits for GSP RISC-V
    ///    `HALTED` bit 4 + `WPR2_ADDR_HI == 0` (`kgspTeardown_GH100`).
    /// 2. Clears `NV_PBUS_SW_FRTS_INSECURE_*` scratch registers.
    /// 3. Transitions to [`HostBootState::TornDown`].
    pub fn teardown_gb202<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        queue: &mut Q,
        rx_buf: &mut [u8],
    ) -> Result<(), HwError> {
        if self.profile != SupportedProfile::Gb202Rtx5090 {
            return Err(HwError::InvalidParam);
        }
        match self.state {
            HostBootState::TornDown => Ok(()),
            HostBootState::Faulted => {
                fsp_clear_frts_sysmem(mmio);
                Err(HwError::QuarantineRequired)
            }
            HostBootState::Unchecked | HostBootState::BoardClean | HostBootState::PrebootRpcsQueued => {
                fsp_clear_frts_sysmem(mmio);
                self.state = HostBootState::TornDown;
                Ok(())
            }
            HostBootState::RmInitDone => {
                let unload_payload = [0u8; UNLOAD_PAYLOAD_SIZE];
                self.submit_host_rpc(mmio, queue, FN_UNLOADING_GUEST_DRIVER, &unload_payload)?;
                // Drain status-queue events (e.g. 0x101c/0x100c/0x1020) until fn 47 reply arrives
                // so GSP-RM proceeds to suspend and GSP-FMC ACR tears down WPR2 + halts RISC-V.
                let t0 = clock.mono_us();
                while clock.mono_us().saturating_sub(t0) < SUSPEND_TIMEOUT_US {
                    match queue.poll_status(rx_buf)? {
                        Some(n) => {
                            if let Ok((_eh, rpc, _payload)) = decode_record(
                                rx_buf.get(..n).unwrap_or(&[]),
                            ) {
                                if rpc.function == FN_UNLOADING_GUEST_DRIVER {
                                    break;
                                }
                            }
                        }
                        None => clock.delay_us(1_000),
                    }
                }
                if let Err(err) = gb202_wait_gsp_halt(mmio, clock) {
                    fsp_clear_frts_sysmem(mmio);
                    self.state = HostBootState::Faulted;
                    return Err(err);
                }
                fsp_clear_frts_sysmem(mmio);
                self.state = HostBootState::TornDown;
                Ok(())
            }
            HostBootState::BooterLoaded => {
                if let Err(err) = gb202_wait_gsp_halt(mmio, clock) {
                    fsp_clear_frts_sysmem(mmio);
                    self.state = HostBootState::Faulted;
                    return Err(err);
                }
                fsp_clear_frts_sysmem(mmio);
                self.state = HostBootState::TornDown;
                Ok(())
            }
            HostBootState::FwsecFrtsDone => {
                fsp_clear_frts_sysmem(mmio);
                self.state = HostBootState::Faulted;
                Err(HwError::QuarantineRequired)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal RPC submit and CPU sequencer execution
    // -----------------------------------------------------------------------

    /// Submits a framed host RPC on the GSP command queue using a caller-owned
    /// `tx_buf` (avoiding kernel stack pressure and supporting multi-element
    /// RPCs up to 64 KiB) and rings the GSP queue doorbell (`0x110c00`).
    ///
    /// Refuses submission with [`HwError::QuarantineRequired`] if a prior
    /// [`Self::wait_rpc_reply`] timed out and left the transport desynchronized.
    pub fn submit_rpc_with_buf<M: Mmio, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        queue: &mut Q,
        function: u32,
        payload: &[u8],
        tx_buf: &mut [u8],
    ) -> Result<(), HwError> {
        if self.transport_desynced {
            return Err(HwError::QuarantineRequired);
        }
        let payload_u32 = u32::try_from(payload.len()).map_err(|_| HwError::BufferTooSmall)?;
        let seq = self.tx_seq;
        let rpc_hdr = RpcHeader::new_tx(function, payload_u32).ok_or(HwError::BufferTooSmall)?;
        let total_bytes = encode_record(seq, &rpc_hdr, payload, tx_buf)?;
        let record = tx_buf.get(..total_bytes).ok_or(HwError::BufferTooSmall)?;
        queue.submit(record)?;
        mmio.write32(REG_GSP_QUEUE_DOORBELL, 0);
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    /// Polls the GSP status queue until a reply matching `expected_fn` arrives
    /// (skipping asynchronous events >= `0x1000`), returning `(rpc_result,
    /// payload_len)` with the decoded payload located at `rx_buf[0x50..0x50 + payload_len]`.
    ///
    /// Enforces `timeout_us` on every loop iteration (even under continuous
    /// unrelated traffic). On timeout, marks `transport_desynced = true` so
    /// subsequent RPC submissions are rejected until reset/re-initialization,
    /// preventing a late firmware reply from satisfying a different caller's RPC.
    pub fn wait_rpc_reply<C: Clock, Q: GspQueue>(
        &mut self,
        clock: &mut C,
        queue: &mut Q,
        expected_fn: u32,
        timeout_us: u64,
        rx_buf: &mut [u8],
    ) -> Result<(u32, usize), HwError> {
        if self.transport_desynced {
            return Err(HwError::QuarantineRequired);
        }
        let start = clock.mono_us();
        let mut waited: u64 = 0;
        let mut unrelated_polls: u64 = 0;
        loop {
            if let Some(n) = queue.poll_status(rx_buf)? {
                let raw = rx_buf.get(..n).ok_or(HwError::BadProtocol)?;
                let (_elem, rpc, payload) = decode_record(raw)?;
                if rpc.function == expected_fn {
                    return Ok((rpc.rpc_result, payload.len()));
                }
                unrelated_polls = unrelated_polls.saturating_add(1);
                let elapsed = clock.mono_us().saturating_sub(start);
                if elapsed >= timeout_us
                    || waited >= timeout_us
                    || unrelated_polls >= MAX_UNRELATED_RPC_POLLS
                {
                    self.transport_desynced = true;
                    return Err(HwError::Timeout);
                }
            } else {
                let elapsed = clock.mono_us().saturating_sub(start);
                if elapsed >= timeout_us || waited >= timeout_us {
                    self.transport_desynced = true;
                    return Err(HwError::Timeout);
                }
                let step_us: u64 = if waited < 5_000 { 100 } else { 1_000 };
                clock.delay_us(step_us);
                waited = waited.saturating_add(step_us);
            }
        }
    }

    /// Submits a framed host RPC on the GSP command queue using this FSM's
    /// monotonic `tx_seq` counter and rings the GSP queue doorbell (`0x110c00`).
    ///
    /// Refuses submission with [`HwError::QuarantineRequired`] if the transport
    /// is desynchronized after an earlier RPC timeout.
    pub fn submit_rpc<M: Mmio, C: Clock, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        _clock: &C,
        queue: &mut Q,
        function: u32,
        payload: &[u8],
    ) -> Result<(), HwError> {
        if self.transport_desynced {
            return Err(HwError::QuarantineRequired);
        }
        self.submit_host_rpc(mmio, queue, function, payload)
    }

    fn submit_host_rpc<M: Mmio, Q: GspQueue>(
        &mut self,
        mmio: &mut M,
        queue: &mut Q,
        function: u32,
        payload: &[u8],
    ) -> Result<(), HwError> {
        let payload_u32 = u32::try_from(payload.len()).map_err(|_| HwError::BufferTooSmall)?;
        let seq = self.tx_seq;
        let rpc_hdr = RpcHeader::new_tx(function, payload_u32).ok_or(HwError::BufferTooSmall)?;

        let mut buf = [0u8; QUEUE_ELEM_SIZE];
        let total_bytes = encode_record(seq, &rpc_hdr, payload, &mut buf)?;
        let record = buf.get(..total_bytes).ok_or(HwError::BufferTooSmall)?;

        queue.submit(record)?;
        mmio.write32(REG_GSP_QUEUE_DOORBELL, 0);

        self.tx_seq = self.tx_seq.wrapping_add(1);
        Ok(())
    }

    fn execute_cpu_sequencer<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        payload: &[u8],
        ctx: InitDoneCtx,
    ) -> Result<(), HwError> {
        if payload.len() < SEQ_HDR_SIZE {
            return Err(HwError::BadProtocol);
        }
        let buf_dwords = read_le_u32(payload, 0).ok_or(HwError::BadProtocol)?;
        let cmd_index = read_le_u32(payload, 4).ok_or(HwError::BadProtocol)?;
        if buf_dwords == 0 || buf_dwords > SEQ_MAX_BUFFER_DWORDS || cmd_index >= buf_dwords {
            return Err(HwError::BadProtocol);
        }
        let cmd_dwords_usize = usize::try_from(cmd_index).map_err(|_| HwError::BadProtocol)?;
        let cmd_bytes = cmd_dwords_usize
            .checked_mul(4)
            .ok_or(HwError::BadProtocol)?;
        let cmd_end = SEQ_HDR_SIZE
            .checked_add(cmd_bytes)
            .ok_or(HwError::BadProtocol)?;
        let cmd_stream = payload
            .get(SEQ_HDR_SIZE..cmd_end)
            .ok_or(HwError::BadProtocol)?;

        let mut cursor: usize = 0;
        while cursor < cmd_stream.len() {
            let op = read_le_u32(cmd_stream, cursor).ok_or(HwError::BadProtocol)?;
            cursor = cursor.checked_add(4).ok_or(HwError::BadProtocol)?;
            let step = SeqStep {
                op,
                stream: cmd_stream,
                cursor,
                ctx,
            };
            cursor = self.dispatch_seq_op(mmio, clock, step)?;
            self.sequencer_ops_executed = self.sequencer_ops_executed.saturating_add(1);
        }
        Ok(())
    }

    fn dispatch_seq_op<M: Mmio, C: Clock>(
        &mut self,
        mmio: &mut M,
        clock: &mut C,
        step: SeqStep<'_>,
    ) -> Result<usize, HwError> {
        let cursor = step.cursor;
        match step.op {
            SEQ_OP_REG_WRITE => exec_seq_reg_write(mmio, step.stream, cursor),
            SEQ_OP_REG_MODIFY => exec_seq_reg_modify(mmio, step.stream, cursor),
            SEQ_OP_REG_POLL => exec_seq_reg_poll(mmio, clock, step.stream, cursor),
            SEQ_OP_DELAY_US => {
                let delay = read_le_u32(step.stream, cursor)
                    .ok_or(HwError::BadProtocol)?
                    .min(SEQ_DELAY_MAX_US);
                clock.delay_us(u64::from(delay));
                cursor.checked_add(4).ok_or(HwError::BadProtocol)
            }
            SEQ_OP_REG_STORE => {
                let addr = read_le_u32(step.stream, cursor).ok_or(HwError::BadProtocol)?;
                let idx_off = cursor.checked_add(4).ok_or(HwError::BadProtocol)?;
                let idx = read_le_u32(step.stream, idx_off).ok_or(HwError::BadProtocol)?;
                if !seq_addr_valid(addr) {
                    return Err(HwError::InvalidParam);
                }
                let val = read_mmio_checked(mmio, addr)?;
                let slot_idx = usize::try_from(idx).map_err(|_| HwError::InvalidParam)?;
                let slot = self
                    .reg_save_area
                    .get_mut(slot_idx)
                    .ok_or(HwError::InvalidParam)?;
                *slot = val;
                cursor.checked_add(8).ok_or(HwError::BadProtocol)
            }
            SEQ_OP_CORE_RESET => {
                reset_falcon_core(mmio, clock, GSP_FALCON_BASE, GSP_RISCV_BASE, self.boot_0)?;
                falcon_disable_ctx_req(mmio, GSP_FALCON_BASE)?;
                Ok(cursor)
            }
            SEQ_OP_CORE_START => {
                falcon_start_cpu(mmio, GSP_FALCON_BASE)?;
                Ok(cursor)
            }
            SEQ_OP_CORE_WAIT_FOR_HALT => {
                poll_reg(
                    mmio,
                    clock,
                    REG_GSP_CPUCTL,
                    BROM_HALT_TIMEOUT_US,
                    1_000,
                    |v| (v & FALCON_CPUCTL_HALTED) != 0,
                )?;
                Ok(cursor)
            }
            SEQ_OP_CORE_RESUME => {
                exec_core_resume(
                    mmio,
                    clock,
                    self.boot_0,
                    step.ctx.app_version,
                    step.ctx.libos_args_dma,
                )?;
                Ok(cursor)
            }
            _ => Err(HwError::BadProtocol),
        }
    }
}

#[derive(Clone, Copy)]
struct SeqStep<'a> {
    op: u32,
    stream: &'a [u8],
    cursor: usize,
    ctx: InitDoneCtx,
}

fn exec_seq_reg_write<M: Mmio>(
    mmio: &mut M,
    stream: &[u8],
    cursor: usize,
) -> Result<usize, HwError> {
    let addr = read_le_u32(stream, cursor).ok_or(HwError::BadProtocol)?;
    let val_off = cursor.checked_add(4).ok_or(HwError::BadProtocol)?;
    let val = read_le_u32(stream, val_off).ok_or(HwError::BadProtocol)?;
    if !seq_addr_valid(addr) {
        return Err(HwError::InvalidParam);
    }
    mmio.write32(addr, val);
    cursor.checked_add(8).ok_or(HwError::BadProtocol)
}

fn exec_seq_reg_modify<M: Mmio>(
    mmio: &mut M,
    stream: &[u8],
    cursor: usize,
) -> Result<usize, HwError> {
    let addr = read_le_u32(stream, cursor).ok_or(HwError::BadProtocol)?;
    let mask_off = cursor.checked_add(4).ok_or(HwError::BadProtocol)?;
    let val_off = cursor.checked_add(8).ok_or(HwError::BadProtocol)?;
    let mask = read_le_u32(stream, mask_off).ok_or(HwError::BadProtocol)?;
    let val = read_le_u32(stream, val_off).ok_or(HwError::BadProtocol)?;
    if !seq_addr_valid(addr) {
        return Err(HwError::InvalidParam);
    }
    let cur = read_mmio_checked(mmio, addr)?;
    let next = (cur & !mask) | val;
    mmio.write32(addr, next);
    cursor.checked_add(12).ok_or(HwError::BadProtocol)
}

fn exec_seq_reg_poll<M: Mmio, C: Clock>(
    mmio: &M,
    clock: &mut C,
    stream: &[u8],
    cursor: usize,
) -> Result<usize, HwError> {
    let addr = read_le_u32(stream, cursor).ok_or(HwError::BadProtocol)?;
    let mask = read_le_u32(stream, cursor.checked_add(4).ok_or(HwError::BadProtocol)?)
        .ok_or(HwError::BadProtocol)?;
    let val = read_le_u32(stream, cursor.checked_add(8).ok_or(HwError::BadProtocol)?)
        .ok_or(HwError::BadProtocol)?;
    let timeout = read_le_u32(stream, cursor.checked_add(12).ok_or(HwError::BadProtocol)?)
        .ok_or(HwError::BadProtocol)?;
    let _err_code = read_le_u32(stream, cursor.checked_add(16).ok_or(HwError::BadProtocol)?)
        .ok_or(HwError::BadProtocol)?;
    if !seq_addr_valid(addr) {
        return Err(HwError::InvalidParam);
    }
    let timeout_us = if timeout == 0 {
        DEFAULT_SEQ_POLL_TIMEOUT_US
    } else {
        u64::from(timeout).clamp(1, SEQ_POLL_TIMEOUT_MAX_US)
    };
    let step_us = if timeout_us > 100_000 { 1_000 } else { 10 };
    poll_reg(mmio, clock, addr, timeout_us, step_us, |v| (v & mask) == val)?;
    cursor.checked_add(20).ok_or(HwError::BadProtocol)
}

/// Context passed into Stage-3e status polling for `SEQ_OP_CORE_RESUME`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitDoneCtx {
    /// FMC `app_version` written to `GSP FALCON_OS` after `CORE_RESUME`.
    pub app_version: u32,
    /// DMA physical address of the LibOS init-args page for `GSP MAILBOX0/1`.
    pub libos_args_dma: u64,
}

// ---------------------------------------------------------------------------
// Low-level hardware helpers
// ---------------------------------------------------------------------------

const fn split_u64_le(val: u64) -> (u32, u32) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = val.to_le_bytes();
    (
        u32::from_le_bytes([b0, b1, b2, b3]),
        u32::from_le_bytes([b4, b5, b6, b7]),
    )
}

const fn seq_addr_valid(addr: u32) -> bool {
    addr < BAR0_SIZE && addr.trailing_zeros() >= 2
}

fn reg_off(base: u32, rel: u32) -> Result<u32, HwError> {
    base.checked_add(rel).ok_or(HwError::InvalidParam)
}

fn read_mmio_checked<M: Mmio>(mmio: &M, off: u32) -> Result<u32, HwError> {
    let val = mmio.read32(off);
    if is_pri_error(val) {
        return Err(HwError::PriError);
    }
    Ok(val)
}

fn poll_reg<M: Mmio, C: Clock, F: Fn(u32) -> bool>(
    mmio: &M,
    clock: &mut C,
    off: u32,
    timeout_us: u64,
    step_us: u64,
    pred: F,
) -> Result<u32, HwError> {
    let start = clock.mono_us();
    let mut waited: u64 = 0;
    loop {
        let val = read_mmio_checked(mmio, off)?;
        if pred(val) {
            return Ok(val);
        }
        let elapsed = clock.mono_us().saturating_sub(start);
        if elapsed >= timeout_us || waited >= timeout_us {
            return Err(HwError::Timeout);
        }
        clock.delay_us(step_us);
        waited = waited.saturating_add(step_us);
    }
}

/// GA102 `ga10x_reset_hw`: refuses PRI errors, pulses `FALCON_ENGINE.RESET`
/// with 10 propagation reads on each edge, waits for `HWCFG2.MEM_SCRUBBING`
/// to clear, and programs `FALCON_RM = pmc_boot_0`.
fn ga10x_reset_hw<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    pmc_boot_0: u32,
) -> Result<(), HwError> {
    let engine_reg = reg_off(falcon_base, FALCON_ENGINE_OFF)?;
    let hwcfg2_reg = reg_off(falcon_base, FALCON_HWCFG2_OFF)?;
    let rm_reg = reg_off(falcon_base, FALCON_RM_OFF)?;

    let engine = read_mmio_checked(mmio, engine_reg)?;
    let _hwcfg2 = read_mmio_checked(mmio, hwcfg2_reg)?;

    mmio.write32(engine_reg, engine | FALCON_ENGINE_RESET);
    for _ in 0..10 {
        let _ = mmio.read32(engine_reg);
    }
    let engine2 = read_mmio_checked(mmio, engine_reg)?;
    mmio.write32(engine_reg, engine2 & !FALCON_ENGINE_RESET);
    for _ in 0..10 {
        let _ = mmio.read32(engine_reg);
    }

    poll_reg(mmio, clock, hwcfg2_reg, MEM_SCRUB_TIMEOUT_US, 50, |v| {
        (v & FALCON_HWCFG2_MEM_SCRUBBING) == 0
    })?;

    mmio.write32(rm_reg, pmc_boot_0);
    Ok(())
}

/// Switches a GA102 falcon from RISC-V back to Falcon mode if `CORE_RISCV` is set.
fn ga10x_switch_to_falcon<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    riscv_base: u32,
) -> Result<(), HwError> {
    let hwcfg2_reg = reg_off(falcon_base, FALCON_HWCFG2_OFF)?;
    if (read_mmio_checked(mmio, hwcfg2_reg)? & FALCON_HWCFG2_RISCV_PRESENT) == 0 {
        return Ok(());
    }
    let bcr_reg = reg_off(riscv_base, RISCV_BCR_CTRL_OFF)?;
    let bcr = read_mmio_checked(mmio, bcr_reg)?;
    if (bcr & RISCV_BCR_CTRL_CORE_RISCV) == 0 {
        return Ok(());
    }
    mmio.write32(bcr_reg, 0);
    poll_reg(mmio, clock, bcr_reg, BCR_SWITCH_TIMEOUT_US, 20, |v| {
        (v & RISCV_BCR_CTRL_VALID) != 0
    })?;
    Ok(())
}

/// Resets a falcon (GSP or SEC2) into Falcon mode (`ga10x_reset_hw` +
/// `ga10x_switch_to_falcon`).
fn reset_falcon_core<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    riscv_base: u32,
    pmc_boot_0: u32,
) -> Result<(), HwError> {
    ga10x_reset_hw(mmio, clock, falcon_base, pmc_boot_0)?;
    ga10x_switch_to_falcon(mmio, clock, falcon_base, riscv_base)
}

/// Resets GSP into RISC-V mode (`ga10x_reset_hw` + `RISCV_BCR_CTRL = 0x111`).
fn reset_gsp_into_riscv<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    pmc_boot_0: u32,
) -> Result<(), HwError> {
    ga10x_reset_hw(mmio, clock, GSP_FALCON_BASE, pmc_boot_0)?;
    mmio.write32(REG_GSP_RISCV_BCR_CTRL, RISCV_BCR_CTRL_BOOT_RISCV);
    Ok(())
}

/// Disables context requirement on a falcon (`FBIF_CTL |= ALLOW_PHYS_NO_CTX`, `DMACTL = 0`).
fn falcon_disable_ctx_req<M: Mmio>(mmio: &mut M, falcon_base: u32) -> Result<(), HwError> {
    let fbif_ctl = reg_off(falcon_base, FALCON_FBIF_CTL_OFF)?;
    let dmactl = reg_off(falcon_base, FALCON_DMACTL_OFF)?;
    let cur = read_mmio_checked(mmio, fbif_ctl)?;
    mmio.write32(fbif_ctl, cur | FALCON_FBIF_CTL_ALLOW_PHYS_NO_CTX);
    mmio.write32(dmactl, 0);
    Ok(())
}

/// Starts a falcon CPU, honoring `CPUCTL.ALIAS_EN` (`FALCON_CPUCTL_ALIAS`).
fn falcon_start_cpu<M: Mmio>(mmio: &mut M, falcon_base: u32) -> Result<(), HwError> {
    let cpuctl_reg = reg_off(falcon_base, FALCON_CPUCTL_OFF)?;
    let alias_reg = reg_off(falcon_base, FALCON_CPUCTL_ALIAS_OFF)?;
    let cpuctl = read_mmio_checked(mmio, cpuctl_reg)?;
    if (cpuctl & FALCON_CPUCTL_ALIAS_EN) != 0 {
        mmio.write32(alias_reg, FALCON_CPUCTL_STARTCPU);
    } else {
        mmio.write32(cpuctl_reg, FALCON_CPUCTL_STARTCPU);
    }
    Ok(())
}

/// Transfers `size` bytes in 256-byte Falcon DMA bursts from sysmem `src` to
/// Falcon IMEM/DMEM (`s_dmaTransfer_GA102`).
#[allow(clippy::too_many_arguments)]
fn ga10x_dma_transfer<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    mut dest: u32,
    mut mem_off: u32,
    src: u64,
    size: u32,
    cmd: u32,
) -> Result<(), HwError> {
    let trf_base_lo = reg_off(falcon_base, FALCON_DMATRFBASE_OFF)?;
    let trf_base_hi = reg_off(falcon_base, FALCON_DMATRFBASE1_OFF)?;
    let moffs_reg = reg_off(falcon_base, FALCON_DMATRFMOFFS_OFF)?;
    let fboffs_reg = reg_off(falcon_base, FALCON_DMATRFFBOFFS_OFF)?;
    let cmd_reg = reg_off(falcon_base, FALCON_DMATRFCMD_OFF)?;

    poll_reg(mmio, clock, cmd_reg, FALCON_DMA_TIMEOUT_US, 5, |v| {
        (v & FALCON_DMATRFCMD_FULL) == 0
    })?;

    let (src_lo, src_hi) = split_u64_le(src.wrapping_shr(8));
    mmio.write32(trf_base_lo, src_lo);
    mmio.write32(trf_base_hi, src_hi & 0x1ff);

    let mut done: u32 = 0;
    while done < size {
        poll_reg(mmio, clock, cmd_reg, FALCON_DMA_TIMEOUT_US, 5, |v| {
            (v & FALCON_DMATRFCMD_FULL) == 0
        })?;
        mmio.write32(moffs_reg, dest & 0x00ff_ffff);
        mmio.write32(fboffs_reg, mem_off);
        mmio.write32(cmd_reg, cmd);
        done = done.checked_add(256).ok_or(HwError::InvalidParam)?;
        dest = dest.wrapping_add(256);
        mem_off = mem_off.wrapping_add(256);
    }

    poll_reg(mmio, clock, cmd_reg, FALCON_DMA_TIMEOUT_US, 5, |v| {
        (v & FALCON_DMATRFCMD_IDLE) != 0
    })?;
    Ok(())
}

/// Real GA102 `kgspExecuteHsFalcon_GA102`: configures FBIF coherent sysmem,
/// DMAs secure IMEM and non-secure DMEM from `image_dma`, programs the FALCON2
/// BROM PKC registers (`0x210/0x19c/0x198/0x180`), writes `BOOTVEC` + optional
/// `MAILBOX0/1`, starts the CPU, waits for `CPUCTL.HALTED`, and reads back
/// `MAILBOX0/1`.
#[allow(clippy::too_many_arguments)]
pub fn ga10x_hs_exec_brom<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    riscv_base: u32,
    image_dma: u64,
    image_size: u32,
    p: &BromParams,
    mut mb0: Option<&mut u32>,
    mut mb1: Option<&mut u32>,
    timeout_us: u64,
) -> Result<(), HwError> {
    if image_dma == 0 || image_size == 0 || p.imem_size == 0 || p.dmem_size == 0 {
        return Err(HwError::InvalidParam);
    }
    let code_end = u64::from(p.code_off)
        .checked_add(u64::from(p.imem_size))
        .ok_or(HwError::InvalidParam)?;
    let data_end = u64::from(p.data_off)
        .checked_add(u64::from(p.dmem_size))
        .ok_or(HwError::InvalidParam)?;
    if code_end > u64::from(image_size) || data_end > u64::from(image_size) || p.code_off < p.imem_va
    {
        return Err(HwError::InvalidParam);
    }

    falcon_disable_ctx_req(mmio, falcon_base)?;

    let transcfg_reg = reg_off(falcon_base, FALCON_FBIF_TRANSCFG0_OFF)?;
    let cur_tc = read_mmio_checked(mmio, transcfg_reg)?;
    mmio.write32(
        transcfg_reg,
        (cur_tc & !FALCON_FBIF_TRANSCFG_MASK) | FALCON_FBIF_TRANSCFG_SYS_COH,
    );

    // IMEM, secure: source adjusted so mem_off == imem_va.
    let imem_cmd = FALCON_DMATRFCMD_SIZE_256B | FALCON_DMATRFCMD_IMEM | FALCON_DMATRFCMD_SEC;
    let imem_src = image_dma
        .checked_add(u64::from(p.code_off))
        .and_then(|v| v.checked_sub(u64::from(p.imem_va)))
        .ok_or(HwError::InvalidParam)?;
    ga10x_dma_transfer(
        mmio,
        clock,
        falcon_base,
        p.imem_pa,
        p.imem_va,
        imem_src,
        p.imem_size,
        imem_cmd,
    )?;

    // DMEM, non-secure.
    let mut dmem_cmd = FALCON_DMATRFCMD_SIZE_256B;
    let mut dmem_src = image_dma
        .checked_add(u64::from(p.data_off))
        .ok_or(HwError::InvalidParam)?;
    let mut dmem_mem_off: u32 = 0;
    if p.dmem_va != HSFW_FLCN_DMEM_VA_INVALID {
        dmem_cmd |= FALCON_DMATRFCMD_SET_DMTAG;
        dmem_src = dmem_src
            .checked_sub(u64::from(p.dmem_va))
            .ok_or(HwError::InvalidParam)?;
        dmem_mem_off = p.dmem_va;
    }
    ga10x_dma_transfer(
        mmio,
        clock,
        falcon_base,
        p.dmem_pa,
        dmem_mem_off,
        dmem_src,
        p.dmem_size,
        dmem_cmd,
    )?;

    // Boot ROM PKC registers.
    let para_reg = reg_off(riscv_base, RISCV_BROM_PARAADDR0_OFF)?;
    let engid_reg = reg_off(riscv_base, RISCV_BROM_ENGIDMASK_OFF)?;
    let ucode_reg = reg_off(riscv_base, RISCV_BROM_CURR_UCODE_ID_OFF)?;
    let modsel_reg = reg_off(riscv_base, RISCV_BROM_MOD_SEL_OFF)?;
    mmio.write32(para_reg, p.sig_dmem_addr);
    mmio.write32(engid_reg, p.engine_id_mask);
    mmio.write32(ucode_reg, p.ucode_id & 0xff);
    mmio.write32(modsel_reg, RISCV_BROM_MOD_SEL_RSA3K);

    let bootvec_reg = reg_off(falcon_base, FALCON_BOOTVEC_OFF)?;
    let mb0_reg = reg_off(falcon_base, FALCON_MAILBOX0_OFF)?;
    let mb1_reg = reg_off(falcon_base, FALCON_MAILBOX1_OFF)?;
    let cpuctl_reg = reg_off(falcon_base, FALCON_CPUCTL_OFF)?;

    mmio.write32(bootvec_reg, p.imem_va);
    if let Some(ref v) = mb0 {
        mmio.write32(mb0_reg, **v);
    }
    if let Some(ref v) = mb1 {
        mmio.write32(mb1_reg, **v);
    }

    falcon_start_cpu(mmio, falcon_base)?;
    poll_reg(mmio, clock, cpuctl_reg, timeout_us, 500, |v| {
        (v & FALCON_CPUCTL_HALTED) != 0
    })?;

    if let Some(ref mut v) = mb0 {
        **v = read_mmio_checked(mmio, mb0_reg)?;
    }
    if let Some(ref mut v) = mb1 {
        **v = read_mmio_checked(mmio, mb1_reg)?;
    }
    Ok(())
}

/// Programs FBIF coherent sysmem, RISC-V BROM RSA3K registers, `BOOTVEC`,
/// starts the falcon, and waits until `CPUCTL.HALTED` asserts (abstract sim path).
fn exec_brom<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    falcon_base: u32,
    riscv_base: u32,
    params: BromExecParams,
) -> Result<(), HwError> {
    let transcfg_reg = reg_off(falcon_base, FALCON_FBIF_TRANSCFG0_OFF)?;
    let bootvec_reg = reg_off(falcon_base, FALCON_BOOTVEC_OFF)?;
    let cpuctl_reg = reg_off(falcon_base, FALCON_CPUCTL_OFF)?;
    let para_reg = reg_off(riscv_base, RISCV_BROM_PARAADDR0_OFF)?;
    let engid_reg = reg_off(riscv_base, RISCV_BROM_ENGIDMASK_OFF)?;
    let ucode_reg = reg_off(riscv_base, RISCV_BROM_CURR_UCODE_ID_OFF)?;
    let modsel_reg = reg_off(riscv_base, RISCV_BROM_MOD_SEL_OFF)?;

    mmio.write32(transcfg_reg, FALCON_FBIF_TRANSCFG_SYS_COH);
    mmio.write32(para_reg, params.sig_dmem_addr);
    mmio.write32(engid_reg, params.eng_id_mask);
    mmio.write32(ucode_reg, params.ucode_id);
    mmio.write32(modsel_reg, RISCV_BROM_MOD_SEL_RSA3K);
    mmio.write32(bootvec_reg, params.bootvec);
    falcon_start_cpu(mmio, falcon_base)?;

    poll_reg(mmio, clock, cpuctl_reg, params.timeout_us, 1_000, |v| {
        (v & FALCON_CPUCTL_HALTED) != 0
    })?;
    Ok(())
}

/// Executes the `SEQ_OP_CORE_RESUME` sequence (Inventory A §1e step 17 & §5):
/// GSP reset into RISC-V -> `MAILBOX0/1 = libos_args_dma` -> start SEC2 ->
/// wait `scratch14` bit 26 (`BOOT_STAGE_3_HANDOFF`, 10 s) -> `SEC2 MB0 == 0` ->
/// `GSP FALCON_OS = app_version` -> wait `0x111388` bit 7 (`ACTIVE_STAT`).
fn exec_core_resume<M: Mmio, C: Clock>(
    mmio: &mut M,
    clock: &mut C,
    pmc_boot_0: u32,
    app_version: u32,
    libos_args_dma: u64,
) -> Result<(), HwError> {
    reset_gsp_into_riscv(mmio, clock, pmc_boot_0)?;
    let (mb_lo, mb_hi) = split_u64_le(libos_args_dma);
    mmio.write32(REG_GSP_MAILBOX0, mb_lo);
    mmio.write32(REG_GSP_MAILBOX1, mb_hi);

    falcon_start_cpu(mmio, SEC2_FALCON_BASE)?;

    poll_reg(
        mmio,
        clock,
        REG_BSI_SECURE_SCRATCH_14,
        CORE_RESUME_TIMEOUT_US,
        1_000,
        |v| (v & BSI_SCRATCH_14_BOOT_STAGE_3_HANDOFF) != 0,
    )?;

    let sec2_mb0 = read_mmio_checked(mmio, REG_SEC2_MAILBOX0)?;
    if sec2_mb0 != 0 {
        return Err(HwError::GspStatus(sec2_mb0));
    }

    mmio.write32(REG_GSP_FALCON_OS, app_version);

    poll_reg(
        mmio,
        clock,
        REG_GSP_RISCV_CPUCTL,
        RISCV_ACTIVE_TIMEOUT_US,
        1_000,
        |v| (v & RISCV_CPUCTL_ACTIVE_STAT) != 0,
    )?;
    Ok(())
}

/// Encodes the leading `GspFwWprMeta` header fields (magic, revision, layout
/// offsets/sizes, and `CLOCK_BOOST` flag) into a fixed 128-byte buffer.
fn encode_wpr_meta_header(layout: &WprLayout) -> [u8; WPR_META_HDR_BYTES] {
    let mut out = [0u8; WPR_META_HDR_BYTES];
    write_u64_at(&mut out, 0x00, GSP_FW_WPR_META_MAGIC);
    write_u64_at(&mut out, 0x08, GSP_FW_WPR_META_REVISION);
    write_u64_at(&mut out, 0x10, layout.fb_bytes);
    write_u64_at(&mut out, 0x18, layout.vga_workspace_offset);
    write_u64_at(&mut out, 0x20, layout.vga_workspace_size);
    write_u64_at(&mut out, 0x28, layout.frts_offset);
    write_u64_at(&mut out, 0x30, layout.frts_size);
    write_u64_at(&mut out, 0x38, layout.bootloader_offset);
    write_u64_at(&mut out, 0x40, layout.bootloader_size);
    write_u64_at(&mut out, 0x48, layout.fwimage_offset);
    write_u64_at(&mut out, 0x50, layout.fwimage_size);
    write_u64_at(&mut out, 0x58, layout.wpr_heap_offset);
    write_u64_at(&mut out, 0x60, layout.wpr_heap_size);
    write_u64_at(&mut out, 0x68, layout.non_wpr_heap_offset);
    write_u64_at(&mut out, 0x70, layout.non_wpr_heap_size);
    write_u64_at(&mut out, 0x78, u64::from(GSP_FW_WPR_META_FLAG_CLOCK_BOOST));
    out
}

fn write_u64_at(buf: &mut [u8], off: usize, val: u64) {
    let Some(end) = off.checked_add(8) else {
        return;
    };
    if let Some(slot) = buf.get_mut(off..end) {
        slot.copy_from_slice(&val.to_le_bytes());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rpc_codec::{EV_OS_ERROR_LOG, FN_GET_GSP_STATIC_INFO};

    struct FloodQueue {
        submitted: u32,
        emitted: u32,
    }

    impl GspQueue for FloodQueue {
        fn submit(&mut self, _record: &[u8]) -> Result<(), HwError> {
            self.submitted = self.submitted.saturating_add(1);
            Ok(())
        }

        fn poll_status(&mut self, out: &mut [u8]) -> Result<Option<usize>, HwError> {
            // Emit endless unrelated async events (EV_OS_ERROR_LOG) so queue is never empty.
            self.emitted = self.emitted.saturating_add(1);
            let hdr = RpcHeader::new_tx(EV_OS_ERROR_LOG, 4).ok_or(HwError::BufferTooSmall)?;
            let n = encode_record(self.emitted, &hdr, &[0u8; 4], out)?;
            Ok(Some(n))
        }
    }

    struct TickingClock {
        now_us: u64,
        step_per_read: u64,
    }

    impl Clock for TickingClock {
        fn wall_time_ns(&self) -> u64 {
            0
        }

        fn mono_us(&self) -> u64 {
            self.now_us
        }

        fn delay_us(&mut self, us: u64) {
            self.now_us = self.now_us.saturating_add(us.max(self.step_per_read));
        }
    }

    struct DummyMmio;

    impl Mmio for DummyMmio {
        fn read32(&self, _off: u32) -> u32 {
            0
        }

        fn write32(&mut self, _off: u32, _val: u32) {}
    }

    #[test]
    fn wait_rpc_reply_times_out_under_unrelated_traffic_and_desyncs_transport() {
        let mut fsm = HostBootFsm::new();
        let mut mmio = DummyMmio;
        let mut clock = TickingClock {
            now_us: 0,
            step_per_read: 100,
        };
        let mut queue = FloodQueue {
            submitted: 0,
            emitted: 0,
        };
        let mut tx = [0u8; QUEUE_ELEM_SIZE];
        let mut rx = [0u8; QUEUE_ELEM_SIZE];

        assert!(!fsm.is_transport_desynced());
        fsm.submit_rpc_with_buf(&mut mmio, &mut queue, FN_GET_GSP_STATIC_INFO, &[], &mut tx)
            .unwrap();
        assert_eq!(queue.submitted, 1);

        // Even though the queue never reports empty, wait_rpc_reply MUST time out
        // and mark transport_desynced = true.
        let err = fsm
            .wait_rpc_reply(&mut clock, &mut queue, FN_GET_GSP_STATIC_INFO, 1_000, &mut rx)
            .unwrap_err();
        assert_eq!(err, HwError::Timeout);
        assert!(fsm.is_transport_desynced());

        // Subsequent submissions and waits MUST be rejected until reset/re-init.
        assert_eq!(
            fsm.submit_rpc_with_buf(&mut mmio, &mut queue, FN_GET_GSP_STATIC_INFO, &[], &mut tx),
            Err(HwError::QuarantineRequired)
        );
        assert_eq!(
            fsm.submit_rpc(&mut mmio, &clock, &mut queue, FN_GET_GSP_STATIC_INFO, &[]),
            Err(HwError::QuarantineRequired)
        );
        assert_eq!(
            fsm.wait_rpc_reply(&mut clock, &mut queue, FN_GET_GSP_STATIC_INFO, 1_000, &mut rx),
            Err(HwError::QuarantineRequired)
        );
        assert_eq!(queue.submitted, 1);
    }
}
