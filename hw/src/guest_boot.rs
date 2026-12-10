//! GA102 guest BAR0 register shadow and GSP boot finite-state machine.
//!
//! Implements Inventory B §1 for an Ampere GA102 (`0x172`) guest presenting a
//! physical GSP-RM boot path:
//!
//! * Seeded chip identity (`PMC_BOOT_0/1/42`), falcon `HWCFG2`, ucode fuses
//!   (GSP v2, SEC2 v1), production debug fuse, usable FB size (`0x1183a4` and
//!   `LOCAL_MEMORY_RANGE` `0x100ce0`), GFW boot status, PTIMER PLM, PCIe link
//!   capabilities, and MMU fault/access-counter buffer sizes.
//! * Trapped W1C `CPU_INTR` leaf/top registers and `CPU_INTR_LEAF_TRIGGER`
//!   (`0xB81640`) for `osVerifyInterrupts`.
//! * `MMU_INVALIDATE` (`0x30b0` / `0xB830b0`) trigger clear + mirror resync hook.
//! * Usermode (`0x810090`) and GA10x VF (`0xBB0090`) doorbell traps.
//! * Deterministic boot FSM: `Idle` -> `FwsecDone` -> `BooterDone` ->
//!   `QueueReady` -> `Unloading` -> `Idle`, preserving `FwsecDone` across the
//!   GSP RISC-V engine reset and keeping WPR2 active during `Unloading` until
//!   the SEC2 Booter Unload kick.

use core::cell::Cell;

use vgpu_core::types::WIN_2M;

use crate::chip::{GA102_GUEST_IDENTITY, GA106_GUEST_IDENTITY, GB202_GUEST_IDENTITY, GuestIdentityProfile};
use crate::gb202::{
    FALCON_RESET_PLM_ALL_ENABLED, GB202_FSP_BOOT_COMPLETE_OK, MCTP_HDR_SINGLE_PACKET,
    MCTP_MSG_TYPE_VENDOR_PCI, MCTP_VENDOR_ID_NV, NVDM_TYPE_COT, NVDM_TYPE_FSP_RESPONSE,
    PGC6_SCI_SYS_TIMER_OFFSET_0_TRIGGER, REG_GB202_BAR0_WINDOW, REG_GB202_THERM_I2CS_SCRATCH,
    REG_GSP_RESET_PLM, REG_PBUS_FRTS_INSECURE_CFG, REG_PBUS_FRTS_INSECURE_HI,
    REG_PBUS_FRTS_INSECURE_LO, REG_PFSP_EMEMC_0, REG_PFSP_EMEMD_0, REG_PFSP_MSGQ_HEAD_0,
    REG_PFSP_MSGQ_TAIL_0, REG_PFSP_QUEUE_HEAD_0, REG_PFSP_QUEUE_TAIL_0,
    REG_PGC6_SCI_SEC_TIMER_TIME_0, REG_PGC6_SCI_SEC_TIMER_TIME_1,
    REG_PGC6_SCI_SYS_TIMER_OFFSET_0, REG_PGC6_SCI_SYS_TIMER_OFFSET_1, RISCV_CPUCTL_HALTED_BIT,
};

/// `NV_PMC_BOOT_0` register offset.
pub const REG_PMC_BOOT_0: u32 = 0x0000_0000;
/// `NV_PMC_BOOT_1` register offset (0 = physical GSP path).
pub const REG_PMC_BOOT_1: u32 = 0x0000_0004;
/// `NV_PMC_BOOT_42` register offset (HAL chip selection).
pub const REG_PMC_BOOT_42: u32 = 0x0000_0a00;
/// `NV_PBUS_VBIOS_SCRATCH(0x0E)` register offset (FWSEC-FRTS error code).
pub const REG_VBIOS_SCRATCH_0E: u32 = 0x0000_1438;
/// `NV_PBUS_BAR0_WINDOW` register offset (64 KiB-shifted VRAM base for PRAMIN).
pub const REG_PBUS_BAR0_WINDOW: u32 = 0x0000_1700;

/// Legacy `MMU_FAULT_BUFFER_SIZE_0` alias offset.
pub const REG_MMU_FAULT_BUF_SIZE_0_LEGACY: u32 = 0x0000_3010;
/// Legacy `MMU_FAULT_BUFFER_SIZE_1` alias offset.
pub const REG_MMU_FAULT_BUF_SIZE_1_LEGACY: u32 = 0x0000_3030;
/// Legacy `MMU_INVALIDATE_PDB` offset.
pub const REG_MMU_INVALIDATE_PDB_LEGACY: u32 = 0x0000_30a0;
/// Legacy `MMU_INVALIDATE_UPPER_PDB` offset.
pub const REG_MMU_INVALIDATE_UPPER_PDB_LEGACY: u32 = 0x0000_30a4;
/// Legacy `MMU_INVALIDATE` trigger offset.
pub const REG_MMU_INVALIDATE_LEGACY: u32 = 0x0000_30b0;
/// Legacy `MMU_ACCESS_CNTR_SIZE` alias offset.
pub const REG_MMU_ACCESS_CNTR_SIZE_LEGACY: u32 = 0x0000_3110;

/// `NV_PTIMER_TIME_0` (low 32 bits of wall-clock nanoseconds).
pub const REG_PTIMER_TIME_0: u32 = 0x0000_9400;
/// `NV_PTIMER_TIME_1` (high 32 bits of wall-clock nanoseconds).
pub const REG_PTIMER_TIME_1: u32 = 0x0000_9410;
/// `NV_PTIMER_PRI_PRIV_LEVEL_MASK`.
pub const REG_PTIMER_PLM: u32 = 0x0000_9430;

/// PCIe Gen3 x16 link capability register mirror.
pub const REG_PCIE_LINK_CAP: u32 = 0x0008_8084;
/// PCIe Gen3 x16 link status/control register mirror.
pub const REG_PCIE_LINK_CTRL: u32 = 0x0008_8088;

/// `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE` (mag/scale FB size).
pub const REG_LOCAL_MEMORY_RANGE: u32 = 0x0010_0ce0;

/// GSP falcon `IRQSSET` (W1S).
pub const REG_GSP_IRQSSET: u32 = 0x0011_0000;
/// GSP falcon `IRQSCLR` (W1C).
pub const REG_GSP_IRQSCLR: u32 = 0x0011_0004;
/// GSP falcon `IRQSTAT`.
pub const REG_GSP_IRQSTAT: u32 = 0x0011_0008;
/// GSP falcon `MAILBOX0` (low 32 bits of LibOS init-args GPA).
pub const REG_GSP_MAILBOX0: u32 = 0x0011_0040;
/// GSP falcon `MAILBOX1` (high 32 bits of LibOS init-args GPA).
pub const REG_GSP_MAILBOX1: u32 = 0x0011_0044;
/// GSP falcon `OS` (bootloader app version).
pub const REG_GSP_FALCON_OS: u32 = 0x0011_0080;
/// GSP falcon `HWCFG2`.
pub const REG_GSP_HWCFG2: u32 = 0x0011_00f4;
/// GSP falcon `CPUCTL`.
pub const REG_GSP_CPUCTL: u32 = 0x0011_0100;
/// GSP falcon `DMATRFCMD`.
pub const REG_GSP_DMATRFCMD: u32 = 0x0011_0118;
/// GSP falcon `CPUCTL_ALIAS`.
pub const REG_GSP_CPUCTL_ALIAS: u32 = 0x0011_0130;
/// GSP falcon `ENGINE` reset register.
pub const REG_GSP_ENGINE: u32 = 0x0011_03c0;
/// GSP command queue head doorbell (`0x110c00`).
pub const REG_GSP_QUEUE_HEAD0: u32 = 0x0011_0c00;
/// GSP command queue tail (`0x110c08`).
pub const REG_GSP_QUEUE_TAIL0: u32 = 0x0011_0c08;

/// GA10x GSP RISC-V `CPUCTL` (`ACTIVE_STAT` = bit 7).
pub const REG_GSP_RISCV_CPUCTL: u32 = 0x0011_1388;
/// GA10x GSP RISC-V `IRQMASK`.
pub const REG_GSP_RISCV_IRQMASK: u32 = 0x0011_1528;
/// GA10x GSP RISC-V `IRQDEST`.
pub const REG_GSP_RISCV_IRQDEST: u32 = 0x0011_152c;
/// GA10x GSP RISC-V `BCR_CTRL` (`VALID` = bit 0).
pub const REG_GSP_RISCV_BCR_CTRL: u32 = 0x0011_1668;

/// GFW boot PLM status (`= 1`).
pub const REG_GFW_BOOT_PLM: u32 = 0x0011_8128;
/// GFW boot completion progress (`= 0xff`).
pub const REG_GFW_BOOT_PROGRESS: u32 = 0x0011_8234;
/// GA10x `USABLE_FB_SIZE_IN_MB` (`fb_bytes >> 20`).
pub const REG_USABLE_FB_SIZE_MB: u32 = 0x0011_83a4;

/// `NV_PFB_PRI_MMU_WPR2_ADDR_LO`.
pub const REG_WPR2_ADDR_LO: u32 = 0x001f_a824;
/// `NV_PFB_PRI_MMU_WPR2_ADDR_HI`.
pub const REG_WPR2_ADDR_HI: u32 = 0x001f_a828;

/// GB202 `NV_PFB_FBHUB0_PCIE_FLUSH_SYSMEM_ADDR_LO` (virtualized zero so host PA is never exposed).
pub const REG_GB202_FBHUB_PCIE_FLUSH_LO: u32 = 0x008a_1d58;
/// GB202 `NV_PFB_FBHUB0_PCIE_FLUSH_SYSMEM_ADDR_HI` (virtualized zero so host PA is never exposed).
pub const REG_GB202_FBHUB_PCIE_FLUSH_HI: u32 = 0x008a_1d5c;

/// GA10x `NV_PFB_NISO_FLUSH_SYSMEM_ADDR` (shadowed per-VM so guest writes never
/// reach the physical GPU and guest reads never leak the host flush-buffer address).
pub const REG_PFB_NISO_FLUSH_SYSMEM_ADDR: u32 = 0x0010_0c10;
/// GA10x `NV_PFB_NISO_FLUSH_SYSMEM_ADDR_HI`.
pub const REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI: u32 = 0x0010_0c40;

/// Usermode channel doorbell (`0x810090`).
pub const REG_USERMODE_DOORBELL: u32 = 0x0081_0090;

/// GSP production debug fuse (`1` = production).
pub const REG_GSP_DEBUG_FUSE: u32 = 0x0082_074c;
/// SEC2 ucode version fuse window start (16 dwords, raw `1 << (v - 1)`, v=1).
pub const REG_SEC2_UCODE_FUSE_BASE: u32 = 0x0082_4140;
/// SEC2 ucode version fuse window end (exclusive).
pub const REG_SEC2_UCODE_FUSE_END: u32 = 0x0082_4180;
/// GSP ucode version fuse window start (16 dwords, raw `1 << (v - 1)`, v=2).
pub const REG_GSP_UCODE_FUSE_BASE: u32 = 0x0082_41c0;
/// GSP ucode version fuse window end (exclusive).
pub const REG_GSP_UCODE_FUSE_END: u32 = 0x0082_4200;

/// SEC2 falcon `MAILBOX0`.
pub const REG_SEC2_MAILBOX0: u32 = 0x0084_0040;
/// SEC2 falcon `MAILBOX1`.
pub const REG_SEC2_MAILBOX1: u32 = 0x0084_0044;
/// SEC2 falcon `HWCFG2`.
pub const REG_SEC2_HWCFG2: u32 = 0x0084_00f4;
/// SEC2 falcon `CPUCTL`.
pub const REG_SEC2_CPUCTL: u32 = 0x0084_0100;
/// SEC2 falcon `DMATRFCMD`.
pub const REG_SEC2_DMATRFCMD: u32 = 0x0084_0118;
/// SEC2 falcon `CPUCTL_ALIAS`.
pub const REG_SEC2_CPUCTL_ALIAS: u32 = 0x0084_0130;
/// SEC2 falcon `ENGINE` reset register.
pub const REG_SEC2_ENGINE: u32 = 0x0084_03c0;
/// GA10x SEC2 RISC-V `BCR_CTRL`.
pub const REG_SEC2_RISCV_BCR_CTRL: u32 = 0x0084_1668;

/// `NV_CTRL_CPU_INTR_LEAF(0)` base (16 dwords, W1C).
pub const REG_CPU_INTR_LEAF_BASE: u32 = 0x00b8_1000;
/// `NV_CTRL_CPU_INTR_LEAF_EN_SET(0)` base (16 dwords, W1S).
pub const REG_CPU_INTR_LEAF_EN_SET_BASE: u32 = 0x00b8_1200;
/// `NV_CTRL_CPU_INTR_LEAF_EN_CLEAR(0)` base (16 dwords, W1C).
pub const REG_CPU_INTR_LEAF_EN_CLR_BASE: u32 = 0x00b8_1400;
/// `NV_CTRL_CPU_INTR_TOP(0)` base (2 dwords, W1C).
pub const REG_CPU_INTR_TOP_BASE: u32 = 0x00b8_1600;
/// `NV_CTRL_CPU_INTR_TOP_EN_SET(0)` base (2 dwords, W1S).
pub const REG_CPU_INTR_TOP_EN_SET_BASE: u32 = 0x00b8_1608;
/// `NV_CTRL_CPU_INTR_TOP_EN_CLEAR(0)` base (2 dwords, W1C).
pub const REG_CPU_INTR_TOP_EN_CLR_BASE: u32 = 0x00b8_1610;
/// `NV_CTRL_CPU_INTR_LEAF_TRIGGER` (`osVerifyInterrupts` trigger).
pub const REG_CPU_INTR_LEAF_TRIGGER: u32 = 0x00b8_1640;

/// GA10x `MMU_FAULT_BUFFER_SIZE_0`.
pub const REG_MMU_FAULT_BUF_SIZE_0: u32 = 0x00b8_3010;
/// GA10x `MMU_FAULT_BUFFER_SIZE_1`.
pub const REG_MMU_FAULT_BUF_SIZE_1: u32 = 0x00b8_3030;
/// GA10x `MMU_INVALIDATE_PDB`.
pub const REG_MMU_INVALIDATE_PDB: u32 = 0x00b8_30a0;
/// GA10x `MMU_INVALIDATE_UPPER_PDB`.
pub const REG_MMU_INVALIDATE_UPPER_PDB: u32 = 0x00b8_30a4;
/// GA10x `MMU_INVALIDATE` trigger.
pub const REG_MMU_INVALIDATE: u32 = 0x00b8_30b0;
/// GA10x `MMU_ACCESS_CNTR_SIZE`.
pub const REG_MMU_ACCESS_CNTR_SIZE: u32 = 0x00b8_3110;

/// Hopper/Blackwell `NV_VIRTUAL_FUNCTION_PRIV_BUS_BAR1_BLOCK_LOW_ADDR`.
pub const REG_VF_BAR1_BLOCK_LO: u32 = 0x00b8_0f60;
/// Hopper/Blackwell `NV_VIRTUAL_FUNCTION_PRIV_BUS_BAR1_BLOCK_HIGH_ADDR`.
pub const REG_VF_BAR1_BLOCK_HI: u32 = 0x00b8_0f64;
/// Hopper/Blackwell `NV_VIRTUAL_FUNCTION_PRIV_BUS_BAR2_BLOCK_LOW_ADDR`.
pub const REG_VF_BAR2_BLOCK_LO: u32 = 0x00b8_0f70;
/// Hopper/Blackwell `NV_VIRTUAL_FUNCTION_PRIV_BUS_BAR2_BLOCK_HIGH_ADDR`.
pub const REG_VF_BAR2_BLOCK_HI: u32 = 0x00b8_0f74;

/// GA10x VF channel doorbell (`0xBB0090`).
pub const REG_VF_DOORBELL: u32 = 0x00bb_0090;

/// GA102 `PMC_BOOT_0` seed (`GA102` rev A1).
pub const GA102_PMC_BOOT_0: u32 = 0xb720_00a1;
/// GA102 `PMC_BOOT_42` seed.
pub const GA102_PMC_BOOT_42: u32 = 0x172a_1000;
/// GA102 `HWCFG2` seed (`RESET_READY | RISCV | scrub done`).
pub const GA102_HWCFG2_SEED: u32 = 0x8000_0400;
/// Falcon `CPUCTL_STARTCPU` bit (bit 1).
pub const FALCON_CPUCTL_STARTCPU: u32 = 1 << 1;
/// Falcon `CPUCTL_HALTED` bit (bit 4).
pub const FALCON_CPUCTL_HALTED: u32 = 1 << 4;
/// Falcon `DMATRFCMD_IDLE` bit (bit 1).
pub const FALCON_DMATRFCMD_IDLE: u32 = 1 << 1;
/// Falcon `ENGINE_RESET` bit (bit 0).
pub const FALCON_ENGINE_RESET: u32 = 1 << 0;
/// Falcon `SWGEN0` interrupt bit (bit 6).
pub const FALCON_IRQ_SWGEN0: u32 = 1 << 6;
/// GA10x `RISCV_CPUCTL_ACTIVE_STAT` bit (bit 7).
pub const GA10X_RISCV_ACTIVE_BIT: u32 = 1 << 7;
/// GA10x `RISCV_BCR_CTRL_VALID` bit (bit 0).
pub const GA10X_RISCV_BCR_VALID: u32 = 1 << 0;
/// `MMU_INVALIDATE_TRIGGER` bit (bit 31).
pub const MMU_INVALIDATE_TRIGGER_BIT: u32 = 1 << 31;

/// GSP ucode fuse raw value for version 2 (`1 << (2 - 1)`).
pub const GA102_GSP_UCODE_FUSE: u32 = 1 << 1;
/// SEC2 ucode fuse raw value for version 1 (`1 << (1 - 1)`).
pub const GA102_SEC2_UCODE_FUSE: u32 = 1 << 0;

/// GSP event interrupt vector (`LEAF[4]` bit 27, `TOP[0]` bit 2).
pub const GSP_EVENT_INTR_VECTOR: u32 = 155;

/// Number of `CPU_INTR_LEAF` registers modeled (512 vectors).
const NUM_INTR_LEAVES: usize = 16;
/// Number of `CPU_INTR_TOP` registers modeled.
const NUM_INTR_TOPS: usize = 2;
/// 1 MiB FRTS region size inside WPR2.
const FRTS_SIZE_BYTES: u64 = 0x0010_0000;

/// Guest GSP boot lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestBootState {
    /// Initial state before FWSEC-FRTS runs on the GSP falcon.
    Idle,
    /// FWSEC-FRTS completed and WPR2 is configured; awaiting SEC2 Booter Load.
    /// An engine reset in this state keeps `FwsecDone`.
    FwsecDone,
    /// SEC2 Booter Load completed and GSP RISC-V is active; awaiting queue setup.
    BooterDone,
    /// Guest command/status queues are initialized and `GSP_INIT_DONE` was posted.
    QueueReady,
    /// Teardown engine reset seen after `BooterDone`/`QueueReady`; WPR2 stays up
    /// until the SEC2 Booter Unload kick returns the state to `Idle`.
    Unloading,
}

/// Side effect returned by [`GuestBar0Model::mmio_write32`] or
/// [`GuestBar0Model::raise_gsp_event_irq`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestTrapAction {
    /// No host action required.
    None,
    /// Signal MSI-X vector 0 to the guest.
    RaiseMsix0,
    /// Guest triggered `MMU_INVALIDATE`; resync mirrored page tables and flush TLB.
    MmuInvalidate,
    /// Guest rang a channel doorbell (`0x810090` or `0xBB0090`).
    Doorbell {
        /// Raw work-submit token written by the guest.
        token: u32,
    },
    /// SEC2 Booter Load completed; host should parse the guest RPC queues at `rmargs_gpa`.
    BooterLoaded {
        /// 64-bit guest physical address from `GSP_MAILBOX0 | (GSP_MAILBOX1 << 32)`.
        rmargs_gpa: u64,
    },
    /// SEC2 Booter Unload completed; WPR2 is down and boot state returned to `Idle`.
    BooterUnloaded,
    /// Guest wrote the GSP command queue head (`0x110c00`) to wake RPC processing.
    GspQueueKick {
        /// Queue head index written by the guest.
        head: u32,
    },
    /// Blackwell GB202 guest sent FSP Chain-of-Trust (`NVDM_TYPE_COT`, `0x14`);
    /// host should read guest `GSP_FMC_BOOT_PARAMS` at `fmc_boot_params_gpa` to
    /// locate `wpr_meta` and `libos_args` and start the GSP RPC proxy.
    Gb202CotBoot {
        /// 64-bit guest physical address of `GSP_FMC_BOOT_PARAMS`.
        fmc_boot_params_gpa: u64,
    },
}

/// Emulated GA102 BAR0 register model and GSP boot FSM for a single guest VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestBar0Model {
    guest_id: GuestIdentityProfile,
    fb_bytes: u64,
    usable_fb_mb: u32,
    local_memory_range: u32,
    state: GuestBootState,

    vbios_scratch_0e: u32,
    bar0_window: u32,
    wpr2_lo: u32,
    wpr2_hi: u32,

    gsp_irqstat: u32,
    gsp_mailbox0: u32,
    gsp_mailbox1: u32,
    gsp_falcon_os: u32,
    gsp_cpuctl: u32,
    gsp_riscv_cpuctl: u32,
    gsp_riscv_irqmask: u32,
    gsp_riscv_irqdest: u32,
    gsp_riscv_bcr_ctrl: u32,
    gsp_queue_head0: u32,
    gsp_queue_tail0: u32,

    sec2_mailbox0: u32,
    sec2_mailbox1: u32,
    sec2_cpuctl: u32,
    sec2_riscv_bcr_ctrl: u32,

    intr_leaf: [u32; NUM_INTR_LEAVES],
    intr_leaf_en: [u32; NUM_INTR_LEAVES],
    intr_top: [u32; NUM_INTR_TOPS],
    intr_top_en: [u32; NUM_INTR_TOPS],

    mmu_invalidate_pdb: u32,
    mmu_invalidate_upper_pdb: u32,
    mmu_invalidate_val: u32,

    // GA10x NV_PFB_NISO_FLUSH_SYSMEM_ADDR / _HI shadow state (per-VM): guest
    // writes never reach the physical GPU and guest reads never leak the host
    // flush-buffer address.  Unused (and unmodeled) on GB202, which virtualizes
    // its own FBHUB0_PCIE_FLUSH_SYSMEM_ADDR to zero.
    pfb_niso_flush_sysmem_lo: u32,
    pfb_niso_flush_sysmem_hi: u32,

    // Blackwell GB202 virtual FSP EMEM ch0 & Hopper/Blackwell BAR0 state
    fsp_emem_off: Cell<u32>,
    fsp_emem_aincw: bool,
    fsp_emem_aincr: bool,
    fsp_queue_head: u32,
    fsp_queue_tail: u32,
    fsp_msgq_head: u32,
    fsp_msgq_tail: u32,
    fsp_emem_tx: [u32; 256],
    fsp_emem_rx: [u32; 8],
    frts_insecure_lo: u32,
    frts_insecure_hi: u32,
    frts_insecure_cfg: u32,
    sci_timer_off_0: u32,
    sci_timer_off_1: u32,
    vf_bar1_block_lo: u32,
    vf_bar1_block_hi: u32,
    vf_bar2_block_lo: u32,
    vf_bar2_block_hi: u32,
}

impl GuestBar0Model {
    /// Create a new GA102 BAR0 model seeded for a guest with `fb_bytes` of VRAM.
    #[must_use]
    pub fn new(fb_bytes: u64) -> Self {
        Self::new_with_identity(fb_bytes, GA102_GUEST_IDENTITY)
    }

    /// Create a new GB202 RTX 5090 BAR0 model seeded for a guest with `fb_bytes` of VRAM.
    #[must_use]
    pub fn new_gb202(fb_bytes: u64) -> Self {
        Self::new_with_identity(fb_bytes, GB202_GUEST_IDENTITY)
    }

    /// Create a new GA106 RTX 3060 (12 GB LHR) BAR0 model seeded for a guest
    /// with `fb_bytes` of VRAM using the GA106 guest-visible identity.
    #[must_use]
    pub fn new_ga106(fb_bytes: u64) -> Self {
        Self::new_with_identity(fb_bytes, GA106_GUEST_IDENTITY)
    }

    /// Create a new BAR0 model with an explicit guest-visible identity profile
    /// (decoupling host silicon identity from guest-visible BAR0 registers).
    #[must_use]
    pub fn new_with_identity(fb_bytes: u64, guest_id: GuestIdentityProfile) -> Self {
        let usable_fb_mb = lo32(fb_bytes.wrapping_shr(20));
        let local_memory_range = encode_local_memory_range(fb_bytes);

        Self {
            guest_id,
            fb_bytes,
            usable_fb_mb,
            local_memory_range,
            state: GuestBootState::Idle,

            vbios_scratch_0e: 0,
            bar0_window: 0,
            wpr2_lo: 0,
            wpr2_hi: 0,

            gsp_irqstat: 0,
            gsp_mailbox0: 0,
            gsp_mailbox1: 0,
            gsp_falcon_os: 0,
            gsp_cpuctl: FALCON_CPUCTL_HALTED,
            gsp_riscv_cpuctl: 0,
            gsp_riscv_irqmask: 0,
            gsp_riscv_irqdest: 0,
            gsp_riscv_bcr_ctrl: GA10X_RISCV_BCR_VALID,
            gsp_queue_head0: 0,
            gsp_queue_tail0: 0,

            sec2_mailbox0: 0,
            sec2_mailbox1: 0,
            sec2_cpuctl: FALCON_CPUCTL_HALTED,
            sec2_riscv_bcr_ctrl: GA10X_RISCV_BCR_VALID,

            intr_leaf: [0; NUM_INTR_LEAVES],
            intr_leaf_en: [0; NUM_INTR_LEAVES],
            intr_top: [0; NUM_INTR_TOPS],
            intr_top_en: [0; NUM_INTR_TOPS],

            mmu_invalidate_pdb: 0,
            mmu_invalidate_upper_pdb: 0,
            mmu_invalidate_val: 0,

            pfb_niso_flush_sysmem_lo: 0,
            pfb_niso_flush_sysmem_hi: 0,

            fsp_emem_off: Cell::new(0),
            fsp_emem_aincw: false,
            fsp_emem_aincr: false,
            fsp_queue_head: 0,
            fsp_queue_tail: 0,
            fsp_msgq_head: 0,
            fsp_msgq_tail: 0,
            fsp_emem_tx: [0; 256],
            fsp_emem_rx: [0; 8],
            frts_insecure_lo: 0,
            frts_insecure_hi: 0,
            frts_insecure_cfg: 0,
            sci_timer_off_0: 0,
            sci_timer_off_1: 0,
            vf_bar1_block_lo: 0,
            vf_bar1_block_hi: 0,
            vf_bar2_block_lo: 0,
            vf_bar2_block_hi: 0,
        }
    }

    /// Cold-resets the guest BAR0 model (e.g. on `VFIO_DEVICE_RESET` or close),
    /// preserving the guest-visible identity profile selected at construction.
    pub fn reset(&mut self) {
        *self = Self::new_with_identity(self.fb_bytes, self.guest_id);
    }

    /// Returns the current `PBUS_BAR0_WINDOW` (`0x1700`) value.
    #[must_use]
    pub fn bar0_window(&self) -> u32 {
        self.bar0_window
    }

    /// Current guest boot FSM state.
    #[must_use]
    pub fn state(&self) -> GuestBootState {
        self.state
    }

    /// Guest VRAM size in bytes configured on this model.
    #[must_use]
    pub fn fb_bytes(&self) -> u64 {
        self.fb_bytes
    }

    /// Last `MMU_INVALIDATE_PDB` register value written by the guest.
    #[must_use]
    pub fn last_invalidate_pdb(&self) -> u32 {
        self.mmu_invalidate_pdb
    }

    /// Advance `BooterDone` -> `QueueReady` once the host has parsed the guest
    /// RPC queues and posted `GSP_INIT_DONE`.
    pub fn mark_queue_ready(&mut self) {
        if self.state == GuestBootState::BooterDone {
            self.state = GuestBootState::QueueReady;
        }
    }

    /// Mark Blackwell GB202 guest GSP cleanly halted & WPR2 torn down after
    /// `UNLOADING_GUEST_DRIVER` (`fn 47`), so guest unload polling sees
    /// `RISCV_CPUCTL_HALTED` (bit 4) and `WPR2_ADDR_HI == 0`.
    pub fn mark_gb202_halted(&mut self) {
        self.wpr2_lo = 0;
        self.wpr2_hi = 0;
        self.gsp_riscv_cpuctl = RISCV_CPUCTL_HALTED_BIT;
        self.state = GuestBootState::Idle;
    }

    /// Raise a GSP event / reply interrupt (vector 155) for the guest.
    ///
    /// Sets `SWGEN0` in RISC-V `IRQMASK`/`IRQDEST` (`0x111528`/`0x11152c`) and
    /// falcon `IRQSTAT`, sets `CPU_INTR LEAF[4]` bit 27 and `TOP[0]` bit 2, and
    /// returns [`GuestTrapAction::RaiseMsix0`].
    #[must_use]
    pub fn raise_gsp_event_irq(&mut self) -> GuestTrapAction {
        self.gsp_riscv_irqmask |= FALCON_IRQ_SWGEN0;
        self.gsp_riscv_irqdest |= FALCON_IRQ_SWGEN0;
        self.gsp_irqstat |= FALCON_IRQ_SWGEN0;
        self.set_cpu_intr_vector(GSP_EVENT_INTR_VECTOR);
        GuestTrapAction::RaiseMsix0
    }

    /// Raise GA102 Subtree 0 (`LEAF[0..1]`, vectors `0..63`) non-stall engine
    /// completion interrupts (GR0/CE/NVDEC/NVENC). Real HW latches LEAF status
    /// regardless of the guest's `LEAF_EN`, so every incoming completion bit is
    /// latched; the enable mask only gates `TOP`/interrupt assertion. Returns
    /// `true` when the latched (pending) & enabled bits for the subtree AND
    /// `TOP_EN[0]` bit 0 are all nonzero, so the caller should inject MSI-X 0.
    #[must_use]
    pub fn raise_nonstall_mask(&mut self, leaf0_mask: u32, leaf1_mask: u32) -> bool {
        // Latch all incoming completion bits regardless of leaf enable.
        self.intr_leaf[0] |= leaf0_mask;
        self.intr_leaf[1] |= leaf1_mask;
        // TOP reflects (pending & enabled) for the subtree, not raw latched status.
        // LEAF[0] and LEAF[1] are the same subtree pair (pair 0).
        self.recompute_intr_top_for_leaf(0);
        self.pair_pending_enabled(0) != 0 && self.pair_top_en_bit_set(0)
    }

    /// Read a 32-bit BAR0 register at byte offset `off`, returning `Some(val)`
    /// if the register is modeled by [`GuestBar0Model`] or `None` if unmodeled.
    #[must_use]
    pub fn mmio_read32_opt(&self, off: u32, now_ns: u64) -> Option<u32> {
        if let Some(v) = self.read_fuse_or_intr(off) {
            return Some(v);
        }
        match off {
            REG_PMC_BOOT_0 => Some(self.guest_id.bar0_pmc_boot_0),
            REG_PMC_BOOT_1 | REG_GB202_FBHUB_PCIE_FLUSH_LO | REG_GB202_FBHUB_PCIE_FLUSH_HI => Some(0),
            // GA10x NV_PFB_NISO_FLUSH_SYSMEM_ADDR / _HI shadow (GB202 programs
            // its own FBHUB0_PCIE flush regs, so leave these to hardware reads).
            REG_PFB_NISO_FLUSH_SYSMEM_ADDR
                if self.guest_id.pci_device != GB202_GUEST_IDENTITY.pci_device =>
            {
                Some(self.pfb_niso_flush_sysmem_lo)
            }
            REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI
                if self.guest_id.pci_device != GB202_GUEST_IDENTITY.pci_device =>
            {
                Some(self.pfb_niso_flush_sysmem_hi)
            }
            REG_PMC_BOOT_42 => Some(self.guest_id.bar0_pmc_boot_42),
            REG_VBIOS_SCRATCH_0E => Some(self.vbios_scratch_0e),
            REG_PBUS_BAR0_WINDOW | REG_GB202_BAR0_WINDOW => Some(self.bar0_window),

            REG_PTIMER_TIME_0 | REG_PGC6_SCI_SEC_TIMER_TIME_0 => Some(lo32(now_ns)),
            REG_PTIMER_TIME_1 | REG_PGC6_SCI_SEC_TIMER_TIME_1 => Some(hi32(now_ns)),
            REG_PTIMER_PLM => Some(0x10),
            REG_PGC6_SCI_SYS_TIMER_OFFSET_0 => Some(self.sci_timer_off_0),
            REG_PGC6_SCI_SYS_TIMER_OFFSET_1 => Some(self.sci_timer_off_1),

            REG_PBUS_FRTS_INSECURE_LO => Some(self.frts_insecure_lo),
            REG_PBUS_FRTS_INSECURE_HI => Some(self.frts_insecure_hi),
            REG_PBUS_FRTS_INSECURE_CFG => Some(self.frts_insecure_cfg),
            REG_GB202_THERM_I2CS_SCRATCH => Some(GB202_FSP_BOOT_COMPLETE_OK),

            REG_PFSP_EMEMC_0 => {
                let off = self.fsp_emem_off.get();
                let mut reg = ((off & 0x3f) << 2) | (((off >> 6) & 0xff) << 8);
                if self.fsp_emem_aincw {
                    reg |= 1u32 << 24;
                }
                if self.fsp_emem_aincr {
                    reg |= 1u32 << 25;
                }
                Some(reg)
            }
            REG_PFSP_EMEMD_0 => {
                let off = self.fsp_emem_off.get();
                let idx = usize::try_from(off).unwrap_or(self.fsp_emem_rx.len());
                let val = self.fsp_emem_rx.get(idx).copied().unwrap_or(0);
                if self.fsp_emem_aincr {
                    self.fsp_emem_off.set(off.wrapping_add(1) & 0x3fff);
                }
                Some(val)
            }
            REG_PFSP_QUEUE_HEAD_0 => Some(self.fsp_queue_head),
            REG_PFSP_QUEUE_TAIL_0 => Some(self.fsp_queue_tail),
            REG_PFSP_MSGQ_HEAD_0 => Some(self.fsp_msgq_head),
            REG_PFSP_MSGQ_TAIL_0 => Some(self.fsp_msgq_tail),

            REG_VF_BAR1_BLOCK_LO => Some(self.vf_bar1_block_lo),
            REG_VF_BAR1_BLOCK_HI => Some(self.vf_bar1_block_hi),
            REG_VF_BAR2_BLOCK_LO => Some(self.vf_bar2_block_lo),
            REG_VF_BAR2_BLOCK_HI => Some(self.vf_bar2_block_hi),

            REG_PCIE_LINK_CAP => Some(0x103),
            REG_PCIE_LINK_CTRL => Some(0x0103_0000),

            REG_LOCAL_MEMORY_RANGE => Some(self.local_memory_range),
            REG_USABLE_FB_SIZE_MB => Some(self.usable_fb_mb),
            REG_GFW_BOOT_PLM | REG_GSP_DEBUG_FUSE => Some(1),
            REG_GFW_BOOT_PROGRESS => Some(0xff),

            REG_WPR2_ADDR_LO => Some(self.wpr2_lo),
            REG_WPR2_ADDR_HI => Some(self.wpr2_hi),

            REG_GSP_IRQSTAT => Some(self.gsp_irqstat),
            REG_GSP_MAILBOX0 => Some(self.gsp_mailbox0),
            REG_GSP_MAILBOX1 => Some(self.gsp_mailbox1),
            REG_GSP_FALCON_OS => Some(self.gsp_falcon_os),
            REG_GSP_HWCFG2 | REG_SEC2_HWCFG2 => Some(GA102_HWCFG2_SEED),
            REG_GSP_RESET_PLM if self.guest_id.pci_device == GB202_GUEST_IDENTITY.pci_device => {
                Some(FALCON_RESET_PLM_ALL_ENABLED)
            }
            REG_GSP_CPUCTL | REG_GSP_CPUCTL_ALIAS => Some(self.gsp_cpuctl),
            REG_GSP_DMATRFCMD | REG_SEC2_DMATRFCMD => Some(FALCON_DMATRFCMD_IDLE),
            REG_GSP_QUEUE_HEAD0 => Some(self.gsp_queue_head0),
            REG_GSP_QUEUE_TAIL0 => Some(self.gsp_queue_tail0),
            REG_GSP_RISCV_CPUCTL => Some(self.gsp_riscv_cpuctl),
            REG_GSP_RISCV_IRQMASK => Some(self.gsp_riscv_irqmask),
            REG_GSP_RISCV_IRQDEST => Some(self.gsp_riscv_irqdest),
            REG_GSP_RISCV_BCR_CTRL => Some(self.gsp_riscv_bcr_ctrl | GA10X_RISCV_BCR_VALID),

            REG_SEC2_MAILBOX0 => Some(self.sec2_mailbox0),
            REG_SEC2_MAILBOX1 => Some(self.sec2_mailbox1),
            REG_SEC2_CPUCTL | REG_SEC2_CPUCTL_ALIAS => Some(self.sec2_cpuctl),
            REG_SEC2_RISCV_BCR_CTRL => Some(self.sec2_riscv_bcr_ctrl | GA10X_RISCV_BCR_VALID),

            REG_MMU_FAULT_BUF_SIZE_0 | REG_MMU_FAULT_BUF_SIZE_0_LEGACY => Some(0x800),
            REG_MMU_FAULT_BUF_SIZE_1 | REG_MMU_FAULT_BUF_SIZE_1_LEGACY => Some(0x80),
            REG_MMU_ACCESS_CNTR_SIZE | REG_MMU_ACCESS_CNTR_SIZE_LEGACY => Some(0x1000),
            REG_MMU_INVALIDATE_PDB | REG_MMU_INVALIDATE_PDB_LEGACY => Some(self.mmu_invalidate_pdb),
            REG_MMU_INVALIDATE_UPPER_PDB | REG_MMU_INVALIDATE_UPPER_PDB_LEGACY => {
                Some(self.mmu_invalidate_upper_pdb)
            }
            REG_MMU_INVALIDATE | REG_MMU_INVALIDATE_LEGACY => Some(self.mmu_invalidate_val),

            _ => None,
        }
    }

    /// Read a 32-bit BAR0 register at byte offset `off`, using `now_ns` for `PTIMER`.
    #[must_use]
    pub fn mmio_read32(&self, off: u32, now_ns: u64) -> u32 {
        self.mmio_read32_opt(off, now_ns).unwrap_or(0)
    }

    /// Write a 32-bit BAR0 register at byte offset `off`, returning any host
    /// trap side effect produced by the write.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn mmio_write32(&mut self, off: u32, val: u32) -> GuestTrapAction {
        if let Some(action) = self.write_cpu_intr(off, val) {
            return action;
        }
        match off {
            REG_PBUS_BAR0_WINDOW | REG_GB202_BAR0_WINDOW => {
                self.bar0_window = val;
                GuestTrapAction::None
            }
            REG_PGC6_SCI_SYS_TIMER_OFFSET_0 => {
                self.sci_timer_off_0 = val & !PGC6_SCI_SYS_TIMER_OFFSET_0_TRIGGER;
                GuestTrapAction::None
            }
            REG_PGC6_SCI_SYS_TIMER_OFFSET_1 => {
                self.sci_timer_off_1 = val;
                GuestTrapAction::None
            }
            REG_PBUS_FRTS_INSECURE_LO => {
                self.frts_insecure_lo = val;
                GuestTrapAction::None
            }
            REG_PBUS_FRTS_INSECURE_HI => {
                self.frts_insecure_hi = val;
                GuestTrapAction::None
            }
            REG_PBUS_FRTS_INSECURE_CFG => {
                self.frts_insecure_cfg = val;
                GuestTrapAction::None
            }
            REG_VF_BAR1_BLOCK_LO => {
                self.vf_bar1_block_lo = val & !3u32;
                GuestTrapAction::None
            }
            REG_VF_BAR1_BLOCK_HI => {
                self.vf_bar1_block_hi = val;
                GuestTrapAction::None
            }
            REG_VF_BAR2_BLOCK_LO => {
                self.vf_bar2_block_lo = val & !3u32;
                GuestTrapAction::None
            }
            REG_VF_BAR2_BLOCK_HI => {
                self.vf_bar2_block_hi = val;
                GuestTrapAction::None
            }
            // GA10x NV_PFB_NISO_FLUSH_SYSMEM_ADDR / _HI shadow: guest writes stay
            // in the model so a later guest read returns what the guest wrote
            // (never the host flush-buffer address).  GB202 drops the write (its
            // own FBHUB0_PCIE flush regs are handled separately).
            REG_PFB_NISO_FLUSH_SYSMEM_ADDR
                if self.guest_id.pci_device != GB202_GUEST_IDENTITY.pci_device =>
            {
                self.pfb_niso_flush_sysmem_lo = val;
                GuestTrapAction::None
            }
            REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI
                if self.guest_id.pci_device != GB202_GUEST_IDENTITY.pci_device =>
            {
                self.pfb_niso_flush_sysmem_hi = val;
                GuestTrapAction::None
            }
            REG_PFSP_EMEMC_0 => {
                let off = ((val >> 2) & 0x3f) | (((val >> 8) & 0xff) << 6);
                self.fsp_emem_off.set(off);
                self.fsp_emem_aincw = (val & (1u32 << 24)) != 0;
                self.fsp_emem_aincr = (val & (1u32 << 25)) != 0;
                GuestTrapAction::None
            }
            REG_PFSP_EMEMD_0 => {
                let off = self.fsp_emem_off.get();
                if let Ok(idx) = usize::try_from(off)
                    && let Some(slot) = self.fsp_emem_tx.get_mut(idx)
                {
                    *slot = val;
                }
                if self.fsp_emem_aincw {
                    self.fsp_emem_off.set(off.wrapping_add(1) & 0x3fff);
                }
                GuestTrapAction::None
            }
            REG_PFSP_QUEUE_TAIL_0 => {
                self.fsp_queue_tail = val;
                GuestTrapAction::None
            }
            REG_PFSP_QUEUE_HEAD_0 => self.handle_fsp_queue_head_write(val),
            REG_PFSP_MSGQ_HEAD_0 => {
                self.fsp_msgq_head = val;
                GuestTrapAction::None
            }
            REG_PFSP_MSGQ_TAIL_0 => {
                self.fsp_msgq_tail = val;
                GuestTrapAction::None
            }
            REG_USERMODE_DOORBELL | REG_VF_DOORBELL => GuestTrapAction::Doorbell { token: val },

            REG_MMU_INVALIDATE_PDB | REG_MMU_INVALIDATE_PDB_LEGACY => {
                self.mmu_invalidate_pdb = val;
                GuestTrapAction::None
            }
            REG_MMU_INVALIDATE_UPPER_PDB | REG_MMU_INVALIDATE_UPPER_PDB_LEGACY => {
                self.mmu_invalidate_upper_pdb = val;
                GuestTrapAction::None
            }
            REG_MMU_INVALIDATE | REG_MMU_INVALIDATE_LEGACY => {
                self.mmu_invalidate_val = val & !MMU_INVALIDATE_TRIGGER_BIT;
                if val == 0 {
                    GuestTrapAction::None
                } else {
                    GuestTrapAction::MmuInvalidate
                }
            }

            REG_GSP_IRQSSET => {
                self.gsp_irqstat |= val;
                GuestTrapAction::None
            }
            REG_GSP_IRQSCLR => {
                self.gsp_irqstat &= !val;
                GuestTrapAction::None
            }
            REG_GSP_MAILBOX0 => {
                self.gsp_mailbox0 = val;
                GuestTrapAction::None
            }
            REG_GSP_MAILBOX1 => {
                self.gsp_mailbox1 = val;
                GuestTrapAction::None
            }
            REG_GSP_FALCON_OS => {
                self.gsp_falcon_os = val;
                GuestTrapAction::None
            }
            REG_GSP_QUEUE_HEAD0 => {
                self.gsp_queue_head0 = val;
                GuestTrapAction::GspQueueKick { head: val }
            }
            REG_GSP_QUEUE_TAIL0 => {
                self.gsp_queue_tail0 = val;
                GuestTrapAction::None
            }
            REG_GSP_RISCV_IRQMASK => {
                self.gsp_riscv_irqmask = val;
                GuestTrapAction::None
            }
            REG_GSP_RISCV_IRQDEST => {
                self.gsp_riscv_irqdest = val;
                GuestTrapAction::None
            }
            REG_GSP_RISCV_BCR_CTRL => {
                self.gsp_riscv_bcr_ctrl = val | GA10X_RISCV_BCR_VALID;
                GuestTrapAction::None
            }
            REG_SEC2_MAILBOX0 => {
                self.sec2_mailbox0 = val;
                GuestTrapAction::None
            }
            REG_SEC2_MAILBOX1 => {
                self.sec2_mailbox1 = val;
                GuestTrapAction::None
            }
            REG_SEC2_RISCV_BCR_CTRL => {
                self.sec2_riscv_bcr_ctrl = val | GA10X_RISCV_BCR_VALID;
                GuestTrapAction::None
            }

            REG_GSP_CPUCTL | REG_GSP_CPUCTL_ALIAS => self.handle_gsp_cpuctl_write(val),
            REG_GSP_ENGINE => self.handle_gsp_engine_write(val),
            REG_SEC2_CPUCTL | REG_SEC2_CPUCTL_ALIAS => self.handle_sec2_cpuctl_write(val),

            _ => GuestTrapAction::None,
        }
    }

    fn handle_fsp_queue_head_write(&mut self, val: u32) -> GuestTrapAction {
        self.fsp_queue_head = val;
        // Guest writes TAIL=last_off then HEAD=0 to submit a single-packet FSP command.
        if self.fsp_queue_tail < val || self.fsp_emem_tx[0] == 0 {
            return GuestTrapAction::None;
        }
        // Immediately mark command queue consumed (HEAD == TAIL) and emit 20-byte FSP_OK response.
        self.fsp_queue_tail = val;
        let req_nvdm = (self.fsp_emem_tx[1] >> 24) & 0xff;
        self.fsp_emem_tx[0] = 0;
        self.fsp_emem_rx = [0; 8];
        self.fsp_emem_rx[0] = MCTP_HDR_SINGLE_PACKET;
        self.fsp_emem_rx[1] = (u32::from(NVDM_TYPE_FSP_RESPONSE) << 24)
            | (u32::from(MCTP_VENDOR_ID_NV) << 8)
            | u32::from(MCTP_MSG_TYPE_VENDOR_PCI);
        self.fsp_emem_rx[2] = 0; // taskId
        self.fsp_emem_rx[3] = req_nvdm; // commandNvdmType
        self.fsp_emem_rx[4] = 0; // errorCode = FSP_OK
        self.fsp_msgq_head = 0;
        self.fsp_msgq_tail = 16; // 5 dwords = 20 bytes -> last dword offset = 16

        if req_nvdm == NVDM_TYPE_COT {
            // NVDM_PAYLOAD_COT starts at byte 8 (emem[2]); boot_args_gpa is at +0x354 -> emem[215..216].
            let fmc_boot_params_gpa = join_u64(self.fsp_emem_tx[216], self.fsp_emem_tx[215]);
            let (lo, hi) = compute_wpr2_bounds(self.fb_bytes);
            self.wpr2_lo = lo;
            self.wpr2_hi = hi;
            self.gsp_mailbox0 = 0;
            self.gsp_mailbox1 = 0;
            self.gsp_riscv_cpuctl = GA10X_RISCV_ACTIVE_BIT;
            self.state = GuestBootState::BooterDone;
            return GuestTrapAction::Gb202CotBoot {
                fmc_boot_params_gpa,
            };
        }
        GuestTrapAction::None
    }

    fn handle_gsp_cpuctl_write(&mut self, val: u32) -> GuestTrapAction {
        if (val & FALCON_CPUCTL_STARTCPU) == 0 {
            self.gsp_cpuctl = val;
            return GuestTrapAction::None;
        }
        self.gsp_cpuctl = FALCON_CPUCTL_HALTED;
        if self.state == GuestBootState::Idle {
            let (lo, hi) = compute_wpr2_bounds(self.fb_bytes);
            self.wpr2_lo = lo;
            self.wpr2_hi = hi;
            self.vbios_scratch_0e = 0;
            self.state = GuestBootState::FwsecDone;
        }
        GuestTrapAction::None
    }

    fn handle_gsp_engine_write(&mut self, val: u32) -> GuestTrapAction {
        if (val & FALCON_ENGINE_RESET) == 0 {
            return GuestTrapAction::None;
        }
        self.gsp_cpuctl = FALCON_CPUCTL_HALTED;
        match self.state {
            // Reset into RISC-V at FwsecDone MUST keep FwsecDone.
            GuestBootState::Idle | GuestBootState::FwsecDone | GuestBootState::Unloading => {}
            // Engine reset after BooterDone enters Unloading while keeping WPR2 up
            // until the SEC2 Booter Unload kick.
            GuestBootState::BooterDone | GuestBootState::QueueReady => {
                self.gsp_riscv_cpuctl &= !GA10X_RISCV_ACTIVE_BIT;
                self.state = GuestBootState::Unloading;
            }
        }
        GuestTrapAction::None
    }

    fn handle_sec2_cpuctl_write(&mut self, val: u32) -> GuestTrapAction {
        if (val & FALCON_CPUCTL_STARTCPU) == 0 {
            self.sec2_cpuctl = val;
            return GuestTrapAction::None;
        }
        self.sec2_cpuctl = FALCON_CPUCTL_HALTED;
        self.sec2_mailbox0 = 0;
        match self.state {
            GuestBootState::FwsecDone
            | GuestBootState::BooterDone
            | GuestBootState::QueueReady => {
                self.gsp_riscv_cpuctl |= GA10X_RISCV_ACTIVE_BIT;
                self.state = GuestBootState::BooterDone;
                let rmargs_gpa = join_u64(self.gsp_mailbox1, self.gsp_mailbox0);
                GuestTrapAction::BooterLoaded { rmargs_gpa }
            }
            GuestBootState::Unloading => {
                self.wpr2_lo = 0;
                self.wpr2_hi = 0;
                self.gsp_riscv_cpuctl &= !GA10X_RISCV_ACTIVE_BIT;
                self.state = GuestBootState::Idle;
                GuestTrapAction::BooterUnloaded
            }
            GuestBootState::Idle => GuestTrapAction::None,
        }
    }

    fn read_fuse_or_intr(&self, off: u32) -> Option<u32> {
        if (off & 3) != 0 {
            return None;
        }
        if (REG_GSP_UCODE_FUSE_BASE..REG_GSP_UCODE_FUSE_END).contains(&off) {
            return Some(GA102_GSP_UCODE_FUSE);
        }
        if (REG_SEC2_UCODE_FUSE_BASE..REG_SEC2_UCODE_FUSE_END).contains(&off) {
            return Some(GA102_SEC2_UCODE_FUSE);
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_LEAF_BASE, NUM_INTR_LEAVES) {
            return self.intr_leaf.get(idx).copied();
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_LEAF_EN_SET_BASE, NUM_INTR_LEAVES)
            .or_else(|| reg_index(off, REG_CPU_INTR_LEAF_EN_CLR_BASE, NUM_INTR_LEAVES))
        {
            return self.intr_leaf_en.get(idx).copied();
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_TOP_BASE, NUM_INTR_TOPS) {
            return self.intr_top.get(idx).copied();
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_TOP_EN_SET_BASE, NUM_INTR_TOPS)
            .or_else(|| reg_index(off, REG_CPU_INTR_TOP_EN_CLR_BASE, NUM_INTR_TOPS))
        {
            return self.intr_top_en.get(idx).copied();
        }
        None
    }

    fn write_cpu_intr(&mut self, off: u32, val: u32) -> Option<GuestTrapAction> {
        if (off & 3) != 0 {
            return None;
        }
        if off == REG_CPU_INTR_LEAF_TRIGGER {
            if val == 0 {
                return Some(GuestTrapAction::None);
            }
            self.set_cpu_intr_vector(val);
            return Some(GuestTrapAction::RaiseMsix0);
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_LEAF_BASE, NUM_INTR_LEAVES) {
            if let Some(slot) = self.intr_leaf.get_mut(idx) {
                *slot &= !val;
            }
            self.recompute_intr_top_for_leaf(idx);
            return Some(GuestTrapAction::None);
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_LEAF_EN_SET_BASE, NUM_INTR_LEAVES) {
            if let Some(slot) = self.intr_leaf_en.get_mut(idx) {
                *slot |= val;
            }
            // Enabling a leaf changes (pending & enabled) so the subtree TOP
            // status must be recomputed.  If this enables a leaf that has an
            // already-latched pending bit, inject MSI-X 0 so the guest re-enters
            // its ISR and services the completion we latched while it was
            // disabled (catch-up delivery).
            self.recompute_intr_top_for_leaf(idx);
            let pair_base = idx & !1usize;
            return Some(if self.pair_pending_enabled(pair_base) != 0
                && self.pair_top_en_bit_set(pair_base)
            {
                GuestTrapAction::RaiseMsix0
            } else {
                GuestTrapAction::None
            });
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_LEAF_EN_CLR_BASE, NUM_INTR_LEAVES) {
            if let Some(slot) = self.intr_leaf_en.get_mut(idx) {
                *slot &= !val;
            }
            // Disabling a leaf can clear the last (pending & enabled) bit, so the
            // subtree TOP status must be recomputed.
            self.recompute_intr_top_for_leaf(idx);
            return Some(GuestTrapAction::None);
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_TOP_BASE, NUM_INTR_TOPS) {
            if let Some(slot) = self.intr_top.get_mut(idx) {
                *slot &= !val;
            }
            return Some(GuestTrapAction::None);
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_TOP_EN_SET_BASE, NUM_INTR_TOPS) {
            if let Some(slot) = self.intr_top_en.get_mut(idx) {
                *slot |= val;
            }
            // Catch-up delivery: enabling a previously-disabled subtree top can
            // unmask an already-pending (and leaf-enabled) interrupt.
            return Some(if self.top_en_set_has_pending(idx, val) {
                GuestTrapAction::RaiseMsix0
            } else {
                GuestTrapAction::None
            });
        }
        if let Some(idx) = reg_index(off, REG_CPU_INTR_TOP_EN_CLR_BASE, NUM_INTR_TOPS) {
            if let Some(slot) = self.intr_top_en.get_mut(idx) {
                *slot &= !val;
            }
            return Some(GuestTrapAction::None);
        }
        None
    }

    fn set_cpu_intr_vector(&mut self, vector: u32) {
        let leaf_idx = usize::try_from(vector.wrapping_shr(5)).unwrap_or(NUM_INTR_LEAVES);
        let leaf_bit = vector & 31;
        if let Some(leaf) = self.intr_leaf.get_mut(leaf_idx) {
            *leaf |= 1u32.wrapping_shl(leaf_bit);
            self.recompute_intr_top_for_leaf(leaf_idx);
        }
    }

    /// Recompute the `CPU_INTR_TOP` status bit for the subtree containing
    /// `leaf_idx`. Real HW semantics: `TOP` reflects `(LEAF & LEAF_EN)` OR-reduced
    /// across the leaf pair (i.e. pending & enabled only), never raw latched
    /// status - the leaf enable gates `TOP`/interrupt assertion while LEAF keeps
    /// latching regardless.
    fn recompute_intr_top_for_leaf(&mut self, leaf_idx: usize) {
        let pair_base = leaf_idx & !1usize;
        let top_bit_total = pair_base.wrapping_shr(1);
        let top_idx = top_bit_total.wrapping_shr(5);
        let top_bit = u32::try_from(top_bit_total & 31).unwrap_or(0);
        let mask = 1u32.wrapping_shl(top_bit);
        let active = self.pair_pending_enabled(pair_base) != 0;
        if let Some(top) = self.intr_top.get_mut(top_idx) {
            if active {
                *top |= mask;
            } else {
                *top &= !mask;
            }
        }
    }

    /// Leaf bits that are both pending and enabled in leaf `leaf_idx`.
    fn leaf_pending_enabled(&self, leaf_idx: usize) -> u32 {
        self.intr_leaf.get(leaf_idx).copied().unwrap_or(0)
            & self.intr_leaf_en.get(leaf_idx).copied().unwrap_or(0)
    }

    /// Nonzero if any leaf bit in the subtree pair `pair_base` is pending & enabled.
    fn pair_pending_enabled(&self, pair_base: usize) -> u32 {
        self.leaf_pending_enabled(pair_base) | self.leaf_pending_enabled(pair_base | 1usize)
    }

    /// True if the `TOP_EN` bit gating subtree pair `pair_base` is set.
    fn pair_top_en_bit_set(&self, pair_base: usize) -> bool {
        let top_bit_total = pair_base.wrapping_shr(1);
        let top_idx = top_bit_total.wrapping_shr(5);
        let top_bit = u32::try_from(top_bit_total & 31).unwrap_or(0);
        let mask = 1u32.wrapping_shl(top_bit);
        self.intr_top_en.get(top_idx).copied().unwrap_or(0) & mask != 0
    }

    /// After a `CPU_INTR_TOP_EN_SET` write to top register `idx` with `val`,
    /// returns true if any just-enabled subtree has pending & enabled leaf bits.
    fn top_en_set_has_pending(&self, idx: usize, val: u32) -> bool {
        for bit in 0..32u32 {
            if (val & (1u32 << bit)) == 0 {
                continue;
            }
            let top_bit_total = idx
                .wrapping_mul(32)
                .wrapping_add(usize::try_from(bit).unwrap_or(0));
            let pair_base = top_bit_total.wrapping_shl(1);
            if pair_base < NUM_INTR_LEAVES && self.pair_pending_enabled(pair_base) != 0 {
                return true;
            }
        }
        false
    }
}

/// Encode `NV_PFB_PRI_MMU_LOCAL_MEMORY_RANGE` (`LOWER_MAG[9:4]`, `LOWER_SCALE[3:0]`).
#[must_use]
pub fn encode_local_memory_range(fb_bytes: u64) -> u32 {
    let mut mag = fb_bytes.wrapping_shr(20);
    let mut scale: u32 = 0;
    while mag > 0x3f && scale < 15 {
        mag = mag.wrapping_shr(1);
        scale = scale.saturating_add(1);
    }
    let mag_field = lo32(mag & 0x3f).wrapping_shl(4);
    mag_field | (scale & 0x0f)
}

/// Compute `(WPR2_ADDR_LO, WPR2_ADDR_HI)` from `fb_bytes - 2 MiB`.
#[must_use]
pub fn compute_wpr2_bounds(fb_bytes: u64) -> (u32, u32) {
    let frts_base = fb_bytes.saturating_sub(WIN_2M);
    let frts_end = frts_base.saturating_add(FRTS_SIZE_BYTES);
    let lo = lo32(frts_base.wrapping_shr(12).wrapping_shl(4));
    let hi_raw = lo32(frts_end.wrapping_shr(12).wrapping_shl(4));
    let hi = if hi_raw == 0 { 0x0010_0000 } else { hi_raw };
    (lo, hi)
}

fn reg_index(off: u32, base: u32, count: usize) -> Option<usize> {
    let delta = off.checked_sub(base)?;
    if (delta & 3) != 0 {
        return None;
    }
    let idx = usize::try_from(delta.wrapping_shr(2)).ok()?;
    if idx < count { Some(idx) } else { None }
}

const fn lo32(v: u64) -> u32 {
    let [b0, b1, b2, b3, _, _, _, _] = v.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

const fn hi32(v: u64) -> u32 {
    let [_, _, _, _, b4, b5, b6, b7] = v.to_le_bytes();
    u32::from_le_bytes([b4, b5, b6, b7])
}

fn join_u64(hi: u32, lo: u32) -> u64 {
    u64::from(hi).wrapping_shl(32) | u64::from(lo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gb202::{
        GB202_FMC_HASH_SIZE, GB202_FMC_PUBKEY_SIZE, GB202_FMC_SIG_SIZE, fsp_boot_gsp_fmc,
    };
    use crate::traits::{Clock, Mmio};

    struct Bar0MockMmio {
        model: GuestBar0Model,
        cot_gpa: Option<u64>,
    }

    impl Mmio for Bar0MockMmio {
        fn read32(&self, off: u32) -> u32 {
            self.model.mmio_read32(off, 123_456_789)
        }
        fn write32(&mut self, off: u32, val: u32) {
            if let GuestTrapAction::Gb202CotBoot {
                fmc_boot_params_gpa,
            } = self.model.mmio_write32(off, val)
            {
                self.cot_gpa = Some(fmc_boot_params_gpa);
            }
        }
    }

    struct DummyClk(u64);
    impl Clock for DummyClk {
        fn mono_us(&self) -> u64 {
            self.0
        }
        fn delay_us(&mut self, us: u64) {
            self.0 = self.0.saturating_add(us);
        }
        fn wall_time_ns(&self) -> u64 {
            self.0.saturating_mul(1_000)
        }
    }

    #[test]
    fn gb202_virtual_fsp_emem_handles_full_cot_boot_and_teardown() {
        let mut mmio = Bar0MockMmio {
            model: GuestBar0Model::new_gb202(4u64 << 30),
            cot_gpa: None,
        };
        let mut clk = DummyClk(0);
        let boot_args_gpa = 0x0000_0001_2345_6000u64;
        let hash = [0x11u8; GB202_FMC_HASH_SIZE];
        let pubkey = [0x22u8; GB202_FMC_PUBKEY_SIZE];
        let sig = [0x33u8; GB202_FMC_SIG_SIZE];

        assert!(fsp_boot_gsp_fmc(
            &mut mmio,
            &mut clk,
            0x0000_0001_0000_0000,
            0x0000_0001_0020_0000,
            0x0010_0000,
            boot_args_gpa,
            0x2000_0000,
            &hash,
            &pubkey,
            &sig,
        )
        .is_ok());

        assert_eq!(mmio.cot_gpa, Some(boot_args_gpa));
        assert_eq!(mmio.model.state(), GuestBootState::BooterDone);
        assert_ne!(mmio.model.mmio_read32(REG_WPR2_ADDR_HI, 0), 0);
        assert_ne!(
            mmio.model.mmio_read32(REG_GSP_RISCV_CPUCTL, 0) & GA10X_RISCV_ACTIVE_BIT,
            0
        );

        mmio.model.mark_gb202_halted();
        assert_eq!(mmio.model.state(), GuestBootState::Idle);
        assert_eq!(mmio.model.mmio_read32(REG_WPR2_ADDR_HI, 0), 0);
        assert_ne!(
            mmio.model.mmio_read32(REG_GSP_RISCV_CPUCTL, 0) & RISCV_CPUCTL_HALTED_BIT,
            0
        );
        assert_eq!(
            mmio.model.mmio_read32(REG_GSP_RESET_PLM, 0),
            FALCON_RESET_PLM_ALL_ENABLED
        );
        let ga102 = GuestBar0Model::new(4u64 << 30);
        assert_eq!(ga102.mmio_read32(REG_GSP_RESET_PLM, 0), 0);
    }

    #[test]
    fn ga10x_flush_sysmem_regs_shadowed_readback_and_reset() {
        // GA102 guest: the shadowed flush-sysmem registers must return, on read,
        // exactly what the guest wrote (never the host flush-buffer address).
        let mut model = GuestBar0Model::new(8u64 << 30);
        assert_eq!(model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0), 0);
        assert_eq!(model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0), 0);

        let _ = model.mmio_write32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0x1234_5678);
        let _ = model.mmio_write32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0x0000_00ab);
        assert_eq!(
            model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0),
            0x1234_5678
        );
        assert_eq!(
            model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0),
            0x0000_00ab
        );

        // Cold reset clears the shadow state back to zero.
        model.reset();
        assert_eq!(model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0), 0);
        assert_eq!(model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0), 0);
    }

    #[test]
    fn ga106_flush_sysmem_regs_shadowed_like_ga102() {
        // GA106 guest uses the same GA10x register offsets and shadow semantics.
        let mut model = GuestBar0Model::new_ga106(12u64 << 30);
        let _ = model.mmio_write32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0xdead_beef);
        let _ = model.mmio_write32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0x0000_0042);
        assert_eq!(
            model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0),
            0xdead_beef
        );
        assert_eq!(
            model.mmio_read32(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0),
            0x0000_0042
        );
    }

    #[test]
    fn gb202_flush_sysmem_regs_stay_virtualized_zero() {
        // GB202 behavior must be unchanged: its own FBHUB0_PCIE_FLUSH_SYSMEM_ADDR
        // registers keep reading zero regardless of guest writes, and the GA10x
        // NISO offsets are left to hardware (unmodeled, so read falls through).
        let mut model = GuestBar0Model::new_gb202(4u64 << 30);
        assert_eq!(model.mmio_read32(REG_GB202_FBHUB_PCIE_FLUSH_LO, 0), 0);
        assert_eq!(model.mmio_read32(REG_GB202_FBHUB_PCIE_FLUSH_HI, 0), 0);

        let _ = model.mmio_write32(REG_GB202_FBHUB_PCIE_FLUSH_LO, 0xdead_beef);
        let _ = model.mmio_write32(REG_GB202_FBHUB_PCIE_FLUSH_HI, 0x1234_5678);
        assert_eq!(model.mmio_read32(REG_GB202_FBHUB_PCIE_FLUSH_LO, 0), 0);
        assert_eq!(model.mmio_read32(REG_GB202_FBHUB_PCIE_FLUSH_HI, 0), 0);

        // The GA10x NISO offsets are unmodeled on GB202: reads fall through to the
        // hardware allowlist, so the model must not claim them.
        assert!(model.mmio_read32_opt(REG_PFB_NISO_FLUSH_SYSMEM_ADDR, 0).is_none());
        assert!(model.mmio_read32_opt(REG_PFB_NISO_FLUSH_SYSMEM_ADDR_HI, 0).is_none());
    }

    #[test]
    fn nonstall_latch_while_leaf_disabled_then_enable_catches_up() {
        // (a) Real HW latches LEAF status regardless of enable. A completion raised
        // while the leaf is disabled must be latched with no MSI; a later LEAF_EN_SET
        // must deliver a catch-up MSI-X 0 and the latched bit must still be readable.
        let mut m = GuestBar0Model::new(4u64 << 30);
        // Subtree 0 top enable is set, but leaf0 enable is not (OpenRM clears leaf
        // enables while servicing interrupts).
        let _ = m.mmio_write32(REG_CPU_INTR_TOP_EN_SET_BASE, 0x0000_0001);

        // Bit 0 (GR0) raised while leaf0 disabled: latched, no MSI.
        assert!(!m.raise_nonstall_mask(0x0000_0001, 0));
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0001);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0000);

        // Enabling leaf0 bit 0 catches up: the write raises MSI-X 0 and the latched
        // bit remains readable (it was not discarded while disabled).
        assert_eq!(
            m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE, 0x0000_0001),
            GuestTrapAction::RaiseMsix0
        );
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0001);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);
    }

    #[test]
    fn nonstall_latch_while_top_disabled_then_top_enable_catches_up() {
        // (b) With the leaf enabled but the subtree top disabled, a raised bit is
        // latched (and visible in TOP status) but no MSI is injected; a subsequent
        // TOP_EN_SET must deliver a catch-up MSI-X 0.
        let mut m = GuestBar0Model::new(4u64 << 30);
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE, 0x0000_0001);

        assert!(!m.raise_nonstall_mask(0x0000_0001, 0));
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0001);
        // TOP reflects pending & enabled leaf status even with TOP_EN off.
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);

        assert_eq!(
            m.mmio_write32(REG_CPU_INTR_TOP_EN_SET_BASE, 0x0000_0001),
            GuestTrapAction::RaiseMsix0
        );
    }

    #[test]
    fn nonstall_leaf_w1c_clears_only_written_bits() {
        // (c) A guest W1C to LEAF clears only the bits it writes and must not touch
        // a completion that was newly latched after the guest read.
        let mut m = GuestBar0Model::new(4u64 << 30);
        let _ = m.mmio_write32(REG_CPU_INTR_TOP_EN_SET_BASE, 0x0000_0001);
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE, 0x0000_0007); // bits 0,1,2

        assert!(m.raise_nonstall_mask(0x0000_0005, 0)); // bits 0 and 2
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0005);

        // A new completion at bit 1 arrives while the guest is about to W1C bit 0.
        let _ = m.raise_nonstall_mask(0x0000_0002, 0);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0007);

        // Guest W1C clears only bit 0; the newly-latched bit 1 survives.
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_BASE, 0x0000_0001);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0006);
        // The surviving enabled bits keep the subtree TOP status set.
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);
    }

    #[test]
    fn nonstall_all_enabled_behavior_unchanged() {
        // (d) With leaf, subtree top, and TOP_EN all enabled (the happy path), a
        // raised completion injects and W1C clears exactly as before.
        let mut m = GuestBar0Model::new(4u64 << 30);
        let _ = m.mmio_write32(REG_CPU_INTR_TOP_EN_SET_BASE, 0x0000_0001);
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE, 0x0000_00ff);
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE + 4, 0x0000_00ff);

        assert!(m.raise_nonstall_mask(0x0000_0081, 0x0000_0081));
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0081);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4, 0), 0x0000_0081);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);

        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_BASE, 0x0000_0081);
        let _ = m.mmio_write32(REG_CPU_INTR_LEAF_BASE + 4, 0x0000_0081);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4, 0), 0);
        assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0);
    }

    #[test]
    fn gsp_vector_155_path_unchanged() {
        // (e) The GSP event vector 155 path is unchanged: it latches LEAF[4] bit 27
        // and injects MSI-X 0 regardless of the (still-zero default) leaf/top enables.
        let mut m = GuestBar0Model::new(4u64 << 30);
        assert_eq!(m.raise_gsp_event_irq(), GuestTrapAction::RaiseMsix0);
        assert_ne!(
            m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4 * 4, 0) & (1u32 << 27),
            0
        );
        assert_eq!(
            m.mmio_write32(REG_CPU_INTR_LEAF_TRIGGER, 155),
            GuestTrapAction::RaiseMsix0
        );
        assert_ne!(
            m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4 * 4, 0) & (1u32 << 27),
            0
        );
    }
}
