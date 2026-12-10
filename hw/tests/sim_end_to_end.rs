//! Userspace GA102 (`570.144`) hardware simulator, RPC codec, guest BAR0 FSM,
//! and firmware/WPR ABI encoder tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

use std::collections::{HashMap, VecDeque};

use vgpu_hw::ga102::{
    BSI_SCRATCH_14_BOOT_STAGE_3_HANDOFF, FALCON_CPUCTL_HALTED, FALCON_CPUCTL_STARTCPU,
    FALCON_HWCFG2_RISCV_PRESENT, FUSE_DEBUG_DIS_PROD_BIT, GA102_PMC_BOOT_0, GFW_BOOT_PROGRESS_OK,
    GSP_MAILBOX0_SUSPENDED, PTIMER_PLM_WRITE_BIT, REG_BSI_SECURE_SCRATCH_14,
    REG_FUSE_GSP_DEBUG_DIS, REG_GFW_BOOT_PLM, REG_GFW_BOOT_PROGRESS, REG_GSP_CPUCTL,
    REG_GSP_FALCON_OS, REG_GSP_HWCFG2, REG_GSP_MAILBOX0, REG_GSP_QUEUE_DOORBELL,
    REG_GSP_RISCV_CPUCTL, REG_PMC_BOOT_0, REG_PTIMER_PLM, REG_PTIMER_TIME_0, REG_PTIMER_TIME_1,
    REG_SEC2_CPUCTL, REG_SEC2_HWCFG2, REG_SEC2_MAILBOX0, REG_VBIOS_SCRATCH_0E, REG_WPR2_ADDR_HI,
    REG_WPR2_ADDR_LO, RISCV_CPUCTL_ACTIVE_STAT, WPR2_ADDR_VAL_SHIFT, compute_wpr_layout,
    gsp_ucode_fuse_reg, sec2_ucode_fuse_reg,
};
use vgpu_hw::guest_boot::{
    FALCON_ENGINE_RESET, GA102_PMC_BOOT_42, GuestBar0Model, GuestBootState, GuestTrapAction,
    MMU_INVALIDATE_TRIGGER_BIT, REG_CPU_INTR_LEAF_TRIGGER, REG_GSP_ENGINE, REG_GSP_MAILBOX1,
    REG_MMU_INVALIDATE, REG_VF_DOORBELL,
};
use vgpu_hw::host_boot::{
    HostBootFsm, HostBootState, SEQ_HDR_SIZE, SEQ_OP_CORE_RESUME, SEQ_OP_REG_MODIFY,
    SEQ_OP_REG_WRITE,
};
use vgpu_hw::rpc_codec::{
    ELEM_HDR_SIZE, EV_INIT_DONE, EV_RUN_CPU_SEQUENCER, FN_CONTINUATION_RECORD, FN_GSP_RM_ALLOC,
    FN_GSP_RM_CONTROL, FN_GSP_SET_SYSTEM_INFO, FN_SET_REGISTRY, FN_UNLOADING_GUEST_DRIVER,
    MAX_RPC_PAYLOAD_SINGLE, QUEUE_ELEM_SIZE, RPC_HDR_SIZE, RpcHeader, decode_record,
    encode_record, split_continuation,
};
use vgpu_hw::traits::{Clock, Dma, DmaBuf, GspQueue, HwError, Mmio};

// ---------------------------------------------------------------------------
// Simulated GA102 hardware for HostBootFsm tests
// ---------------------------------------------------------------------------

struct SimClock {
    wall_ns: u64,
    mono_us: u64,
}

impl SimClock {
    fn new() -> Self {
        Self {
            wall_ns: 0x0000_1234_5678_9abc,
            mono_us: 0,
        }
    }
}

impl Clock for SimClock {
    fn wall_time_ns(&self) -> u64 {
        self.wall_ns
    }

    fn mono_us(&self) -> u64 {
        self.mono_us
    }

    fn delay_us(&mut self, us: u64) {
        self.mono_us += us;
        self.wall_ns += us * 1_000;
    }
}

struct SimDma {
    next_id: u32,
    next_addr: u64,
    bufs: HashMap<u32, Vec<u8>>,
}

impl SimDma {
    fn new() -> Self {
        Self {
            next_id: 1,
            next_addr: 0x0001_0000_0000,
            bufs: HashMap::new(),
        }
    }
}

impl Dma for SimDma {
    fn alloc(&mut self, len: u32, align: u32) -> Result<DmaBuf, HwError> {
        let align_u64 = u64::from(align.max(1));
        let aligned = (self.next_addr + align_u64 - 1) & !(align_u64 - 1);
        let id = self.next_id;
        self.next_id += 1;
        self.next_addr = aligned + u64::from(len);
        self.bufs.insert(id, vec![0u8; len as usize]);
        Ok(DmaBuf {
            dma_addr: aligned,
            len,
            id,
        })
    }

    fn free(&mut self, buf: DmaBuf) {
        self.bufs.remove(&buf.id);
    }

    fn write(&mut self, buf: DmaBuf, off: u32, data: &[u8]) -> Result<(), HwError> {
        let mem = self.bufs.get_mut(&buf.id).ok_or(HwError::InvalidParam)?;
        let start = off as usize;
        let end = start + data.len();
        if end > mem.len() {
            return Err(HwError::BufferTooSmall);
        }
        mem[start..end].copy_from_slice(data);
        Ok(())
    }

    fn read(&self, buf: DmaBuf, off: u32, out: &mut [u8]) -> Result<(), HwError> {
        let mem = self.bufs.get(&buf.id).ok_or(HwError::InvalidParam)?;
        let start = off as usize;
        let end = start + out.len();
        if end > mem.len() {
            return Err(HwError::BufferTooSmall);
        }
        out.copy_from_slice(&mem[start..end]);
        Ok(())
    }
}

struct SimGa102Mmio {
    regs: HashMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    frts_offset: u64,
    booter_loaded: bool,
    unloading: bool,
}

impl SimGa102Mmio {
    fn new(frts_offset: u64) -> Self {
        let mut regs = HashMap::new();
        regs.insert(REG_PMC_BOOT_0, GA102_PMC_BOOT_0);
        regs.insert(REG_WPR2_ADDR_HI, 0);
        regs.insert(REG_WPR2_ADDR_LO, 0);
        regs.insert(REG_GSP_RISCV_CPUCTL, 0);
        regs.insert(REG_GFW_BOOT_PLM, 1);
        regs.insert(REG_GFW_BOOT_PROGRESS, GFW_BOOT_PROGRESS_OK);
        regs.insert(REG_GSP_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_SEC2_HWCFG2, FALCON_HWCFG2_RISCV_PRESENT);
        regs.insert(REG_FUSE_GSP_DEBUG_DIS, FUSE_DEBUG_DIS_PROD_BIT);
        regs.insert(gsp_ucode_fuse_reg(1).unwrap(), 1 << 1); // GSP fuse v=2
        regs.insert(sec2_ucode_fuse_reg(1).unwrap(), 1 << 0); // SEC2 fuse v=1
        regs.insert(REG_PTIMER_PLM, PTIMER_PLM_WRITE_BIT);
        regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
        regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
        regs.insert(0x0002_0000, 0x0000_00f0); // dummy register for SEQ REG_MODIFY
        Self {
            regs,
            writes: Vec::new(),
            frts_offset,
            booter_loaded: false,
            unloading: false,
        }
    }
}

impl Mmio for SimGa102Mmio {
    fn read32(&self, off: u32) -> u32 {
        self.regs.get(&off).copied().unwrap_or(0)
    }

    fn write32(&mut self, off: u32, val: u32) {
        self.writes.push((off, val));
        self.regs.insert(off, val);
        if (off == vgpu_hw::ga102::REG_GSP_RISCV_BCR_CTRL
            || off == vgpu_hw::ga102::REG_SEC2_RISCV_BCR_CTRL)
            && val == 0
        {
            self.regs.insert(off, vgpu_hw::ga102::RISCV_BCR_CTRL_VALID);
        }

        // Simulate GSP Falcon STARTCPU (FWSEC-FRTS vs FWSEC-SB).
        if off == REG_GSP_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
            self.regs.insert(REG_GSP_CPUCTL, FALCON_CPUCTL_HALTED);
            self.regs.insert(REG_VBIOS_SCRATCH_0E, 0);
            if !self.unloading {
                let lo_val = ((self.frts_offset >> 12) as u32) << WPR2_ADDR_VAL_SHIFT;
                self.regs.insert(REG_WPR2_ADDR_LO, lo_val);
                self.regs
                    .insert(REG_WPR2_ADDR_HI, 0x0010_0000u32 << WPR2_ADDR_VAL_SHIFT);
            }
        }

        // Simulate SEC2 Falcon STARTCPU (Booter Load, CORE_RESUME, or Booter Unload).
        if off == REG_SEC2_CPUCTL && (val & FALCON_CPUCTL_STARTCPU) != 0 {
            self.regs.insert(REG_SEC2_CPUCTL, FALCON_CPUCTL_HALTED);
            self.regs.insert(REG_SEC2_MAILBOX0, 0);
            if self.unloading {
                // Booter Unload tears WPR2 down and stops RISC-V.
                self.regs.insert(REG_WPR2_ADDR_HI, 0);
                self.regs.insert(REG_WPR2_ADDR_LO, 0);
                self.regs.insert(REG_GSP_RISCV_CPUCTL, 0);
            } else {
                // Booter Load or CORE_RESUME brings GSP RISC-V active + sets scratch14 bit 26.
                self.booter_loaded = true;
                self.regs
                    .insert(REG_GSP_RISCV_CPUCTL, RISCV_CPUCTL_ACTIVE_STAT);
                self.regs
                    .insert(REG_BSI_SECURE_SCRATCH_14, BSI_SCRATCH_14_BOOT_STAGE_3_HANDOFF);
            }
        }

        // When host writes doorbell after fn 47 during unload, mark GSP suspended.
        if off == REG_GSP_QUEUE_DOORBELL && self.unloading {
            self.regs.insert(REG_GSP_MAILBOX0, GSP_MAILBOX0_SUSPENDED);
        }
    }
}

struct SimQueue {
    tx_records: Vec<Vec<u8>>,
    rx_records: VecDeque<Vec<u8>>,
    on_unload_flag: Option<*mut bool>,
}

impl SimQueue {
    fn new() -> Self {
        Self {
            tx_records: Vec::new(),
            rx_records: VecDeque::new(),
            on_unload_flag: None,
        }
    }

    fn push_rx(&mut self, seq: u32, func: u32, rpc_result: u32, payload: &[u8]) {
        let mut buf = vec![0u8; QUEUE_ELEM_SIZE];
        let hdr = RpcHeader {
            version: vgpu_hw::rpc_codec::RPC_VERSION_3_0,
            signature: vgpu_hw::rpc_codec::RPC_SIGNATURE,
            length: (vgpu_hw::rpc_codec::RPC_HDR_SIZE + payload.len()) as u32,
            function: func,
            rpc_result,
            rpc_result_private: 0,
            sequence: seq,
            spare: 0,
        };
        let n = encode_record(seq, &hdr, payload, &mut buf).unwrap();
        buf.truncate(n);
        self.rx_records.push_back(buf);
    }
}

impl GspQueue for SimQueue {
    fn submit(&mut self, record: &[u8]) -> Result<(), HwError> {
        let (_eh, rpc, _payload) = decode_record(record)?;
        self.tx_records.push(record.to_vec());
        if rpc.function == FN_UNLOADING_GUEST_DRIVER {
            let _ = self.on_unload_flag;
        }
        Ok(())
    }

    fn poll_status(&mut self, out: &mut [u8]) -> Result<Option<usize>, HwError> {
        let Some(rec) = self.rx_records.pop_front() else {
            return Ok(None);
        };
        if rec.len() > out.len() {
            return Err(HwError::BufferTooSmall);
        }
        out[..rec.len()].copy_from_slice(&rec);
        Ok(Some(rec.len()))
    }
}

fn build_sequencer_payload() -> Vec<u8> {
    // 40-byte header: cmd_index=3 ops, reg_save_area[8] = 0, then 3 ops:
    // 1) REG_WRITE 0x0002_0004 = 0xdead_beef (payload: [op=0, addr, val] -> 12 bytes)
    // 2) REG_MODIFY 0x0002_0000 mask=0x0f val=0x05 (payload: [op=1, addr, mask, val] -> 16 bytes)
    // 3) CORE_RESUME (payload: [op=8] -> 4 bytes)
    let mut ops: Vec<u32> = Vec::new();
    ops.extend_from_slice(&[SEQ_OP_REG_WRITE, 0x0002_0004, 0xdead_beef]);
    ops.extend_from_slice(&[SEQ_OP_REG_MODIFY, 0x0002_0000, 0x0000_000f, 0x0000_0005]);
    ops.push(SEQ_OP_CORE_RESUME);

    let mut payload = vec![0u8; SEQ_HDR_SIZE + ops.len() * 4];
    payload[0..4].copy_from_slice(&((ops.len() + 1) as u32).to_le_bytes()); // bufferSizeDWord > cmdIndex
    payload[4..8].copy_from_slice(&(ops.len() as u32).to_le_bytes()); // cmdIndex = command dwords
    for (i, w) in ops.iter().enumerate() {
        let off = SEQ_HDR_SIZE + i * 4;
        payload[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    payload
}

#[test]
fn host_boot_wpr_layout_and_full_lifecycle_with_teardown() {
    let fb_24g: u64 = 24 * 1024 * 1024 * 1024;
    let layout = compute_wpr_layout(fb_24g, 0x6000, 64 * 1024 * 1024).unwrap();
    assert_eq!(layout.vga_workspace_offset, fb_24g - 0x10_0000);
    assert_eq!(layout.wpr_end & 0x1_ffff, 0);
    assert_eq!(layout.bootloader_offset & 0xfff, 0);
    assert_eq!(layout.fwimage_offset & 0xffff, 0);
    assert!(layout.wpr_heap_size >= 88 * 1024 * 1024 && layout.wpr_heap_size <= 280 * 1024 * 1024);

    let mut mmio = SimGa102Mmio::new(layout.frts_offset);
    let mut dma = SimDma::new();
    let mut clock = SimClock::new();
    let mut queue = SimQueue::new();

    let mut fsm = HostBootFsm::new();
    fsm.set_wpr_layout(layout);
    assert_eq!(fsm.check_clean_board(&mmio).unwrap(), GA102_PMC_BOOT_0);
    assert_eq!(fsm.state(), HostBootState::BoardClean);

    let staged = fsm.stage_boot_args(&mut dma, &layout).unwrap();
    let gsp_sig = fsm.step_fwsec_frts(&mut mmio, &mut clock, 1).unwrap();
    assert_eq!(gsp_sig, 1);
    assert_eq!(fsm.state(), HostBootState::FwsecFrtsDone);

    // Pre-boot RPCs: verify PTIMER hi (0x9410) written strictly before lo (0x9400).
    fsm.step_preboot_rpcs(&mut mmio, &clock, &mut queue, &[1, 2, 3, 4], &[5, 6, 7, 8])
        .unwrap();
    let ptimer_hi_pos = mmio.writes.iter().position(|&(a, _)| a == REG_PTIMER_TIME_1).unwrap();
    let ptimer_lo_pos = mmio.writes.iter().position(|&(a, _)| a == REG_PTIMER_TIME_0).unwrap();
    assert!(ptimer_hi_pos < ptimer_lo_pos);
    assert_eq!(queue.tx_records.len(), 2);
    let (_, rpc0, _) = decode_record(&queue.tx_records[0]).unwrap();
    let (_, rpc1, _) = decode_record(&queue.tx_records[1]).unwrap();
    assert_eq!(rpc0.function, FN_GSP_SET_SYSTEM_INFO);
    assert_eq!(rpc1.function, FN_SET_REGISTRY);

    // Booter Load on SEC2.
    let app_ver = 0x5701_4400;
    let sec2_sig = fsm
        .step_booter_load(&mut mmio, &mut clock, app_ver, staged.libos_args.dma_addr, 1)
        .unwrap();
    assert_eq!(sec2_sig, 0);
    assert_eq!(mmio.read32(REG_GSP_FALCON_OS), app_ver);

    // Queue CPU sequencer + INIT_DONE status messages.
    let seq_payload = build_sequencer_payload();
    queue.push_rx(1, EV_RUN_CPU_SEQUENCER, 0, &seq_payload);
    queue.push_rx(2, EV_INIT_DONE, 0, &0u32.to_le_bytes());

    fsm.step_status_until_init_done(
        &mut mmio,
        &mut clock,
        &mut queue,
        app_ver,
        staged.libos_args.dma_addr,
    )
    .unwrap();
    assert_eq!(fsm.state(), HostBootState::RmInitDone);
    assert_eq!(mmio.read32(0x0002_0004), 0xdead_beef);
    assert_eq!(mmio.read32(0x0002_0000), 0x0000_00f5);

    // Clean teardown: fn 47 -> suspend -> FWSEC-SB -> Booter Unload -> WPR2 down.
    mmio.unloading = true;
    fsm.teardown(&mut mmio, &mut clock, &mut queue).unwrap();
    assert_eq!(fsm.state(), HostBootState::TornDown);
    assert_eq!(mmio.read32(REG_WPR2_ADDR_HI), 0);
    HostBootFsm::free_boot_args(&mut dma, staged);
}

#[test]
fn host_boot_refuses_dirty_board_and_pri_sentinel() {
    let mut mmio = SimGa102Mmio::new(0x5_ffe0_0000);
    mmio.regs.insert(REG_WPR2_ADDR_HI, 0x1000);
    let mut fsm = HostBootFsm::new();
    assert_eq!(fsm.check_clean_board(&mmio), Err(HwError::DirtyBoard));

    // Clean board, but GSP ucode fuse returns PRI sentinel -> must refuse.
    let mut mmio2 = SimGa102Mmio::new(0x5_ffe0_0000);
    mmio2.regs.insert(gsp_ucode_fuse_reg(1).unwrap(), 0xbadf_6003);
    let mut clock = SimClock::new();
    let mut fsm2 = HostBootFsm::new();
    fsm2.check_clean_board(&mmio2).unwrap();
    assert_eq!(fsm2.step_fwsec_frts(&mut mmio2, &mut clock, 1), Err(HwError::PriError));
}

#[test]
fn rpc_codec_checksum_and_continuations_roundtrip() {
    let payload = [0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4];
    let hdr = RpcHeader {
        version: vgpu_hw::rpc_codec::RPC_VERSION_3_0,
        signature: vgpu_hw::rpc_codec::RPC_SIGNATURE,
        length: (vgpu_hw::rpc_codec::RPC_HDR_SIZE + payload.len()) as u32,
        function: FN_GSP_RM_ALLOC,
        rpc_result: 0,
        rpc_result_private: 0,
        sequence: 42,
        spare: 0,
    };
    let mut raw = [0u8; QUEUE_ELEM_SIZE];
    let n = encode_record(42, &hdr, &payload, &mut raw).unwrap();
    let (eh, dec_hdr, dec_pay) = decode_record(&raw[..n]).unwrap();
    assert_eq!(eh.seq_num, 42);
    assert_eq!(dec_hdr.function, FN_GSP_RM_ALLOC);
    assert_eq!(dec_pay, &payload);

    // Flipping a bit breaks checksum verification.
    raw[0x55] ^= 0x01;
    assert_eq!(decode_record(&raw[..n]), Err(HwError::BadProtocol));

    // Bidirectional large RPC (GSP_RM_CONTROL, read by _issueRpcAndWaitLarge
    // with bBidirectional=NV_TRUE) is split into a lead + continuation frames,
    // which the guest drains.  The test payload is 140 KiB (> MAX_RPC_PAYLOAD_SINGLE).
    let big = vec![0x5a_u8; 140_000];
    let chunks: Vec<_> = split_continuation(FN_GSP_RM_CONTROL, &big, true)
        .unwrap()
        .collect();
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].function, FN_GSP_RM_CONTROL);
    assert_eq!(chunks[0].data.len(), MAX_RPC_PAYLOAD_SINGLE);
    // The lead frame must report exactly the bytes it carries plus the 32-byte
    // VRPC header - never the full message length - or the guest's
    // `entryLength = min(bufSize, length)` would swallow the whole reply in the
    // lead and leave the continuations undrained (guest consumes one fewer).
    assert_eq!(
        chunks[0].rpc_length,
        u32::try_from(chunks[0].data.len()).unwrap() + u32::try_from(RPC_HDR_SIZE).unwrap()
    );
    assert_eq!(chunks[1].function, FN_CONTINUATION_RECORD);
    assert_eq!(chunks[2].function, FN_CONTINUATION_RECORD);
    let total: usize = chunks.iter().map(|c| c.data.len()).sum();
    assert_eq!(total, big.len());

    // Non-bidirectional large RPC (GSP_RM_ALLOC, sent by the single-record
    // _issueRpcAndWait) never drains continuations, so splitting it must emit
    // exactly one lead frame truncated to the per-record payload cap.
    let chunks: Vec<_> = split_continuation(FN_GSP_RM_ALLOC, &big, false)
        .unwrap()
        .collect();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].function, FN_GSP_RM_ALLOC);
    assert_eq!(chunks[0].data.len(), MAX_RPC_PAYLOAD_SINGLE);
    assert_eq!(
        chunks[0].rpc_length,
        u32::try_from(chunks[0].data.len()).unwrap() + u32::try_from(RPC_HDR_SIZE).unwrap()
    );

    // A non-bidirectional reply that fits in a single record carries it whole.
    let small = vec![0x11_u8; 1024];
    let chunks: Vec<_> = split_continuation(FN_GSP_RM_ALLOC, &small, false)
        .unwrap()
        .collect();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].function, FN_GSP_RM_ALLOC);
    assert_eq!(chunks[0].data, small.as_slice());
}

/// `GSP_MSG_QUEUE_RPC_SIZE_MAX` in `OpenRM` (`message_queue_priv.h:95`): the largest
/// single queue record the guest accepts.  `16 * 4096 - 0x30` (element header
/// size) = `65_488`.
const GUEST_MAX_RPC: usize = 16 * 4096 - ELEM_HDR_SIZE;

/// Faithful port of the `OpenRM` guest `_issueRpcLarge` SEND path, `vgpu/rpc.c`
/// lines 1834-1898.  Copies only the buffer arithmetic and returns the number of
/// `FN_CONTINUATION_RECORD` frames the guest emits (`recordCount`).  This is the
/// count the later receive path (`rpc.c:1936`) uses to decide whether to drain.
fn guest_issue_rpc_large_send_record_count(buf_size: usize) -> usize {
    let cont_cap = GUEST_MAX_RPC - RPC_HDR_SIZE; // 65_456
    let mut remaining = buf_size.saturating_sub(buf_size.min(GUEST_MAX_RPC));
    let mut record_count = 0usize;
    let mut entry = cont_cap;
    while remaining != 0 {
        if entry > remaining {
            entry = remaining;
        }
        remaining -= entry;
        record_count += 1;
    }
    record_count
}

/// Faithful port of the `OpenRM` guest `_issueRpcLarge` RECEIVE path, `vgpu/rpc.c`
/// lines 1924-1974.  `frames` are the (function, RPC length field) of each
/// posted record in queue order; `lead_fn` is the function the guest waits for on
/// the lead and `record_count` is the value computed by the SEND path above.
///
/// Returns `(records_consumed, bytes_still_missing)`.  The guest drains
/// `FN_CONTINUATION_RECORD` frames only while `remainingSize > 0` and only when
/// `bBidirectional && recordCount > 0`; a lead whose `length` field claims the
/// whole message makes `remainingSize` drop to zero here, so the guest reads the
/// lead and leaves every continuation record in the status queue (lost reply).
fn guest_issue_rpc_large_receive(
    buf_size: usize,
    lead_fn: u32,
    frames: &[(u32, usize)],
    record_count: usize,
) -> (usize, usize) {
    let mut remaining = buf_size;
    let mut consumed = 0usize;

    // (rpc.c:1924-1927) Lead: entryLength = min(bufSize, header->length).
    let (lead_func, lead_len) = frames[0];
    assert_eq!(lead_func, lead_fn);
    let entry = buf_size.min(lead_len);
    assert!(entry <= GUEST_MAX_RPC);
    remaining -= entry;
    consumed += 1;

    // (rpc.c:1936) Drain only for bidirectional RPCs that actually sent frames.
    if record_count > 0 {
        let mut i = 1usize;
        // (rpc.c:1938-1971) while (remainingSize > 0).
        while remaining > 0 && i < frames.len() {
            let (f, len) = frames[i];
            assert_eq!(f, FN_CONTINUATION_RECORD);
            let mut e = len;
            assert!(e <= GUEST_MAX_RPC);
            assert!(e >= RPC_HDR_SIZE);
            e -= RPC_HDR_SIZE;
            if e > remaining {
                e = remaining;
            }
            remaining -= e;
            consumed += 1;
            i += 1;
        }
    }

    (consumed, remaining)
}

/// Builds the split-reply (function, RPC length field) frames that the host
/// mirror of `split_continuation` would post for a control payload of `total`
/// bytes.  This mirrors `kmod/mdev_rpc.c::guest_post_split_response` after the
/// framing fix: the lead reports `lead_payload + 32` and continuations carry the
/// byte remainder chunked at `MAX_RPC_PAYLOAD_SINGLE`, with no padding frames.
fn proxy_control_reply_frames(total: usize) -> Vec<(u32, usize)> {
    let payload = vec![0u8; total];
    split_continuation(FN_GSP_RM_CONTROL, &payload, true)
        .unwrap()
        .map(|c| (c.function, c.rpc_length as usize))
        .collect()
}

#[test]
fn split_reply_framing_never_outruns_guest_receive() {
    // Denied >64K CONTROL splits must be framed so the guest's _issueRpcLarge
    // receive consumes exactly what we post: no leftover record (which would
    // desync the status queue and deliver a stale record as the next reply) and
    // no missing bytes (which would hang the guest waiting for more).
    //
    // The guest send/receive arithmetic (vgpu/rpc.c:1834-1974) is fixed by the
    // function and the declared total:
    //   - bufSize for a CONTROL = total + sizeof(rpc_message_header_v) (32).
    //   - The lead reply must carry `length = lead_payload + 32` so the guest's
    //     `remainingSize` (bufSize - entryLength) stays == total - lead > 0 and
    //     the continuation drain loop runs.
    //   - Continuations must supply exactly `total - lead` bytes.
    //
    // Sweep the full legal split range, stepping 1 near every boundary (the
    // per-record payload cap and the guest's continuation chunk size) and
    // coarsely elsewhere.

    let cap = MAX_RPC_PAYLOAD_SINGLE;
    let mut totals: Vec<usize> = Vec::new();

    // Fine sweeps: exactly at, and +-3 around, every multiple of `cap` (the
    // record cap equals the guest's continuation chunk size) and the split
    // threshold just above a full lead record.
    let mut m = 1usize;
    loop {
        let base = m * cap;
        if base > 262_144 {
            break;
        }
        let lo = base.saturating_sub(3);
        let hi = base + 3;
        for t in lo..=hi {
            if (65_457..=262_144).contains(&t) {
                totals.push(t);
            }
        }
        m += 1;
    }

    // Coarse sweep across the whole legal range as a backstop.
    let mut t = 65_457usize;
    while t <= 262_144 {
        totals.push(t);
        t += 1024;
    }

    totals.sort_unstable();
    totals.dedup();

    for &total in &totals {
        let frames = proxy_control_reply_frames(total);
        let buf_size = total + RPC_HDR_SIZE;

        // The number of continuations the guest would have sent for a request of
        // this size, which is the same count it expects to drain on receive.
        let record_count = guest_issue_rpc_large_send_record_count(buf_size);
        assert_eq!(
            record_count,
            frames.len() - 1,
            "total={total}: reply continuation count must equal the guest's recordCount"
        );

        let (consumed, remaining) =
            guest_issue_rpc_large_receive(buf_size, FN_GSP_RM_CONTROL, &frames, record_count);

        assert_eq!(
            consumed,
            frames.len(),
            "total={total}: guest must consume every posted reply record"
        );
        assert_eq!(
            remaining,
            0,
            "total={total}: guest must not be left waiting for more reply bytes"
        );
    }
}

#[test]
fn buggy_full_length_lead_leaves_one_undrained_record() {
    // Regression for the exact 96048 byte denied CONTROL split (paramsSize
    // 96024, bufSize 96080, split_total 96048).  A lead record whose `length`
    // field claims the *whole* message (96080) instead of `lead_payload + 32`
    // (65488) makes the guest's `entryLength = min(bufSize, length)` equal
    // 96080, which exceeds pRpc->maxRpcSize (65488) so _issueRpcLarge aborts
    // with NV_ERR_INVALID_STATE (vgpu/rpc.c:1927) after consuming the lead,
    // leaving the 30592 B FN_CONTINUATION_RECORD undrained in the status queue.
    let total = 96048usize;
    let buf_size = total + RPC_HDR_SIZE; // 96080
    let lead_payload = MAX_RPC_PAYLOAD_SINGLE; // 65456
    let cont_payload = total - lead_payload; // 30592

    // Old/buggy framing: lead claims the full message length.
    let buggy_lead_len = total + RPC_HDR_SIZE; // 96080
    let entry = buf_size.min(buggy_lead_len);
    assert!(
        entry > GUEST_MAX_RPC,
        "buggy lead length exceeds maxRpcSize and would hit NV_ERR_INVALID_STATE"
    );
    assert_eq!(entry, buf_size);
    let buggy_frames = [
        (FN_GSP_RM_CONTROL, buggy_lead_len),
        (FN_CONTINUATION_RECORD, cont_payload + RPC_HDR_SIZE),
    ];
    // The guest's rpcRecvPoll (rpc.c:1917) consumes the lead first (function
    // matches), THEN the entryLength check at rpc.c:1927 fails with
    // NV_ERR_INVALID_STATE before any continuation is drained.  So of the 2
    // records posted, the guest consumed exactly 1 and left 1 undrained - that
    // stale record is the "posted one more than consumed".
    let consumed = 1usize;
    let posted = buggy_frames.len();
    assert_eq!(posted, 2);
    assert_eq!(posted - consumed, 1, "one undrained record");

    // Correct framing (split_continuation + the C mirror) round-trips cleanly:
    // the lead reports lead_payload + 32 so entryLength stays within maxRpcSize
    // and the guest drains the continuation, consuming exactly what we post.
    let frames = proxy_control_reply_frames(total);
    let (consumed, remaining) =
        guest_issue_rpc_large_receive(buf_size, FN_GSP_RM_CONTROL, &frames, 1);
    assert_eq!(consumed, frames.len());
    assert_eq!(remaining, 0);
    // And the lead length field is exactly lead_payload + 32, not the total.
    assert_eq!(frames[0].1, lead_payload + RPC_HDR_SIZE);
}

#[test]
fn guest_boot_fsm_preserves_fwsec_across_riscv_reset_and_handles_traps() {
    let slice_8g: u64 = 8 * 1024 * 1024 * 1024;
    let mut bar0 = GuestBar0Model::new(slice_8g);
    assert_eq!(bar0.state(), GuestBootState::Idle);
    assert_eq!(bar0.mmio_read32(0x0000_0a00, 0), GA102_PMC_BOOT_42);

    // 1) FWSEC-FRTS kick on GSP falcon.
    assert_eq!(
        bar0.mmio_write32(REG_GSP_CPUCTL, FALCON_CPUCTL_STARTCPU),
        GuestTrapAction::None
    );
    assert_eq!(bar0.state(), GuestBootState::FwsecDone);
    assert_ne!(bar0.mmio_read32(REG_WPR2_ADDR_HI, 0), 0);

    // 2) Engine reset into RISC-V MUST preserve FwsecDone (run 4 regression guard).
    assert_eq!(
        bar0.mmio_write32(REG_GSP_ENGINE, FALCON_ENGINE_RESET),
        GuestTrapAction::None
    );
    assert_eq!(bar0.state(), GuestBootState::FwsecDone);

    // 3) Program LibOS RMARGS GPA in GSP MAILBOX0/1 and kick SEC2 Booter Load.
    let _ = bar0.mmio_write32(REG_GSP_MAILBOX0, 0x2000_1000);
    let _ = bar0.mmio_write32(REG_GSP_MAILBOX1, 0x0000_0001);
    assert_eq!(
        bar0.mmio_write32(REG_SEC2_CPUCTL, FALCON_CPUCTL_STARTCPU),
        GuestTrapAction::BooterLoaded {
            rmargs_gpa: 0x0000_0001_2000_1000
        }
    );
    assert_eq!(bar0.state(), GuestBootState::BooterDone);
    assert_ne!(bar0.mmio_read32(REG_GSP_RISCV_CPUCTL, 0) & RISCV_CPUCTL_ACTIVE_STAT, 0);

    // 4) Queue ready -> raise INIT_DONE interrupt, MMU_INVALIDATE, and VF doorbell.
    bar0.mark_queue_ready();
    assert_eq!(bar0.raise_gsp_event_irq(), GuestTrapAction::RaiseMsix0);
    assert_eq!(
        bar0.mmio_write32(REG_CPU_INTR_LEAF_TRIGGER, 1),
        GuestTrapAction::RaiseMsix0
    );
    assert_eq!(
        bar0.mmio_write32(REG_MMU_INVALIDATE, MMU_INVALIDATE_TRIGGER_BIT),
        GuestTrapAction::MmuInvalidate
    );
    assert_eq!(
        bar0.mmio_write32(REG_VF_DOORBELL, 0x00ab_cdef),
        GuestTrapAction::Doorbell { token: 0x00ab_cdef }
    );

    // 5) Teardown: GSP reset keeps WPR2 up until SEC2 Booter Unload kick.
    let _ = bar0.mmio_write32(REG_GSP_ENGINE, FALCON_ENGINE_RESET);
    assert_eq!(bar0.state(), GuestBootState::Unloading);
    assert_ne!(bar0.mmio_read32(REG_WPR2_ADDR_HI, 0), 0);
    assert_eq!(
        bar0.mmio_write32(REG_SEC2_CPUCTL, FALCON_CPUCTL_STARTCPU),
        GuestTrapAction::BooterUnloaded
    );
    assert_eq!(bar0.state(), GuestBootState::Idle);
    assert_eq!(bar0.mmio_read32(REG_WPR2_ADDR_HI, 0), 0);
}

#[test]
fn ga102_570_144_abi_encoders_and_sig_selection() {
    use vgpu_hw::fw::{booter_sig_index, encode_frts_cmd, encode_sb_cmd, fwsec_v3_sig_offset};
    use vgpu_hw::ga102::{
        GSP_FW_WPR_META_MAGIC, decode_hsfw_fuse_version,
    };
    use vgpu_hw::wpr::{
        BootloaderOffsets, DEFAULT_REGISTRY_SIZE, GSP_SYSTEM_INFO_SIZE, GspSystemInfoParams,
        WPR_META_SIZE, WprSysmemAddrs, encode_default_registry, encode_gsp_args,
        encode_gsp_fw_wpr_meta, encode_gsp_system_info, encode_libos_args,
    };

    // 1. Fuse version & signature selection on GA102 (0x3 -> fuse_ver 2)
    assert_eq!(decode_hsfw_fuse_version(0), Some(0));
    assert_eq!(decode_hsfw_fuse_version(0x3), Some(2));
    assert_eq!(decode_hsfw_fuse_version(0xbadf_6003), None);
    assert_eq!(booter_sig_index(3, 2).unwrap(), 0);
    assert_eq!(booter_sig_index(3, 0).unwrap(), 2);
    // sig_versions = 0b0101 (bits 0 and 2): fuse_ver 0 -> 0, fuse_ver 2 -> 384
    assert_eq!(fwsec_v3_sig_offset(0b0101, 0, 384, 768).unwrap(), 0);
    assert_eq!(fwsec_v3_sig_offset(0b0101, 2, 384, 768).unwrap(), 384);

    // 2. Exact 24 GiB GA102 WPR2 layout (wpr_start = wpr_heap_offset - 1 MiB)
    let fb_24g: u64 = 24 * 1024 * 1024 * 1024;
    let layout = compute_wpr_layout(fb_24g, 0x6000, 63_500_000).unwrap();
    assert_eq!(layout.wpr_heap_offset - layout.wpr_start, 1 << 20);
    assert_eq!(layout.wpr_start - layout.non_wpr_heap_offset, 1 << 20);
    assert_eq!(layout.wpr_heap_size, 129 * (1 << 20));

    // 3. Exact 256-byte GspFwWprMeta offsets
    let meta = encode_gsp_fw_wpr_meta(
        &layout,
        &WprSysmemAddrs {
            radix3_dma: 0x1_0000_0000,
            radix3_size: 63_500_000,
            bootloader_dma: 0x1_1000_0000,
            bootloader_size: 0x6000,
            signature_dma: 0x1_2000_0000,
            signature_size: 0x1000,
        },
        &BootloaderOffsets {
            code_off: 0x100,
            data_off: 0x200,
            manifest_off: 0x300,
        },
    )
    .unwrap();
    assert_eq!(meta.len(), WPR_META_SIZE);
    assert_eq!(
        u64::from_le_bytes(meta[0..8].try_into().unwrap()),
        GSP_FW_WPR_META_MAGIC
    );
    assert_eq!(u64::from_le_bytes(meta[0x70..0x78].try_into().unwrap()), layout.wpr_start);
    assert_eq!(u64::from_le_bytes(meta[0x98..0xa0].try_into().unwrap()), layout.frts_offset);
    assert_eq!(meta[0xf1], 1); // CLOCK_BOOST

    // 4. LibOS args, GSP args, FRTS/SB cmds, GspSystemInfo (928 B), Registry (1344 B)
    let mut libos = [0u8; 4096];
    encode_libos_args(0x1000, 0x2000, 0x3000, &mut libos).unwrap();
    assert_eq!(u64::from_le_bytes(libos[0..8].try_into().unwrap()), 0x004c_4f47_494e_4954);
    let mut gsp_args = [0u8; 4096];
    encode_gsp_args(0x4000, &mut gsp_args).unwrap();
    assert_eq!(u32::from_le_bytes(gsp_args[8..12].try_into().unwrap()), 129);
    assert_eq!(gsp_args[0x30], 1);

    let frts = encode_frts_cmd(layout.frts_offset);
    assert_eq!(u32::from_le_bytes(frts[32..36].try_into().unwrap()), (layout.frts_offset >> 12) as u32);
    let sb = encode_sb_cmd();
    assert_eq!(u32::from_le_bytes(sb[20..24].try_into().unwrap()), 2);

    let mut sysinfo = [0u8; GSP_SYSTEM_INFO_SIZE];
    let n_sys = encode_gsp_system_info(
        &GspSystemInfoParams {
            gpu_phys_addr: 0xf600_0000,
            gpu_phys_fb_addr: 0x3000_0000_0000,
            gpu_phys_inst_addr: 0x3006_0000_0000,
            nv_domain_bus_device_func: 0x8100,
            max_user_va: 0x7fff_ffff_f000,
            pci_device_id: 0x2204_10de,
            pci_sub_device_id: 0x403e_1458,
            pci_revision_id: 0xa1,
            cl_pdb_properties: 0x10,
            b_gpu_behind_bridge: 1,
            b_flr_supported: 1,
            chipset_l1ss_enable: 0,
            b_upstream_l0s_unsupported: 1,
            b_upstream_l1_unsupported: 0,
            upstream_address_valid: 1,
            fhb_bus_info: [0; 10],
            chipset_id_info: [0; 10],
            b_is_primary: 0,
            pcie_config_reg_link_cap: 0,
            host_page_size: 4096,
        },
        &mut sysinfo,
    )
    .unwrap();
    assert_eq!(n_sys, GSP_SYSTEM_INFO_SIZE);
    assert_eq!(u32::from_le_bytes(sysinfo[80..84].try_into().unwrap()), 0x88000);
    assert_eq!(u64::from_le_bytes(sysinfo[920..928].try_into().unwrap()), 4096);

    let mut reg = [0u8; DEFAULT_REGISTRY_SIZE];
    let n_reg = encode_default_registry(&mut reg).unwrap();
    assert_eq!(n_reg, DEFAULT_REGISTRY_SIZE);
    assert_eq!(u32::from_le_bytes(reg[0..4].try_into().unwrap()), 1344);
    assert_eq!(u32::from_le_bytes(reg[4..8].try_into().unwrap()), 36);
}

#[test]
fn guest_bar0_raise_nonstall_mask_routes_gr0_and_ce_vectors() {
    use vgpu_hw::guest_boot::{
        GuestBar0Model, GuestTrapAction, REG_CPU_INTR_LEAF_BASE, REG_CPU_INTR_LEAF_EN_SET_BASE,
        REG_CPU_INTR_TOP_BASE, REG_CPU_INTR_TOP_EN_SET_BASE,
    };

    let mut m = GuestBar0Model::new(4u64 << 30);

    // Real HW latches LEAF status regardless of the enable, so raising bit 0 (GR0)
    // / bit 7 (CE3) before the leaf/top enables latch the bits but must NOT inject.
    assert!(!m.raise_nonstall_mask(0x0000_0081, 0));
    assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0081);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0);

    // Enable subtree 0 top bit (bit 0) and leaf0 bits 0 (GR0) + 7 (CE3), plus leaf1 bit 0.
    // The top enable alone does not inject (no pending & enabled bits yet).
    assert_eq!(
        m.mmio_write32(REG_CPU_INTR_TOP_EN_SET_BASE, 0x0000_0001),
        GuestTrapAction::None
    );
    // Enabling a leaf that already has a latched completion triggers catch-up MSI.
    assert_eq!(
        m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE, 0x0000_0081),
        GuestTrapAction::RaiseMsix0
    );
    let _ = m.mmio_write32(REG_CPU_INTR_LEAF_EN_SET_BASE + 4, 0x0000_0001);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);

    // Unmasked bits raise leaf0/leaf1 and set TOP0 bit 0 (pending & enabled).
    assert!(m.raise_nonstall_mask(0x0000_0083, 0x0000_0003));
    assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0083);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4, 0), 0x0000_0003);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0x0000_0001);

    // W1C clearing leaf0 + leaf1 clears TOP0 bit 0 cleanly and leaves untouched bits.
    let _ = m.mmio_write32(REG_CPU_INTR_LEAF_BASE, 0x0000_0081);
    let _ = m.mmio_write32(REG_CPU_INTR_LEAF_BASE + 4, 0x0000_0001);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE, 0), 0x0000_0002);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_LEAF_BASE + 4, 0), 0x0000_0002);
    assert_eq!(m.mmio_read32(REG_CPU_INTR_TOP_BASE, 0), 0);
}
