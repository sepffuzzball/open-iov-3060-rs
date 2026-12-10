//! GA102 (`570.144`) GSP message-queue element framing, VRPC 3.0 header codec,
//! RM RPC metadata decoders, and continuation-record splitter.
//!
//! Strictly `#![no_std]`, zero `unsafe`, zero panics, zero heap allocation.

use crate::traits::HwError;

// ---------------------------------------------------------------------------
// Framing & protocol constants
// ---------------------------------------------------------------------------

/// Size of one GSP message queue ring element (4 KiB).
pub const QUEUE_ELEM_SIZE: usize = 4096;

/// Size of the GSP message queue element header (`0x30` bytes).
pub const ELEM_HDR_SIZE: usize = 0x30;

/// Offset of `checksum32` inside the 48-byte queue element header (`0x20`).
pub const ELEM_OFF_CHECKSUM: usize = 0x20;

/// Offset of `seqNum` inside the 48-byte queue element header (`0x24`).
pub const ELEM_OFF_SEQ_NUM: usize = 0x24;

/// Offset of `elemCount` inside the 48-byte queue element header (`0x28`).
pub const ELEM_OFF_ELEM_COUNT: usize = 0x28;

/// Size of the VRPC 3.0 header (`32` bytes).
pub const RPC_HDR_SIZE: usize = 32;

/// Combined byte offset where the RPC payload begins within a framed record.
pub const RECORD_PAYLOAD_OFF: usize = ELEM_HDR_SIZE + RPC_HDR_SIZE;

/// Maximum payload bytes fitting inside a single 4 KiB queue element (`4016`).
pub const MAX_SINGLE_ELEM_PAYLOAD: usize = QUEUE_ELEM_SIZE - RECORD_PAYLOAD_OFF;

/// VRPC header magic signature (`"VRPC"` little-endian = `0x4350_5256`).
pub const RPC_SIGNATURE: u32 = 0x4350_5256;

/// VRPC 3.0 header version (`3 << 24` = `0x0300_0000`).
pub const RPC_VERSION_3_0: u32 = 0x0300_0000;

/// Maximum RPC payload bytes transmitted in a single non-continued record
/// (`65_456`: `16 * 4096` bytes of queue elements minus the 48-byte element
/// header minus the 32-byte VRPC header).  Replies exceeding this threshold are
/// split into trailing [`FN_CONTINUATION_RECORD`] frames.
///
/// This matches the guest's `_issueRpcLarge` receive arithmetic
/// (`maxRpcSize = GSP_MSG_QUEUE_RPC_SIZE_MAX = 65_488`, so the maximum payload a
/// single record may carry is `maxRpcSize - sizeof(rpc_message_header_v)` =
/// `65_456`), and the host proxy's `VGPU_RECORD_MAX_PAYLOAD` in `kmod/mdev_rpc.c`.
pub const MAX_RPC_PAYLOAD_SINGLE: usize =
    16 * QUEUE_ELEM_SIZE - RECORD_PAYLOAD_OFF;

/// Header size of `rpc_gsp_rm_alloc_v03_00` before variable-length params.
pub const ALLOC_HDR_SIZE: usize = 32;

/// Header size of `rpc_gsp_rm_control_v03_00` before variable-length params.
pub const CTRL_HDR_SIZE: usize = 24;

/// Header size of `NVOS00_PARAMETERS` (`hRoot`, `hParent`, `hObject`) for `FREE`.
pub const FREE_HDR_SIZE: usize = 12;

// ---------------------------------------------------------------------------
// Named GSP RPC function & event numbers (570.144)
// ---------------------------------------------------------------------------

/// `NV_VGPU_MSG_FUNCTION_SET_GUEST_SYSTEM_INFO` (`1`).
pub const FN_SET_GUEST_SYSTEM_INFO: u32 = 1;

/// `NV_VGPU_MSG_FUNCTION_ALLOC_MEMORY` (`4`).
pub const FN_ALLOC_MEMORY: u32 = 4;

/// `NV_VGPU_MSG_FUNCTION_FREE` (`10`).
pub const FN_FREE: u32 = 10;

/// `NV_VGPU_MSG_FUNCTION_DUP_OBJECT` (`21`).
pub const FN_DUP_OBJECT: u32 = 21;

/// `NV_VGPU_MSG_FUNCTION_UNLOADING_GUEST_DRIVER` (`47`).
pub const FN_UNLOADING_GUEST_DRIVER: u32 = 47;

/// `NV_VGPU_MSG_FUNCTION_SET_PAGE_DIRECTORY` (`54`).
pub const FN_SET_PAGE_DIRECTORY: u32 = 54;

/// `NV_VGPU_MSG_FUNCTION_GET_GSP_STATIC_INFO` (`65`).
pub const FN_GET_GSP_STATIC_INFO: u32 = 65;

/// `NV_VGPU_MSG_FUNCTION_UPDATE_BAR_PDE` (`70`).
pub const FN_UPDATE_BAR_PDE: u32 = 70;

/// `NV_VGPU_MSG_FUNCTION_CONTINUATION_RECORD` (`71`).
pub const FN_CONTINUATION_RECORD: u32 = 71;

/// `NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO` (`72`).
pub const FN_GSP_SET_SYSTEM_INFO: u32 = 72;

/// `NV_VGPU_MSG_FUNCTION_SET_REGISTRY` (`73`).
pub const FN_SET_REGISTRY: u32 = 73;

/// `NV_VGPU_MSG_FUNCTION_GSP_RM_CONTROL` (`76`).
pub const FN_GSP_RM_CONTROL: u32 = 76;

/// `NV_VGPU_MSG_FUNCTION_UNSET_PAGE_DIRECTORY` (`79`).
pub const FN_UNSET_PAGE_DIRECTORY: u32 = 79;

/// `NV_VGPU_MSG_FUNCTION_GSP_RM_ALLOC` (`103`).
pub const FN_GSP_RM_ALLOC: u32 = 103;

/// First asynchronous GSP->CPU event function number (`0x1000`).
pub const EV_FIRST: u32 = 0x1000;

/// `NV_VGPU_MSG_EVENT_GSP_INIT_DONE` (`0x1001`).
pub const EV_INIT_DONE: u32 = 0x1001;

/// `NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER` (`0x1002`).
pub const EV_RUN_CPU_SEQUENCER: u32 = 0x1002;

/// `NV_VGPU_MSG_EVENT_POST_EVENT` (`0x1003`).
pub const EV_POST_EVENT: u32 = 0x1003;

/// `NV_VGPU_MSG_EVENT_OS_ERROR_LOG` (`0x1006`).
pub const EV_OS_ERROR_LOG: u32 = 0x1006;

/// `NV_VGPU_MSG_EVENT_GSP_POST_NOCAT_RECORD` (`0x1020`).
pub const EV_NOCAT: u32 = 0x1020;

// ---------------------------------------------------------------------------
// Little-endian byte slice helpers (panic-free, zero indexing)
// ---------------------------------------------------------------------------

/// Reads a little-endian `u32` from `buf` at byte offset `off`, returning
/// `None` if `off..off+4` is out of bounds.
#[must_use]
pub fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = buf.get(off..end)?;
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// Writes a little-endian `u32` into `buf` at byte offset `off`.
pub fn write_le_u32(buf: &mut [u8], off: usize, val: u32) -> Result<(), HwError> {
    let end = off.checked_add(4).ok_or(HwError::BufferTooSmall)?;
    let slice = buf.get_mut(off..end).ok_or(HwError::BufferTooSmall)?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

// ---------------------------------------------------------------------------
// Queue element header & XOR checksum32
// ---------------------------------------------------------------------------

/// Decoded 48-byte (`0x30`) GSP message queue element header.
///
/// Layout:
/// - `0x00..0x20`: auth tag / AAD (zeroed in unauthenticated mode)
/// - `0x20..0x24`: `checksum` (XOR checksum32 over 8-byte-aligned words)
/// - `0x24..0x28`: `seq_num` (monotonic queue sequence number)
/// - `0x28..0x2c`: `elem_count` (number of 4 KiB ring elements occupied)
/// - `0x2c..0x30`: reserved (zero)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElemHeader {
    /// XOR checksum32 covering `[0x20..]` with the checksum field itself zeroed.
    pub checksum: u32,
    /// Monotonic queue sequence number.
    pub seq_num: u32,
    /// Number of 4 KiB queue elements spanned by this record.
    pub elem_count: u32,
}

impl ElemHeader {
    /// Encodes the 48-byte element header into `dst[..0x30]`, zeroing all
    /// reserved / auth bytes.
    pub fn encode(self, dst: &mut [u8]) -> Result<(), HwError> {
        let hdr = dst.get_mut(..ELEM_HDR_SIZE).ok_or(HwError::BufferTooSmall)?;
        hdr.fill(0);
        write_le_u32(hdr, ELEM_OFF_CHECKSUM, self.checksum)?;
        write_le_u32(hdr, ELEM_OFF_SEQ_NUM, self.seq_num)?;
        write_le_u32(hdr, ELEM_OFF_ELEM_COUNT, self.elem_count)?;
        Ok(())
    }

    /// Decodes a 48-byte element header from `src[..0x30]`.
    pub fn decode(src: &[u8]) -> Result<Self, HwError> {
        if src.len() < ELEM_HDR_SIZE {
            return Err(HwError::BadProtocol);
        }
        let checksum = read_le_u32(src, ELEM_OFF_CHECKSUM).ok_or(HwError::BadProtocol)?;
        let seq_num = read_le_u32(src, ELEM_OFF_SEQ_NUM).ok_or(HwError::BadProtocol)?;
        let elem_count = read_le_u32(src, ELEM_OFF_ELEM_COUNT).ok_or(HwError::BadProtocol)?;
        if elem_count == 0 {
            return Err(HwError::BadProtocol);
        }
        Ok(Self {
            checksum,
            seq_num,
            elem_count,
        })
    }
}

/// Computes the raw 32-bit folded XOR checksum over 8-byte-aligned little-endian
/// words in `bytes` (zero-padding any trailing partial 8-byte word).
#[must_use]
pub fn compute_checksum32_raw(bytes: &[u8]) -> u32 {
    let mut acc: u64 = 0;
    let chunks = bytes.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
            acc ^= u64::from_le_bytes(arr);
        }
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 8];
        if let Some(dst) = tail.get_mut(..rem.len()) {
            dst.copy_from_slice(rem);
        }
        acc ^= u64::from_le_bytes(tail);
    }
    fold_u64_xor32(acc)
}

/// Computes the GSP message-queue element XOR checksum32 over `record`.
///
/// Follows the OpenRM `570.144` convention: covers bytes starting at
/// [`ELEM_OFF_CHECKSUM`] (`0x20`) in 8-byte-aligned little-endian words while
/// treating the 4-byte `checksum` slot (`0x20..0x24`) as zero, so callers can
/// both stamp outgoing records and verify incoming records in place without
/// copying or mutating the buffer.
#[must_use]
pub fn compute_elem_checksum32(record: &[u8]) -> u32 {
    let Some(body) = record.get(ELEM_OFF_CHECKSUM..) else {
        return 0;
    };
    let mut acc: u64 = 0;

    // First 8-byte word spans [0x20..0x28]: mask out checksum [0x20..0x24].
    let mut first = [0u8; 8];
    let first_len = body.len().min(8);
    if let (Some(src), Some(dst)) = (body.get(..first_len), first.get_mut(..first_len)) {
        dst.copy_from_slice(src);
    }
    if let Some(csum_slot) = first.get_mut(..4) {
        csum_slot.fill(0);
    }
    acc ^= u64::from_le_bytes(first);

    if let Some(rest) = body.get(8..) {
        let chunks = rest.chunks_exact(8);
        let rem = chunks.remainder();
        for chunk in chunks {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                acc ^= u64::from_le_bytes(arr);
            }
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            if let Some(dst) = tail.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
            }
            acc ^= u64::from_le_bytes(tail);
        }
    }

    fold_u64_xor32(acc)
}

#[inline]
const fn fold_u64_xor32(acc: u64) -> u32 {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = acc.to_le_bytes();
    let lo = u32::from_le_bytes([b0, b1, b2, b3]);
    let hi = u32::from_le_bytes([b4, b5, b6, b7]);
    lo ^ hi
}

// ---------------------------------------------------------------------------
// 32-byte VRPC 3.0 header
// ---------------------------------------------------------------------------

/// 32-byte NVIDIA VRPC 3.0 message header (`rpc_message_header_v03_00`).
///
/// Wire layout (little-endian):
/// - `0x00`: `version` (`0x0300_0000`)
/// - `0x04`: `signature` (`0x4350_5256`, `"VRPC"`)
/// - `0x08`: `length` (32 + payload bytes)
/// - `0x0c`: `function`
/// - `0x10`: `rpc_result`
/// - `0x14`: `rpc_result_private`
/// - `0x18`: `sequence`
/// - `0x1c`: `spare`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcHeader {
    /// Header version (`RPC_VERSION_3_0 = 0x0300_0000`).
    pub version: u32,
    /// Magic signature (`RPC_SIGNATURE = 0x4350_5256`).
    pub signature: u32,
    /// Total RPC length in bytes, including this 32-byte header.
    pub length: u32,
    /// RPC function or asynchronous event number.
    pub function: u32,
    /// Transport / RPC status code (`0` = `NV_OK`).
    pub rpc_result: u32,
    /// Private status detail.
    pub rpc_result_private: u32,
    /// Caller-assigned RPC sequence number.
    pub sequence: u32,
    /// Reserved spare word.
    pub spare: u32,
}

/// `NV_VGPU_MSG_RESULT_RPC_PENDING` (`0xffff_ffff`), written into outgoing TX
/// `rpc_result` and `rpc_result_private` fields per `570.144` OpenRM.
pub const RPC_RESULT_PENDING: u32 = 0xffff_ffff;

/// Constructs a valid VRPC 3.0 header for `function` with `payload_len`
/// payload bytes and `sequence`. Returns `None` if `payload_len + 32`
/// overflows `u32`.
impl RpcHeader {
    /// Constructs a valid VRPC 3.0 header for `function` with `payload_len`
    /// payload bytes and `sequence`. Returns `None` if `payload_len + 32`
    /// overflows `u32`.
    #[must_use]
    pub fn new(function: u32, payload_len: u32, sequence: u32) -> Option<Self> {
        let hdr_size = u32::try_from(RPC_HDR_SIZE).ok()?;
        let length = payload_len.checked_add(hdr_size)?;
        Some(Self {
            version: RPC_VERSION_3_0,
            signature: RPC_SIGNATURE,
            length,
            function,
            rpc_result: 0,
            rpc_result_private: 0,
            sequence,
            spare: 0,
        })
    }

    /// Constructs a host->GSP TX VRPC 3.0 header matching `570.144` OpenRM:
    /// `rpc_result = rpc_result_private = RPC_RESULT_PENDING (0xffff_ffff)`,
    /// `sequence = 0` (transport sequence lives in `ElemHeader::seq_num`).
    #[must_use]
    pub fn new_tx(function: u32, payload_len: u32) -> Option<Self> {
        let hdr_size = u32::try_from(RPC_HDR_SIZE).ok()?;
        let length = payload_len.checked_add(hdr_size)?;
        Some(Self {
            version: RPC_VERSION_3_0,
            signature: RPC_SIGNATURE,
            length,
            function,
            rpc_result: RPC_RESULT_PENDING,
            rpc_result_private: RPC_RESULT_PENDING,
            sequence: 0,
            spare: 0,
        })
    }

    /// Returns the payload byte count claimed by this header (`length - 32`),
    /// or `None` if `length < 32`.
    #[must_use]
    pub const fn payload_len(&self) -> Option<u32> {
        self.length.checked_sub(32)
    }

    /// Encodes the 32-byte VRPC 3.0 header into `dst[..32]`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<(), HwError> {
        if dst.len() < RPC_HDR_SIZE {
            return Err(HwError::BufferTooSmall);
        }
        write_le_u32(dst, 0x00, self.version)?;
        write_le_u32(dst, 0x04, self.signature)?;
        write_le_u32(dst, 0x08, self.length)?;
        write_le_u32(dst, 0x0c, self.function)?;
        write_le_u32(dst, 0x10, self.rpc_result)?;
        write_le_u32(dst, 0x14, self.rpc_result_private)?;
        write_le_u32(dst, 0x18, self.sequence)?;
        write_le_u32(dst, 0x1c, self.spare)?;
        Ok(())
    }

    /// Decodes and validates a 32-byte VRPC 3.0 header from `src[..32]`.
    ///
    /// Rejects wrong signature, wrong version, or `length < 32` with
    /// [`HwError::BadProtocol`].
    pub fn decode(src: &[u8]) -> Result<Self, HwError> {
        if src.len() < RPC_HDR_SIZE {
            return Err(HwError::BadProtocol);
        }
        let version = read_le_u32(src, 0x00).ok_or(HwError::BadProtocol)?;
        let signature = read_le_u32(src, 0x04).ok_or(HwError::BadProtocol)?;
        let length = read_le_u32(src, 0x08).ok_or(HwError::BadProtocol)?;
        let function = read_le_u32(src, 0x0c).ok_or(HwError::BadProtocol)?;
        let rpc_result = read_le_u32(src, 0x10).ok_or(HwError::BadProtocol)?;
        let rpc_result_private = read_le_u32(src, 0x14).ok_or(HwError::BadProtocol)?;
        let sequence = read_le_u32(src, 0x18).ok_or(HwError::BadProtocol)?;
        let spare = read_le_u32(src, 0x1c).ok_or(HwError::BadProtocol)?;

        if version != RPC_VERSION_3_0 || signature != RPC_SIGNATURE || length < 32 {
            return Err(HwError::BadProtocol);
        }

        Ok(Self {
            version,
            signature,
            length,
            function,
            rpc_result,
            rpc_result_private,
            sequence,
            spare,
        })
    }
}

// ---------------------------------------------------------------------------
// Whole-record framing (element header + VRPC header + payload)
// ---------------------------------------------------------------------------

/// Computes how many 4 KiB queue elements are needed for a record carrying
/// `payload_len` bytes after the 48-byte element header and 32-byte RPC header.
#[must_use]
pub fn record_elem_count(payload_len: usize) -> Option<u32> {
    let total = RECORD_PAYLOAD_OFF.checked_add(payload_len)?;
    let round = QUEUE_ELEM_SIZE.checked_sub(1)?;
    let elems = total.checked_add(round)?.checked_div(QUEUE_ELEM_SIZE)?;
    u32::try_from(elems).ok()
}

/// Encodes a complete 4 KiB-aligned GSP queue record into `out`, returning the
/// total encoded byte length (`elem_count * 4096`).
///
/// Zero-pads trailing element bytes and stamps `elem_count`, `seq_num`, and
/// `checksum32`.
pub fn encode_record(
    seq_num: u32,
    rpc_hdr: &RpcHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, HwError> {
    if rpc_hdr.version != RPC_VERSION_3_0 || rpc_hdr.signature != RPC_SIGNATURE {
        return Err(HwError::BadProtocol);
    }
    let elem_count = record_elem_count(payload.len()).ok_or(HwError::BufferTooSmall)?;
    let elem_count_usize = usize::try_from(elem_count).map_err(|_| HwError::BufferTooSmall)?;
    let total_bytes = elem_count_usize
        .checked_mul(QUEUE_ELEM_SIZE)
        .ok_or(HwError::BufferTooSmall)?;
    let payload_end = RECORD_PAYLOAD_OFF
        .checked_add(payload.len())
        .ok_or(HwError::BufferTooSmall)?;

    let record_buf = out.get_mut(..total_bytes).ok_or(HwError::BufferTooSmall)?;
    record_buf.fill(0);

    let rpc_dst = record_buf
        .get_mut(ELEM_HDR_SIZE..RECORD_PAYLOAD_OFF)
        .ok_or(HwError::BufferTooSmall)?;
    rpc_hdr.encode(rpc_dst)?;

    let payload_dst = record_buf
        .get_mut(RECORD_PAYLOAD_OFF..payload_end)
        .ok_or(HwError::BufferTooSmall)?;
    payload_dst.copy_from_slice(payload);

    let elem_hdr = ElemHeader {
        checksum: 0,
        seq_num,
        elem_count,
    };
    elem_hdr.encode(record_buf)?;

    let checksum = compute_elem_checksum32(record_buf);
    write_le_u32(record_buf, ELEM_OFF_CHECKSUM, checksum)?;

    Ok(total_bytes)
}

/// Decodes and checksum-verifies a framed GSP queue record, returning
/// `(ElemHeader, RpcHeader, payload_slice)`.
///
/// For records whose RPC `length` spans continuations, `payload_slice` holds
/// the bytes present in this record (clamped to `raw.len() - 0x50`).
pub fn decode_record(raw: &[u8]) -> Result<(ElemHeader, RpcHeader, &[u8]), HwError> {
    if raw.len() < RECORD_PAYLOAD_OFF {
        return Err(HwError::BadProtocol);
    }
    let elem = ElemHeader::decode(raw)?;
    let rpc_slice = raw
        .get(ELEM_HDR_SIZE..RECORD_PAYLOAD_OFF)
        .ok_or(HwError::BadProtocol)?;
    let rpc = RpcHeader::decode(rpc_slice)?;
    let rpc_len_usize = usize::try_from(rpc.length).map_err(|_| HwError::BadProtocol)?;
    let record_len = ELEM_HDR_SIZE
        .checked_add(rpc_len_usize)
        .ok_or(HwError::BadProtocol)?;
    let aligned_len = record_len
        .checked_add(7)
        .ok_or(HwError::BadProtocol)?
        & !7usize;
    let csum_slice = raw
        .get(..aligned_len.min(raw.len()))
        .ok_or(HwError::BadProtocol)?;
    let expected_csum = compute_elem_checksum32(csum_slice);
    if elem.checksum != expected_csum {
        return Err(HwError::BadProtocol);
    }
    let claimed_payload = usize::try_from(rpc.payload_len().ok_or(HwError::BadProtocol)?)
        .map_err(|_| HwError::BadProtocol)?;
    let avail = raw.len().saturating_sub(RECORD_PAYLOAD_OFF);
    let take = claimed_payload.min(avail);
    let end = RECORD_PAYLOAD_OFF
        .checked_add(take)
        .ok_or(HwError::BadProtocol)?;
    let payload = raw
        .get(RECORD_PAYLOAD_OFF..end)
        .ok_or(HwError::BadProtocol)?;
    Ok((elem, rpc, payload))
}

// ---------------------------------------------------------------------------
// Decoded RM RPC metadata helpers (ALLOC, CONTROL, FREE)
// ---------------------------------------------------------------------------

/// Decoded 32-byte header of `FN_GSP_RM_ALLOC` (`103`, `rpc_gsp_rm_alloc_v03_00`).
///
/// Variable-length class allocation parameters start at payload offset `32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GspRmAllocMeta {
    /// Client handle (`hClient`, offset `0`).
    pub h_client: u32,
    /// Parent object handle (`hParent`, offset `4`).
    pub h_parent: u32,
    /// Newly allocated object handle (`hObject`, offset `8`).
    pub h_object: u32,
    /// NV class ID (`hClass`, offset `12`).
    pub h_class: u32,
    /// RM status code (`status`, offset `16`).
    pub status: u32,
    /// Parameter byte count (`paramsSize`, offset `20`).
    pub params_size: u32,
}

impl GspRmAllocMeta {
    /// Decodes `GspRmAllocMeta` from the start of an RPC payload (`>= 32` B).
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < ALLOC_HDR_SIZE {
            return None;
        }
        Some(Self {
            h_client: read_le_u32(payload, 0)?,
            h_parent: read_le_u32(payload, 4)?,
            h_object: read_le_u32(payload, 8)?,
            h_class: read_le_u32(payload, 12)?,
            status: read_le_u32(payload, 16)?,
            params_size: read_le_u32(payload, 20)?,
        })
    }

    /// Encodes `GspRmAllocMeta` into `dst[..32]`, zeroing trailing header bytes
    /// (`24..32`).
    pub fn encode(&self, dst: &mut [u8]) -> Result<(), HwError> {
        let hdr = dst.get_mut(..ALLOC_HDR_SIZE).ok_or(HwError::BufferTooSmall)?;
        hdr.fill(0);
        write_le_u32(hdr, 0, self.h_client)?;
        write_le_u32(hdr, 4, self.h_parent)?;
        write_le_u32(hdr, 8, self.h_object)?;
        write_le_u32(hdr, 12, self.h_class)?;
        write_le_u32(hdr, 16, self.status)?;
        write_le_u32(hdr, 20, self.params_size)?;
        Ok(())
    }

    /// Returns the parameter bytes present in `payload` starting at offset `32`,
    /// bounded by `self.params_size`.
    #[must_use]
    pub fn params_slice<'a>(&self, payload: &'a [u8]) -> &'a [u8] {
        let Some(after) = payload.get(ALLOC_HDR_SIZE..) else {
            return &[];
        };
        let Ok(psz) = usize::try_from(self.params_size) else {
            return after;
        };
        let take = after.len().min(psz);
        after.get(..take).unwrap_or(&[])
    }
}

/// Decoded 24-byte header of `FN_GSP_RM_CONTROL` (`76`, `rpc_gsp_rm_control_v03_00`).
///
/// Variable-length control parameters start at payload offset `24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GspRmControlMeta {
    /// Client handle (`hClient`, offset `0`).
    pub h_client: u32,
    /// Target object handle (`hObject`, offset `4`).
    pub h_object: u32,
    /// Control command ID (`cmd`, offset `8`).
    pub cmd: u32,
    /// RM status code (`status`, offset `12`).
    pub status: u32,
    /// Parameter byte count (`paramsSize`, offset `16`).
    pub params_size: u32,
    /// Control flags word (`flags`, offset `20`).
    pub flags: u32,
}

impl GspRmControlMeta {
    /// Decodes `GspRmControlMeta` from the start of an RPC payload (`>= 24` B).
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < CTRL_HDR_SIZE {
            return None;
        }
        Some(Self {
            h_client: read_le_u32(payload, 0)?,
            h_object: read_le_u32(payload, 4)?,
            cmd: read_le_u32(payload, 8)?,
            status: read_le_u32(payload, 12)?,
            params_size: read_le_u32(payload, 16)?,
            flags: read_le_u32(payload, 20)?,
        })
    }

    /// Encodes `GspRmControlMeta` into `dst[..24]`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<(), HwError> {
        let hdr = dst.get_mut(..CTRL_HDR_SIZE).ok_or(HwError::BufferTooSmall)?;
        write_le_u32(hdr, 0, self.h_client)?;
        write_le_u32(hdr, 4, self.h_object)?;
        write_le_u32(hdr, 8, self.cmd)?;
        write_le_u32(hdr, 12, self.status)?;
        write_le_u32(hdr, 16, self.params_size)?;
        write_le_u32(hdr, 20, self.flags)?;
        Ok(())
    }

    /// Returns the parameter bytes present in `payload` starting at offset `24`,
    /// bounded by `self.params_size`.
    #[must_use]
    pub fn params_slice<'a>(&self, payload: &'a [u8]) -> &'a [u8] {
        let Some(after) = payload.get(CTRL_HDR_SIZE..) else {
            return &[];
        };
        let Ok(psz) = usize::try_from(self.params_size) else {
            return after;
        };
        let take = after.len().min(psz);
        after.get(..take).unwrap_or(&[])
    }
}

/// Decoded 12-byte handle triple of `FN_FREE` (`10`, `NVOS00_PARAMETERS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GspFreeMeta {
    /// Root client handle (`hRoot`, offset `0`).
    pub h_root: u32,
    /// Parent object handle (`hParent`, offset `4`).
    pub h_parent: u32,
    /// Object handle to free (`hObject`, offset `8`).
    pub h_object: u32,
}

impl GspFreeMeta {
    /// Decodes `GspFreeMeta` from the start of a `FN_FREE` payload (`>= 12` B).
    #[must_use]
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < FREE_HDR_SIZE {
            return None;
        }
        Some(Self {
            h_root: read_le_u32(payload, 0)?,
            h_parent: read_le_u32(payload, 4)?,
            h_object: read_le_u32(payload, 8)?,
        })
    }

    /// Encodes `GspFreeMeta` into `dst[..12]`.
    pub fn encode(self, dst: &mut [u8]) -> Result<(), HwError> {
        let hdr = dst.get_mut(..FREE_HDR_SIZE).ok_or(HwError::BufferTooSmall)?;
        write_le_u32(hdr, 0, self.h_root)?;
        write_le_u32(hdr, 4, self.h_parent)?;
        write_le_u32(hdr, 8, self.h_object)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Continuation splitting (> MAX_RPC_PAYLOAD_SINGLE B replies into
// FN_CONTINUATION_RECORD chunks)
// ---------------------------------------------------------------------------

/// One frame produced by [`ContinuationSplitter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContinuationChunk<'a> {
    /// RPC function ID for this frame: the original function for chunk `0`,
    /// or [`FN_CONTINUATION_RECORD`] (`71`) for chunks `1..`.
    pub function: u32,
    /// Value for `RpcHeader.length`: `32 + data.len()` on the lead frame (the
    /// bytes actually carried by that frame, NOT the whole message), and
    /// `32 + data.len()` on each continuation chunk.  The guest's
    /// `_issueRpcLarge` receive computes `entryLength = min(bufSize, length)` on
    /// the lead, so a lead that claims the full message length would make the
    /// guest's `remainingSize` reach zero and skip draining the continuations.
    pub rpc_length: u32,
    /// Payload slice carried in this frame (`<= MAX_RPC_PAYLOAD_SINGLE` bytes).
    pub data: &'a [u8],
    /// Zero-based chunk index (`0` = lead frame, `1+` = continuation frames).
    pub index: u32,
}

/// Zero-allocation iterator splitting a reply payload exceeding
/// [`MAX_RPC_PAYLOAD_SINGLE`] bytes into a lead frame plus
/// [`FN_CONTINUATION_RECORD`] (`71`) continuation chunks.
///
/// When `bidirectional` is false the iterator yields only the lead frame: the
/// guest's receive path for non-bidirectional large RPCs (e.g.
/// [`FN_GSP_RM_ALLOC`]) never drains continuation frames, so emitting them would
/// desync the guest status-queue sequence.  The lead is truncated to
/// [`MAX_RPC_PAYLOAD_SINGLE`] bytes, matching the host's single-record echo.
#[derive(Debug, Clone)]
pub struct ContinuationSplitter<'a> {
    orig_function: u32,
    total_rpc_len: u32,
    remaining: &'a [u8],
    index: u32,
    done: bool,
    bidirectional: bool,
}

/// Returns how many framed records are required to send `payload_len` bytes
/// with a per-record cap of [`MAX_RPC_PAYLOAD_SINGLE`]. Always `>= 1`.
#[must_use]
pub fn continuation_chunk_count(payload_len: usize) -> Option<usize> {
    if payload_len == 0 {
        return Some(1);
    }
    let round = MAX_RPC_PAYLOAD_SINGLE.checked_sub(1)?;
    payload_len
        .checked_add(round)?
        .checked_div(MAX_RPC_PAYLOAD_SINGLE)
}

/// Returns whether a denied >64K split reply for `function` is bidirectional.
///
/// The OpenRM guest receive path decides whether to drain continuation frames
/// per function at `_issueRpcLarge` (vgpu/rpc.c): `GSP_RM_CONTROL` is issued
/// through `_issueRpcAndWaitLarge(..., NV_TRUE)` and always drains its
/// continuations, whereas `GSP_RM_ALLOC` goes through the single-record
/// `_issueRpcAndWait` and never does.  The decision is not carried in the
/// request, so it is determined solely by the function ID.
#[must_use]
pub fn split_is_bidirectional(function: u32) -> bool {
    function == FN_GSP_RM_CONTROL
}

/// Creates a [`ContinuationSplitter`] for an RPC message with `function` and
/// `payload`.  When `bidirectional` is false only the lead record is produced
/// (see [`split_is_bidirectional`]).
///
/// Fails with [`HwError::InvalidParam`] if `32 + payload.len()` does not fit
/// in `u32`.
pub fn split_continuation(
    function: u32,
    payload: &[u8],
    bidirectional: bool,
) -> Result<ContinuationSplitter<'_>, HwError> {
    let payload_u32 = u32::try_from(payload.len()).map_err(|_| HwError::InvalidParam)?;
    let hdr_u32 = u32::try_from(RPC_HDR_SIZE).map_err(|_| HwError::InvalidParam)?;
    let total_rpc_len = payload_u32
        .checked_add(hdr_u32)
        .ok_or(HwError::InvalidParam)?;
    Ok(ContinuationSplitter {
        orig_function: function,
        total_rpc_len,
        remaining: payload,
        index: 0,
        done: false,
        bidirectional,
    })
}

impl<'a> Iterator for ContinuationSplitter<'a> {
    type Item = ContinuationChunk<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let idx = self.index;
        if !self.bidirectional {
            // Non-bidirectional large RPCs read only the lead record; never emit
            // continuation frames.  Truncate the lead to the per-record payload cap
            // (the caller's reassembly buffer is overwritten in place by the guest).
            self.done = true;
            let end = self.remaining.len().min(MAX_RPC_PAYLOAD_SINGLE);
            let data = self.remaining.get(..end)?;
            let dlen = u32::try_from(data.len()).ok()?;
            let hdr = u32::try_from(RPC_HDR_SIZE).ok()?;
            let len = dlen.checked_add(hdr)?;
            return Some(ContinuationChunk {
                function: self.orig_function,
                rpc_length: len,
                data,
                index: 0,
            });
        }
        if self.remaining.is_empty() {
            self.done = true;
            if idx == 0 {
                return Some(ContinuationChunk {
                    function: self.orig_function,
                    rpc_length: self.total_rpc_len,
                    data: &[],
                    index: 0,
                });
            }
            return None;
        }

        let take = self.remaining.len().min(MAX_RPC_PAYLOAD_SINGLE);
        let (head, tail) = self.remaining.split_at_checked(take)?;
        self.remaining = tail;
        self.index = idx.saturating_add(1);
        if self.remaining.is_empty() {
            self.done = true;
        }

        let (function, rpc_length) = if idx == 0 {
            // LEAD frame: report exactly the bytes this frame carries plus the
            // 32-byte VRPC header, NEVER the whole message length.  The guest's
            // _issueRpcLarge receive reads `entryLength = min(bufSize, length)`
            // for the lead; a full-message `length` would consume the entire
            // reply in the lead and leave the continuation frames undrained.
            let lead_u32 = u32::try_from(head.len()).ok()?;
            let hdr_u32 = u32::try_from(RPC_HDR_SIZE).ok()?;
            let len = lead_u32.checked_add(hdr_u32)?;
            (self.orig_function, len)
        } else {
            let chunk_u32 = u32::try_from(head.len()).ok()?;
            let hdr_u32 = u32::try_from(RPC_HDR_SIZE).ok()?;
            let len = chunk_u32.checked_add(hdr_u32)?;
            (FN_CONTINUATION_RECORD, len)
        };

        Some(ContinuationChunk {
            function,
            rpc_length,
            data: head,
            index: idx,
        })
    }
}
