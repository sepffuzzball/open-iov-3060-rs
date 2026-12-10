// SPDX-License-Identifier: MIT
/*
 * mdev_rpc.c - Guest queue parser, GSP proxy kthread, RPC forwarding callbacks, and golden context capture.
 */

#include "vgpu_rs_mdev_internal.h"

/* Denied (>64K) split RPC reassembly: cap on the guest-declared params size we
 * are willing to buffer, and the maximum payload bytes that fit in a single
 * status-queue record the guest's _issueRpcLarge receive path will accept
 * (16 * 4KiB elements minus the 48-byte element header minus the 32-byte VRPC
 * header).  Replies larger than VGPU_RECORD_MAX_PAYLOAD must be echoed with
 * FN_CONTINUATION_RECORD frames, mirroring _issueRpcLarge. */
#define VGPU_SPLIT_MAX_BUFSZ        (256u << 10)
#define VGPU_RECORD_MAX_PAYLOAD     (16u * GSPRM_ELEM_SIZE - GSPRM_RECORD_PAYLOAD_OFF)
#define VGPU_SPLIT_MAX_RECS         8u

static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped);
static u32 mdev_remap_handle_in(struct vgpu_rs_mdev *m, u32 gh);
static bool mdev_rpc_dispatch_allowed(struct vgpu_rs_mdev *m);

DEFINE_MUTEX(g_singleton_lock);
struct vgpu_singleton_slot g_sgl_0afe;
struct vgpu_singleton_slot g_sgl_0a9f;
bool g_golden_ctx_done;
bool g_golden_quarantined; /* firmware-visible buffers kept allocated until unload (Astra R3 #11) */
u32 g_golden_owner_vm_id;
DEFINE_MUTEX(g_golden_lock);
/* Golden context capture buffer IDs: 9 = ctx header, 10 = zcull/pm, 11 = main ctx */
struct vgpu_golden_buf g_golden_bufs[3];

/* -------------------------------------------------------------------------
 * Guest RAM queue buffer helpers (via vfio_dma_rw + non-contiguous PTEs)
 * ------------------------------------------------------------------------- */

static int guest_q_rw(struct vgpu_rs_mdev *m, u64 q_off, void *buf,
		      size_t len, bool write)
{
	u8 *p = buf;
	size_t done = 0;

	if (!m->q_ptes || !m->q_pte_count || atomic_read(&m->open_count) <= 0)
		return -ENODEV;

	while (done < len) {
		u64 cur = q_off + done;
		u32 pte_idx = (u32)(cur >> 12);
		u32 pg_off = (u32)(cur & 0xfffu);
		size_t chunk = min_t(size_t, len - done, 0x1000u - pg_off);
		u64 gpa;
		int rc;

		if (pte_idx >= m->q_pte_count)
			return -ERANGE;
		gpa = (m->q_ptes[pte_idx] & ~0xfffULL) + pg_off;
		rc = vfio_dma_rw(&m->vdev, gpa, p + done, chunk, write);
		if (rc)
			return rc;
		done += chunk;
	}
	return 0;
}

/* OpenRM guest-side large-RPC receive path (_issueRpcLarge, vgpu/rpc.c:1814-1974)
 * consumes FN_CONTINUATION_RECORD (71) frames only when the originating
 * issueRpc...Large call passed bBidirectional=NV_TRUE, and that decision is made
 * strictly per function inside OpenRM, not carried in the request:
 *   - GSP_RM_CONTROL (76) always issues via _issueRpcAndWaitLarge(..., NV_TRUE)
 *     (vgpu/rpc.c:9954): the guest drains its continuation records.
 *   - GSP_RM_ALLOC (103) always issues via the single-record _issueRpcAndWait
 *     (vgpu/rpc.c:10125), which reads only the lead record and never drains
 *     continuations; echoing continuations for it desyncs the guest status-queue
 *     sequence (GspMsgQueueReceiveStatus "Bad sequence number").
 * The mdev only ever sees these two functions as denied >64K splits, so the rule
 * is deterministic per function and requires no request-field parsing. */
static bool vgpu_split_is_bidirectional(u32 fn)
{
	return fn == RPC_FN_GSP_RM_CONTROL;
}

/* Block until the guest status ring advertises at least `need` free elements.
 * Returns 0 once space is available, or an abort code: -EINTR when the proxy
 * kthread or the VM is being stopped/teardown (the queue will not be written
 * again), -EIO if reading the guest read-pointer fails, -EINVAL if the guest
 * read-pointer is out of range.  The wait is indefinite (backpressure) rather
 * than a fixed retry count; a single ratelimited warning is emitted if we are
 * still waiting after 1 s, carrying the need/free slot counts. */
static int vgpu_status_wait_space(struct vgpu_rs_mdev *m, u32 need)
{
	bool logged = false;
	ktime_t start = ktime_get();

	for (;;) {
		__le32 srp_le = 0;
		u32 srp, used, free_slots;

		if (kthread_should_stop())
			return -EINTR;
		if (!READ_ONCE(m->queue_linked) || !m->rpc_frame_buf)
			return -EINTR;
		if (READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen))
			return -EINTR;
		if (!mdev_rpc_dispatch_allowed(m))
			return -EINTR;

		if (guest_q_rw(m, m->q_cmd_off + 0x20u, &srp_le, 4, false))
			return -EIO;
		srp = le32_to_cpu(srp_le);
		if (srp >= m->q_stat_mc)
			return -EINVAL;
		used = (m->q_stat_wp >= srp) ? (m->q_stat_wp - srp)
					     : (m->q_stat_mc - srp + m->q_stat_wp);
		free_slots = (m->q_stat_mc - 1u) - used;
		if (free_slots >= need)
			return 0;

		if (!logged &&
		    ktime_to_ms(ktime_sub(ktime_get(), start)) > 1000u) {
			pr_warn_ratelimited("vgpu_rs[vm%u]: status queue full (need=%u free=%u mc=%u)\n",
					    m->vm_id, need, free_slots, m->q_stat_mc);
			logged = true;
		}
		usleep_range(500, 1000);
	}
}

static int guest_post_status_record(struct vgpu_rs_mdev *m, u32 function,
				    u32 rpc_result, u32 rpc_seq,
				    const void *payload, size_t payload_len)
{
	size_t total_len = 0;
	u32 elem_count, i;
	u32 wp, seq;
	int rc;

	if (!READ_ONCE(m->queue_linked) || !m->rpc_frame_buf)
		return -ENODEV;

	/* Keep status delivery independent of BAR1 programming on error/quarantine paths;
	 * on normal success replies, put optional BAR1 sync behind hardware admission (Astra R8 #4, R11 #10). */
	if (rpc_result == 0u && mdev_bar1_needs_sync(m) &&
	    READ_ONCE(m->bar2_pd3e) && !READ_ONCE(m->bar1_revoked)) {
		bool admitted;

		mutex_lock(&m->chan_lock);
		admitted = mdev_hw_admitted_locked(m);
		if (admitted)
			m->active_doorbells++;
		mutex_unlock(&m->chan_lock);
		if (admitted) {
			(void)mdev_sync_bar1_hw(m, NULL);
			mutex_lock(&m->chan_lock);
			if (m->active_doorbells > 0u)
				m->active_doorbells--;
			if (m->active_doorbells == 0u)
				wake_up_all(&m->doorbell_wq);
			mutex_unlock(&m->chan_lock);
		}
	}

	/* Stage the write cursor + sequence in locals so a failed writePtr publish
	 * can never leave the producer state inconsistent (matches the batch path in
	 * guest_post_status_records()). */
	wp = m->q_stat_wp;
	seq = m->q_stat_seq;

	rc = vgpu_rpc_encode_reply(seq, function, rpc_result, rpc_seq,
				   payload, payload_len,
				   m->rpc_frame_buf, VGPU_RX_BUF_SIZE,
				   &total_len);
	if (rc != VGPU_OK) {
		pr_err("vgpu_rs[vm%u]: encode reply fn=%u len=%zu failed rc=%d\n",
		       m->vm_id, function, payload_len, rc);
		return rc;
	}
	elem_count = (u32)(total_len / GSPRM_ELEM_SIZE);
	if (!elem_count || elem_count >= m->q_stat_mc)
		return -EMSGSIZE;

	/* Block until the guest has consumed enough of the status ring to accept
	 * this record (SWAP_RX: guest status rp is at q_cmd_off + 0x20, Astra #18).
	 * This is real backpressure: a transiently-full queue is awaited rather than
	 * timing out after a fixed retry count. */
	rc = vgpu_status_wait_space(m, elem_count);
	if (rc)
		return rc;

	for (i = 0; i < elem_count; i++) {
		u32 slot = (wp + i) % m->q_stat_mc;
		u64 off = m->q_stat_off + m->q_entry_off +
			  (u64)slot * GSPRM_ELEM_SIZE;
		rc = guest_q_rw(m, off, m->rpc_frame_buf + (size_t)i * GSPRM_ELEM_SIZE,
				GSPRM_ELEM_SIZE, true);
		if (rc)
			return rc;
	}
	wp = (wp + elem_count) % m->q_stat_mc;
	seq++;

	/* Publish writePtr into status queue TX header (+0x10) */
	{
		__le32 wp_le = cpu_to_le32(wp);
		rc = guest_q_rw(m, m->q_stat_off + 0x10u, &wp_le, 4, true);
		if (rc) {
			/* A failed publication makes the ring state uncertain; stop using
			 * the queue rather than risk overwriting unconsumed slots (same as
			 * the batch path). */
			pr_err("vgpu_rs[vm%u]: status writePtr publish failed rc=%d (marking queue broken)\n",
			       m->vm_id, rc);
			WRITE_ONCE(m->queue_linked, false);
			return rc;
		}
	}

	/* Commit the staged write cursor + sequence only after publication. */
	m->q_stat_wp = wp;
	m->q_stat_seq = seq;

	/* Raise GSP event IRQ (vector 155) + signal MSI-X */
	{
		unsigned long flags;
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_raise_gsp_irq(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}
	mdev_inject_irq(m, 0);
	return 0;
}

/* -------------------------------------------------------------------------
 * Denied (>64K) split RPC echo: reassemble the guest's request payload and
 * post a correctly framed LARGE reply the guest's _issueRpcLarge can consume.
 *
 * Guest framing invariants (derived from OpenRM _issueRpcLarge, rpc.c):
 *  - A >64K split's lead record always fills a record exactly, so its decoded
 *    payload length equals VGPU_RECORD_MAX_PAYLOAD (16 * 4KiB - 0x30 - 0x20).
 *  - The declared RM params total is header + paramsSize:
 *        FN_GSP_RM_CONTROL (76): 24 + paramsSize (paramsSize at payload+16)
 *        FN_GSP_RM_ALLOC   (103): 32 + paramsSize (paramsSize at payload+20)
 *  - Continuation records carry FN_CONTINUATION_RECORD (71).  The guest does NOT
 *    assign a reliable per-continuation VRPC header `sequence` (only
 *    _rpcSendMessage_VGPUGSP writes it, and the message-queue transport leaves
 *    it stale).  The per-record transport sequence is the queue element seqNum
 *    (GspMsgQueueSendCommand, message_queue_cpu.c:470), which increments by
 *    exactly 1 per record; a sync split is issued under the RPC lock, so the
 *    lead and its continuations are contiguous in the queue (lead_qseq + k).
 *  - We never forward these to GSP; we echo the guest's own reassembled params
 *    and patch the RM status field to NV_ERR_NOT_SUPPORTED (0x56).
 *  - Chunk payload per frame is VGPU_RECORD_MAX_PAYLOAD (never MAX_RPC_PAYLOAD_
 *    SINGLE), otherwise the guest's fixed recordCount is under-supplied.
 * ------------------------------------------------------------------------- */

static u32 split_record_elems(size_t payload_len)
{
	size_t e = (GSPRM_RECORD_PAYLOAD_OFF + payload_len + GSPRM_ELEM_SIZE - 1u) /
		   GSPRM_ELEM_SIZE;
	return (u32)(e ? e : 1u);
}

/* Returns true and stores `hdr + ps` (the declared RM params size) in `*out` if
 * the addition does not overflow. */
static bool vgpu_split_total_from(u32 hdr, u32 ps, size_t *out)
{
	size_t total;

	if (check_add_overflow((size_t)hdr, (size_t)ps, &total))
		return false;
	*out = total;
	return true;
}

/* Lazy (re)allocate the per-mdev reassembly buffer to `need` bytes, capped at
 * VGPU_SPLIT_MAX_BUFSZ.  Returns 0 on success (or if the requested size exceeds
 * the cap, in which case the caller falls back to the legacy single-record
 * behavior); -ENOMEM only on allocation failure. */
static int guest_split_buf_ensure(struct vgpu_rs_mdev *m, size_t need)
{
	if (need > VGPU_SPLIT_MAX_BUFSZ)
		return -EOVERFLOW;
	if (m->split_buf && m->split_cap >= need)
		return 0;
	{
		u8 *nbuf = kvmalloc(need, GFP_KERNEL | __GFP_ZERO);
		if (!nbuf)
			return -ENOMEM;
		kvfree(m->split_buf);
		m->split_buf = nbuf;
		m->split_cap = need;
	}
	return 0;
}

/* Reset the split-RPC state and zero the transaction region so stale bytes from
 * a previous request or a previous VM can never leak out of a reply.  Called on
 * VFIO (re)open and on any split abort. */
void vgpu_split_state_reset(struct vgpu_rs_mdev *m)
{
	size_t zero_n = m->split_total;

	if (m->split_buf) {
		if (zero_n > m->split_cap)
			zero_n = m->split_cap;
		if (zero_n)
			memset(m->split_buf, 0, zero_n);
	}
	m->split_fn = 0;
	m->split_seq = 0;
	m->split_qseq = 0;
	m->split_obs_qseq = 0;
	m->split_cmd = 0;
	m->split_total = 0;
	m->split_filled = 0;
	m->split_cont = 0;
	m->split_overflow = false;
}

/* Free the per-mdev reassembly buffer (mdev release). */
void vgpu_split_release(struct vgpu_rs_mdev *m)
{
	kvfree(m->split_buf);
	m->split_buf = NULL;
	m->split_cap = 0;
}

/* Abort an in-flight split RPC that did not complete: reset the reassembly state
 * and, if a valid lead was seen, reply to the pending lead with a single error
 * status record (NV_ERR_INVALID_ARGUMENT = 0x1f) so the guest's
 * _issueRpcLarge lead response returns instead of the connection hanging.  A
 * bidirectional split may still time out if the guest waits for its continuation
 * frames, but that is strictly better than silently dropping the outstanding
 * lead.  `reason` is a ratelimited log tag. */
static void vgpu_split_abort(struct vgpu_rs_mdev *m, const char *reason)
{
	if (m->split_total > 0 && m->split_filled < m->split_total) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: aborting split RPC fn=%u cmd=0x%08x total=%zu filled=%zu cont=%u seq=%u exp=%u (%s)\n",
				    m->vm_id, m->split_fn, m->split_cmd,
				    m->split_total, m->split_filled, m->split_cont,
				    m->split_obs_qseq, m->split_qseq + m->split_cont + 1u,
				    reason);
		guest_post_status_record(m, m->split_fn, 0x1fu, m->split_seq,
					 m->split_hdr, 24);
	}
	vgpu_split_state_reset(m);
}

/* Complete setup of a just-detected split lead: allocate/lazy-resize the
 * per-mdev reassembly buffer (capped at VGPU_SPLIT_MAX_BUFSZ), zero the
 * transaction region, copy the lead payload bytes, and patch the RM status field
 * to NV_ERR_NOT_SUPPORTED (0x56).  Sets `split_overflow` on OOM or when the
 * declared total exceeds the cap; the caller then posts the legacy 24-byte
 * single-record reply on completion.  The lead is always full (a >64K split
 * spills past a single record), so `payload_len == VGPU_RECORD_MAX_PAYLOAD`. */
static void vgpu_split_begin_buf(struct vgpu_rs_mdev *m, u32 fn,
				 size_t payload_len, size_t expected_pl)
{
	if (expected_pl <= VGPU_SPLIT_MAX_BUFSZ) {
		int src = guest_split_buf_ensure(m, expected_pl);
		if (src) {
			m->split_overflow = true;
			pr_warn_ratelimited("vgpu_rs[vm%u]: split buf alloc failed rc=%d fn=%u total=%zu\n",
					    m->vm_id, src, fn, expected_pl);
		}
	} else {
		m->split_overflow = true;
		pr_info_ratelimited("vgpu_rs[vm%u]: split RPC over %u KiB cap fn=%u cmd=0x%08x total=%zu (legacy 24B reply)\n",
				    m->vm_id, VGPU_SPLIT_MAX_BUFSZ >> 10, fn,
				    m->split_cmd, expected_pl);
	}

	if (!m->split_overflow && m->split_buf) {
		size_t lead = payload_len;

		/* Zero the transaction region so stale bytes from a previous request
		 * or a previous VM can never leak out of a reply. */
		memset(m->split_buf, 0, min_t(size_t, m->split_total, m->split_cap));
		if (lead > m->split_cap)
			lead = m->split_cap;
		memcpy(m->split_buf, m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF, lead);
		/* Patch the RM status field (CONTROL offset 12, ALLOC offset 16). */
		if (fn == RPC_FN_GSP_RM_CONTROL && m->split_cap >= 16)
			put_unaligned_le32(0x56u, m->split_buf + 12);
		else if (fn == RPC_FN_GSP_RM_ALLOC && m->split_cap >= 20)
			put_unaligned_le32(0x56u, m->split_buf + 16);
		m->split_filled = lead;
	} else {
		/* Legacy single-record reply carries the patched header only. */
		if (fn == RPC_FN_GSP_RM_CONTROL) {
			put_unaligned_le32(0x56u, m->split_hdr + 12);
			put_unaligned_le32(0u, m->split_hdr + 16);
		} else if (fn == RPC_FN_GSP_RM_ALLOC) {
			put_unaligned_le32(0x56u, m->split_hdr + 16);
		}
		m->split_filled = payload_len;
	}

	pr_info("vgpu_rs[vm%u]: draining split >64K RPC fn=%u cmd=0x%08x pl=%zu exp=%zu rem=%zu\n",
		m->vm_id, fn, m->split_cmd, payload_len, m->split_total,
		m->split_total - m->split_filled);
}

/* A single framed status record for the split reply (lead or continuation). */
struct split_reply_rec {
	u32 function;
	u32 rpc_result;
	u32 rpc_seq;
	const void *payload;
	size_t payload_len;
};

/* Pure plan for a multi-record status reply: given the batch records, the base
 * sequence and write cursor, and the ring size, compute the per-record seqNum
 * stamps, the total element count, and the final write cursor + sequence, so the
 * encode/write loop in guest_post_status_records() only reproduces a
 * precomputed, invariant-true plan.
 *
 * INVARIANT (why this exists): the guest consumes exactly ONE rxSeqNum per
 * status record (message_queue_cpu.c GspMsgQueueReceiveStatus) and orders
 * replies by that seqNum, so record i MUST be stamped seq_base + i - never a
 * gap like S, S+2 - and the producer MUST commit q_stat_seq = seq_base + n.
 * There is no `seq + i` offset here: the base sequence is advanced by exactly 1
 * per record, giving S, S+1, ..., S+n-1.  The write cursor MUST advance by the
 * SUM of the per-record element counts (ring-wrapped) - i.e. by the number of
 * elements actually written, never by the record count - otherwise the reply
 * overwrites unconsumed slots or leaves a hole. */
static void split_reply_seq_plan(u32 seq_base, u32 wp_base, u32 ring,
				 const struct split_reply_rec *recs, int n,
				 u32 *seq_stamps, size_t *total_elems,
				 u32 *wp_out, u32 *seq_out)
{
	u32 wp = wp_base;
	u32 seq = seq_base;
	size_t total = 0;
	int i;

	for (i = 0; i < n; i++) {
		u32 ec = split_record_elems(recs[i].payload_len);
		seq_stamps[i] = seq;		/* S, S+1, ..., S+n-1 */
		seq = seq + 1u;
		wp = (wp + ec) % ring;		/* advance by actual elements */
		total += ec;
	}
	*total_elems = total;
	*wp_out = wp;
	*seq_out = seq;
}

/* Post `n` status records in order, atomically with respect to ring space: the
 * total element count is checked against the guest's read pointer before any
 * record is written, so a full queue never produces a partial multi-record
 * reply.  The write cursor and sequence counter are staged in locals and only
 * committed to persistent state after the writePtr publication succeeds; if a
 * batch is partially written before a failure the queue is marked broken so the
 * poll loop stops using it (follows guest_post_status_record() plus the
 * existing queue-failure handling). */
static int guest_post_status_records(struct vgpu_rs_mdev *m,
				     const struct split_reply_rec *recs, int n)
{
	size_t total_elems = 0;
	bool wrote_any = false;
	u32 wp = m->q_stat_wp;
	u32 seq_stamps[VGPU_SPLIT_MAX_RECS];
	u32 plan_wp, plan_seq;
	int i;
	int rc = 0;

	if (!READ_ONCE(m->queue_linked) || !m->rpc_frame_buf)
		return -ENODEV;

	/* Plan the whole batch pure (one rxSeqNum per record; write cursor by the
	 * SUM of element counts) before touching the ring, so a multi-record reply
	 * can never be stamped with a gap (S, S+2) or advance the cursor by the
	 * record count instead of the element count. */
	split_reply_seq_plan(m->q_stat_seq, wp, (u32)m->q_stat_mc,
			     recs, n, seq_stamps, &total_elems,
			     &plan_wp, &plan_seq);
	if (!total_elems || total_elems >= (size_t)m->q_stat_mc)
		return -EMSGSIZE;

	/* Backpressure: block until the guest status ring has room for the whole
	 * batch, aborting only if the kthread/VM is stopping (so a transiently-full
	 * queue is never turned into a dropped reply). */
	rc = vgpu_status_wait_space(m, (u32)total_elems);
	if (rc)
		return rc;

	/* Encode + write each record in order, then publish the writePtr once.
	 * The write cursor is advanced by the ACTUAL encoded element count, which
	 * must equal the planned per-record count or the reply fragments. */
	for (i = 0; i < n; i++) {
		size_t total_len = 0;
		u32 elem_count, j;

		rc = vgpu_rpc_encode_reply(seq_stamps[i],
					   recs[i].function, recs[i].rpc_result,
					   recs[i].rpc_seq, recs[i].payload,
					   recs[i].payload_len, m->rpc_frame_buf,
					   VGPU_RX_BUF_SIZE, &total_len);
		if (rc != VGPU_OK) {
			pr_err("vgpu_rs[vm%u]: encode split reply #%d fn=%u len=%zu failed rc=%d\n",
			       m->vm_id, i, recs[i].function, recs[i].payload_len, rc);
			break;
		}
		elem_count = (u32)(total_len / GSPRM_ELEM_SIZE);
		if (!elem_count || elem_count >= m->q_stat_mc) {
			rc = -EMSGSIZE;
			break;
		}
		if (elem_count != split_record_elems(recs[i].payload_len)) {
			pr_err("vgpu_rs[vm%u]: split reply #%d element-count mismatch (encoded=%u planned=%u)\n",
			       m->vm_id, i, elem_count,
			       split_record_elems(recs[i].payload_len));
			rc = -EMSGSIZE;
			break;
		}
		for (j = 0; j < elem_count; j++) {
			u32 slot = (wp + j) % m->q_stat_mc;
			u64 off = m->q_stat_off + m->q_entry_off +
				  (u64)slot * GSPRM_ELEM_SIZE;
			rc = guest_q_rw(m, off,
					m->rpc_frame_buf + (size_t)j * GSPRM_ELEM_SIZE,
					GSPRM_ELEM_SIZE, true);
			if (rc)
				break;
			wrote_any = true;
		}
		if (rc)
			break;
		wp = (wp + elem_count) % m->q_stat_mc;
	}
	if (rc) {
		/* A partially written batch with an unpublished writePtr makes the
		 * ring state uncertain; stop using the queue rather than risk
		 * overwriting slots the guest has not yet consumed. */
		if (wrote_any) {
			pr_err("vgpu_rs[vm%u]: split reply write failed mid-batch rc=%d (marking queue broken)\n",
			       m->vm_id, rc);
			m->queue_linked = false;
		}
		return rc;
	}

	{
		__le32 wp_le = cpu_to_le32(plan_wp);
		rc = guest_q_rw(m, m->q_stat_off + 0x10u, &wp_le, 4, true);
		if (rc) {
			pr_err("vgpu_rs[vm%u]: split reply writePtr publish failed rc=%d (marking queue broken)\n",
			       m->vm_id, rc);
			m->queue_linked = false;
			return rc;
		}
	}

	/* Commit staged write cursor + sequence counter only after publication.
	 * plan_seq == m->q_stat_seq + n, so the guest sees a contiguous S..S+n-1
	 * series and the next reply continues at S+n; plan_wp equals the loop's
	 * staged cursor because both advance by the sum of the element counts. */
	m->q_stat_wp = plan_wp;
	m->q_stat_seq = plan_seq;

	{
		unsigned long flags;
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_raise_gsp_irq(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}
	mdev_inject_irq(m, 0);
	return 0;
}

/* Post the LARGE error reply for a denied split RPC: a lead record carrying the
 * original function/sequence/rpc_result.  For bidirectional functions this is
 * followed by the FN_CONTINUATION_RECORD (71) records carrying the remaining
 * reassembled bytes, exactly as the guest's _issueRpcLarge receive path
 * reconstructs them; for the single-record functions (GSP_RM_ALLOC) the lead is
 * the whole reply, since the guest never drains continuations.  Only bytes
 * actually written for the current transaction (split_filled) are echoed, never
 * stale data. */
static int guest_post_split_response(struct vgpu_rs_mdev *m,
				     u32 function, u32 rpc_seq)
{
	struct split_reply_rec recs[VGPU_SPLIT_MAX_RECS];
	size_t total = m->split_filled;
	size_t lead, remain, off, total_elems = 0;
	bool bidirectional = vgpu_split_is_bidirectional(function);
	int n = 0;

	if (m->split_overflow || !m->split_buf || !total) {
		/* >256 KiB (or no buffer / OOM): fall back to the legacy single
		 * 24-byte status record.  The guest may time out, but that is the
		 * pre-existing behavior for oversized split submissions. */
		return guest_post_status_record(m, function, 0x56u, rpc_seq,
						m->split_hdr, 24);
	}

	lead = (total < VGPU_RECORD_MAX_PAYLOAD) ? total : VGPU_RECORD_MAX_PAYLOAD;
	/* The guest's _issueRpcLarge receive path (rpc.c:1900-1974) matches reply
	 * records by function (the original fn for the lead, 71 for continuations)
	 * and never inspects the VRPC header `sequence`; it only walks the record
	 * lengths to reconstruct the payload.  So the lead echoes the guest's own
	 * header sequence while continuations carry 0 - both are accepted.  The
	 * element seqNum (assigned by guest_post_status_records as q_stat_seq + i)
	 * is what the guest's queue receive side orders responses by. */
	recs[n].function = function;
	recs[n].rpc_result = 0x56u;
	recs[n].rpc_seq = rpc_seq;
	recs[n].payload = m->split_buf;
	recs[n].payload_len = lead;
	n++;
	total_elems += split_record_elems(lead);

	if (bidirectional) {
		/* The guest's _issueRpcLarge receive path (rpc.c:1924-1974) reads the
		 * lead with `entryLength = min(bufSize, length)` (the lead's `length`
		 * is `lead_payload + sizeof(header)`, never the whole message), then
		 * drains FN_CONTINUATION_RECORD frames in `while (remainingSize > 0)`,
		 * each contributing `length - sizeof(header)` bytes.  `bufSize` for a
		 * CONTROL is `total + sizeof(header)`, so `remainingSize` after the
		 * lead is exactly `total - lead`.  We must therefore emit precisely
		 * `total - lead` bytes of continuation payload, chunked at
		 * VGPU_RECORD_MAX_PAYLOAD, and NEVER an empty frame the guest would not
		 * read: the drain count is a pure function of the byte remainder, not of
		 * how many continuation records the request carried (split_cont). */
		remain = total - lead;
		off = lead;
		while (remain > 0 && n < VGPU_SPLIT_MAX_RECS) {
			size_t chunk = (remain < VGPU_RECORD_MAX_PAYLOAD) ?
				       remain : VGPU_RECORD_MAX_PAYLOAD;
			recs[n].function = RPC_FN_CONTINUATION;
			recs[n].rpc_result = 0x56u;
			recs[n].rpc_seq = 0;
			recs[n].payload = m->split_buf + off;
			recs[n].payload_len = chunk;
			n++;
			total_elems += split_record_elems(chunk);
			off += chunk;
			remain -= chunk;
		}
	}

	/* A batch that can never fit in the guest's status ring (need >= ring
	 * size) is dropped in favour of a single-record error reply. */
	if (total_elems >= (size_t)m->q_stat_mc) {
		pr_warn_ratelimited("vgpu_rs[vm%u]: split reply batch (elems=%zu mc=%u) can never fit; using single-record reply\n",
				    m->vm_id, total_elems, m->q_stat_mc);
		return guest_post_status_record(m, function, 0x56u, rpc_seq,
						m->split_hdr, 24);
	}

	pr_info_ratelimited("vgpu_rs[vm%u]: denied split RPC fn=%u cmd=0x%08x total=%zu -> %u records (%s)\n",
			    m->vm_id, function, m->split_cmd, total,
			    (u32)n, bidirectional ? "bidirectional" : "single-record");

	return guest_post_status_records(m, recs, n);
}

bool guest_free_all_root_clients(struct vgpu_rs_mdev *m)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 *snap;
	bool all_ok = true;
	bool freed_any_root = false;
	bool had_untracked = false;
	bool root_ambig = false;
	u32 i;

	snap = kcalloc(ARRAY_SIZE(m->root_clients), sizeof(u32), GFP_KERNEL);
	if (!snap)
		return false;

	/* Snapshot root_clients and unresolved-ownership flags under chan_lock -> pin_lock
	 * so an empty root list NEVER masquerades as confirmed cleanup when an ambiguous
	 * root/object allocation may still exist in firmware (PR #4 M2). */
	mutex_lock(&m->chan_lock);
	memcpy(snap, m->root_clients, sizeof(m->root_clients));
	mutex_lock(&m->pin_lock);
	root_ambig = m->root_alloc_ambiguous;
	had_untracked = m->rpc_alloc_untracked;
	mutex_unlock(&m->pin_lock);
	mutex_unlock(&m->chan_lock);

	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		u32 hc = snap[i];
		if (hc) {
			int rc = vgpu_rs_host_free_object(d, hc, hc, hc);
			pr_info("vgpu_rs[vm%u]: freed guest root client 0x%08x rc=%d\n",
				m->vm_id, hc, rc);
			if (rc != 0) {
				all_ok = false;
				mutex_lock(&m->chan_lock);
				WRITE_ONCE(m->teardown_quarantined, true);
				mutex_unlock(&m->chan_lock);
				if (rc == -ETIMEDOUT)
					break;
				continue;
			}
			freed_any_root = true;
			mutex_lock(&m->chan_lock);
			if (m->root_clients[i] == hc)
				m->root_clients[i] = 0;
			/* Confirmed host Root FREE of `hc` destroys every child channel under
			 * `hc` on firmware: promote ONLY unresolved shadows owned by `hc`! */
			{
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    usc->owner_host_root == hc) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
					}
				}
				mdev_note_unresolved_shadow_stats_locked(m);
			}
			mutex_unlock(&m->chan_lock);
		}
	}
	kfree(snap);
	{
		bool still_unresolved = false;
		mutex_lock(&m->chan_lock);
		still_unresolved = !list_empty(&m->shadow_unresolved_free);
		mutex_unlock(&m->chan_lock);
		if (root_ambig || still_unresolved || (had_untracked && !freed_any_root))
			all_ok = false;
	}
	if (all_ok && vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_ROOT_FREE_FAIL)) {
		/* Real roots were already freed on firmware; withhold confirmation to
		 * exercise VM-local isolation -> PF-stop escalation cleanly. */
		all_ok = false;
	}
	if (all_ok) {
		mutex_lock(&m->chan_lock);
		m->root_client_count = 0;
		mutex_unlock(&m->chan_lock);
		/* Confirmed ordinary root teardown released every firmware object of this VM,
		 * so clear any stale ambiguous ALLOC recovery record for session restart (Astra R10). */
		mutex_lock(&m->pin_lock);
		m->rpc_alloc_untracked = false;
		mutex_unlock(&m->pin_lock);
	}

	mutex_lock(&m->map_lock);
	if (m->hmap)
		vgpu_handlemap_purge_owner(m->hmap, m->vm_id, m->generation);
	if (m->tmap)
		vgpu_tokenmap_purge_owner(m->tmap, m->vm_id, m->generation);
	mutex_unlock(&m->map_lock);

	/* Ordinary guest root cleanup NEVER forces release of firmware-visible
	 * PF golden capture DMA (`force_hw_stopped=false` retains any `fw_visible`
	 * slot until `vgpu_rs_mdev_release_golden` confirms PF stop, Astra R5 #11). */
	mutex_lock(&g_golden_lock);
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (all_ok && !g_golden_quarantined) {
			mdev_golden_reset_unlocked(m->parent, false);
		} else {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
			g_golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: root cleanup failed or golden quarantined — retaining PF buffers until confirmed FW stop\n",
				m->vm_id);
		}
	}
	mutex_unlock(&g_golden_lock);
	return all_ok;
}

/* Helper: release PF-owned golden capture buffers under g_golden_lock.
 * When `force_hw_stopped` is false, any buffer previously made visible to GSP
 * firmware (`fw_visible == true`) is NEVER freed (Astra R4 #11). */
static void mdev_golden_reset_unlocked(struct vgpu_rs_dev *d, bool force_hw_stopped)
{
	u32 gk;
	bool any_retained = false;

	for (gk = 0; gk < 3u; gk++) {
		kvfree(g_golden_bufs[gk].data);
		g_golden_bufs[gk].data = NULL;
		g_golden_bufs[gk].snap_len = 0;
		g_golden_bufs[gk].nz_dw = 0;

		if (!force_hw_stopped && g_golden_bufs[gk].fw_visible &&
		    (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)) {
			g_golden_quarantined = true;
			any_retained = true;
			continue;
		}
		if (g_golden_bufs[gk].pf_cpu && d && d->pdev)
			dma_free_coherent(&d->pdev->dev, g_golden_bufs[gk].pf_sz,
					  g_golden_bufs[gk].pf_cpu,
					  g_golden_bufs[gk].pf_dma);
		if (g_golden_bufs[gk].pf_vram_pa && g_golden_bufs[gk].pf_sz && d)
			(void)vgpu_rs_phys_vram_zero(d, g_golden_bufs[gk].pf_vram_pa,
						     g_golden_bufs[gk].pf_sz);
		memset(&g_golden_bufs[gk], 0, sizeof(g_golden_bufs[gk]));
	}
	if (!any_retained)
		g_golden_owner_vm_id = 0u;
}

static bool mdev_rpc_dispatch_allowed(struct vgpu_rs_mdev *m)
{
	/* Lock-free fast path for the steady running state.  Every latch read
	 * here uses READ_ONCE, and every writer of the same fields uses WRITE_ONCE
	 * (pf_fatal_reset is already WRITE_ONCE-written at the two PF-stop sites;
	 * teardown_quarantined and rel_fsm are now WRITE_ONCE/read-once guarded),
	 * so this is a single-word-on-word atomic check that does not contend on
	 * chan_lock in the common success case.  The release-FSM state is a
	 * u32-backed monotonic field (vgpu_release_state reads only state_code),
	 * safe to peek without the lock.
	 *
	 * We only drop into the chan_lock path when a latch indicates a state
	 * transition (fatal reset latched, teardown quarantined, or the release
	 * FSM is no longer Active).  That slower path takes a consistent snapshot
	 * so a teardown racing the fast path cannot let us dispatch a command that
	 * must not be consumed (it blocks on chan_lock, then sees the new state). */
	if (!READ_ONCE(m->parent->pf_fatal_reset) &&
	    !READ_ONCE(m->teardown_quarantined) &&
	    (!READ_ONCE(m->rel_fsm) ||
	     vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_ACTIVE))
		return true;

	{
		bool ok;

		mutex_lock(&m->chan_lock);
		ok = !m->teardown_quarantined &&
		     (!m->rel_fsm || vgpu_release_state(m->rel_fsm) == VGPU_REL_STATE_ACTIVE);
		mutex_unlock(&m->chan_lock);
		return ok;
	}
}

static bool guest_has_root_slot(struct vgpu_rs_mdev *m)
{
	bool has = false;
	u32 i;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		if (m->root_clients[i] == 0) {
			has = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has;
}

static bool guest_track_root_client(struct vgpu_rs_mdev *m, u32 host_client)
{
	u32 i;
	s32 empty_slot = -1;
	bool ok = false;

	/* Serialize root publication under chan_lock and reject if quarantined or
	 * admission-closed so teardown/escalation never misses a concurrent root (Astra R9 #10). */
	mutex_lock(&m->chan_lock);
	if (m->teardown_quarantined || READ_ONCE(m->parent->pf_fatal_reset) ||
	    (m->rel_fsm && vgpu_release_state(m->rel_fsm) != VGPU_REL_STATE_ACTIVE)) {
		mutex_unlock(&m->chan_lock);
		return false;
	}
	for (i = 0; i < ARRAY_SIZE(m->root_clients); i++) {
		if (m->root_clients[i] == host_client) {
			ok = true;
			break;
		}
		if (m->root_clients[i] == 0 && empty_slot < 0)
			empty_slot = (s32)i;
	}
	if (!ok && empty_slot >= 0) {
		m->root_clients[empty_slot] = host_client;
		if ((u32)(empty_slot + 1) > m->root_client_count)
			m->root_client_count = (u32)(empty_slot + 1);
		ok = true;
	}
	mutex_unlock(&m->chan_lock);
	return ok;
}

/* -------------------------------------------------------------------------
 * Guest queue chain parser (LibOS -> RMARGS -> MESSAGE_QUEUE_INIT_ARGUMENTS)
 * ------------------------------------------------------------------------- */

static int guest_parse_and_link_queues(struct vgpu_rs_mdev *m, u64 rmargs_gpa, bool is_gb202_cot)
{
	struct gsprm_libos_region *regions;
	struct gsprm_mq_init_args mq;
	struct gsprm_tx_hdr tx;
	u64 gsp_args_gpa = 0;
	u32 total_size, i, zero = 0;
	int rc;

	if (!rmargs_gpa || atomic_read(&m->open_count) <= 0)
		return -EINVAL;

	if (is_gb202_cot) {
		u8 fmc_boot_params[80];
		u64 libos_gpa = 0;
		rc = vfio_dma_rw(&m->vdev, rmargs_gpa, fmc_boot_params,
				 sizeof(fmc_boot_params), false);
		if (rc) {
			pr_err("vgpu_rs[vm%u]: GB202 GSP_FMC_BOOT_PARAMS read failed gpa=0x%llx rc=%d\n",
			       m->vm_id, rmargs_gpa, rc);
			return rc;
		}
		/* gspRmParams.bootArgsOffset sits at +0x30 in GSP_FMC_BOOT_PARAMS (gspifpub.h). */
		libos_gpa = get_unaligned_le64(fmc_boot_params + 0x30u);
		if (!libos_gpa) {
			pr_err("vgpu_rs[vm%u]: GB202 GSP_FMC_BOOT_PARAMS has null bootArgsOffset at gpa=0x%llx\n",
			       m->vm_id, rmargs_gpa);
			return -EINVAL;
		}
		pr_info("vgpu_rs[vm%u]: GB202 COT boot_params=0x%llx -> libos_args=0x%llx\n",
			m->vm_id, rmargs_gpa, libos_gpa);
		rmargs_gpa = libos_gpa;
	}

	regions = kcalloc(GSPRM_MAX_LIBOS_REGIONS, sizeof(*regions), GFP_KERNEL);
	if (!regions)
		return -ENOMEM;

	rc = vfio_dma_rw(&m->vdev, rmargs_gpa, regions,
			 GSPRM_MAX_LIBOS_REGIONS * sizeof(*regions), false);
	if (rc) {
		pr_err("vgpu_rs[vm%u]: libos regions read failed gpa=0x%llx rc=%d\n",
		       m->vm_id, rmargs_gpa, rc);
		kfree(regions);
		return rc;
	}

	for (i = 0; i < GSPRM_MAX_LIBOS_REGIONS; i++) {
		if (regions[i].id8 == 0)
			break;
		if (regions[i].id8 == GSPRM_LIBOS_ID_RMARGS) {
			gsp_args_gpa = regions[i].pa;
			break;
		}
	}
	kfree(regions);

	if (!gsp_args_gpa) {
		pr_err("vgpu_rs[vm%u]: RMARGS region not found at 0x%llx\n",
		       m->vm_id, rmargs_gpa);
		return -ENOENT;
	}

	rc = vfio_dma_rw(&m->vdev, gsp_args_gpa, &mq, sizeof(mq), false);
	if (rc)
		return rc;

	if (!mq.shared_mem_pa || !mq.pte_count || mq.pte_count > 1024u) {
		pr_err("vgpu_rs[vm%u]: invalid MQ args pa=0x%llx ptes=%u\n",
		       m->vm_id, mq.shared_mem_pa, mq.pte_count);
		return -EINVAL;
	}

	kfree(m->q_ptes);
	m->q_ptes = kmalloc_array(mq.pte_count, sizeof(u64), GFP_KERNEL);
	if (!m->q_ptes)
		return -ENOMEM;

	rc = vfio_dma_rw(&m->vdev, mq.shared_mem_pa, m->q_ptes,
			 mq.pte_count * sizeof(u64), false);
	if (rc) {
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		return rc;
	}

	/* Validate both queue intervals in full 64-bit width before narrowing (Astra #18). */
	{
		u64 total64 = (u64)mq.pte_count << 12;
		u64 cmd_sz64, stat_sz64;
		if (mq.cmd_queue_off >= mq.stat_queue_off || mq.stat_queue_off >= total64) {
			kfree(m->q_ptes);
			m->q_ptes = NULL;
			return -EINVAL;
		}
		cmd_sz64 = mq.stat_queue_off - mq.cmd_queue_off;
		stat_sz64 = total64 - mq.stat_queue_off;
		if (cmd_sz64 < 0x1000ULL + GSPRM_ELEM_SIZE ||
		    stat_sz64 < 0x1000ULL + GSPRM_ELEM_SIZE ||
		    cmd_sz64 > U32_MAX || stat_sz64 > U32_MAX) {
			kfree(m->q_ptes);
			m->q_ptes = NULL;
			return -EINVAL;
		}
		total_size = (u32)total64;
		m->q_pte_count = mq.pte_count;
		m->q_cmd_off = mq.cmd_queue_off;
		m->q_stat_off = mq.stat_queue_off;
		m->q_cmd_size = (u32)cmd_sz64;
		m->q_stat_size = (u32)stat_sz64;
		m->q_entry_off = 0x1000u;
		m->q_cmd_mc = (m->q_cmd_size - m->q_entry_off) / GSPRM_ELEM_SIZE;
		m->q_stat_mc = (m->q_stat_size - m->q_entry_off) / GSPRM_ELEM_SIZE;
		m->q_cmd_rp = 0;
		m->q_stat_wp = 0;
		m->q_stat_seq = 0;
	}

	if (!m->q_cmd_mc || !m->q_stat_mc)
		return -EINVAL;

	/* Write status TX header + RX header (SWAP_RX) */
	memset(&tx, 0, sizeof(tx));
	tx.version = GSPRM_MSGQ_VERSION;
	tx.size = m->q_stat_size;
	tx.msg_size = GSPRM_ELEM_SIZE;
	tx.msg_count = m->q_stat_mc;
	tx.write_ptr = 0;
	tx.flags = GSPRM_MSGQ_FLAGS_SWAP_RX;
	tx.rx_hdr_off = 0x20u;
	tx.entry_off = m->q_entry_off;

	rc = guest_q_rw(m, m->q_stat_off, &tx, sizeof(tx), true);
	if (rc)
		return rc;
	rc = guest_q_rw(m, m->q_stat_off + tx.rx_hdr_off, &zero, sizeof(zero), true);
	if (rc)
		return rc;

	m->queue_linked = true;

	/* Re-enable BAR1 discovery/trapped writes for a fresh guest driver session
	 * after an earlier fn=47 (UNLOADING_GUEST_DRIVER) revoked BAR1, provided
	 * teardown is not quarantined (required for clean reload / consecutive
	 * nvidia-smi on GB202 where early BAR1 writes precede UPDATE_BAR_PDE). */
	if (!m->teardown_quarantined && !READ_ONCE(m->parent->pf_fatal_reset)) {
		unsigned long rflags, sflags;
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		m->bar1_revoked = false;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		spin_lock_irqsave(&m->bar1_sync_lock, sflags);
		(void)vgpu_bar1_sync_init(&m->bar1_sync);
		(void)vgpu_bar1_sync_mark_dirty(&m->bar1_sync);
		spin_unlock_irqrestore(&m->bar1_sync_lock, sflags);
	}

	{
		unsigned long flags;
		spin_lock_irqsave(&m->bar0_lock, flags);
		vgpu_guest_bar0_mark_queue_ready(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, flags);
	}

	pr_info("vgpu_rs[vm%u]: guest queues linked (cmd_mc=%u stat_mc=%u slice=[0x%llx..0x%llx))\n",
		m->vm_id, m->q_cmd_mc, m->q_stat_mc,
		m->slice.base, m->slice.base + m->slice.size);

	/* Post GSP_INIT_DONE (0x1001, 4-byte bIsD3Hot=0) event immediately */
	{
		u32 b_is_d3hot = 0;
		rc = guest_post_status_record(m, RPC_EVT_GSP_INIT_DONE, 0, 0,
					      &b_is_d3hot, sizeof(b_is_d3hot));
	}
	if (rc)
		pr_err("vgpu_rs[vm%u]: failed to post GSP_INIT_DONE rc=%d\n", m->vm_id, rc);
	else
		pr_info("vgpu_rs[vm%u]: posted GSP_INIT_DONE (0x1001) to guest\n", m->vm_id);
	return rc;
}

/* -------------------------------------------------------------------------
 * Guest RPC dispatcher (forwards to real RTX 3090 GSP-RM with slice & handle isolation)
 * ------------------------------------------------------------------------- */

static void mdev_query_and_bind_token_force(struct vgpu_rs_mdev *m,
					    struct vgpu_guest_chan *ch,
					    u32 host_hc, bool force_requery)
{
	struct vgpu_rs_dev *d = m->parent;
	u8 req[28];
	u8 rsp[64];
	u32 rpc_res = 0;
	size_t rsp_len = 0;
	int rc;

	if (!ch || !ch->active || (ch->token_bound && !force_requery))
		return;

	memset(req, 0, sizeof(req));
	put_unaligned_le32(host_hc, req + 0);
	put_unaligned_le32(ch->ho, req + 4);
	put_unaligned_le32(0xc36f0108u, req + 8); /* NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN */
	put_unaligned_le32(0u, req + 12);
	put_unaligned_le32(4u, req + 16); /* paramsSize = 4 */
	put_unaligned_le32(0u, req + 20);

	rc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL, req, sizeof(req),
				  &rpc_res, rsp, sizeof(rsp), &rsp_len);
	if (!(rc == VGPU_OK && rpc_res == 0 && rsp_len >= 28 &&
	      get_unaligned_le32(rsp + 12) == 0)) {
		/* Try GSP-RM internal NVC36F_CTRL_CMD_INTERNAL_GPFIFO_GET_WORK_SUBMIT_TOKEN (0xc36f0301). */
		put_unaligned_le32(0xc36f0301u, req + 8);
		rsp_len = 0;
		rc = vgpu_rs_host_raw_rpc(d, RPC_FN_GSP_RM_CONTROL, req, sizeof(req),
					  &rpc_res, rsp, sizeof(rsp), &rsp_len);
	}
	if (rc == VGPU_OK && rpc_res == 0 && rsp_len >= 28 &&
	    get_unaligned_le32(rsp + 12) == 0) {
		u32 host_tok = get_unaligned_le32(rsp + 24);
		u32 guest_tok;
		u32 raw_rl = 0u;
		bool need_rl_policy = false;
		u32 old_gtok, old_htok;
		bool had_old = false;
		int irc;

		/* On GB202 (per-runlist ChRAM), GSP-RM 0xc36f0108/0x301 returns the raw
		 * internal ChID without RUNLIST_DOORBELL_ENABLE (bit 30) or RUNLIST_ID.
		 * Upgrade to a valid GB202 doorbell token first, check whether this exact
		 * binding is already live in TokenMap, and only enforce first-bind runlist
		 * policy when installing or replacing a binding (Astra R2 #2/#6). */
		if (mdev_is_v3(m) && (host_tok & 0xff80f000u) != 0x40000000u) {
			if (host_tok >= 4096u ||
			    !mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &raw_rl))
				return;
			host_tok = 0x40000000u | (raw_rl << 16) | (host_tok & 0xfffu);
			need_rl_policy = true;
		}

		guest_tok = vgpu_rpc_guest_work_token_v1(ch->flags, host_tok);
		if (ch->token_bound && ch->work_token == host_tok && ch->guest_token == guest_tok) {
			u32 live_host = 0u;
			int lrc;

			mutex_lock(&m->map_lock);
			lrc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
						   guest_tok, &live_host);
			mutex_unlock(&m->map_lock);
			if (lrc == VGPU_OK && live_host == host_tok)
				return;
		}
		if (need_rl_policy &&
		    vgpu_profile_engine_runlist_v1(
			    m->parent->chip.profile_id, raw_rl,
			    ch->token_bound ? 1u : 0u,
			    (ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
			    ch->has_gr_obj ? 1u : 0u,
			    ch->is_nvdec_chan ? 1u : 0u,
			    ch->is_nvenc_chan ? 1u : 0u) == 0u)
			return;

		old_gtok = ch->guest_token;
		old_htok = ch->work_token;
		mutex_lock(&m->map_lock);
		if (ch->token_bound) {
			u32 live_old = 0u;
			if (vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
						 old_gtok, &live_old) == VGPU_OK &&
			    live_old == old_htok) {
				had_old = true;
				(void)vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation, old_gtok);
			}
		}
		irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation, guest_tok, host_tok);
		if (irc != VGPU_OK && had_old) {
			if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
						 old_gtok, old_htok) != VGPU_OK) {
				ch->guest_token = 0u;
				ch->work_token = 0u;
				ch->token_bound = false;
			}
		}
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
		} else {
			pr_warn("vgpu_rs[vm%u]: TokenMap insert FAILED ho=0x%x guest=0x%x host=0x%x rc=%d\n",
				m->vm_id, ch->ho, guest_tok, host_tok, irc);
		}
	} else if (!mdev_is_v3(m) && !ch->token_bound && ch->is_phys_ce &&
		   ch->ho == 0x2u && (ch->flags & 0x200000u)) {
		/* GA102 kernel RM boot physical-CE channel (ho=0x2) fallback: CE runlist 0x10000 + VM bank.
		 * On GB202, leave unbound until the first doorbell so the hardware-selected runlist +
		 * bit-30 RUNLIST_DOORBELL_ENABLE is bound & locked via vgpu_profile_engine_runlist_v1. */
		u32 guest_chid = (((ch->flags >> 12) & 0x1ffu) * 8u) + ((ch->flags >> 8) & 7u);
		u32 vm_chid_off = (m->vm_id > 1u) ? ((m->vm_id - 1u) * 128u) : 0u;
		u32 guest_tok = 0x00010000u | (guest_chid & 0xffffu);
		u32 host_tok = 0x00010000u | ((guest_chid + vm_chid_off) & 0xffffu);
		int irc;

		mutex_lock(&m->map_lock);
		irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation, guest_tok, host_tok);
		mutex_unlock(&m->map_lock);
		if (irc == VGPU_OK) {
			ch->guest_token = guest_tok;
			ch->work_token = host_tok;
			ch->token_bound = true;
		}
	}
}

static void mdev_query_and_bind_token(struct vgpu_rs_mdev *m, struct vgpu_guest_chan *ch,
				      u32 host_hc)
{
	mdev_query_and_bind_token_force(m, ch, host_hc, false);
}

void mdev_query_all_unbound_tokens(struct vgpu_rs_mdev *m)
{
	bool is_v3 = mdev_is_v3(m);
	u32 k;
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		u32 rl = is_v3 ? ((m->chans[k].work_token >> 16) & 0x7fu)
			       : (m->chans[k].work_token >> 16);
		if (m->chans[k].active && (!m->chans[k].token_bound || rl == 0u)) {
			u32 hhc = mdev_remap_handle_in(m, m->chans[k].hc);
			mdev_query_and_bind_token_force(m, &m->chans[k], hhc, true);
		}
	}
}

static bool mdev_is_internal_handle(struct vgpu_rs_dev *d, u32 gh)
{
	return gh && (gh == d->static_info.h_internal_client ||
		      gh == d->static_info.h_internal_device ||
		      gh == d->static_info.h_internal_subdevice);
}

/* Reject any guest handle targeting another VM's or host's 0xc1dXxxxx root prefix (Verus policy). */
static bool mdev_is_foreign_root_handle(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	bool is_int = mdev_is_internal_handle(d, gh);
	bool owned = false;

	if (!gh || is_int)
		return false;
	if (gh == d->host_client) {
		u32 hh = 0;
		mutex_lock(&m->map_lock);
		owned = (vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL) == VGPU_OK);
		mutex_unlock(&m->map_lock);
	}
	return vgpu_policy_foreign_root_v1(gh, is_int ? 1u : 0u, d->host_client, owned ? 1u : 0u) != 0u;
}

static u32 mdev_remap_handle_in(struct vgpu_rs_mdev *m, u32 gh)
{
	struct vgpu_rs_dev *d = m->parent;
	u32 hh = 0;
	int rc;

	if (!gh)
		return 0;
	if (mdev_is_internal_handle(d, gh))
		return gh;
	mutex_lock(&m->map_lock);
	rc = vgpu_handlemap_lookup(m->hmap, m->vm_id, m->generation, gh, &hh, NULL);
	mutex_unlock(&m->map_lock);
	if (rc == VGPU_OK)
		return hh;
	/* Never let a miss pass through a foreign 0xc1dXxxxx root handle (Astra #4). */
	if (mdev_is_foreign_root_handle(m, gh))
		return 0u;
	return gh;
}

static void mdev_rpc_post_reply_cb(void *vctx, uint32_t fn_num, uint32_t rpc_res,
				   uint32_t rpc_seq, const uint8_t *payload, size_t len)
{
	int rc;

	rc = guest_post_status_record((struct vgpu_rs_mdev *)vctx, fn_num, rpc_res,
				      rpc_seq, payload, len);
	if (rc && rc != -ENODEV) {
		/* Backpressure only aborts on stop/reset/queue loss; a negative
		 * return here means such an abort occurred and the reply was not
		 * posted (or the queue was marked broken).  Log it once. */
		pr_warn("vgpu_rs[vm%u]: reply fn=%u seq=%u not posted rc=%d (stop/reset/queue broken)\n",
			((struct vgpu_rs_mdev *)vctx)->vm_id, fn_num, rpc_seq, rc);
	}
}

static int32_t mdev_rpc_host_raw_cb(void *vctx, uint32_t fn_num, const uint8_t *tx, size_t tx_len,
				    uint8_t *rsp, size_t rsp_cap, uint32_t *out_rpc_res,
				    size_t *out_rsp_len)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 res = 0;
	size_t rlen = 0;
	int rc;

	if (fn_num == RPC_FN_GSP_RM_CONTROL && tx_len >= 24u + 88u &&
	    get_unaligned_le32(tx + 8u) == 0x20800a56u) {
		pr_warn("vgpu_rs[vm%u]: OOB_XID xid=%u msg='%.80s'\n",
			m->vm_id, get_unaligned_le32(tx + 24u), (const char *)(tx + 28u));
	}
	/* Mark every allocated PF golden capture buffer of this VM as firmware-visible
	 * BEFORE submitting RPC_FN_GSP_RM_CONTROL to GSP-RM so a later cross-request
	 * abort(false) can NEVER free DMA that firmware already received (Astra R4 #11). */
	if (fn_num == RPC_FN_GSP_RM_CONTROL) {
		mutex_lock(&g_golden_lock);
		if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
			u32 gk;
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
		}
		mutex_unlock(&g_golden_lock);
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC) {
		bool inject_cancel = (tx_len >= 32u + 132u &&
				      get_unaligned_le32(tx + 12u) == 0xc56fu &&
				      get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
				      vgpu_fault_consume(m->vm_id, m->generation,
							 VGPU_FAULT_PRE_SUBMIT_CANCEL));
		mutex_lock(&m->pin_lock);
		/* Cancel overlapping unsubmitted ALLOC BEFORE firmware ever sees its pins (Astra R8 #10). */
		if (inject_cancel || m->rpc_alloc_canceled ||
		    (m->unmap_inval_active &&
		     mdev_rpc_alloc_overlaps_locked(m, m->unmap_inval_lo, m->unmap_inval_hi))) {
			mutex_unlock(&m->pin_lock);
			return VGPU_ERR_PRE_SUBMIT_CANCELED;
		}
		if (tx_len >= 12u) {
			m->rpc_alloc_host_hc = get_unaligned_le32(tx + 0u);
			m->rpc_alloc_hp = get_unaligned_le32(tx + 4u);
			m->rpc_alloc_ho = get_unaligned_le32(tx + 8u);
		}
		m->rpc_alloc_submitted = true;
		m->rpc_alloc_committed = false;
		m->rpc_alloc_definitely_rejected = false;
		m->rpc_alloc_ambiguous_reply = false;
		mutex_unlock(&m->pin_lock);
	}
	rc = vgpu_rs_host_raw_rpc(m->parent, fn_num, tx, tx_len, &res, rsp, rsp_cap, &rlen);
	if (rc != VGPU_OK) {
		if (fn_num == RPC_FN_GSP_RM_ALLOC) {
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
		pr_warn("vgpu_rs[vm%u]: RPC fn=%u host_rpc rc=%d\n", m->vm_id, fn_num, rc);
		return rc;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC && tx_len >= 32u + 132u &&
	    get_unaligned_le32(tx + 12u) == 0xc56fu &&
	    get_unaligned_le32(tx + 32u + 128u) == 0x0bu &&
	    res == 0u && (rlen < 20u || get_unaligned_le32(rsp + 16u) == 0u) &&
	    vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_AMBIG_CHAN_ALLOC)) {
		/* Test-only fault: firmware accepted the shadowed channel ALLOC,
		 * now simulate an ambiguous transport timeout before reply commit. */
		mutex_lock(&m->pin_lock);
		m->rpc_alloc_ambiguous_reply = true;
		mutex_unlock(&m->pin_lock);
		return -ETIMEDOUT;
	}
	if (fn_num == RPC_FN_GSP_RM_ALLOC) {
		if (res != 0u || (rlen >= 20u && get_unaligned_le32(rsp + 16u) != 0u)) {
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		} else if (rlen < 20u) {
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_ambiguous_reply = true;
			mutex_unlock(&m->pin_lock);
		}
	}
	*out_rpc_res = res;
	*out_rsp_len = rlen;
	return 0;
}

static int32_t mdev_rpc_static_snap_cb(void *vctx, uint8_t *rsp, size_t rsp_cap, size_t *out_len)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;

	if (!d->static_info_raw || d->static_info_raw_len < 1656u ||
	    d->static_info_raw_len > rsp_cap)
		return -ENOENT;
	memcpy(rsp, d->static_info_raw, d->static_info_raw_len);
	*out_len = d->static_info_raw_len;
	return 0;
}

static uint32_t mdev_rpc_remap_handle_cb(void *vctx, uint32_t gh)
{
	return mdev_remap_handle_in((struct vgpu_rs_mdev *)vctx, gh);
}

static uint32_t mdev_rpc_is_internal_cb(void *vctx, uint32_t gh)
{
	struct vgpu_rs_mdev *m = vctx;

	return mdev_is_internal_handle(m->parent, gh) ? 1u : 0u;
}

static int32_t mdev_rpc_pin_gpa_cb(void *vctx, uint64_t gpa, uint64_t *out_hdma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 hdma = 0;

	if (mdev_pin_gpa_alloc(m, gpa, &hdma))
		return -EIO;
	*out_hdma = hdma;
	return 0;
}

static int32_t mdev_rpc_pin_contig_cb(void *vctx, uint64_t gpa, uint64_t sz, uint64_t *out_hdma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 hdma = 0;

	if (mdev_pin_contig_or_dma(m, gpa, sz, "rpc", true, &hdma))
		return -EIO;
	*out_hdma = hdma;
	return 0;
}

static uint32_t mdev_rpc_snap_insts_cb(void *vctx, uint64_t *out_insts, uint32_t cap)
{
	return mdev_snapshot_inst_bases((struct vgpu_rs_mdev *)vctx, out_insts, cap);
}

static uint32_t mdev_rpc_update_bar_pde_checked_cb(void *vctx, uint32_t bar_type, uint64_t entry,
						   uint64_t shift)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long rflags;

	pr_info("vgpu_rs[vm%u]: RPC #%llu UPDATE_BAR_PDE type=%u entry=0x%llx shift=%llu\n",
		m->vm_id, m->rpc_count, bar_type, entry, shift);
	/* A BAR1/BAR2 page-directory update is a guest mapping change: latch it so
	 * an event-driven doorbell (bar1_pt_dirty_mode=1) re-marks BAR1-overlapping
	 * PTs rather than relying on the unconditional doorbell mark. */
	mdev_bar1_note_invalidate(m);
	if (bar_type == 1u) {
		spin_lock_irqsave(&m->bar_root_lock, rflags);
		m->bar2_pd3e = entry;
		m->bar_root_epoch++;
		atomic_inc(&m->bar_tlb_gen);
		atomic_inc(&m->va_tlb_gen);
		spin_unlock_irqrestore(&m->bar_root_lock, rflags);
		/* Opportunistic BAR1 sync must not fail an already-applied BAR2 update. */
		(void)mdev_sync_bar1_hw(m, NULL);
		return 1u;
	}
	if (bar_type == 0u || bar_type == 2u)
		return (mdev_update_bar1_root_and_sync(m, entry) == 0) ? 1u : 0u;
	return 0u;
}

static void mdev_rpc_update_bar_pde_cb(void *vctx, uint32_t bar_type, uint64_t entry,
				       uint64_t shift)
{
	(void)mdev_rpc_update_bar_pde_checked_cb(vctx, bar_type, entry, shift);
}

static uint32_t mdev_rpc_unload_guest_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	unsigned long rflags;
	bool rev_ok;

	pr_info("vgpu_rs[vm%u]: RPC #%llu fn=47 (UNLOADING_GUEST_DRIVER) -> checked quiesce & teardown\n",
		m->vm_id, m->rpc_count);
	/* Unloading the guest driver tears down every channel/root mapping: latch
	 * an observed invalidate for the doorbell mark policy. */
	mdev_bar1_note_invalidate(m);
	/* Route RPC 47 through the full checked admission-close/drain/free/unpin
	 * barrier, propagate late BAR1 revoke failure, and derive final status from
	 * whether admission actually reopened cleanly under chan_lock (Astra R7/R8/R9 #4). */
	if (!mdev_quiesce_and_unpin(m, false))
		return 0u;
	spin_lock_irqsave(&m->bar_root_lock, rflags);
	m->bar1_revoked = true;
	m->bar1_pd3e = 0;
	m->bar2_pd3e = 0;
	m->bar_root_epoch++;
	atomic_inc(&m->bar_tlb_gen);
	spin_unlock_irqrestore(&m->bar_root_lock, rflags);
	rev_ok = mdev_revoke_bar1_hw(m);
	mutex_lock(&m->chan_lock);
	memset(m->tsgs, 0, sizeof(m->tsgs));
	if (m->fence_q)
		(void)vgpu_fence_queue_reset(m->fence_q);
	memset(m->fence_overlay_seq, 0, sizeof(m->fence_overlay_seq));
	memset(m->fence_unapplied_pt, 0, sizeof(m->fence_unapplied_pt));
	if (!rev_ok) {
		if (m->rel_fsm)
			(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
		WRITE_ONCE(m->teardown_quarantined, true);
	}
	mutex_unlock(&m->chan_lock);
	if (!rev_ok)
		return 0u;
	if (mdev_is_v3(m)) {
		unsigned long bflags;
		spin_lock_irqsave(&m->bar0_lock, bflags);
		(void)vgpu_guest_bar0_mark_gb202_halted(m->bar0_model);
		spin_unlock_irqrestore(&m->bar0_lock, bflags);
	}
	return mdev_restart_admission_after_reset(m) ? 1u : 0u;
}

static uint32_t mdev_rpc_alloc_root_has_slot_cb(void *vctx)
{
	return guest_has_root_slot((struct vgpu_rs_mdev *)vctx) ? 1u : 0u;
}

static uint32_t mdev_rpc_alloc_root_commit_cb(void *vctx, uint32_t guest_hc, uint32_t host_hc,
					      uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	int hrc;

	mutex_lock(&m->map_lock);
	hrc = vgpu_handlemap_insert(m->hmap, m->vm_id, m->generation, guest_hc, host_hc, hcls);
	mutex_unlock(&m->map_lock);
	if (hrc != VGPU_OK || !guest_track_root_client(m, host_hc)) {
		int frc;

		pr_err("vgpu_rs[vm%u]: HandleMap/root tracking full for 0x%x — freeing\n",
		       m->vm_id, host_hc);
		frc = vgpu_rs_host_free_object(m->parent, host_hc, host_hc, host_hc);
		if (frc == 0) {
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_definitely_rejected = true;
			mutex_unlock(&m->pin_lock);
		}
		if (hrc == VGPU_OK) {
			mutex_lock(&m->map_lock);
			vgpu_handlemap_remove(m->hmap, m->vm_id, m->generation, guest_hc, NULL);
			mutex_unlock(&m->map_lock);
		}
		return 0u;
	}
	mutex_lock(&m->pin_lock);
	m->rpc_alloc_committed = true;
	mutex_unlock(&m->pin_lock);
	return 1u;
}

static uint32_t mdev_rpc_alloc_chan_has_slot_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	bool has = false;
	u32 k;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (!m->chans[k].active &&
		    m->chans[k].submit.lifecycle != VGPU_CHAN_LC_QUARANTINED) {
			has = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has ? 1u : 0u;
}

static int32_t mdev_rpc_alloc_chan_prep_shadow_cb(void *vctx,
						  uint32_t guest_gp_entries,
						  uint64_t guest_inst_base,
						  uint32_t guest_inst_is_sys,
						  uint64_t guest_mthdbuf_sz,
						  struct vgpu_chan_shadow_prep *out_prep)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m ? m->parent : NULL;
	struct vgpu_ce_shadow_chan *sc;
	void *init_inst = NULL;

	if (!m || !d || !d->pdev || !out_prep)
		return VGPU_ERR_INVAL;
	if (vgpu_fault_consume(m->vm_id, m->generation, VGPU_FAULT_SHADOW_EXHAUST))
		return VGPU_ERR_BUF_TOO_SMALL;

	if (guest_inst_base) {
		init_inst = kmalloc(PAGE_SIZE, GFP_KERNEL);
		if (init_inst) {
			if (mdev_guest_mem_rw(m, guest_inst_base, guest_inst_is_sys != 0u,
					      init_inst, PAGE_SIZE, false) != 0) {
				kfree(init_inst);
				init_inst = NULL;
			}
		}
	}

	{
		unsigned long slot_ul;
		u64 *pd0_cpu;
		dma_addr_t pd0_dma;

		mutex_lock(&m->pt_lock);
		if (!m->shadow_pd0_cpu) {
			struct vgpu_contig_entry *qnode = kzalloc(sizeof(*qnode), GFP_KERNEL);
			if (!qnode) {
				mutex_unlock(&m->pt_lock);
				kfree(init_inst);
				return VGPU_ERR_BUF_TOO_SMALL;
			}
			m->shadow_pd0_cpu = dma_alloc_coherent(&d->pdev->dev, PAGE_SIZE,
							       &m->shadow_pd0_dma, GFP_KERNEL);
			if (!m->shadow_pd0_cpu) {
				mutex_unlock(&m->pt_lock);
				kfree(qnode);
				kfree(init_inst);
				return VGPU_ERR_BUF_TOO_SMALL;
			}
			memset(m->shadow_pd0_cpu, 0, PAGE_SIZE);
			m->shadow_pd0_qnode = qnode;
		}
		slot_ul = find_first_zero_bit(m->shadow_slot_bm, VGPU_CE_SHADOW_SLOT_COUNT);
		if (slot_ul >= VGPU_CE_SHADOW_SLOT_COUNT) {
			mutex_unlock(&m->pt_lock);
			kfree(init_inst);
			return VGPU_ERR_BUF_TOO_SMALL;
		}
		set_bit(slot_ul, m->shadow_slot_bm);
		pd0_cpu = m->shadow_pd0_cpu;
		pd0_dma = m->shadow_pd0_dma;
		mutex_unlock(&m->pt_lock);

		sc = vgpu_ce_shadow_alloc_slot(d->pdev, &m->shadow_chan_cnt,
					       guest_gp_entries, (size_t)guest_mthdbuf_sz,
					       true, init_inst, mdev_is_v3(m),
					       (u32)slot_ul, pd0_cpu, pd0_dma);
		kfree(init_inst);
		if (!sc) {
			clear_bit(slot_ul, m->shadow_slot_bm);
			pr_warn_ratelimited("vgpu_rs[vm%u]: failed to allocate physical-CE shadow channel (vm_cnt=%d pf_cnt=%u)\n",
					    m->vm_id, atomic_read(&m->shadow_chan_cnt),
					    vgpu_ce_shadow_pf_active_count());
			return VGPU_ERR_BUF_TOO_SMALL;
		}
	}

	mutex_lock(&m->pin_lock);
	sc->owner_vm_gen = m->generation;
	sc->owner_root = m->rpc_alloc_guest_hc;
	sc->owner_h_obj = m->rpc_alloc_ho;
	sc->owner_tx_id = m->rpc_alloc_tx_id;
	sc->fw_unresolved = false;
	mutex_unlock(&m->pin_lock);
	sc->owner_host_root = sc->owner_root ? mdev_remap_handle_in(m, sc->owner_root) : 0u;

	out_prep->shadow_hdl = (uint64_t)(uintptr_t)sc;
	out_prep->gp_offset = VGPU_CE_SHADOW_GPFIFO_VA + (u64)sc->slot * VGPU_CE_SHADOW_SLOT_STRIDE;
	out_prep->gp_entries = VGPU_CE_SHADOW_GPE_CAP;
	out_prep->pad = 0;
	out_prep->userd_dma = (uint64_t)sc->hw_userd_dma;
	out_prep->userd_size = PAGE_SIZE;
	out_prep->mthdbuf_dma = (uint64_t)sc->hw_mthdbuf_dma;
	out_prep->mthdbuf_size = (uint64_t)sc->hw_mthdbuf_sz;
	out_prep->inst_dma = (uint64_t)sc->hw_inst_dma;
	out_prep->inst_size = sc->hw_inst_cpu ? PAGE_SIZE : 0ULL;
	out_prep->gpfifo_bytes = (uint64_t)VGPU_CE_SHADOW_GPFIFO_PAGES * PAGE_SIZE;
	return VGPU_OK;
}

static void mdev_rpc_alloc_chan_abort_shadow_cb(void *vctx, uint64_t shadow_hdl,
						uint32_t definitely_rejected)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_ce_shadow_chan *sc = (struct vgpu_ce_shadow_chan *)(uintptr_t)shadow_hdl;

	if (!m || !sc)
		return;
	if (definitely_rejected != 0u) {
		u32 slot = sc->slot;
		mdev_shadow_clear_hw_maps(sc);
		vgpu_ce_shadow_free_isolated(sc);
		if (slot < VGPU_CE_SHADOW_SLOT_COUNT)
			clear_bit(slot, m->shadow_slot_bm);
	} else {
		/* Ambiguous ALLOC outcome: mark firmware ownership unresolved and keep
		 * shadow DMA completely isolated from ordinary unrelated FREE RPCs until
		 * matching confirmed destruction or VM-local/PF-stop isolation (Astra R1).
		 * Keep child uncertainty separate from unknown-root uncertainty: only latch
		 * root_alloc_ambiguous if owner_host_root is NOT a tracked VM root client! */
		u32 k;
		bool root_tracked = false;

		mutex_lock(&m->chan_lock);
		mutex_lock(&m->pin_lock);
		sc->owner_vm_gen = m->generation;
		sc->owner_root = m->rpc_alloc_guest_hc;
		if (!sc->owner_host_root && m->rpc_alloc_host_hc)
			sc->owner_host_root = m->rpc_alloc_host_hc;
		sc->owner_h_obj = m->rpc_alloc_ho;
		sc->owner_tx_id = m->rpc_alloc_tx_id;
		sc->fw_unresolved = true;
		for (k = 0; k < ARRAY_SIZE(m->root_clients); k++) {
			if (sc->owner_host_root && m->root_clients[k] == sc->owner_host_root) {
				root_tracked = true;
				break;
			}
		}
		if (!root_tracked)
			m->root_alloc_ambiguous = true;
		mutex_unlock(&m->pin_lock);
		mdev_shadow_clear_hw_maps(sc);
		dma_wmb();
		list_add_tail(&sc->lnode, &m->shadow_unresolved_free);
		mdev_note_unresolved_shadow_stats_locked(m);
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: retained unresolved shadow storage across ambiguous channel ALLOC (root=0x%x/0x%x tracked=%d ho=0x%x tx=%llu)\n",
			m->vm_id, sc->owner_root, sc->owner_host_root, root_tracked ? 1 : 0,
			sc->owner_h_obj, sc->owner_tx_id);
	}
}

static uint32_t mdev_rpc_alloc_tsg_has_slot_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;
	bool has_free = false;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (!m->tsgs[tk].active) {
			has_free = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return has_free ? 1u : 0u;
}

static uint32_t mdev_rpc_lookup_tsg_eng_type_cb(void *vctx, uint32_t hc, uint32_t hp)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;
	u32 eng_type = 0u;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (m->tsgs[tk].active &&
		    m->tsgs[tk].hc == hc &&
		    m->tsgs[tk].ho == hp) {
			eng_type = m->tsgs[tk].eng_type;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return eng_type;
}

static uint32_t mdev_rpc_is_shadowed_chan_cb(void *vctx, uint32_t hc, uint32_t chan_ho)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k;
	bool found = false;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (m->chans[k].active && m->chans[k].hc == hc &&
		    m->chans[k].ho == chan_ho && m->chans[k].is_shadowed) {
			found = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	return found ? 1u : 0u;
}

static void mdev_rpc_alloc_chan_commit_cb(void *vctx, const struct vgpu_chan_alloc_commit *info)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_guest_chan *bound_ch = NULL;
	u32 k;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (!m->chans[k].active &&
		    m->chans[k].submit.lifecycle != VGPU_CHAN_LC_QUARANTINED) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			struct vgpu_chan_submit_state prev_submit;
			unsigned long pflags;
			u32 uidx = (info->flags >> 8) & 7u;
			u32 upg = (info->flags >> 12) & 0x1ffu;
			u32 ch_h_dev = info->hp;
			u32 tk, ri;
			u64 alloc_lo[16], alloc_hi[16];
			u32 alloc_cnt = 0u;
			bool alloc_ovf = false;

			u32 tsg_eng_type = 0u;
			for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
				if (m->tsgs[tk].active &&
				    m->tsgs[tk].hc == info->hc &&
				    m->tsgs[tk].ho == info->hp) {
					ch_h_dev = m->tsgs[tk].hp;
					tsg_eng_type = m->tsgs[tk].eng_type;
					break;
				}
			}
			/* Snapshot pinned sysmem descriptor ranges under pin_lock (lock order
			 * chan_lock -> pin_lock) BEFORE publishing ch->active=true, and keep
			 * rpc_alloc_inflight=true until AFTER ch->active=true is visible so
			 * there is zero unguarded handoff gap (Astra R7 #10). */
			mutex_lock(&m->pin_lock);
			alloc_cnt = min_t(u32, m->rpc_alloc_pin_cnt,
					  ARRAY_SIZE(ch->ctrl_sys_ranges));
			for (ri = 0; ri < alloc_cnt; ri++) {
				alloc_lo[ri] = m->rpc_alloc_pin_lo[ri];
				alloc_hi[ri] = m->rpc_alloc_pin_hi[ri];
			}
			alloc_ovf = m->rpc_alloc_pin_ovf;
			mutex_unlock(&m->pin_lock);

			spin_lock_irqsave(&m->pdb_lock, pflags);
			prev_submit = ch->submit;
			memset(ch, 0, sizeof(*ch));
			ch->submit = prev_submit;
			(void)vgpu_chan_submit_begin_prepare(&ch->submit, ++m->chan_inc_gen);
			ch->is_phys_ce = (info->is_shadowed != 0u);
			ch->is_shadowed = (info->is_shadowed != 0u);
			ch->shadow = (struct vgpu_ce_shadow_chan *)(uintptr_t)info->shadow_hdl;
			if (ch->shadow) {
				ch->shadow->owner_vm_gen = m->generation;
				ch->shadow->owner_root = info->hc;
				ch->shadow->owner_host_root = info->host_hc;
				ch->shadow->owner_h_obj = info->ho;
				ch->shadow->fw_unresolved = false;
			}
			ch->hc = info->hc;
			ch->hp = info->hp;
			ch->h_dev = ch_h_dev;
			ch->ho = info->ho;
			ch->flags = info->flags;
			ch->h_vaspace = info->h_vaspace;
			ch->cid = info->cid;
			ch->eng_type = info->eng_type ? info->eng_type : tsg_eng_type;
			ch->gp_offset = info->gp_offset;
			ch->gp_entries = info->gp_entries;
			ch->inst_base = info->inst_base;
			ch->inst_is_sys = (info->inst_is_sys != 0u);
			ch->errn_base = info->errn_base;
			ch->errn_is_sys = (info->errn_is_sys != 0u);
			ch->userd_base = info->userd_base;
			ch->userd_alt = (info->userd_base & ~0xfffULL) +
					((u64)upg << 12) + ((u64)uidx * 0x200ULL);
			ch->userd_is_sys = (info->userd_is_sys != 0u);
			ch->ctrl_sys_cnt = alloc_cnt;
			for (ri = 0; ri < alloc_cnt; ri++) {
				ch->ctrl_sys_ranges[ri].lo = alloc_lo[ri];
				ch->ctrl_sys_ranges[ri].hi = alloc_hi[ri];
			}
			ch->ctrl_sys_overflow = alloc_ovf;
			ch->ce_addr_domain_flags = 0u;
			if (ch->is_phys_ce ||
			    (ch->eng_type >= 0x09u && ch->eng_type <= 0x12u) ||
			    (ch->eng_type >= 0x34u && ch->eng_type <= 0x3du)) {
				ch->is_ce_chan = true;
				ch->ce_subch_mask = BIT(4) | BIT(0);
			} else if (ch->eng_type >= 0x13u && ch->eng_type <= 0x1au) {
				ch->is_nvdec_chan = true;
			} else if ((ch->eng_type >= 0x1bu && ch->eng_type <= 0x1du) ||
				   (mdev_is_v3(m) && ch->eng_type == 0x3fu)) {
				ch->is_nvenc_chan = true;
			}
			ch->active = true;
			if (k + 1u > m->chan_hi_water)
				m->chan_hi_water = k + 1u;
			if (!ch->inst_is_sys && ch->inst_base) {
				set_bit((unsigned long)(((ch->inst_base + 0x200u) >> 12) & 0xfffULL),
					m->inst_pdb_bloom);
				set_bit((unsigned long)(((ch->inst_base + 0x207u) >> 12) & 0xfffULL),
					m->inst_pdb_bloom);
			}
			spin_unlock_irqrestore(&m->pdb_lock, pflags);
			/* Handoff complete: ch->active=true with ctrl_sys_ranges is now visible
			 * under chan_lock, so mark committed and clear rpc_alloc_inflight under pin_lock. */
			mutex_lock(&m->pin_lock);
			m->rpc_alloc_committed = true;
			m->rpc_alloc_inflight = false;
			mutex_unlock(&m->pin_lock);
			bound_ch = ch;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);

	if (bound_ch) {
		int prot_rc = 0;

		if (!info->inst_is_sys && info->inst_base)
			prot_rc = mdev_protect_inst_base_ptes(m, info->inst_base);
		mutex_lock(&m->chan_lock);
		if (bound_ch->active) {
			if (prot_rc == 0)
				bound_ch->inst_protected = true;
			mdev_query_and_bind_token(m, bound_ch, info->host_hc);
		}
		mutex_unlock(&m->chan_lock);
		atomic_set(&m->pt_vram_dirty, 1);
	}
}

static void mdev_rpc_alloc_tsg_commit_cb(void *vctx, uint32_t hc, uint32_t hp,
					 uint32_t ho, uint32_t eng_type)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 tk;

	mutex_lock(&m->chan_lock);
	for (tk = 0; tk < ARRAY_SIZE(m->tsgs); tk++) {
		if (!m->tsgs[tk].active) {
			m->tsgs[tk].hc = hc;
			m->tsgs[tk].hp = hp;
			m->tsgs[tk].ho = ho;
			m->tsgs[tk].eng_type = eng_type;
			m->tsgs[tk].active = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
}

static uint32_t mdev_rpc_alloc_engine_pre_cb(void *vctx, uint32_t hc, uint32_t hp,
					     uint32_t ho, uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	bool is_gemul = false;
	u32 ck;

	mutex_lock(&m->chan_lock);
	for (ck = 0; ck < ARRAY_SIZE(m->chans); ck++) {
		if (m->chans[ck].active && m->chans[ck].is_golden_emul &&
		    m->chans[ck].hc == hc && m->chans[ck].ho == hp) {
			is_gemul = true;
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	if (is_gemul) {
		m->emul_golden_hc = hc;
		m->emul_golden_ho = ho;
		return VGPU_RPC_ENGINE_EMULATED_GOLDEN;
	}
	/* Sync VAS before forwarding engine ALLOC, but do NOT mutate channel
	 * engine capability flags or ce_subch_mask until firmware confirms
	 * ALLOC succeeded in mdev_rpc_alloc_engine_post_cb (Astra #12). */
	mdev_sync_all_vas(m);
	return VGPU_RPC_ENGINE_FORWARD;
}

static void mdev_rpc_alloc_engine_post_cb(void *vctx, uint32_t hc, uint32_t hp,
					  uint32_t host_hc, uint32_t hcls)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 ck;

	/* Commit channel engine binding ONLY after firmware confirmed ALLOC
	 * succeeded (Astra Review Finding #12), using Verus-proved profile class kinds. */
	mutex_lock(&m->chan_lock);
	for (ck = 0; ck < ARRAY_SIZE(m->chans); ck++) {
		u32 akind;
		if (!m->chans[ck].active || m->chans[ck].hc != hc || m->chans[ck].ho != hp)
			continue;
		akind = vgpu_profile_alloc_kind_v1(m->parent->chip.profile_id, hcls);
		if (akind == VGPU_ALLOC_KIND_ENGINE_CE) {
			m->chans[ck].is_ce_chan = true;
			m->chans[ck].ce_subch_mask |= BIT(4);
			if (!m->chans[ck].has_gr_obj)
				m->chans[ck].ce_subch_mask |= BIT(0);
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_GR) {
			m->chans[ck].has_gr_obj = true;
			m->chans[ck].ce_subch_mask &= ~BIT(0);
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_NVDEC) {
			m->chans[ck].is_nvdec_chan = true;
		} else if (akind == VGPU_ALLOC_KIND_ENGINE_NVENC) {
			m->chans[ck].is_nvenc_chan = true;
		}
		if (akind == VGPU_ALLOC_KIND_ENGINE_CE ||
		    akind == VGPU_ALLOC_KIND_ENGINE_GR ||
		    akind == VGPU_ALLOC_KIND_ENGINE_NVDEC ||
		    akind == VGPU_ALLOC_KIND_ENGINE_NVENC) {
			mdev_query_and_bind_token_force(m, &m->chans[ck], host_hc, true);
		}
		break;
	}
	mutex_unlock(&m->chan_lock);

	if (((mdev_is_v3(m) && (hcls == 0xcd97u || hcls == 0xce97u)) ||
	     (!mdev_is_v3(m) && hcls == 0xc797u)) &&
	    hp == 0xbaba0045u) {
		u32 gk, expected_cnt = 0u, ok_cnt = 0u;
		bool all_ok = true;

		mutex_lock(&g_golden_lock);
		if (!g_golden_ctx_done && !g_golden_quarantined &&
		    g_golden_owner_vm_id == m->vm_id) {
			/* Only capture bid 10 (GLOBAL_BUNDLE_CB) and bid 11 (GLOBAL_PAGEPOOL);
			 * bid 9 (PRIV_ACCESS_MAP) is zero on GA102 570.144 and never replayed. */
			for (gk = 1u; gk < 3u; gk++) {
				u64 sz = g_golden_bufs[gk].sz;
				u32 nz = 0, w;
				u32 *dw;
				bool read_ok = false;

				if (!sz || sz > (2ULL << 20) || !g_golden_bufs[gk].gpa) {
					all_ok = false;
					continue;
				}
				expected_cnt++;
				kvfree(g_golden_bufs[gk].data);
				g_golden_bufs[gk].data = NULL;
				g_golden_bufs[gk].snap_len = 0;
				g_golden_bufs[gk].nz_dw = 0;
				g_golden_bufs[gk].data = kvzalloc(sz, GFP_KERNEL);
				if (!g_golden_bufs[gk].data) {
					all_ok = false;
					continue;
				}
				dw = (u32 *)g_golden_bufs[gk].data;
				/* Snapshot EXCLUSIVELY from PF-owned capture buffers unmapped from
				 * VM 1 (zero guest provenance, Astra Round-2 #11), then mirror the
				 * firmware-written template back to VM 1's guest buffer. */
				if (g_golden_bufs[gk].is_sys && g_golden_bufs[gk].pf_cpu &&
				    g_golden_bufs[gk].pf_sz == (size_t)sz) {
					memcpy(g_golden_bufs[gk].data, g_golden_bufs[gk].pf_cpu, sz);
					read_ok = true;
				} else if (!g_golden_bufs[gk].is_sys && g_golden_bufs[gk].pf_vram_pa &&
					   g_golden_bufs[gk].pf_sz == (size_t)sz) {
					if (vgpu_rs_phys_vram_rw(m->parent,
								 g_golden_bufs[gk].pf_vram_pa,
								 g_golden_bufs[gk].data,
								 sz, false) == 0)
						read_ok = true;
				}
				if (read_ok) {
					for (w = 0; w < sz / 4u; w++)
						if (dw[w])
							nz++;
				}
				if (read_ok && nz > 0u) {
					if (mdev_guest_mem_rw(m, g_golden_bufs[gk].gpa,
							      g_golden_bufs[gk].is_sys,
							      g_golden_bufs[gk].data,
							      sz, true) != 0) {
						all_ok = false;
						kvfree(g_golden_bufs[gk].data);
						g_golden_bufs[gk].data = NULL;
						continue;
					}
					g_golden_bufs[gk].snap_len = (size_t)sz;
					g_golden_bufs[gk].nz_dw = nz;
					ok_cnt++;
					pr_info("vgpu_rs[vm%u]: snapshotted PF-owned golden bid=%u sz=0x%llx nz_dw=%u\n",
						m->vm_id, g_golden_bufs[gk].bid, sz, nz);
				} else {
					kvfree(g_golden_bufs[gk].data);
					g_golden_bufs[gk].data = NULL;
					g_golden_bufs[gk].snap_len = 0;
					g_golden_bufs[gk].nz_dw = 0;
					all_ok = false;
				}
			}
			/* Publish golden cache ONLY when BOTH bid 10 & 11 succeeded (Astra #11).
			 * On failure after PROMOTE_CTX ran on firmware, quarantine PF buffers
			 * until unload rather than freeing firmware-visible DMA (Astra R3 #11). */
			if (all_ok && expected_cnt == 2u && ok_cnt == 2u &&
			    g_golden_bufs[1].snap_len > 0 && g_golden_bufs[2].snap_len > 0) {
				g_golden_ctx_done = true;
			} else {
				pr_warn("vgpu_rs[vm%u]: incomplete PF golden snapshot (ok=%u/%u) — quarantining PF buffers until unload\n",
					m->vm_id, ok_cnt, expected_cnt);
				g_golden_quarantined = true;
			}
		}
		mutex_unlock(&g_golden_lock);
	}
}

static uint32_t mdev_rpc_sgl_acquire_cb(void *vctx, uint32_t cmd)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &g_sgl_0afe : &g_sgl_0a9f;
	u32 waits;

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&g_singleton_lock);
		if (slot->state == VGPU_SGL_ACTIVE) {
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_EMULATE_OK;
		}
		if (slot->state == VGPU_SGL_UNCLAIMED) {
			slot->state = VGPU_SGL_PENDING;
			slot->owner_vm_id = m->vm_id;
			slot->owner_gen = m->generation;
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_CLAIMED;
		}
		if (slot->state == VGPU_SGL_QUARANTINED) {
			mutex_unlock(&g_singleton_lock);
			return VGPU_RPC_SGL_FAIL_BUSY;
		}
		mutex_unlock(&g_singleton_lock);
		usleep_range(2000, 5000);
	}
	return VGPU_RPC_SGL_FAIL_BUSY;
}

static void mdev_rpc_sgl_finish_cb(void *vctx, uint32_t cmd, uint32_t transport_ok,
				   uint32_t ctrl_status)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_singleton_slot *slot = (cmd == 0x20800afeu) ? &g_sgl_0afe : &g_sgl_0a9f;

	mutex_lock(&g_singleton_lock);
	if (slot->owner_vm_id == m->vm_id && slot->state == VGPU_SGL_PENDING) {
		if (!transport_ok) {
			slot->state = VGPU_SGL_QUARANTINED;
		} else if (ctrl_status == 0u) {
			slot->state = VGPU_SGL_ACTIVE;
		} else {
			slot->state = VGPU_SGL_UNCLAIMED;
			slot->owner_vm_id = 0;
		}
	}
	mutex_unlock(&g_singleton_lock);
}

static uint32_t mdev_rpc_vas_copy_cb(void *vctx, uint64_t va_lo,
				     struct vgpu_vas_reserve_level *levels, uint32_t cnt)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_pt_node *nodes[5] = { NULL };
	bool is_v3 = mdev_is_v3(m);
	u32 max_cnt = is_v3 ? 5u : 4u;
	bool ok = true;
	u32 k, prev;

	if (cnt == 0u || cnt > max_cnt)
		return 0u;
	/* Pre-validate ALL level descriptors before acquiring or mutating any
	 * mirror page-table node: strictly adjacent page_shifts (47->38->29->21
	 * on GA102 V2, 56->47->38->29->21 on GB202 V3), full-width apertures,
	 * and properly aligned guest PAs (Astra PR #4 Round-3/4/5). */
	for (k = 0; k < cnt; k++) {
		u8 ps = levels[k].page_shift;
		u32 ap = levels[k].ap;
		u64 pa = levels[k].pa;
		u64 align_mask = is_v3 ? ((ps == 56u) ? 0xfULL : 0xfffULL)
				       : ((ps == 47u) ? 0x1fULL : 0xfffULL);

		if (is_v3) {
			if (ps != 56u && ps != 47u && ps != 38u && ps != 29u && ps != 21u)
				return 0u;
		} else {
			if (ps != 47u && ps != 38u && ps != 29u && ps != 21u)
				return 0u;
		}
		if (k > 0u) {
			u8 prev_ps = levels[k - 1u].page_shift;
			bool adj = (prev_ps == 47u && ps == 38u) ||
				   (prev_ps == 38u && ps == 29u) ||
				   (prev_ps == 29u && ps == 21u) ||
				   (is_v3 && prev_ps == 56u && ps == 47u);
			if (!adj)
				return 0u;
		}
		if (ap != 1u && ap != 4u && ap != 5u)
			return 0u;
		if (ap == 1u) {
			if (pa >= m->slice.size || (pa & align_mask) != 0ULL)
				return 0u;
		} else {
			if (pa == 0ULL || (pa & align_mask) != 0ULL)
				return 0u;
		}
	}
	mutex_lock(&m->pt_lock);
	for (k = 0; k < cnt; k++) {
		u8 ps = levels[k].page_shift;
		u8 lvl = (ps == 56u) ? 6u : (ps == 47u) ? 3u : (ps == 38u) ? 2u : (ps == 29u) ? 1u : 0u;
		u8 node_lvl = is_v3 ? vgpu_vas_mirror_node_level_v3(va_lo, lvl)
				    : vgpu_vas_mirror_node_level_v1(va_lo, lvl);
		bool is_sys = (levels[k].ap == 4u || levels[k].ap == 5u);
		struct vgpu_pt_node *nd = mdev_pt_get_or_alloc(m, levels[k].pa, is_sys, node_lvl);

		if (!nd) {
			ok = false;
			break;
		}
		for (prev = 0; prev < k; prev++) {
			if (nodes[prev] == nd) {
				ok = false;
				break;
			}
		}
		if (!ok)
			break;
		nodes[k] = nd;
	}
	if (ok) {
		for (k = 0; k < cnt; k++) {
			struct vgpu_pt_node *nd = nodes[k];

			memset(nd->cpu, 0, 4096);
			nd->gcopy_valid = false;
			nd->dirty = true;
			nd->child_dirty = true;
			nd->hash_valid = false;
			nd->reserved_slot = -1;
			mdev_propagate_child_dirty(nd);
			levels[k].pa = (u64)nd->dma;
			levels[k].ap = 4u; /* GMMU_APERTURE_SYS_COH */
		}
		WRITE_ONCE(m->pt_mirror_gen, m->pt_mirror_gen + 1ULL);
		for (k = 0; k + 1u < cnt; k++) {
			u8 ps = levels[k].page_shift;
			u32 mask = is_v3 ? ((ps == 56u) ? 1u : 0x1ffu) : ((ps == 47u) ? 3u : 0x1ffu);
			u32 idx = (u32)((va_lo >> ps) & mask);
			((u64 *)nodes[k]->cpu)[idx] = is_v3
				? (0x1cULL | ((u64)nodes[k + 1u]->dma & 0x000ffffffffff000ULL))
				: mdev_encode_sys_pde4k(0ULL, nodes[k + 1u]->dma);
		}
		if (cnt > 0 && nodes[cnt - 1u]) {
			u8 ls = levels[cnt - 1u].page_shift;
			u32 lmask = is_v3 ? ((ls == 56u) ? 1u : 0x1ffu) : ((ls == 47u) ? 3u : 0x1ffu);
			nodes[cnt - 1u]->reserved_slot = (s32)((va_lo >> ls) & lmask);
		}
		wmb();
	}
	mutex_unlock(&m->pt_lock);
	return ok ? 1u : 0u;
}

static uint32_t mdev_rpc_golden_try_cb(void *vctx, uint32_t ch_ho,
				       const struct vgpu_promote_entry_meta *entries, uint32_t cnt)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 waits, k, copied = 0, expected = 0;
	bool golden_emul = false, claimed = false, replay_ok = true;
	bool seen_b10 = false, seen_b11 = false, replay_restore_failed = false;

	for (waits = 0; waits < 1000u; waits++) {
		mutex_lock(&g_golden_lock);
		if (g_golden_quarantined) {
			mutex_unlock(&g_golden_lock);
			return VGPU_RPC_GOLDEN_TIMEOUT;
		}
		if (g_golden_ctx_done) {
			void *orig_save[2] = { NULL, NULL };
			u64 orig_gpa[2] = { 0, 0 };
			bool orig_sys[2] = { false, false };
			size_t orig_len[2] = { 0, 0 };
			u32 saved_cnt = 0;

			golden_emul = true;
			/* Pass 1 (Astra R2 & R3 #11): validate BOTH distinct required IDs
			 * (bid 10 & 11, no duplicates) and read/snapshot EVERY 4 KiB page of
			 * every destination BEFORE the first store so failure restores 100%. */
			for (k = 0; k < cnt; k++) {
				u16 bid = entries[k].bid;
				if (bid == 10u || bid == 11u) {
					u32 idx = bid - 9u;
					bool is_sys = ((entries[k].pattr & 0x3u) != 0u);
					void *sb;

					if (bid == 10u) {
						if (seen_b10)
							replay_ok = false;
						seen_b10 = true;
					} else {
						if (seen_b11)
							replay_ok = false;
						seen_b11 = true;
					}
					expected++;
					if (!entries[k].gpa || !entries[k].esz ||
					    entries[k].gpa + entries[k].esz < entries[k].gpa ||
					    !g_golden_bufs[idx].data ||
					    g_golden_bufs[idx].nz_dw == 0u ||
					    g_golden_bufs[idx].snap_len != (size_t)entries[k].esz ||
					    saved_cnt >= 2u) {
						replay_ok = false;
						break;
					}
					if (!is_sys &&
					    (entries[k].gpa + entries[k].esz > m->slice.size ||
					     !mdev_slice_lease_valid(m))) {
						replay_ok = false;
						break;
					}
					sb = kvmalloc((size_t)entries[k].esz, GFP_KERNEL);
					if (!sb ||
					    mdev_guest_mem_rw(m, entries[k].gpa, is_sys,
							      sb, (size_t)entries[k].esz, false) != 0) {
						kvfree(sb);
						replay_ok = false;
						break;
					}
					orig_save[saved_cnt] = sb;
					orig_gpa[saved_cnt] = entries[k].gpa;
					orig_sys[saved_cnt] = is_sys;
					orig_len[saved_cnt] = (size_t)entries[k].esz;
					saved_cnt++;
				}
			}
			if (!seen_b10 || !seen_b11 || expected != 2u)
				replay_ok = false;
			/* Pass 2: perform stores ONLY when Pass 1 read/validated all pages;
			 * roll back BOTH the failing destination (may have partially written)
			 * and every prior written destination on failure, quarantining if any
			 * restore fails (Astra R3 #11 & R4 #11). */
			if (replay_ok) {
				u32 widx = 0;
				for (k = 0; k < cnt; k++) {
					u16 bid = entries[k].bid;
					if (bid == 10u || bid == 11u) {
						u32 idx = bid - 9u;
						if (mdev_guest_mem_rw(m, entries[k].gpa,
								      (entries[k].pattr & 0x3u) != 0u,
								      g_golden_bufs[idx].data,
								      g_golden_bufs[idx].snap_len, true) == 0) {
							copied++;
							widx++;
						} else {
							u32 rj;
							for (rj = min_t(u32, widx + 1u, saved_cnt); rj-- > 0u; ) {
								if (!orig_save[rj] ||
								    mdev_guest_mem_rw(m, orig_gpa[rj], orig_sys[rj],
										      orig_save[rj], orig_len[rj], true) != 0)
									replay_restore_failed = true;
							}
							replay_ok = false;
							break;
						}
					}
				}
			}
			kvfree(orig_save[0]);
			kvfree(orig_save[1]);
			mutex_unlock(&g_golden_lock);
			break;
		}
		if (g_golden_owner_vm_id == 0u || g_golden_owner_vm_id == m->vm_id) {
			bool any_fw_vis = false;
			u32 gk;

			if (g_golden_owner_vm_id == 0u) {
				mdev_golden_reset_unlocked(m->parent, false);
			} else {
				for (gk = 0; gk < 3u; gk++) {
					if (g_golden_bufs[gk].fw_visible &&
					    (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)) {
						any_fw_vis = true;
						break;
					}
				}
			}
			if (any_fw_vis) {
				/* Same VM already submitted firmware-visible capture buffers that
				 * have not completed yet: refuse overlapping capture (Astra R4 #11). */
				mutex_unlock(&g_golden_lock);
				return VGPU_RPC_GOLDEN_TIMEOUT;
			}
			g_golden_owner_vm_id = m->vm_id;
			claimed = true;
			mutex_unlock(&g_golden_lock);
			break;
		}
		mutex_unlock(&g_golden_lock);
		usleep_range(3000, 5000);
	}
	if (replay_restore_failed) {
		pr_err("vgpu_rs[vm%u]: golden PROMOTE_CTX replay rollback FAILED — quarantining VM\n",
		       m->vm_id);
		mutex_lock(&m->chan_lock);
		WRITE_ONCE(m->teardown_quarantined, true);
		mutex_unlock(&m->chan_lock);
	}
	if (!golden_emul && !claimed)
		return VGPU_RPC_GOLDEN_TIMEOUT;
	if (golden_emul) {
		/* Never report emulated golden success after missing or failed copy (Astra #11). */
		if (!replay_ok || !seen_b10 || !seen_b11 || copied != 2u) {
			pr_warn("vgpu_rs[vm%u]: golden PROMOTE_CTX replay failed (copied=%u/%u b10=%d b11=%d)\n",
				m->vm_id, copied, expected, seen_b10, seen_b11);
			return VGPU_RPC_GOLDEN_TIMEOUT;
		}
		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			if (m->chans[k].active && m->chans[k].ho == ch_ho)
				m->chans[k].is_golden_emul = true;
		}
		mutex_unlock(&m->chan_lock);
		pr_info("vgpu_rs[vm%u]: emulated golden PROMOTE_CTX ho=0x%x (copied %u PF-owned global bufs)\n",
			m->vm_id, ch_ho, copied);
		return VGPU_RPC_GOLDEN_EMULATED_OK;
	}
	return VGPU_RPC_GOLDEN_PROCEED;
}

/* Allocate a PF-owned capture buffer (unmapped from VM 1!) for golden bid 10/11
 * and return its physical address in *out_pf_pa so GSP-RM writes directly to
 * PF-owned memory with zero guest provenance (Astra R2 #11 & R3 #11).
 * Rejects duplicate allocations for the same bid rather than freeing live DMA. */
static int32_t mdev_rpc_golden_rec_cb(void *vctx, uint16_t bid, uint32_t is_sys,
				      uint64_t gpa, uint64_t hdma, uint64_t sz,
				      uint64_t *out_pf_pa)
{
	struct vgpu_rs_mdev *m = vctx;
	struct vgpu_rs_dev *d = m->parent;
	u32 idx;
	int32_t rc = 0;

	if (out_pf_pa)
		*out_pf_pa = 0ULL;
	if (bid != 10u && bid != 11u)
		return 0;
	idx = bid - 9u;
	mutex_lock(&g_golden_lock);
	if (g_golden_quarantined) {
		rc = -EIO;
		goto out_unlock;
	}
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (!sz || sz > (2ULL << 20)) {
			rc = -EINVAL;
			goto out_unlock;
		}
		/* Never free a previously recorded PF capture buffer for the same bid
		 * (prevents DMA UAF if a duplicate descriptor ever reached capture, Astra R3 #11). */
		if (g_golden_bufs[idx].pf_cpu != NULL || g_golden_bufs[idx].pf_vram_pa != 0ULL) {
			rc = -EEXIST;
			goto out_unlock;
		}

		if (is_sys != 0u) {
			dma_addr_t pfdma = 0;
			void *pfcpu = dma_alloc_coherent(&d->pdev->dev, (size_t)sz,
							 &pfdma, GFP_KERNEL);
			if (!pfcpu) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			memset(pfcpu, 0, (size_t)sz);
			g_golden_bufs[idx].pf_cpu = pfcpu;
			g_golden_bufs[idx].pf_dma = pfdma;
			g_golden_bufs[idx].pf_sz = (size_t)sz;
			if (out_pf_pa)
				*out_pf_pa = (u64)pfdma;
		} else {
			u64 pf_vram;
			if (!d->golden_vram_pa || d->golden_vram_size < (6ULL << 20)) {
				rc = -ENOMEM;
				goto out_unlock;
			}
			pf_vram = d->golden_vram_pa + ((u64)idx * (2ULL << 20));
			if (vgpu_rs_phys_vram_zero(d, pf_vram, sz) != 0) {
				rc = -EIO;
				goto out_unlock;
			}
			g_golden_bufs[idx].pf_vram_pa = pf_vram;
			g_golden_bufs[idx].pf_sz = (size_t)sz;
			if (out_pf_pa)
				*out_pf_pa = pf_vram;
		}
		g_golden_bufs[idx].bid = bid;
		g_golden_bufs[idx].is_sys = (is_sys != 0u);
		g_golden_bufs[idx].gpa = gpa;
		g_golden_bufs[idx].host_dma = hdma;
		g_golden_bufs[idx].sz = sz;
	}
out_unlock:
	mutex_unlock(&g_golden_lock);
	return rc;
}

static void mdev_rpc_golden_abort_cb(void *vctx, uint32_t firmware_visible)
{
	struct vgpu_rs_mdev *m = vctx;

	mutex_lock(&g_golden_lock);
	if (!g_golden_ctx_done && g_golden_owner_vm_id == m->vm_id) {
		if (firmware_visible != 0u) {
			u32 gk;
			/* Request was already sent to GSP-RM: mark all allocated capture slots
			 * firmware-visible and quarantine until confirmed FW stop (Astra R4 #11). */
			for (gk = 0; gk < 3u; gk++) {
				if (g_golden_bufs[gk].pf_cpu || g_golden_bufs[gk].pf_vram_pa)
					g_golden_bufs[gk].fw_visible = true;
			}
			g_golden_quarantined = true;
			pr_warn("vgpu_rs[vm%u]: PROMOTE_CTX failed/ambiguous after firmware submit — quarantining PF golden buffers until confirmed FW stop\n",
				m->vm_id);
		} else {
			/* Never free any slot previously marked firmware-visible by an earlier
			 * request (Astra R4 #11). */
			mdev_golden_reset_unlocked(m->parent, false);
		}
	}
	mutex_unlock(&g_golden_lock);
}

static void mdev_rpc_sync_vas_cb(void *vctx, uint32_t mark_bar1_pts_dirty)
{
	struct vgpu_rs_mdev *m = vctx;

	if (mark_bar1_pts_dirty) {
		/* GSP asked us to refresh BAR1-overlapping PTs: treat as an observed
		 * invalidate event (latched for the doorbell path) and mark under the
		 * active policy so mode-1 does not lose this refresh. */
		mdev_bar1_note_invalidate(m);
		mdev_bar1_maybe_mark(m, false);
	}
	mdev_sync_all_vas(m);
}

static void mdev_rpc_query_unbound_cb(void *vctx)
{
	struct vgpu_rs_mdev *m = vctx;

	mutex_lock(&m->chan_lock);
	mdev_query_all_unbound_tokens(m);
	mutex_unlock(&m->chan_lock);
}

static uint32_t mdev_rpc_bind_work_tok_cb(void *vctx, uint32_t hc, uint32_t ho,
					  uint32_t host_tok, uint32_t *out_guest_tok)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k, guest_tok = host_tok;
	bool found = false;
	bool bound = false;

	mutex_lock(&m->chan_lock);
	for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
		if (m->chans[k].active && m->chans[k].hc == hc && m->chans[k].ho == ho) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			u32 raw_rl = 0u;
			bool need_rl_policy = false;
			u32 old_gtok, old_htok;
			bool had_old = false;
			int irc;
			found = true;
			if (mdev_is_v3(m) && (host_tok & 0xff80f000u) != 0x40000000u) {
				if (host_tok >= 4096u ||
				    !mdev_gb202_eng_to_runlist(ch->eng_type, ch->has_gr_obj, &raw_rl))
					break;
				host_tok = 0x40000000u | (raw_rl << 16) | (host_tok & 0xfffu);
				need_rl_policy = true;
			}
			guest_tok = vgpu_rpc_guest_work_token_v1(ch->flags, host_tok);
			if (ch->token_bound && ch->work_token == host_tok && ch->guest_token == guest_tok) {
				u32 live_host = 0u;
				int lrc;

				mutex_lock(&m->map_lock);
				lrc = vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
							   guest_tok, &live_host);
				mutex_unlock(&m->map_lock);
				if (lrc == VGPU_OK && live_host == host_tok) {
					bound = true;
					break;
				}
			}
			if (need_rl_policy &&
			    vgpu_profile_engine_runlist_v1(
				    m->parent->chip.profile_id, raw_rl,
				    ch->token_bound ? 1u : 0u,
				    (ch->is_ce_chan || ch->is_phys_ce) ? 1u : 0u,
				    ch->has_gr_obj ? 1u : 0u,
				    ch->is_nvdec_chan ? 1u : 0u,
				    ch->is_nvenc_chan ? 1u : 0u) == 0u)
				break;
			old_gtok = ch->guest_token;
			old_htok = ch->work_token;
			mutex_lock(&m->map_lock);
			if (ch->token_bound) {
				u32 live_old = 0u;
				if (vgpu_tokenmap_lookup(m->tmap, m->vm_id, m->generation,
							 old_gtok, &live_old) == VGPU_OK &&
				    live_old == old_htok) {
					had_old = true;
					(void)vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
								   old_gtok);
				}
			}
			irc = vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
						   guest_tok, host_tok);
			if (irc != VGPU_OK && had_old) {
				if (vgpu_tokenmap_insert(m->tmap, m->vm_id, m->generation,
							 old_gtok, old_htok) != VGPU_OK) {
					ch->guest_token = 0u;
					ch->work_token = 0u;
					ch->token_bound = false;
				}
			}
			mutex_unlock(&m->map_lock);
			if (irc == VGPU_OK) {
				ch->guest_token = guest_tok;
				ch->work_token = host_tok;
				ch->token_bound = true;
				bound = true;
			}
			break;
		}
	}
	mutex_unlock(&m->chan_lock);
	if (!found) {
		pr_warn("vgpu_rs[vm%u]: work_submit_token for untracked ho=0x%x ignored\n",
			m->vm_id, ho);
		return 0u;
	}
	if (!bound) {
		pr_warn("vgpu_rs[vm%u]: work_submit_token bind failed ho=0x%x host_tok=0x%x\n",
			m->vm_id, ho, host_tok);
		return 0u;
	}
	*out_guest_tok = guest_tok;
	return 1u;
}

static uint32_t mdev_rpc_free_emul_golden_cb(void *vctx, uint32_t hr, uint32_t ho)
{
	struct vgpu_rs_mdev *m = vctx;

	if (m->emul_golden_ho && hr == m->emul_golden_hc && ho == m->emul_golden_ho) {
		m->emul_golden_hc = 0;
		m->emul_golden_ho = 0;
		return 1u;
	}
	return 0u;
}

static void mdev_rpc_free_commit_cb(void *vctx, uint32_t hr, uint32_t hp,
				    uint32_t ho, uint32_t host_hr)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 k;

	(void)hp;
	if (hr == ho) {
		mutex_lock(&m->map_lock);
		vgpu_handlemap_remove(m->hmap, m->vm_id, m->generation, hr, NULL);
		mutex_unlock(&m->map_lock);
		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->root_clients); k++) {
			if (m->root_clients[k] == host_hr)
				m->root_clients[k] = 0;
		}
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			if (m->chans[k].active && m->chans[k].hc == hr) {
				unsigned long pflags;
				u64 freed_inst = (!m->chans[k].inst_is_sys) ? m->chans[k].inst_base : 0ULL;
				mutex_lock(&m->map_lock);
				if (m->chans[k].token_bound) {
					vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
							     m->chans[k].guest_token);
					vgpu_tokenmap_remove_by_host(m->tmap, m->chans[k].work_token);
					m->chans[k].token_bound = false;
				}
				mutex_unlock(&m->map_lock);
				mdev_detach_ce_pre_overlays_chan(m, k, m->chans[k].submit.incarnation);
				mdev_detach_chan_shadow_locked(m, &m->chans[k], true);
				(void)vgpu_chan_submit_deactivate(&m->chans[k].submit);
				m->chans[k].pending_submit_seq = 0ULL;
				m->chans[k].pending_submit_canceled = false;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				m->chans[k].active = false;
				m->chans[k].inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (freed_inst)
					mdev_invalidate_inst_base_ptes(m, freed_inst);
			}
		}
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr)
				m->tsgs[k].active = false;
		}
		for (k = 0; k < ARRAY_SIZE(m->set_pd3); k++) {
			if (m->set_pd3[k].active && m->set_pd3[k].hc == hr)
				m->set_pd3[k].active = false;
		}
		/* Confirmed Root FREE of `hr`: promote ONLY unresolved shadows whose
		 * owner_root matches `hr` (leaving shadows of any other root intact!). */
		{
			bool had_unres = !list_empty(&m->shadow_unresolved_free);
			bool matched_unres = false;
			if (hr != 0u) {
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    (usc->owner_root == hr || usc->owner_host_root == host_hr)) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
						matched_unres = true;
					}
				}
			}
			if (had_unres && !matched_unres)
				vgpu_fault_note_unrelated_free(true);
		}
		if (!list_empty(&m->shadow_confirmed_free)) {
			dma_wmb();
			if (!m->teardown_quarantined &&
			    !READ_ONCE(m->parent->pf_fatal_reset) &&
			    READ_ONCE(m->parent->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			    mdev_flush_phys_mmu(m->parent) == 0) {
				mdev_dispose_confirmed_shadows_locked(m, true, true);
			} else {
				WRITE_ONCE(m->teardown_quarantined, true);
			}
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		/* Freeing a root's channels invalidates their instance/PT leaves:
		 * latch an observed invalidate for the doorbell mark policy. */
		mdev_bar1_note_invalidate(m);
		mutex_unlock(&m->chan_lock);
	} else {
		mutex_lock(&m->chan_lock);
		for (k = 0; k < ARRAY_SIZE(m->tsgs); k++) {
			if (m->tsgs[k].active && m->tsgs[k].hc == hr &&
			    (m->tsgs[k].ho == ho || m->tsgs[k].hp == ho))
				m->tsgs[k].active = false;
		}
		for (k = 0; k < ARRAY_SIZE(m->chans); k++) {
			struct vgpu_guest_chan *ch = &m->chans[k];
			if (ch->active && ch->hc == hr &&
			    (ch->ho == ho || ch->hp == ho || (ch->h_dev && ch->h_dev == ho))) {
				unsigned long pflags;
				u64 freed_inst = (!ch->inst_is_sys) ? ch->inst_base : 0ULL;
				mutex_lock(&m->map_lock);
				if (ch->token_bound) {
					vgpu_tokenmap_remove(m->tmap, m->vm_id, m->generation,
							     ch->guest_token);
					vgpu_tokenmap_remove_by_host(m->tmap, ch->work_token);
					ch->token_bound = false;
				}
				mutex_unlock(&m->map_lock);
				mdev_detach_ce_pre_overlays_chan(m, k, ch->submit.incarnation);
				mdev_detach_chan_shadow_locked(m, ch, true);
				(void)vgpu_chan_submit_deactivate(&ch->submit);
				ch->pending_submit_seq = 0ULL;
				ch->pending_submit_canceled = false;
				spin_lock_irqsave(&m->pdb_lock, pflags);
				ch->active = false;
				ch->inst_base = 0;
				spin_unlock_irqrestore(&m->pdb_lock, pflags);
				if (freed_inst)
					mdev_invalidate_inst_base_ptes(m, freed_inst);
			}
		}
		/* Confirmed Object FREE of `(hr, ho)`: promote ONLY an unresolved shadow
		 * matching that EXACT `(hr, ho)`; NEVER touch unrelated unresolved shadows! */
		{
			bool had_unres = !list_empty(&m->shadow_unresolved_free);
			bool matched_unres = false;
			if (hr != 0u && ho != 0u) {
				struct vgpu_ce_shadow_chan *usc, *usc_tmp;
				list_for_each_entry_safe(usc, usc_tmp, &m->shadow_unresolved_free, lnode) {
					if (usc->owner_vm_gen == m->generation &&
					    usc->owner_root == hr && usc->owner_h_obj == ho) {
						usc->fw_unresolved = false;
						list_move_tail(&usc->lnode, &m->shadow_confirmed_free);
						matched_unres = true;
					}
				}
			}
			if (had_unres && !matched_unres)
				vgpu_fault_note_unrelated_free(false);
		}
		if (!list_empty(&m->shadow_confirmed_free)) {
			dma_wmb();
			if (!m->teardown_quarantined &&
			    !READ_ONCE(m->parent->pf_fatal_reset) &&
			    READ_ONCE(m->parent->pf_stop_state) == VGPU_PF_STOP_RUNNING &&
			    mdev_flush_phys_mmu(m->parent) == 0) {
				mdev_dispose_confirmed_shadows_locked(m, true, true);
			} else {
				WRITE_ONCE(m->teardown_quarantined, true);
			}
		}
		mdev_note_unresolved_shadow_stats_locked(m);
		mutex_unlock(&m->chan_lock);
	}
}

static int32_t mdev_rpc_set_pd_prep_cb(void *vctx, uint32_t hc, uint32_t hvas,
				       uint64_t gpa, uint32_t pdb_sys,
				       int32_t *out_slot, uint64_t *out_mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;
	u64 mirror_dma = 0;
	u32 vid_cnt = 0, sys_cnt = 0, i;
	s32 slot_idx = -1;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active && m->set_pd3[i].hc == hc &&
		    m->set_pd3[i].hvas == hvas && m->set_pd3[i].gpa == gpa) {
			slot_idx = (s32)i;
			break;
		}
		if (!m->set_pd3[i].active && slot_idx < 0)
			slot_idx = (s32)i;
	}
	if (slot_idx < 0) {
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: set_pd3 table full — rejecting SET_PAGE_DIR\n", m->vm_id);
		return -ENOSPC;
	}
	m->pt_any_changed = false;
	if (mdev_mirror_pd3_root(m, gpa, pdb_sys != 0u, &mirror_dma, &vid_cnt, &sys_cnt)) {
		if (m->pt_any_changed)
			m->mmu_flush_pending = true;
		mutex_unlock(&m->chan_lock);
		pr_warn("vgpu_rs[vm%u]: SET_PAGE_DIR mirror failed gpa=0x%llx sys=%u\n",
			m->vm_id, gpa, pdb_sys);
		return -EIO;
	}
	if (m->pt_any_changed || m->mmu_flush_pending) {
		if (mdev_flush_phys_mmu(m->parent) != 0) {
			m->mmu_flush_pending = true;
			WRITE_ONCE(m->teardown_quarantined, true);
			mutex_unlock(&m->chan_lock);
			pr_err("vgpu_rs[vm%u]: SET_PAGE_DIR MMU flush failed — rejecting publication\n",
			       m->vm_id);
			return -EIO;
		}
		m->mmu_flush_pending = false;
	}
	mutex_unlock(&m->chan_lock);
	*out_slot = slot_idx;
	*out_mirror_dma = mirror_dma;
	return 0;
}

static void mdev_rpc_set_pd_commit_cb(void *vctx, int32_t slot_idx, uint32_t hc, uint32_t hd,
				      uint32_t hvas, uint64_t gpa, uint32_t pdb_sys,
				      uint64_t mirror_dma)
{
	struct vgpu_rs_mdev *m = vctx;

	if (slot_idx < 0 || (u32)slot_idx >= ARRAY_SIZE(m->set_pd3))
		return;
	mutex_lock(&m->chan_lock);
	m->set_pd3[slot_idx].hc = hc;
	m->set_pd3[slot_idx].hd = hd;
	m->set_pd3[slot_idx].hvas = hvas;
	m->set_pd3[slot_idx].gpa = gpa;
	m->set_pd3[slot_idx].is_sys = (pdb_sys != 0u);
	m->set_pd3[slot_idx].mirror_dma = mirror_dma;
	m->set_pd3[slot_idx].active = true;
	atomic_set(&m->pt_vram_dirty, 1);
	/* SET_PAGE_DIR installs a new guest PD: latch an observed mapping change /
	 * invalidate so an event-driven doorbell re-marks BAR1-overlapping PTs. */
	mdev_bar1_note_invalidate(m);
	mutex_unlock(&m->chan_lock);
}

static void mdev_rpc_unset_pd_commit_cb(void *vctx, uint32_t hc, uint32_t hvas)
{
	struct vgpu_rs_mdev *m = vctx;
	u32 i;

	mutex_lock(&m->chan_lock);
	for (i = 0; i < ARRAY_SIZE(m->set_pd3); i++) {
		if (m->set_pd3[i].active && m->set_pd3[i].hc == hc &&
		    (!hvas || m->set_pd3[i].hvas == hvas))
			m->set_pd3[i].active = false;
	}
	mutex_unlock(&m->chan_lock);
}

static void guest_handle_one_rpc(struct vgpu_rs_mdev *m, u32 fn, u32 rpc_seq,
				 u8 *payload, size_t payload_len)
{
	struct vgpu_rs_dev *d = m->parent;
	struct vgpu_rpc_vm_cfg cfg = {
		.vm_id = m->vm_id,
		.handle_prefix = m->handle_prefix,
		.slice_base = m->slice.base,
		.slice_size = m->slice.size,
		.guest_bar1_bytes = VGPU_MDEV_BAR1_SIZE,
		.rusd_dma = (u64)d->rusd_dma,
		.has_rusd = d->rusd_va ? 1u : 0u,
		.profile_id = d && d->chip_detected ? d->chip.profile_id : VGPU_PROFILE_NONE,
	};
	struct vgpu_rpc_med_ops ops = {
		.ctx = m,
		.post_reply = mdev_rpc_post_reply_cb,
		.host_raw_rpc = mdev_rpc_host_raw_cb,
		.copy_static_info_snapshot = mdev_rpc_static_snap_cb,
		.remap_handle_in = mdev_rpc_remap_handle_cb,
		.is_internal_handle = mdev_rpc_is_internal_cb,
		.pin_gpa = mdev_rpc_pin_gpa_cb,
		.pin_contig_or_dma = mdev_rpc_pin_contig_cb,
		.snapshot_insts = mdev_rpc_snap_insts_cb,
		.on_update_bar_pde = mdev_rpc_update_bar_pde_cb,
		.on_unload_guest = mdev_rpc_unload_guest_cb,
		.alloc_root_has_slot = mdev_rpc_alloc_root_has_slot_cb,
		.alloc_root_commit = mdev_rpc_alloc_root_commit_cb,
		.alloc_chan_has_slot = mdev_rpc_alloc_chan_has_slot_cb,
		.alloc_chan_commit = mdev_rpc_alloc_chan_commit_cb,
		.alloc_tsg_commit = mdev_rpc_alloc_tsg_commit_cb,
		.alloc_engine_pre = mdev_rpc_alloc_engine_pre_cb,
		.alloc_engine_post = mdev_rpc_alloc_engine_post_cb,
		.ctrl_singleton_acquire = mdev_rpc_sgl_acquire_cb,
		.ctrl_singleton_finish = mdev_rpc_sgl_finish_cb,
		.ctrl_vas_copy_reserved_pdes = mdev_rpc_vas_copy_cb,
		.ctrl_golden_promote_try = mdev_rpc_golden_try_cb,
		.ctrl_golden_promote_record = mdev_rpc_golden_rec_cb,
		.ctrl_golden_promote_abort = mdev_rpc_golden_abort_cb,
		.ctrl_sync_vas = mdev_rpc_sync_vas_cb,
		.ctrl_query_unbound_tokens = mdev_rpc_query_unbound_cb,
		.ctrl_bind_work_token = mdev_rpc_bind_work_tok_cb,
		.free_check_emul_golden = mdev_rpc_free_emul_golden_cb,
		.free_commit = mdev_rpc_free_commit_cb,
		.set_pd_prepare_and_mirror = mdev_rpc_set_pd_prep_cb,
		.set_pd_commit = mdev_rpc_set_pd_commit_cb,
		.unset_pd_commit = mdev_rpc_unset_pd_commit_cb,
		.alloc_chan_prep_shadow = mdev_rpc_alloc_chan_prep_shadow_cb,
		.alloc_chan_abort_shadow = mdev_rpc_alloc_chan_abort_shadow_cb,
		.is_shadowed_chan = mdev_rpc_is_shadowed_chan_cb,
		.lookup_tsg_eng_type = mdev_rpc_lookup_tsg_eng_type_cb,
		.alloc_tsg_has_slot = mdev_rpc_alloc_tsg_has_slot_cb,
	};

	atomic_set(&m->pt_vram_dirty, 1);
	m->rpc_count++;
	if (!m->rpc_tx_host_buf || !m->rpc_rsp_buf || payload_len > VGPU_RX_BUF_SIZE ||
	    !mdev_slice_lease_valid(m) || !mdev_rpc_dispatch_allowed(m)) {
		guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
		return;
	}
	if (fn == RPC_FN_GSP_RM_ALLOC) {
		bool reject_ambig = false;

		mutex_lock(&m->pin_lock);
		/* Reject further ALLOCs while one ambiguous transaction exists so its
		 * object identity (host_hc, hp, ho), tx_id, and pin ranges stay immutable
		 * until resolved (Astra R9 #10). */
		if (m->rpc_alloc_untracked) {
			reject_ambig = true;
		} else {
			m->rpc_alloc_pin_cnt = 0u;
			m->rpc_alloc_pin_ovf = false;
			m->rpc_alloc_tx_id++;
			m->rpc_alloc_guest_hc = (payload_len >= 4u) ? get_unaligned_le32(payload + 0u) : 0u;
			m->rpc_alloc_hp = (payload_len >= 8u) ? get_unaligned_le32(payload + 4u) : 0u;
			m->rpc_alloc_ho = (payload_len >= 12u) ? get_unaligned_le32(payload + 8u) : 0u;
			m->rpc_alloc_canceled = false;
			m->rpc_alloc_submitted = false;
			m->rpc_alloc_committed = false;
			m->rpc_alloc_definitely_rejected = false;
			m->rpc_alloc_ambiguous_reply = false;
			m->rpc_alloc_inflight = true;
		}
		mutex_unlock(&m->pin_lock);
		if (reject_ambig) {
			guest_post_status_record(m, fn, 0x1fu, rpc_seq, payload, payload_len);
			return;
		}
	}
	(void)vgpu_mdev_handle_rpc_v2(&cfg, &ops, mdev_rpc_update_bar_pde_checked_cb,
				      m->rpc_inst_snap, ARRAY_SIZE(m->rpc_inst_snap),
				      fn, rpc_seq, payload, payload_len,
				      m->rpc_tx_host_buf, VGPU_RX_BUF_SIZE,
				      m->rpc_rsp_buf, VGPU_RX_BUF_SIZE - 0x100u);
	if (fn == RPC_FN_GSP_RM_ALLOC) {
		u32 alloc_hcls = (payload_len >= 16u) ? get_unaligned_le32(payload + 12u) : 0xffffffffu;
		bool is_tracked_alloc = (vgpu_profile_is_tracked_alloc_v1(m->parent->chip.profile_id,
									 alloc_hcls) != 0u);
		bool parent_root_tracked = false;

		if (alloc_hcls != 0u) {
			u32 rk;
			mutex_lock(&m->chan_lock);
			mutex_lock(&m->pin_lock);
			for (rk = 0; rk < ARRAY_SIZE(m->root_clients); rk++) {
				if (m->rpc_alloc_host_hc &&
				    m->root_clients[rk] == m->rpc_alloc_host_hc) {
					parent_root_tracked = true;
					break;
				}
			}
			mutex_unlock(&m->pin_lock);
			mutex_unlock(&m->chan_lock);
		}

		mutex_lock(&m->pin_lock);
		/* Keep root-allocation uncertainty separate from child-object uncertainty
		 * under an already-tracked root (Astra PR #4 Round-2 #1). Only an ambiguous
		 * ALLOC_ROOT or an ambiguous child ALLOC whose root is untracked latches
		 * root_alloc_ambiguous; pre-submit cancellations leave rpc_alloc_submitted=false
		 * and never trigger ambiguity or PF escalation. */
		if (m->rpc_alloc_submitted && !m->rpc_alloc_committed &&
		    !m->rpc_alloc_definitely_rejected &&
		    (m->rpc_alloc_ambiguous_reply || is_tracked_alloc)) {
			if (alloc_hcls == 0u || !parent_root_tracked)
				m->root_alloc_ambiguous = true;
			if (m->rpc_alloc_pin_cnt > 0u || m->rpc_alloc_pin_ovf || !parent_root_tracked)
				m->rpc_alloc_untracked = true;
		}
		m->rpc_alloc_inflight = false;
		m->rpc_alloc_submitted = false;
		m->rpc_alloc_ambiguous_reply = false;
		mutex_unlock(&m->pin_lock);
		wake_up_all(&m->alloc_wq);
	}
	if (fn == RPC_FN_UNLOAD_GUEST && mdev_is_v3(m)) {
		/* GB202 has no Booter Unload; unlink guest queues immediately after
		 * posting the fn=47 reply so the kthread never polls freed queue pages. */
		WRITE_ONCE(m->queue_linked, false);
		kfree(m->q_ptes);
		m->q_ptes = NULL;
		m->q_pte_count = 0;
	}
}

static void guest_poll_cmd_queue(struct vgpu_rs_mdev *m)
{
	__le32 wp_le = 0;
	u32 wp;

	if (!m->queue_linked || atomic_read(&m->open_count) <= 0)
		return;

	/* Command queue TX header writePtr is at cmd_off + 0x10 */
	if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
		return;
	wp = le32_to_cpu(wp_le);
	if (wp >= m->q_cmd_mc)
		return;

	while (m->q_cmd_rp != wp && !kthread_should_stop()) {
		u32 slot = m->q_cmd_rp;
		u64 off0 = m->q_cmd_off + m->q_entry_off + (u64)slot * GSPRM_ELEM_SIZE;
		u32 elem_count, fn = 0, res = 0, rpc_seq = 0, i;
		size_t payload_len = 0, total_bytes;
		int rc;

		/* Stop consuming queued commands immediately if an earlier command
		 * quarantined or closed the VM (Astra R8 #4). */
		if (!READ_ONCE(m->queue_linked) || !mdev_rpc_dispatch_allowed(m))
			return;

		if (guest_q_rw(m, off0, m->rpc_req_buf, GSPRM_ELEM_SIZE, false))
			return;

		elem_count = get_unaligned_le32(m->rpc_req_buf + 0x28u);
		{
			u32 pending = (wp >= slot) ? (wp - slot) : (m->q_cmd_mc - slot + wp);
			if (!elem_count || elem_count > 16u || elem_count > pending) {
				pr_err_ratelimited("vgpu_rs[vm%u]: bad guest cmd elem_count=%u pending=%u at slot=%u\n",
						   m->vm_id, elem_count, pending, slot);
				return;
			}
		}
		for (i = 1; i < elem_count; i++) {
			u32 s = (slot + i) % m->q_cmd_mc;
			u64 offi = m->q_cmd_off + m->q_entry_off + (u64)s * GSPRM_ELEM_SIZE;
			if (guest_q_rw(m, offi, m->rpc_req_buf + (size_t)i * GSPRM_ELEM_SIZE,
				       GSPRM_ELEM_SIZE, false))
				return;
		}
		total_bytes = (size_t)elem_count * GSPRM_ELEM_SIZE;
		m->q_cmd_rp = (m->q_cmd_rp + elem_count) % m->q_cmd_mc;

		/* Publish our updated cmd readPtr into status RX header (stat_off + 0x20) */
		{
			__le32 rp_le = cpu_to_le32(m->q_cmd_rp);
			guest_q_rw(m, m->q_stat_off + 0x20u, &rp_le, 4, true);
		}

		rc = vgpu_rpc_decode_record(m->rpc_req_buf, total_bytes,
					    &fn, &res, &payload_len);
		if (rc != VGPU_OK) {
			pr_err("vgpu_rs[vm%u]: guest cmd decode failed rc=%d slot=%u elems=%u\n",
			       m->vm_id, rc, slot, elem_count);
			/* A malformed record terminates any pending split. */
			vgpu_split_abort(m, "decode error");
			continue;
		}
		/* OpenRM's rpcRmApiAlloc_GSP writes rpc_hdr.length = 64 (header only) and
		 * appends paramsSize bytes right after the 32-byte alloc header! */
		if (fn == RPC_FN_GSP_RM_ALLOC && payload_len >= 24) {
			u32 psize = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 20);
			size_t full_len = 32u + (size_t)psize;
			if (full_len > payload_len &&
			    GSPRM_RECORD_PAYLOAD_OFF + full_len <= total_bytes)
				payload_len = full_len;
		}
		rpc_seq = get_unaligned_le32(m->rpc_req_buf + 0x30u + 0x18u);

		if (fn == RPC_FN_CONTINUATION) {
			/* Trailing FN_CONTINUATION_RECORD of an in-flight denied split:
			 * copy its bytes into the reassembly buffer and, on the final
			 * record, post the LARGE error reply the guest's _issueRpcLarge
			 * receive path expects. */
			const u8 *params = m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF;
			u32 qseq = get_unaligned_le32(m->rpc_req_buf + GSPRM_ELEM_SEQ_OFF);

			m->split_obs_qseq = qseq;
			if (m->split_total > 0 && m->split_filled < m->split_total) {
				size_t remaining = m->split_total - m->split_filled;

				/* Reject a continuation beyond the record cap (a lead plus
				 * VGPU_SPLIT_MAX_RECS - 1 continuations). */
				if (m->split_cont >= VGPU_SPLIT_MAX_RECS - 1u) {
					vgpu_split_abort(m, "too many continuations");
					goto done;
				}
				/* The VRPC header `sequence` is not a reliable per-continuation
				 * counter (only _rpcSendMessage_VGPUGSP writes it, rpc.c:1684; the
				 * message-queue transport leaves it stale).  The transport sequence
				 * the guest assigns a record is the queue element seqNum
				 * (GspMsgQueueSendCommand, message_queue_cpu.c:470), which steps by
				 * exactly 1 per record; a sync _issueRpcLarge split is issued under
				 * the RPC lock, so the lead and its continuations are contiguous in
				 * the queue (lead_qseq + k). */
				if (qseq != (m->split_qseq + m->split_cont + 1u)) {
					vgpu_split_abort(m, "bad continuation sequence");
					goto done;
				}
				/* Excess bytes beyond the declared total are malformed. */
				if (payload_len > remaining) {
					vgpu_split_abort(m, "excess continuation data");
					goto done;
				}

				if (!m->split_overflow && m->split_buf) {
					size_t off = m->split_filled;
					size_t take = payload_len;
					if (take > m->split_cap - off)
						take = m->split_cap - off;
					memcpy(m->split_buf + off, params, take);
				}
				m->split_filled += payload_len;
				m->split_cont++;
				if (m->split_filled == m->split_total) {
					int prc = guest_post_split_response(m, m->split_fn,
									   m->split_seq);
					if (prc)
						pr_warn_ratelimited("vgpu_rs[vm%u]: split reply post failed rc=%d fn=%u\n",
								    m->vm_id, prc,
								    m->split_fn);
					vgpu_split_state_reset(m);
				}
				/* Otherwise more continuations are expected. */
			} else {
				pr_warn_ratelimited("vgpu_rs[vm%u]: stray continuation (no split pending) fn=%u seq=%u len=%zu\n",
						    m->vm_id, fn, rpc_seq, payload_len);
			}
			goto done;
		}

		/* A non-continuation record that arrives while a split is pending and
		 * incomplete means the guest stopped sending continuations: abort the
		 * split, then process this record normally (it may be the next lead). */
		if (m->split_total > 0 && m->split_filled < m->split_total)
			vgpu_split_abort(m, "non-continuation during split");

		/* Detect whether this record is the validated lead of a denied (>64K)
		 * split.  A split lead always fills a record exactly, so require the
		 * record payload to equal the max single-record payload and the declared
		 * total (header + paramsSize) to spill past it. */
		if (fn == RPC_FN_GSP_RM_CONTROL &&
		    payload_len == VGPU_RECORD_MAX_PAYLOAD) {
			u32 ps = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 16);
			size_t expected_pl;

			if (vgpu_split_total_from(24u, ps, &expected_pl) &&
			    expected_pl > payload_len) {
				m->split_fn = fn;
				m->split_seq = rpc_seq;
				m->split_qseq = get_unaligned_le32(m->rpc_req_buf + GSPRM_ELEM_SEQ_OFF);
				m->split_cmd = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 8);
				m->split_total = expected_pl;
				m->split_cont = 0;
				m->split_overflow = false;

				memset(m->split_hdr, 0, sizeof(m->split_hdr));
				memcpy(m->split_hdr, m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				       min_t(size_t, payload_len, 24u));
				vgpu_split_begin_buf(m, fn, payload_len, expected_pl);
				goto done;
			}
		} else if (fn == RPC_FN_GSP_RM_ALLOC &&
			   payload_len == VGPU_RECORD_MAX_PAYLOAD) {
			u32 psize = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 20);
			size_t expected_pl;

			if (vgpu_split_total_from(32u, psize, &expected_pl) &&
			    expected_pl > payload_len) {
				m->split_fn = fn;
				m->split_seq = rpc_seq;
				m->split_qseq = get_unaligned_le32(m->rpc_req_buf + GSPRM_ELEM_SEQ_OFF);
				m->split_cmd = get_unaligned_le32(m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF + 12);
				m->split_total = expected_pl;
				m->split_cont = 0;
				m->split_overflow = false;

				memset(m->split_hdr, 0, sizeof(m->split_hdr));
				memcpy(m->split_hdr, m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				       min_t(size_t, payload_len, 24u));
				vgpu_split_begin_buf(m, fn, payload_len, expected_pl);
				goto done;
			}
		}

		guest_handle_one_rpc(m, fn, rpc_seq,
				     m->rpc_req_buf + GSPRM_RECORD_PAYLOAD_OFF,
				     payload_len);

done:
		if (!READ_ONCE(m->queue_linked))
			break;

		/* Re-read guest writePtr in case more commands arrived */
		if (guest_q_rw(m, m->q_cmd_off + 0x10u, &wp_le, 4, false))
			break;
		wp = le32_to_cpu(wp_le);
		if (wp >= m->q_cmd_mc)
			break;
	}
}

static DEFINE_SPINLOCK(g_nonstall_lock);
static struct vgpu_rs_mdev *g_active_mdevs[32];

static void mdev_poll_phys_nonstall_irqs(struct vgpu_rs_dev *d)
{
	unsigned long flags;
	u32 l0, l1, i;

	if (!d || !d->bar0_lo)
		return;

	spin_lock_irqsave(&g_nonstall_lock, flags);
	l0 = vgpu_rs_phys_read32(d, 0x00b81000u);
	l1 = vgpu_rs_phys_read32(d, 0x00b81004u);
	if (l0)
		vgpu_rs_phys_write32(d, 0x00b81000u, l0);
	if (l1)
		vgpu_rs_phys_write32(d, 0x00b81004u, l1);
	if (l0 || l1) {
		for (i = 0; i < ARRAY_SIZE(g_active_mdevs); i++) {
			struct vgpu_rs_mdev *vm = g_active_mdevs[i];
			unsigned long bflags;
			int inj;

			if (!vm || vm->parent != d || !READ_ONCE(vm->queue_linked) ||
			    !vm->bar0_model || atomic_read(&vm->doorbell_seen) == 0)
				continue;
			spin_lock_irqsave(&vm->bar0_lock, bflags);
			inj = vgpu_guest_bar0_raise_nonstall(vm->bar0_model, l0, l1);
			spin_unlock_irqrestore(&vm->bar0_lock, bflags);
			if (inj == 1)
				mdev_inject_irq(vm, 0);
		}
	}
	spin_unlock_irqrestore(&g_nonstall_lock, flags);
}

int vgpu_rs_gsp_thread(void *data)
{
	struct vgpu_rs_mdev *m = data;
	unsigned long ns_flags;

	spin_lock_irqsave(&g_nonstall_lock, ns_flags);
	if (m->vm_id < ARRAY_SIZE(g_active_mdevs))
		g_active_mdevs[m->vm_id] = m;
	spin_unlock_irqrestore(&g_nonstall_lock, ns_flags);

	pr_info("vgpu_rs[vm%u]: GSP proxy kthread started\n", m->vm_id);
	while (!kthread_should_stop()) {
		unsigned long bflags;
		bool do_reset = false;
		u64 reset_target = 0ULL;
		u64 boot_gpa = 0ULL;
		bool boot_is_cot = false;

		/* Claim reset or boot under ONE bar0_lock critical section with strict
		 * reset priority so a post-reset boot is never linked before its reset. */
		spin_lock_irqsave(&m->bar0_lock, bflags);
		if (m->reset_req_gen > m->reset_done_gen) {
			do_reset = true;
			reset_target = m->reset_req_gen;
		} else if (m->pending_rmargs_gpa && atomic_read(&m->open_count) > 0) {
			boot_gpa = m->pending_rmargs_gpa;
			boot_is_cot = m->pending_gb202_cot;
			WRITE_ONCE(m->pending_rmargs_gpa, 0ULL);
			m->pending_gb202_cot = false;
		}
		spin_unlock_irqrestore(&m->bar0_lock, bflags);

		if (do_reset) {
			/* Propagate drain failure: if quiesce/drain timed out or quarantined,
			 * do NOT revoke BAR1 or clear TSG/queue state while an admitted op
			 * may still be active. Keep admission CLOSED until all BAR1/TSG/queue
			 * cleanup finishes, then reopen (Astra R6/R7 #4). */
			if (!mdev_quiesce_and_unpin(m, false)) {
				spin_lock_irqsave(&m->bar0_lock, bflags);
				m->reset_quarantined = true;
				WRITE_ONCE(m->reset_done_gen, reset_target);
				spin_unlock_irqrestore(&m->bar0_lock, bflags);
				wake_up_all(&m->reset_wq);
				continue;
			}
			m->emul_golden_hc = 0;
			m->emul_golden_ho = 0;
			vgpu_split_state_reset(m);
			m->xp_cya1_init = false;
			atomic_set(&m->doorbell_seen, 0);
			{
				unsigned long rflags;
				bool rev_ok;
				bool reset_ok = false;

				spin_lock_irqsave(&m->bar_root_lock, rflags);
				m->bar1_revoked = true;
				m->bar1_pd3e = 0;
				m->bar2_pd3e = 0;
				m->bar_root_epoch++;
				atomic_inc(&m->bar_tlb_gen);
				spin_unlock_irqrestore(&m->bar_root_lock, rflags);
				rev_ok = mdev_revoke_bar1_hw(m);
				mutex_lock(&m->chan_lock);
				memset(m->tsgs, 0, sizeof(m->tsgs));
				if (!rev_ok) {
					if (m->rel_fsm)
						(void)vgpu_release_step(m->rel_fsm, VGPU_REL_OP_QUARANTINE, 0u);
					WRITE_ONCE(m->teardown_quarantined, true);
				}
				mutex_unlock(&m->chan_lock);

				WRITE_ONCE(m->queue_linked, false);
				kfree(m->q_ptes);
				m->q_ptes = NULL;
				m->q_pte_count = 0;
				if (rev_ok)
					reset_ok = mdev_restart_admission_after_reset(m);
				spin_lock_irqsave(&m->bar0_lock, bflags);
				if (reset_ok && !m->reset_quarantined)
					WRITE_ONCE(m->reset_ok_gen, reset_target);
				else
					m->reset_quarantined = true;
				WRITE_ONCE(m->reset_done_gen, reset_target);
				spin_unlock_irqrestore(&m->bar0_lock, bflags);
				wake_up_all(&m->reset_wq);
			}
			continue;
		}

		if (boot_gpa) {
			if (READ_ONCE(m->queue_linked)) {
				/* Guest reloaded driver without an explicit Booter Unload;
				 * run full checked quiesce/drain/unpin, keep admission closed
				 * across queue teardown, clear TSGs, and abort on failure (Astra R7 #4). */
				if (!mdev_quiesce_and_unpin(m, false))
					continue;
				mutex_lock(&m->chan_lock);
				memset(m->tsgs, 0, sizeof(m->tsgs));
				mutex_unlock(&m->chan_lock);
				WRITE_ONCE(m->queue_linked, false);
				kfree(m->q_ptes);
				m->q_ptes = NULL;
				m->q_pte_count = 0;
				mdev_restart_admission_after_reset(m);
			}
			if (mdev_rpc_dispatch_allowed(m))
				guest_parse_and_link_queues(m, boot_gpa, boot_is_cot);
		}

		if (READ_ONCE(m->queue_linked) && mdev_rpc_dispatch_allowed(m)) {
			guest_poll_cmd_queue(m);
			mdev_poll_phys_nonstall_irqs(m->parent);
			mdev_reap_all_shadows(m);
		}

		wait_event_interruptible_timeout(
			m->gsp_wq,
			kthread_should_stop() ||
			atomic_xchg(&m->gsp_kick, 0) ||
			READ_ONCE(m->reset_req_gen) > READ_ONCE(m->reset_done_gen) ||
			READ_ONCE(m->pending_rmargs_gpa) != 0,
			msecs_to_jiffies(1));
	}
	spin_lock_irqsave(&g_nonstall_lock, ns_flags);
	if (m->vm_id < ARRAY_SIZE(g_active_mdevs) && g_active_mdevs[m->vm_id] == m)
		g_active_mdevs[m->vm_id] = NULL;
	spin_unlock_irqrestore(&g_nonstall_lock, ns_flags);
	pr_info("vgpu_rs[vm%u]: GSP proxy kthread stopped\n", m->vm_id);
	return 0;
}


void vgpu_rs_mdev_release_golden(struct vgpu_rs_dev *d, bool hw_stopped_clean)
{
	if (!d)
		return;
	mutex_lock(&g_golden_lock);
	if (hw_stopped_clean) {
		mdev_golden_reset_unlocked(d, true);
		g_golden_ctx_done = false;
		g_golden_quarantined = false;
	} else {
		mdev_golden_reset_unlocked(d, false);
		if (g_golden_quarantined)
			pr_err("vgpu_rs: GSP teardown failed/incomplete — retaining firmware-visible PF golden DMA to prevent UAF\n");
	}
	mutex_unlock(&g_golden_lock);
}
