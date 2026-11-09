//! S4.6 writer locks: WriterLockAcquire (58), WriterLockHeartbeat (59), WriterLockRelease (60) and, since slice 3,
//! WriterLockReconcile (61) and WriterLockBreak (62) of one exact key (SEAM-06 §3.13; nv-stx7's SEAM-14 OK of 9
//! November 2026, `/var/tmp/nvstx-nv-stx8/s46-locks-nvstx7-ok.md`, and its slice 3 ruling).
//!
//! After the decision (`nvstx:WriterLock{Acquire,Heartbeat,Release,Reconcile}` owner-only; `nvstx:WriterLockBreak`
//! only from a selected evaluator, never the owner-only one), a heartbeat's, release's or reconcile's
//! `x-nv-stx-lock-token` passes SEAM-06 §3.8 steps 2-3 (`check_plaintext`: the cluster and the endpoint's namespace),
//! with every failure, a foreign namespace's token included, the one `LK_TOKEN_INVALID`, before any capability. The
//! lb holds no lock-token ring (INV-LK-15), so it never opens the token: the kernel issues one kind 15 `WriterLock`
//! token binding the bucket, the exact key, the operation and the token's `lock_token_fp` (a break's: its signed
//! expected fencing counter), and one unary `WriterLock` dispatch follows. Storage compares the fingerprint before it
//! opens the token, then runs the transition in one CP-019 transaction. Nothing is replayed: a lost session is an
//! unknown outcome.

use nv_stx_errors::{err, lk};
use nv_stx_kernel::authority::capability::{WriterLockIssue, issue_writer_lock, op as cap_op};
use nv_stx_kernel::authority::{LocalService, OwnedBucket, RequestParts, mint_request_context};
use nv_stx_kernel::ids;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_locks::token::{LockToken, TOKEN_LEN, check_plaintext, lock_token_fp};
use nv_stx_rpc::exec::{
    WRITER_LOCK_OPERATION_ACQUIRE, WRITER_LOCK_OPERATION_BREAK, WRITER_LOCK_OPERATION_HEARTBEAT,
    WRITER_LOCK_OPERATION_RECONCILE, WRITER_LOCK_OPERATION_RELEASE,
};
use nv_stx_rpc::proto::exec as px;
use nv_stx_s3::adapter::{
    S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome, WriterLockGranted,
};
use nv_stx_s3::op::S3OperationId;
use nv_stx_types::context::{AccessClass, ObjectTarget};
use nv_stx_types::id::ScopedCapabilityKind;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::BucketScope;
use nv_stx_types::{Cbe as _, PublicVersionSelector};
use zeroize::Zeroizing;

use super::Pipeline;
use super::exec::{DispatchParts, ExecClient};
use super::relay::{
    DATA_TOKEN_TTL_MS, Relay, code, domain, envelope_scope, evidence, exec_err, holder, pins,
};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

/// The five writer-lock operations this module serves (58-62).
pub(super) fn is_lock_op(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::WriterLockAcquire
            | S3OperationId::WriterLockHeartbeat
            | S3OperationId::WriterLockRelease
            | S3OperationId::WriterLockReconcile
            | S3OperationId::WriterLockBreak
    )
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One authorized writer-lock operation (module documentation).
    ///
    /// # Errors
    /// The [`S3Error`] the client's response renders: `LK_TOKEN_INVALID` for a token that fails §3.8 steps 2-3, and
    /// storage's refusal (`LK_LOCK_HELD`, `LK_LOCK_ORPHANED`, `LK_FENCED`, ...) otherwise.
    pub(super) async fn writer_lock(
        &self,
        exec: &ExecClient,
        r: Relay<'_, '_>,
    ) -> Result<S3Response, S3Error> {
        let (operation, wire_op, target_op) = match r.p.op() {
            S3OperationId::WriterLockAcquire => (
                cap_op::WRITER_LOCK_ACQUIRE,
                WRITER_LOCK_OPERATION_ACQUIRE,
                px::WRITER_LOCK_OP_ACQUIRE,
            ),
            S3OperationId::WriterLockHeartbeat => (
                cap_op::WRITER_LOCK_HEARTBEAT,
                WRITER_LOCK_OPERATION_HEARTBEAT,
                px::WRITER_LOCK_OP_HEARTBEAT,
            ),
            S3OperationId::WriterLockRelease => (
                cap_op::WRITER_LOCK_RELEASE,
                WRITER_LOCK_OPERATION_RELEASE,
                px::WRITER_LOCK_OP_RELEASE,
            ),
            S3OperationId::WriterLockReconcile => (
                cap_op::WRITER_LOCK_RECONCILE,
                WRITER_LOCK_OPERATION_RECONCILE,
                px::WRITER_LOCK_OP_RECONCILE,
            ),
            S3OperationId::WriterLockBreak => (
                cap_op::WRITER_LOCK_BREAK,
                WRITER_LOCK_OPERATION_BREAK,
                px::WRITER_LOCK_OP_BREAK,
            ),
            other => {
                tracing::error!(op = ?other, "an operation that is not a lock operation reached writer_lock");
                return Err(code(err::ERR_INTERNAL));
            }
        };
        let scope = *r.authority.scope();
        let args = nv_stx_cp_021_s3::adapter::writer_lock_args(r.p)?;
        // SEAM-06 INV-LK-17: §3.8 steps 2-3 against this endpoint's namespace, after authorization and before any
        // capability; a foreign namespace's token is refused exactly as a malformed one
        let token = match args.token.as_deref() {
            None => None,
            Some(text) => {
                let checked = check_plaintext(text, self.cluster, &scope)
                    .map_err(|_| code(lk::LK_TOKEN_INVALID))?;
                Some(Zeroizing::new(checked.token().as_bytes().to_vec()))
            }
        };
        // The SEAM-14 owner's condition (a): the one fingerprint function, over the bytes the lb forwards
        let token_fp = token.as_deref().map(|t| lock_token_fp(t));
        let peer = exec.peer();
        let eh = MetaHeader {
            scope: envelope_scope(&scope, &r.decided.view),
            ..r.header.clone()
        };
        let Some(key_bytes) = r.p.key() else {
            return Err(code(err::ERR_INTERNAL));
        };
        let key = ObjectKey::from_wire_bytes(key_bytes).map_err(|_| code(err::ERR_INTERNAL))?;
        let bucket = r.decided.bucket.clone();
        let local = LocalService {
            issuer: peer.own_admission.service,
            admission: peer.own_admission,
        };
        // SEAM-02 INV-DM-09: the context comes from the authority alone; the request only narrows it
        let ctx = mint_request_context(
            r.authority,
            &local,
            RequestParts {
                request_id: r.header.request_id,
                target_scope: scope,
                operation,
                access: AccessClass::Write,
                bucket: Some(OwnedBucket {
                    scope: BucketScope {
                        ns: scope,
                        bucket: bucket.bucket,
                    },
                    context: bucket.clone(),
                }),
                // SEAM-06 INV-LK-01: the lock identity is the exact key; no version is resolved
                object: Some(ObjectTarget::Unresolved {
                    key,
                    selector: PublicVersionSelector::Current,
                }),
                authorized_range: None,
                writer: None,
                placement: None,
                deadline: r.header.deadline,
            },
        )
        .map_err(domain)?;
        let mut entropy = Entropy::new();
        let capability_id = ids::mint::<ids::Lb, ScopedCapabilityKind>(&mut entropy)
            .map_err(|_| code(err::ERR_INTERNAL))?;
        // SEAM-14 INV-AUZ-68: a kind 15 token (nv-stx7's OK), issued only after `from_s3` built the authority
        let issued = issue_writer_lock(
            &WriterLockIssue {
                ctx: &ctx,
                accepted: &r.decided.accepted,
                authority: r.authority,
                token_fp,
                // slice 3: a break's capability binds the counter its signed header names (the SEAM-14 owner's ruling)
                expected_fencing_counter: args.expected_counter,
                holder: holder(peer),
                issuer: peer.own,
                // SEAM-14 OD-AUZ-05: never the bed clock, so 0 (XO Q4, 5 November 2026)
                issued_at_ms: 0,
                ttl_ms: Some(DATA_TOKEN_TTL_MS),
            },
            capability_id,
            &peer.cap_key,
        )
        .map_err(|_| code(nv_stx_errors::auz::AUZ_CAPABILITY_INVALID))?;
        let parts = DispatchParts {
            // a WriterLock target's op is its S3OperationId, big-endian, as a Metadata target's is
            op: wire_op.to_be_bytes().to_vec(),
            context: ctx.to_claim().to_cbe_vec(),
            capability: Zeroizing::new(issued.into_token()),
            capability_id: *capability_id.as_bytes(),
            evidence: evidence(r.p, r.ev),
            pins: pins(r.decided, r.header.config_generation.get()),
            // SEAM-14 INV-AUZ-68: the accepted decision's guard set, exactly as accepted
            policy_guards: r.decided.accepted.guard_bytes().to_vec(),
            digest_alg: nv_stx_rpc::exec::DIGEST_SHA256,
        };
        let target = px::WriterLockTarget {
            op: target_op,
            bucket: bucket.bucket.as_bytes().to_vec(),
            key: key_bytes.to_vec(),
            lock_token: token.as_deref().cloned().unwrap_or_default(),
            expected_counter: args.expected_counter.unwrap_or(0),
            reason: args.reason.clone().unwrap_or_default(),
        };
        let done = exec
            .writer_lock(&eh, parts, target)
            .await
            .map_err(exec_err)?;
        let granted = granted(target_op, &done)?;
        Ok(self.adapter.render_success(
            SuccessOutcome::WriterLock { result: &granted },
            &r.header.request_id,
        ))
    }
}

/// What a committed lock operation renders. Acquire, heartbeat and reconcile leave the lock active, and release and
/// break leave it released; only an acquire and a reconcile return a token (SEAM-06 INV-LK-40). Anything else storage
/// sent is a 500, never a rendering of it.
fn granted(target_op: u32, done: &px::WriterLockDone) -> Result<WriterLockGranted, S3Error> {
    let acquire = matches!(
        target_op,
        px::WRITER_LOCK_OP_ACQUIRE | px::WRITER_LOCK_OP_RECONCILE
    );
    let want = if matches!(
        target_op,
        px::WRITER_LOCK_OP_RELEASE | px::WRITER_LOCK_OP_BREAK
    ) {
        px::WRITER_LOCK_STATE_RELEASED
    } else {
        px::WRITER_LOCK_STATE_ACTIVE
    };
    if done.state != want || acquire == done.lock_token.is_empty() {
        tracing::error!(
            ?done,
            target_op,
            "a WriterLockDone outside its operation's shape"
        );
        return Err(code(err::ERR_INTERNAL));
    }
    let token = if acquire {
        let bytes: [u8; TOKEN_LEN] = done
            .lock_token
            .as_slice()
            .try_into()
            .map_err(|_| code(err::ERR_INTERNAL))?;
        Some(Zeroizing::new(LockToken::from_bytes(bytes).to_text()))
    } else {
        None
    };
    let state = if want == px::WRITER_LOCK_STATE_ACTIVE {
        "active"
    } else {
        "released"
    };
    Ok(WriterLockGranted::new(
        state,
        done.fencing_counter,
        done.namespace_epoch,
        done.heartbeat_seq,
        token,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn done(state: u32, token: Vec<u8>) -> px::WriterLockDone {
        px::WriterLockDone {
            state,
            fencing_counter: 3,
            namespace_epoch: 1,
            heartbeat_seq: 0,
            lock_token: token,
            commit_id: vec![7; 16],
        }
    }

    /// ALLOW: an acquire or reconcile renders its token's text and an active state; a heartbeat an active state and no
    /// token; a release or break a released state and no token. DENY: a token on a heartbeat, release or break, none on
    /// an acquire or reconcile, or the wrong state is a 500, never rendered.
    #[test]
    fn a_writer_lock_done_renders_only_in_its_operations_shape() {
        let g = granted(
            px::WRITER_LOCK_OP_ACQUIRE,
            &done(px::WRITER_LOCK_STATE_ACTIVE, vec![0xAB; TOKEN_LEN]),
        )
        .unwrap();
        assert_eq!(g.state(), "active");
        assert_eq!(g.token().map(str::len), Some(280));
        assert_eq!(g.fencing_counter(), 3);
        let h = granted(
            px::WRITER_LOCK_OP_HEARTBEAT,
            &done(px::WRITER_LOCK_STATE_ACTIVE, Vec::new()),
        )
        .unwrap();
        assert!(h.token().is_none());
        let r = granted(
            px::WRITER_LOCK_OP_RELEASE,
            &done(px::WRITER_LOCK_STATE_RELEASED, Vec::new()),
        )
        .unwrap();
        assert_eq!(r.state(), "released");
        // slice 3: a reconcile renders an active lock with its new token; a break a released one without a token
        let rc = granted(
            px::WRITER_LOCK_OP_RECONCILE,
            &done(px::WRITER_LOCK_STATE_ACTIVE, vec![0xAB; TOKEN_LEN]),
        )
        .unwrap();
        assert_eq!(rc.state(), "active");
        assert_eq!(rc.token().map(str::len), Some(280));
        let b = granted(
            px::WRITER_LOCK_OP_BREAK,
            &done(px::WRITER_LOCK_STATE_RELEASED, Vec::new()),
        )
        .unwrap();
        assert_eq!(b.state(), "released");
        assert!(b.token().is_none());
        for (op, d) in [
            (
                px::WRITER_LOCK_OP_RECONCILE,
                done(px::WRITER_LOCK_STATE_ACTIVE, Vec::new()),
            ),
            (
                px::WRITER_LOCK_OP_RECONCILE,
                done(px::WRITER_LOCK_STATE_RELEASED, vec![0xAB; TOKEN_LEN]),
            ),
            (
                px::WRITER_LOCK_OP_BREAK,
                done(px::WRITER_LOCK_STATE_RELEASED, vec![0xAB; TOKEN_LEN]),
            ),
            (
                px::WRITER_LOCK_OP_BREAK,
                done(px::WRITER_LOCK_STATE_ACTIVE, Vec::new()),
            ),
            (
                px::WRITER_LOCK_OP_ACQUIRE,
                done(px::WRITER_LOCK_STATE_ACTIVE, Vec::new()),
            ),
            (
                px::WRITER_LOCK_OP_HEARTBEAT,
                done(px::WRITER_LOCK_STATE_ACTIVE, vec![0xAB; TOKEN_LEN]),
            ),
            (
                px::WRITER_LOCK_OP_RELEASE,
                done(px::WRITER_LOCK_STATE_ACTIVE, Vec::new()),
            ),
            (
                px::WRITER_LOCK_OP_HEARTBEAT,
                done(px::WRITER_LOCK_STATE_RELEASED, Vec::new()),
            ),
        ] {
            assert!(granted(op, &d).is_err(), "{op} {d:?}");
        }
    }
}
