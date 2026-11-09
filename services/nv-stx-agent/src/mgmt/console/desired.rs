//! The card end of `con.desired_state.put` (WP-D1-01 T5 receipts; SEAM-23 §3.15.3, INV-CON-51): a signed desired-state
//! receipt the console sends after an accepted `DeviceDesiredState` revision. The card verifies and journals it, and
//! executes nothing from it: every change still arrives as an authorized node operation (§3.12).
//!
//! [`accept_receipt`], under the journal lock with the binding re-read, in order (the first failure is the RESPONSE
//! refusal and nothing is journalled):
//! 1. the binding is `active` and established (`CON_BINDING_STALE`);
//! 2. the COSE_Sign1 verifies against the desired-state key pinned at redeem (`0x8021` key 17, an ECDSA P-256
//!    SubjectPublicKeyInfo) with the receipt's own content type: an unsigned receipt, one signed by another key and a
//!    payload altered after signing are `ID_KEY_POSSESSION_FAILED` (the registered "authz-assertion signature invalid"
//!    code of SEAM-13 §6.1; SEAM-23 §6.1 has no receipt-signature code, a row owed by the docs PR); a verified
//!    payload that breaks a rule is `ERR_MALFORMED_MESSAGE`;
//! 3. its `console_id`, `node_id` and `binding_generation` are this binding's (`CON_BINDING_STALE`);
//! 4. its `revision` is above the last accepted one, key 19 (`CON_REPLAY_REJECTED`);
//! 5. one batch: the `0x8021` record with key 19 = `[revision, digest]`, every other key kept. No audit record rides
//!    it: no card-side receipt kind is registered (SEAM-18 owes one if the seam wants it), and the receipt changes no
//!    authority.
//!
//! The next HELLO reports the revision in key 24 (`desired_state_revision_seen`, from the re-read binding). Logs name
//! the binding and the revisions, never key material or receipt bytes.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, ConsoleBinding, DesiredSeen, PAYLOAD_VERSION,
};
use nv_stx_console_proto::receipt::{DesiredStatePut, DesiredStateReceipt};
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_types::id::ConsoleBindingId;

use super::fold;
use super::renew::RenewStore;
use crate::journal::store::PersistPhase;

/// Verifies and journals the receipt `put` for `binding_id` (module doc); `Ok` is the revision accepted.
///
/// # Errors
/// The refusal's code, with nothing journalled; the append's own code when the batch fails (`ERR_OUTCOME_UNKNOWN` for
/// an fsync-class failure, which may have left it durable: SEAM-20 INV-ERR-13).
pub(crate) fn accept_receipt(
    store: &RenewStore,
    binding_id: ConsoleBindingId,
    put: &DesiredStatePut,
) -> Result<u64, ErrorCode> {
    let mut journal = store.journal().lock().map_err(|_| err::ERR_INTERNAL)?;
    let folded = fold(journal.frames()).map_err(|_| err::ERR_INTERNAL)?;
    let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
    // 1. the binding, again under the lock
    let b = folded
        .binding(binding_id)
        .filter(|b| b.state == BindingState::Active)
        .ok_or(con::CON_BINDING_STALE)?;
    let e = b.established.as_ref().ok_or(con::CON_BINDING_STALE)?;
    // 2. SEAM-23 INV-CON-51: only the pinned desired-state key signs a receipt this card accepts
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, e.desired_state_key.as_slice());
    let r = DesiredStateReceipt::verify(&put.receipt, |tbs, sig| key.verify(tbs, sig).is_ok())
        .map_err(|why| {
            tracing::warn!(
                binding_id = %binding_id.to_text(),
                reason = %why,
                "nvcc/1 desired-state receipt refused"
            );
            if why.is_unverified() {
                id::ID_KEY_POSSESSION_FAILED
            } else {
                err::ERR_MALFORMED_MESSAGE
            }
        })?;
    // 3. SEAM-23 INV-CON-51: for this card's own console, node and binding generation only
    if r.console_id != e.console_id
        || *r.node_id.as_bytes() != node
        || r.binding_generation.get() != b.binding_generation
    {
        return Err(con::CON_BINDING_STALE);
    }
    // 4. SEAM-23 INV-CON-51: a strictly greater revision than the last accepted one
    let revision = r.revision.get();
    if b.last_desired_revision
        .is_some_and(|d| revision <= d.revision)
    {
        return Err(con::CON_REPLAY_REJECTED);
    }
    // 5. key 19, every other key kept
    let updated = ConsoleBinding {
        last_desired_revision: Some(DesiredSeen {
            revision,
            digest: r.digest,
        }),
        ..b.clone()
    };
    let bytes = binding::encode_binding(&updated).map_err(|_| err::ERR_INTERNAL)?;
    journal
        .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes)])
        .map_err(|e| {
            tracing::warn!(revision, error = %e, "nvcc/1 desired-state receipt not journalled");
            e.code(PersistPhase::Append)
        })?;
    tracing::info!(
        binding_id = %binding_id.to_text(),
        from_revision = b.last_desired_revision.map_or(0, |d| d.revision),
        to_revision = revision,
        "nvcc/1 desired-state receipt accepted"
    );
    Ok(revision)
}
