//! The card end of `con.desired_state.put` (SEAM-23 §3.15.3, INV-CON-51, CT-CON-51; nv-stx3's rulings D1-D6 and the
//! owner addendum, 9 November 2026): verify a console's signed desired-state receipt and journal its revision. Nothing
//! executes from a receipt: the card records that it holds revision N of the console's desired state, and the console
//! reconciles from HELLO key 24.
//!
//! [`accept_receipt`], in order (the first failure wins and nothing is journalled; ruling D4):
//! 1. the body is `{1: bstr COSE_Sign1, 2: bstr DeviceDesiredState}` (§3.9.3 rules) → `ERR_MALFORMED_MESSAGE`;
//! 2. under the journal lock, the binding is still active and established (`CON_BINDING_STALE`), since the pinned key
//!    is its key 17;
//! 3. the receipt is the SEAM-02 §3.16b COSE_Sign1 profile with the `nv-stx/con/desired-state/v1` AAD and a strict
//!    payload (`ERR_MALFORMED_MESSAGE` otherwise); its ES256 signature verifies under key 17, the protected alg and
//!    payload key 7 are ES256, and payload key 6 is SHA-256 of body key 2 (`ID_KEY_POSSESSION_FAILED`, one uniform
//!    refusal for a bad signature, a wrong key, a wrong alg or a digest mismatch);
//! 4. its console ID is key 5, its node ID this journal's node and its binding generation key 6 (`CON_BINDING_STALE`);
//! 5. its revision is above key 19, absent = 0 (`CON_REPLAY_REJECTED`; an identical resend included);
//! 6. one batch: the `0x8021` record with only key 19 changed and a `con.desired_state.accepted` (0x000B0013) audit
//!    record carrying the digest and alg (ruling D5); an fsync-class failure is the append's own code
//!    (`ERR_OUTCOME_UNKNOWN`, SEAM-20 INV-ERR-13).
//!
//! The DeviceDesiredState (body key 2) is hashed only, never decoded, stored or acted on (OD-CON-10 (a)).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, ConsoleBinding, PAYLOAD_VERSION,
};
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelResponse, DesiredStatePut, RECEIPT_ALG_ES256, ReceiptError,
    verify_receipt,
};
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_types::id::{ConsoleBindingId, RequestId};

use super::fold;
use super::renew::RenewStore;
use crate::journal::store::PersistPhase;
use crate::mgmt::console_audit::{self, DesiredStateAccepted};
use crate::mgmt::console_contact::{P256_SPKI_LEN, P256_SPKI_PREFIX};

/// Whether `sig` (fixed `r || s`) is an ECDSA P-256 SHA-256 signature of `tbs` under the P-256 SubjectPublicKeyInfo
/// `spki` (the only key form redeem pins in key 17); any other key form verifies nothing.
pub(crate) fn es256_verifies(spki: &[u8], tbs: &[u8], sig: &[u8]) -> bool {
    if spki.len() != P256_SPKI_LEN
        || spki.get(..P256_SPKI_PREFIX.len()) != Some(&P256_SPKI_PREFIX[..])
    {
        return false;
    }
    let Some(point) = spki.get(P256_SPKI_PREFIX.len()..) else {
        return false;
    };
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(tbs, sig)
        .is_ok()
}

/// Ruling D6: the ordinary 200 RESPONSE of an accepted receipt, with no body (the revision travels in HELLO key 24).
pub(crate) fn accepted(request_id: RequestId) -> ChannelResponse {
    ChannelResponse {
        request_id,
        http_status: 200,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
}

/// The D4 code of a receipt refusal.
fn receipt_code(e: ReceiptError) -> ErrorCode {
    match e {
        ReceiptError::Malformed(_) => err::ERR_MALFORMED_MESSAGE,
        ReceiptError::Signature(_) => id::ID_KEY_POSSESSION_FAILED,
    }
}

/// Accepts the `con.desired_state.put` body `body` for `binding_id` (module doc) and returns the revision now in key 19.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `ID_KEY_POSSESSION_FAILED`, `CON_BINDING_STALE`, `CON_REPLAY_REJECTED` (ruling D4);
/// `ERR_INTERNAL` when the journal read, the encoder or the audit record fails, with nothing journalled; the append's
/// own code when the batch fails.
pub(crate) fn accept_receipt(
    store: &RenewStore,
    binding_id: ConsoleBindingId,
    body: &[u8],
) -> Result<u64, ErrorCode> {
    let put = DesiredStatePut::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let mut journal = store.journal().lock().map_err(|_| err::ERR_INTERNAL)?;
    let folded = fold(journal.frames()).map_err(|_| err::ERR_INTERNAL)?;
    let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
    // §3.12 check 1, again under the lock: key 17 is read from the binding as journalled now
    let b = folded
        .binding(binding_id)
        .filter(|b| b.state == BindingState::Active)
        .ok_or(con::CON_BINDING_STALE)?;
    let e = b.established.as_ref().ok_or(con::CON_BINDING_STALE)?;
    // SEAM-23 INV-CON-51: only the pinned desired-state key's ES256 signature makes a receipt
    let r = verify_receipt(&put.receipt, |tbs, sig| {
        es256_verifies(&e.desired_state_key, tbs, sig)
    })
    .map_err(receipt_code)?;
    // SEAM-23 INV-CON-51: the receipt names exactly the state delivered with it (the card hashes it, never reads it)
    if digest(&SHA256, &put.state).as_ref() != r.digest.as_slice() {
        return Err(id::ID_KEY_POSSESSION_FAILED);
    }
    // SEAM-23 INV-CON-51: only for the card's own console, node and binding generation
    if r.console_id != e.console_id
        || *r.node_id.as_bytes() != node
        || r.binding_generation.get() != b.binding_generation
    {
        return Err(con::CON_BINDING_STALE);
    }
    // SEAM-23 INV-CON-51: a strictly greater revision than the last accepted one (key 19; none = 0)
    let from = b.last_desired_revision.unwrap_or(0);
    let to = r.revision.get();
    if to <= from {
        return Err(con::CON_REPLAY_REJECTED);
    }
    let updated = ConsoleBinding {
        last_desired_revision: Some(to),
        ..b.clone()
    };
    let bytes = binding::encode_binding(&updated).map_err(|_| err::ERR_INTERNAL)?;
    let occurred_ns =
        i64::try_from(store.now_unix_ms().saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    // ruling D5: the record and its audit go in one batch, or nothing does
    let audit = console_audit::desired_state_accepted_record(
        node,
        occurred_ns,
        &DesiredStateAccepted {
            binding_id: *binding_id.as_bytes(),
            binding_generation: b.binding_generation,
            from_revision: from,
            to_revision: to,
            digest: r.digest,
            alg: i32::try_from(RECEIPT_ALG_ES256).map_err(|_| err::ERR_INTERNAL)?,
        },
    )
    .map_err(|_| err::ERR_INTERNAL)?;
    journal
        .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes), audit])
        .map_err(|e| {
            // SEAM-20 INV-ERR-13: an fsync-class failure may leave the batch durable, so its outcome is unknown
            tracing::warn!(from_revision = from, to_revision = to, error = %e, "nvcc/1 desired-state receipt not journalled");
            e.code(PersistPhase::Append)
        })?;
    tracing::info!(
        binding_id = %binding_id.to_text(),
        from_revision = from,
        to_revision = to,
        "nvcc/1 desired-state receipt accepted"
    );
    Ok(to)
}
