//! One record's stored value: the SEAM-03 §3.5 header, owner-stamped to the namespace the key belongs to, over the
//! record's body. Used where a record is written outside `TikvTxn` (the bed seed tool, whose write has no
//! publication marker, SEAM-20 INV-ERR-13) and by the fixtures; every value is read back through
//! [`crate::authority::decode_record`] before it is returned, so a writer never produces what the reader refuses.
//!
//! Not a product write path: these functions only build bytes. The one caller that sends them to TiKV is
//! `bed_source::seed_credential` (bed seed tool and its real-TiKV scenario); a product credential write waits for
//! SEAM-03 to define a non-publication commit's reconcile identity (SEAM-20 INV-ERR-13) and goes through `TikvTxn`.

use nv_stx_auth::s3cred::{CredentialKind, CredentialState, S3CredentialRecord};
use nv_stx_metadata::authority::{
    MdError, NamespaceKey, Record, S3CredentialByIdKey, S3CredentialKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::credential::{
    CredentialKind as StoredKind, CredentialState as StoredState, Restriction, S3CredentialBody,
    SealedSecret as StoredSealed,
};
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::NamespaceScope;

/// The stored value of `body` at `key`, owned by `owner`, at `record_revision` 1 (a new record).
///
/// # Errors
/// The key or body codec's refusal, or the reader's (`MD_OWNERSHIP_MISMATCH` for a key outside `owner`).
pub fn encode_owned<R: Record>(
    owner: &NamespaceScope,
    key: &[u8],
    body: &R,
) -> Result<Vec<u8>, MdError> {
    encode_owned_at(owner, key, body, 1)
}

/// The stored value of `body` at `key`, owned by `owner`, at `record_revision` (a rewrite stamps the stored
/// revision plus one, SEAM-03 §3.5; also the bed's start-time index definition pass,
/// `TikvAuthority::bed_rewrite_index_definitions`).
///
/// # Errors
/// As [`encode_owned`].
pub fn encode_owned_at<R: Record>(
    owner: &NamespaceScope,
    key: &[u8],
    body: &R,
    record_revision: u64,
) -> Result<Vec<u8>, MdError> {
    let (kh, _) = validate_key(key)?;
    let mut b = Vec::new();
    body.encode_body(&mut b)?;
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        // (S4.19 PR-A) the body's own version, as the transaction writer stamps it
        schema_version: body.schema_version(),
        flags: 0,
        owner_tenant: *owner.tenant.as_bytes(),
        owner_namespace: *owner.namespace.as_bytes(),
        record_revision,
        // SEAM-03 INV-MD-39: the body's own capabilities (C2: md.binding-settings with a binding's settings)
        required_caps: body.required_caps(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, &b)?;
    // SEAM-03 INV-MD-05: the value round-trips through CP-019's own reader (owner check included) before it is used
    crate::authority::decode_record::<R>(key, &v)?;
    Ok(v)
}

/// SEAM-14's in-memory credential as its stored `0x08` body (SEAM-03 §3.6.11 R17). Scope is not in the body: it is the
/// key's (INV-MD-05). A `Temporary` credential has no v1 body and is refused at encode.
pub fn credential_body(rec: &S3CredentialRecord) -> S3CredentialBody {
    S3CredentialBody {
        credential_id: rec.credential_id.as_bytes().to_vec(),
        access_key_id: rec.access_key_id.as_bytes().to_vec(),
        principal_id: rec.principal_id.as_bytes().to_vec(),
        kind: match rec.kind {
            CredentialKind::Permanent => StoredKind::Permanent,
            // R17: kind 2 is reserved for FF-001; the encoder refuses it
            CredentialKind::Temporary { .. } => StoredKind::Temporary,
        } as i32,
        restriction: rec.restriction.as_ref().map(|r| Restriction {
            buckets: r.buckets().iter().map(|b| b.as_bytes().to_vec()).collect(),
            actions: r.actions().iter().map(|a| a.as_str().to_string()).collect(),
        }),
        sealed_secret: Some(StoredSealed {
            key_id: rec.sealed_secret.key_id,
            nonce: rec.sealed_secret.nonce.to_vec(),
            ciphertext: rec.sealed_secret.ct.to_vec(),
            tag: rec.sealed_secret.tag.to_vec(),
        }),
        state: match rec.state {
            CredentialState::Active => StoredState::Active,
            CredentialState::Disabled => StoredState::Disabled,
            CredentialState::Revoked => StoredState::Revoked,
            CredentialState::Expired => StoredState::Expired,
        } as i32,
        credential_generation: rec.credential_generation.get(),
        created_at_ms: rec.created_at_ms,
        expires_at_ms: rec.expires_at_ms,
    }
}

/// One stored row: `(key, value)`.
pub type Row = (Vec<u8>, Vec<u8>);

/// The two coupled rows of one credential (SEAM-03 §3.6.11 R18): `(key, value)` of its `0x08` record and of its `0x45`
/// index row, both owned by the credential's scope.
///
/// # Errors
/// The codecs' refusals (for example a `Temporary` credential, or an access key ID outside the record form).
pub fn credential_rows(rec: &S3CredentialRecord) -> Result<[Row; 2], MdError> {
    let k08 = S3CredentialKey {
        access_key_id: rec.access_key_id.as_bytes().to_vec(),
    }
    .encode_in(&rec.scope)?;
    let v08 = encode_owned(&rec.scope, &k08, &credential_body(rec))?;
    let k45 = S3CredentialByIdKey {
        credential: rec.credential_id,
    }
    .encode_in(&rec.scope)?;
    let v45 = encode_owned(
        &rec.scope,
        &k45,
        &S3CredentialById {
            access_key_id: rec.access_key_id.as_bytes().to_vec(),
        },
    )?;
    Ok([(k08, v08), (k45, v45)])
}
