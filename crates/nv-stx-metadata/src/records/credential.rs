//! SEAM-03 §3.4.4 / §3.6.11 R17 (0.21): the value body v1 of S3Credential `0x08` ([`S3CredentialBody`], `schema_id`
//! 0x030C), mirroring `schemas/records/md/s3-credential.v1.proto`. SEAM-14 §3.8 owns the meaning of every field; MD owns
//! the bytes (the XO's Q1 (b) ruling of 3 November 2026; the PolicyDocument pattern). The tenant and namespace binding is
//! the §3.5 header's owner stamp, never a body field (INV-MD-05).
//!
//! Hand-written from the `.proto` and held to it by the golden fixtures in
//! `schemas/records/md/fixtures/s3-credential-bodies/v1/` (laid without a protobuf library by
//! `tools/fixture-ref/md_s3_credential.py`). Decoding and encoding use [`super::publication::decode_body`] /
//! [`super::publication::encode_body`]: wire decode, the canonical re-encode check (R4, which also refuses the reserved
//! field 11), then [`Body::check`] (R1, R2, R17).
//!
//! The limits mirror `nv_stx_auth::s3cred` (`RESTRICTION_MAX`, `SECRET_LEN`, `SealedSecret`, `is_record_access_key_id`)
//! without an `nv-stx-auth` edge (INV-MD-59): no same-layer edge leaves this crate.

use super::publication::{Body, bad, id, required_enum};
use crate::error::MdCodecError;
use nv_stx_types::ActionId;
use std::fmt;
use std::str::FromStr;

/// `schema_version` of [`S3CredentialBody`].
pub const S3_CREDENTIAL_SCHEMA_VERSION: u16 = 1;
/// R17: an access key ID is exactly 20 bytes (SEAM-14 §3.8).
pub const ACCESS_KEY_ID_LEN: usize = 20;
/// R17: the most buckets, and the most actions, a restriction lists (SEAM-14 §3.8; `nv_stx_auth::s3cred::RESTRICTION_MAX`).
pub const RESTRICTION_MAX: usize = 64;
/// R17: the AEAD nonce length (SEAM-14 §3.8 `sealed_secret.nonce: [u8; 12]`).
pub const NONCE_LEN: usize = 12;
/// R17: the sealed secret's ciphertext length, the 30-byte secret (`nv_stx_auth::s3cred::SECRET_LEN`).
pub const CIPHERTEXT_LEN: usize = 30;
/// R17: the AEAD tag length (SEAM-14 §3.8 `sealed_secret.tag: [u8; 16]`).
pub const TAG_LEN: usize = 16;

/// R17: `NX` followed by 18 RFC 4648 base32 characters (`A-Z`, `2-7`), 20 bytes in all.
///
/// SEAM-07 §3.6.4 / SEAM-14 §3.8 define the form; this is the rule of `nv_stx_auth::s3cred::is_record_access_key_id`,
/// re-implemented here because `nv-stx-metadata` has no `nv-stx-auth` edge (INV-MD-59).
pub fn is_access_key_id(b: &[u8]) -> bool {
    b.len() == ACCESS_KEY_ID_LEN
        && b.starts_with(b"NX")
        && b.iter()
            .skip(2)
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(c))
}

/// SEAM-14 §3.8 `CredentialKind`. `Temporary` is reserved for FF-001 and refused in v1 (R17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CredentialKind {
    Unspecified = 0,
    Permanent = 1,
    Temporary = 2,
}

/// SEAM-14 §3.8 credential state (`Revoked` is terminal).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CredentialState {
    Unspecified = 0,
    Active = 1,
    Disabled = 2,
    Revoked = 3,
    Expired = 4,
}

/// SEAM-14 §3.8 `CredentialRestriction` (R17): narrows only.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Restriction {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub buckets: Vec<Vec<u8>>,
    #[prost(string, repeated, tag = "2")]
    pub actions: Vec<String>,
}

/// SEAM-14 §3.8 `sealed_secret` (R17). `Debug` shows the key ID and the lengths only: no secret byte is rendered.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct SealedSecret {
    #[prost(uint32, tag = "1")]
    pub key_id: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub nonce: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub tag: Vec<u8>,
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-03 INV-MD-38: R17, MD never renders a sealed secret's bytes (SEAM-14 INV-AUZ-42)
        f.debug_struct("SealedSecret")
            .field("key_id", &self.key_id)
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .field("tag_len", &self.tag.len())
            .finish()
    }
}

/// S3Credential `0x08` v1 (R17), keyed by `access_key_id:esc`. `Debug` never renders the access key ID or a secret byte.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct S3CredentialBody {
    #[prost(bytes = "vec", tag = "1")]
    pub credential_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub access_key_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub principal_id: Vec<u8>,
    #[prost(enumeration = "CredentialKind", tag = "4")]
    pub kind: i32,
    #[prost(message, optional, tag = "5")]
    pub restriction: Option<Restriction>,
    #[prost(message, optional, tag = "6")]
    pub sealed_secret: Option<SealedSecret>,
    #[prost(enumeration = "CredentialState", tag = "7")]
    pub state: i32,
    #[prost(uint64, tag = "8")]
    pub credential_generation: u64,
    #[prost(uint64, tag = "9")]
    pub created_at_ms: u64,
    #[prost(uint64, optional, tag = "10")]
    pub expires_at_ms: Option<u64>,
}

impl fmt::Debug for S3CredentialBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-03 INV-MD-38: R17, MD never renders an access key ID or a secret byte (lengths only)
        f.debug_struct("S3CredentialBody")
            .field("credential_id", &self.credential_id)
            .field("access_key_id_len", &self.access_key_id.len())
            .field("principal_id", &self.principal_id)
            .field("kind", &self.kind)
            .field("restriction", &self.restriction)
            .field("sealed_secret", &self.sealed_secret)
            .field("state", &self.state)
            .field("credential_generation", &self.credential_generation)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

fn exact(b: &[u8], len: usize, what: &'static str) -> Result<(), MdCodecError> {
    if b.len() == len {
        Ok(())
    } else {
        Err(bad(what))
    }
}

/// Whether `items` holds the same value twice (at most [`RESTRICTION_MAX`] entries, so the quadratic scan is bounded).
fn has_duplicate<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, x)| items.iter().take(i).any(|y| y == x))
}

impl Restriction {
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R17, a present restriction narrows something; an empty one is refused, never read as "all"
        if self.buckets.is_empty() && self.actions.is_empty() {
            return Err(bad("restriction is present with both lists empty"));
        }
        if self.buckets.len() > RESTRICTION_MAX {
            return Err(bad("restriction lists more than 64 buckets"));
        }
        if self.actions.len() > RESTRICTION_MAX {
            return Err(bad("restriction lists more than 64 actions"));
        }
        for b in &self.buckets {
            id(b, "restriction bucket is not a 16-byte non-zero id")?;
        }
        if has_duplicate(&self.buckets) {
            return Err(bad("restriction lists a bucket twice"));
        }
        for a in &self.actions {
            ActionId::from_str(a).map_err(|_| bad("restriction action is not an ActionId"))?;
        }
        if has_duplicate(&self.actions) {
            return Err(bad("restriction lists an action twice"));
        }
        Ok(())
    }
}

impl SealedSecret {
    fn check(&self) -> Result<(), MdCodecError> {
        exact(
            &self.nonce,
            NONCE_LEN,
            "sealed_secret nonce is not 12 bytes",
        )?;
        exact(
            &self.ciphertext,
            CIPHERTEXT_LEN,
            "sealed_secret ciphertext is not 30 bytes",
        )?;
        exact(&self.tag, TAG_LEN, "sealed_secret tag is not 16 bytes")
    }
}

impl Body for S3CredentialBody {
    const SCHEMA_ID: u16 = 0x030C;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R17
        id(
            &self.credential_id,
            "credential_id is not a 16-byte non-zero id",
        )?;
        if !is_access_key_id(&self.access_key_id) {
            return Err(bad("access_key_id is not NX and 18 base32 characters"));
        }
        id(
            &self.principal_id,
            "principal_id is not a 16-byte non-zero id",
        )?;
        let kind: CredentialKind = required_enum(self.kind, "kind is not 1..=2")?;
        // SEAM-03 INV-MD-38: R17, Temporary is reserved for FF-001 and refused until qualified (SEAM-14 §3.8)
        if kind != CredentialKind::Permanent {
            return Err(bad("kind TEMPORARY is reserved for FF-001"));
        }
        if let Some(r) = &self.restriction {
            r.check()?;
        }
        self.sealed_secret
            .as_ref()
            .ok_or_else(|| bad("sealed_secret is absent"))?
            .check()?;
        let _: CredentialState = required_enum(self.state, "state is not 1..=4")?;
        if self.credential_generation == 0 {
            return Err(bad("credential_generation is 0"));
        }
        if self.created_at_ms == 0 {
            return Err(bad("created_at_ms is 0"));
        }
        if self.expires_at_ms.is_some_and(|e| e <= self.created_at_ms) {
            return Err(bad("expires_at_ms is not after created_at_ms"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn access_key_id_form_both_halves() {
        // PRESERVE: NX and 18 base32 characters, letters and digits 2-7
        assert!(is_access_key_id(b"NXAB2345CDEFGH67IJKL"));
        assert!(is_access_key_id(b"NXAAAAAAAAAAAAAAAAAA"));
        // DENY: length, case, prefix, and the digits outside RFC 4648 base32
        assert!(!is_access_key_id(b"NXAB2345CDEFGH67IJK"));
        assert!(!is_access_key_id(b"NXAB2345CDEFGH67IJKLM"));
        assert!(!is_access_key_id(b"NXab2345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b"nxAB2345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b"NYAB2345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b"NXAB1345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b"NXAB8345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b"NXAB0345CDEFGH67IJKL"));
        assert!(!is_access_key_id(b""));
    }

    #[test]
    fn debug_never_renders_the_access_key_id_or_secret_bytes() {
        let body = S3CredentialBody {
            credential_id: vec![0x43; 16],
            access_key_id: b"NXSECRETSECRETSECRET".to_vec(),
            principal_id: vec![0x50; 16],
            kind: CredentialKind::Permanent as i32,
            restriction: None,
            sealed_secret: Some(SealedSecret {
                key_id: 3,
                nonce: vec![0xA1; 12],
                ciphertext: vec![0xA2; 30],
                tag: vec![0xA3; 16],
            }),
            state: CredentialState::Active as i32,
            credential_generation: 1,
            created_at_ms: 1,
            expires_at_ms: None,
        };
        let text = format!("{body:?}");
        assert!(!text.contains("SECRET"), "{text}");
        // the secret bytes 0xA1/0xA2/0xA3 render as 161/162/163 in a Vec<u8> Debug
        for b in ["161", "162", "163"] {
            assert!(!text.contains(b), "{text}");
        }
        assert!(text.contains("access_key_id_len: 20"), "{text}");
        assert!(text.contains("ciphertext_len: 30"), "{text}");
    }
}
