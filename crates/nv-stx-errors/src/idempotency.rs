//! The management idempotency binding digest's input (SEAM-20 §3.16 "Binding digest"; INV-ERR-24).
//!
//! ```text
//! binding_digest = SHA-256( "nv-stx/idem/v1" 0x00 || DM-CBE/1 tuple )
//! ```
//!
//! This module builds the bytes inside the SHA-256; the hash itself is the caller's, computed with the workspace's
//! approved crypto provider (SEAM-01 §3.14), and so is `body_digest` (SHA-256 of the RFC 8785 canonical JSON body, or
//! of the raw bytes for a non-JSON body). The tuple's fields in order, each in its DM-CBE/1 form (SEAM-02 §3.16):
//!
//! | Field | Encoding |
//! |---|---|
//! | `authority_scope` | u8: 1 node, 2 cluster |
//! | `authority_id` | 16 raw bytes |
//! | `actor_scope` | u8 `ScopeKind` (0 system, 1 tenant) then 16 bytes: the tenant ID, or zeros for system |
//! | `actor` | 16 raw bytes (`PrincipalId`) |
//! | `operation_id` | Str: u16 big-endian length, then UTF-8 |
//! | `target` | Str |
//! | `if_match` | Option tag (0x00, or 0x01 then Bytes: u16 big-endian length, then the bytes) |
//! | `schema_digest` | Option tag, then 32 raw bytes |
//! | `body_digest` | 32 raw bytes |
//!
//! The Str and Bytes forms follow DM-CBE's 2-byte length forms (`ObjectKey`, `Issuer`, `Subject`); a value longer
//! than 65,535 bytes is refused, never truncated (XO ruling, 9 November 2026, for the SEAM-20 docs row).

use core::fmt;

/// The digest input's domain separator, followed by one 0x00 byte.
pub const BINDING_DOMAIN: &[u8] = b"nv-stx/idem/v1";

/// The longest Str or Bytes value: the u16 length's range.
pub const MAX_FIELD_BYTES: usize = u16::MAX as usize;

/// The shortest `Idempotency-Key` in bytes (SEAM-20 §3.16).
pub const MIN_KEY_BYTES: usize = 16;
/// The longest `Idempotency-Key` in bytes.
pub const MAX_KEY_BYTES: usize = 128;

/// Whether `key` is a well-formed `Idempotency-Key`: 16-128 bytes of `[A-Za-z0-9._~-]` (SEAM-20 §3.16).
#[must_use]
pub fn valid_key(key: &[u8]) -> bool {
    (MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key.len())
        && key
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

/// Which authority keeps the idempotency record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityScope {
    /// The node's host journal.
    Node,
    /// The cluster (CP-019).
    Cluster,
}

/// The actor's scope: the system, or one tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorScope {
    /// `ScopeKind` 0, with a zero ID.
    System,
    /// `ScopeKind` 1, with the tenant's ID.
    Tenant([u8; 16]),
}

/// The tuple a management idempotency record binds (SEAM-20 §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingTuple<'a> {
    /// Node or cluster.
    pub authority_scope: AuthorityScope,
    /// The node ID or cluster ID.
    pub authority_id: [u8; 16],
    /// The actor's scope.
    pub actor_scope: ActorScope,
    /// The actor's `PrincipalId` (service accounts included).
    pub actor: [u8; 16],
    /// The OpenAPI `operationId`, for example `createBucket`.
    pub operation_id: &'a str,
    /// The route template with the resolved immutable IDs.
    pub target: &'a str,
    /// The exact `If-Match` value, when the request carried one.
    pub if_match: Option<&'a [u8]>,
    /// The pinned configuration schema digest, when the route pins one (PCFG §3 L74).
    pub schema_digest: Option<[u8; 32]>,
    /// SHA-256 of the canonical JSON body (secret inputs removed first), or of the raw non-JSON body.
    pub body_digest: [u8; 32],
}

/// A field too long for its u16 length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldTooLong {
    /// The field's name.
    pub field: &'static str,
    /// Its length in bytes.
    pub len: usize,
}

impl fmt::Display for FieldTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "idempotency binding field `{}` is {} bytes, over {MAX_FIELD_BYTES}",
            self.field, self.len
        )
    }
}

impl std::error::Error for FieldTooLong {}

fn put_len(out: &mut Vec<u8>, field: &'static str, b: &[u8]) -> Result<(), FieldTooLong> {
    let n = u16::try_from(b.len()).map_err(|_| FieldTooLong {
        field,
        len: b.len(),
    })?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

impl BindingTuple<'_> {
    /// The bytes the binding digest hashes: the domain, 0x00, then the tuple.
    ///
    /// # Errors
    /// [`FieldTooLong`] for an `operation_id`, `target` or `if_match` over [`MAX_FIELD_BYTES`].
    pub fn digest_input(&self) -> Result<Vec<u8>, FieldTooLong> {
        let mut out = Vec::with_capacity(BINDING_DOMAIN.len() + 160 + self.target.len());
        out.extend_from_slice(BINDING_DOMAIN);
        out.push(0x00);
        out.push(match self.authority_scope {
            AuthorityScope::Node => 1,
            AuthorityScope::Cluster => 2,
        });
        out.extend_from_slice(&self.authority_id);
        match self.actor_scope {
            ActorScope::System => {
                out.push(0);
                out.extend_from_slice(&[0u8; 16]);
            }
            ActorScope::Tenant(t) => {
                out.push(1);
                out.extend_from_slice(&t);
            }
        }
        out.extend_from_slice(&self.actor);
        put_len(&mut out, "operation_id", self.operation_id.as_bytes())?;
        put_len(&mut out, "target", self.target.as_bytes())?;
        match self.if_match {
            None => out.push(0x00),
            Some(v) => {
                out.push(0x01);
                put_len(&mut out, "if_match", v)?;
            }
        }
        match self.schema_digest {
            None => out.push(0x00),
            Some(d) => {
                out.push(0x01);
                out.extend_from_slice(&d);
            }
        }
        out.extend_from_slice(&self.body_digest);
        Ok(out)
    }
}

/// The key fingerprint's domain separator, followed by one 0x00 byte (beside [`BINDING_DOMAIN`]).
pub const KEY_FINGERPRINT_DOMAIN: &[u8] = b"nv-stx/idem-key/v1";

/// The bytes an `Idempotency-Key`'s fingerprint hashes (SEAM-20 §3.16, §3.22 `ReconcileRef::Idempotency`; nv-stx's
/// ruling of 13 November 2026): [`KEY_FINGERPRINT_DOMAIN`], 0x00, then the key as received. `None` for a key
/// [`valid_key`] refuses: an invalid key is refused first and never gets a fingerprint.
///
/// ```text
/// key_fingerprint = SHA-256( "nv-stx/idem-key/v1" 0x00 || key )[..8]
/// ```
///
/// As with the binding digest, the SHA-256 is the caller's (the workspace's approved crypto provider, SEAM-01 §3.14);
/// [`key_fingerprint`] takes its first 8 bytes. The agent computes it once at intake; the fingerprint, never the key,
/// is what a reconcile reference, a provider dispatch and every log carry.
#[must_use]
pub fn key_fingerprint_input(key: &[u8]) -> Option<Vec<u8>> {
    if !valid_key(key) {
        return None;
    }
    let mut out = Vec::with_capacity(KEY_FINGERPRINT_DOMAIN.len() + 1 + key.len());
    out.extend_from_slice(KEY_FINGERPRINT_DOMAIN);
    out.push(0x00);
    out.extend_from_slice(key);
    Some(out)
}

/// The fingerprint: the first 8 bytes of `sha256`, the SHA-256 of [`key_fingerprint_input`].
#[must_use]
pub fn key_fingerprint(sha256: &[u8; 32]) -> [u8; 8] {
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&sha256[..8]);
    fp
}

#[cfg(test)]
mod tests {
    use super::{key_fingerprint, key_fingerprint_input, valid_key};

    fn unhex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (o, i) in out.iter_mut().zip((0..s.len()).step_by(2)) {
            *o = u8::from_str_radix(&s[i..i + 2], 16).unwrap();
        }
        out
    }

    /// The fingerprint vector, computed outside this crate as an independent oracle (nv-stx's ruling):
    /// `python3 -c "import hashlib;print(hashlib.sha256(b'nv-stx/idem-key/v1\x00ik_0123456789ABCDEFGHJKMNPQRS')
    /// .hexdigest())"` = d5d16b18…7cc2, so the fingerprint is d5d16b18946e487c. The input bytes are the domain, 0x00
    /// and the key; two keys differing in one byte have different fingerprints; an invalid key has none.
    #[test]
    fn the_key_fingerprint_vector() {
        let key = b"ik_0123456789ABCDEFGHJKMNPQRS";
        let input = key_fingerprint_input(key).unwrap();
        assert_eq!(&input[..19], b"nv-stx/idem-key/v1\x00");
        assert_eq!(&input[19..], key);
        let d = unhex("d5d16b18946e487c3b46eb08a4b8cb3d11f90469f4db134bc4e309486a407cc2");
        assert_eq!(
            key_fingerprint(&d),
            [0xd5, 0xd1, 0x6b, 0x18, 0x94, 0x6e, 0x48, 0x7c]
        );
        // the neighbouring key's digest (same oracle): another fingerprint
        let other = unhex("47a61eec8252a31321d505414e803dc36990939665b63c817a74ec8b67c230ab");
        assert_ne!(key_fingerprint(&other), key_fingerprint(&d));
        assert_ne!(
            key_fingerprint_input(b"ik_0123456789ABCDEFGHJKMNPQRT").unwrap(),
            input
        );
        // DENY: an invalid key is refused, never fingerprinted
        assert!(key_fingerprint_input(b"short").is_none());
        assert!(key_fingerprint_input(b"has a space in it!").is_none());
    }

    /// The key rule: 16-128 bytes of `[A-Za-z0-9._~-]`.
    #[test]
    fn the_key_rule() {
        assert!(valid_key(b"ik_0123456789ABCDEFGHJKMNPQRS"));
        assert!(valid_key(&[b'a'; 16]));
        assert!(valid_key(&[b'~'; 128]));
        assert!(!valid_key(&[b'a'; 15]));
        assert!(!valid_key(&[b'a'; 129]));
        assert!(!valid_key(b"has a space in it!"));
        assert!(!valid_key(b"slash/is/not/allowed"));
    }
}
