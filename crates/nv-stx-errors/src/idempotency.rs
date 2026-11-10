//! The management idempotency binding tuple (SEAM-20 §3.16, "Binding digest"): the bytes `binding_digest` hashes.
//!
//! `binding_digest = SHA-256( "nv-stx/idem/v1" 0x00 || DM-CBE/1 tuple )`. This crate defines the input encoding (no
//! hashing: the L0 leaf has no crypto dependency); the caller hashes [`BindingTuple::digest_input`] with the
//! workspace's approved provider (SEAM-01 §3.14).
//!
//! The tuple, in order: `u8` authority scope (1 node, 2 cluster), `Id128` authority ID, `u8` actor scope kind
//! (0 system, 1 tenant) and its `Id128` (the tenant ID, or zero for system), `Id128` actor, `Str` operation, `Str`
//! target, `Opt<Bytes>` If-Match, `Opt<[u8; 32]>` schema digest, `[u8; 32]` body digest. `Id128` is 16 raw bytes and
//! `Opt<T>` is `0x00`, or `0x01` then `T` (SEAM-02 §3.16). SEAM-02 §3.16 names no generic `Str` or `Bytes` form, so
//! both use the DM-CBE length-prefixed form of its long strings (`ObjectKey`, `Issuer`): a 2-byte big-endian length,
//! then the bytes; a value over 65,535 bytes has no encoding and is refused.

use core::fmt;

/// The domain-separation prefix: `"nv-stx/idem/v1"` and one `0x00` (SEAM-20 §3.16).
pub const DOMAIN: &[u8; 15] = b"nv-stx/idem/v1\0";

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

/// The authority a mutation is accepted at (the tuple's first `u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityScope {
    /// 1: node authority (`agent.mgmt`, the local sockets).
    Node,
    /// 2: cluster authority.
    Cluster,
}

impl AuthorityScope {
    /// The tuple code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            AuthorityScope::Node => 1,
            AuthorityScope::Cluster => 2,
        }
    }
}

/// The actor's scope (the tuple's `u8 + Id128`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorScope {
    /// 0, then 16 zero bytes.
    System,
    /// 1, then the tenant ID.
    Tenant([u8; 16]),
}

/// One binding tuple, unencoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingTuple<'a> {
    pub authority_scope: AuthorityScope,
    /// The node or cluster ID.
    pub authority_id: [u8; 16],
    pub actor_scope: ActorScope,
    /// The actor's `PrincipalId` (service accounts included).
    pub actor: [u8; 16],
    /// The operation name, e.g. `system.trust.update`.
    pub operation: &'a str,
    /// The route template and its resolved immutable IDs.
    pub target: &'a str,
    /// The exact `If-Match` value, when present.
    pub if_match: Option<&'a [u8]>,
    /// The pinned configuration schema digest, when the route has one.
    pub schema_digest: Option<[u8; 32]>,
    /// SHA-256 of the body's RFC 8785 (JCS) bytes, or of its raw bytes for a non-JSON body.
    pub body_digest: [u8; 32],
}

/// Why a tuple has no encoding: a `Str` or `Bytes` member over 65,535 bytes (the member is named).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong(pub &'static str);

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "binding tuple: {} is over 65,535 bytes", self.0)
    }
}

impl std::error::Error for TooLong {}

fn put_len_prefixed(out: &mut Vec<u8>, b: &[u8], what: &'static str) -> Result<(), TooLong> {
    let n = u16::try_from(b.len()).map_err(|_| TooLong(what))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

impl BindingTuple<'_> {
    /// The DM-CBE/1 tuple bytes, without the domain prefix.
    ///
    /// # Errors
    /// [`TooLong`] for an operation, target or If-Match over 65,535 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, TooLong> {
        let mut out = Vec::with_capacity(160 + self.operation.len() + self.target.len());
        out.push(self.authority_scope.code());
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
        put_len_prefixed(&mut out, self.operation.as_bytes(), "operation")?;
        put_len_prefixed(&mut out, self.target.as_bytes(), "target")?;
        match self.if_match {
            None => out.push(0),
            Some(m) => {
                out.push(1);
                put_len_prefixed(&mut out, m, "if_match")?;
            }
        }
        match self.schema_digest {
            None => out.push(0),
            Some(d) => {
                out.push(1);
                out.extend_from_slice(&d);
            }
        }
        out.extend_from_slice(&self.body_digest);
        Ok(out)
    }

    /// What SHA-256 is computed over: [`DOMAIN`] then [`BindingTuple::encode`].
    ///
    /// # Errors
    /// As [`BindingTuple::encode`].
    pub fn digest_input(&self) -> Result<Vec<u8>, TooLong> {
        let tuple = self.encode()?;
        let mut out = Vec::with_capacity(DOMAIN.len() + tuple.len());
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&tuple);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple<'a>() -> BindingTuple<'a> {
        BindingTuple {
            authority_scope: AuthorityScope::Node,
            authority_id: [0x11; 16],
            actor_scope: ActorScope::System,
            actor: [0x22; 16],
            operation: "op",
            target: "/t",
            if_match: Some(b"\"5\""),
            schema_digest: None,
            body_digest: [0x33; 32],
        }
    }

    /// CT-ERR-14 (field order, optional fields): the bytes are spelled out by hand from SEAM-20 §3.16's tuple order,
    /// never from the encoder, so a reordered or re-encoded member fails here.
    #[test]
    fn ct_err_14_tuple_bytes_follow_the_section_3_16_order() {
        let mut want: Vec<u8> = b"nv-stx/idem/v1\0".to_vec();
        want.push(1); // node
        want.extend_from_slice(&[0x11; 16]);
        want.push(0); // system
        want.extend_from_slice(&[0; 16]);
        want.extend_from_slice(&[0x22; 16]);
        want.extend_from_slice(&[0x00, 0x02, b'o', b'p']);
        want.extend_from_slice(&[0x00, 0x02, b'/', b't']);
        want.extend_from_slice(&[0x01, 0x00, 0x03, b'"', b'5', b'"']);
        want.push(0); // no schema digest
        want.extend_from_slice(&[0x33; 32]);
        assert_eq!(tuple().digest_input().unwrap(), want);
    }

    /// DENY: every member changes the bytes (a member left out of the encoding would let two requests share a
    /// digest); a tenant actor scope and a schema digest take their tagged forms. PRESERVE: equal tuples encode equally.
    #[test]
    fn ct_err_14_every_member_is_bound() {
        let base = tuple().encode().unwrap();
        assert_eq!(tuple().encode().unwrap(), base);
        let variants: Vec<BindingTuple<'_>> = vec![
            BindingTuple {
                authority_scope: AuthorityScope::Cluster,
                ..tuple()
            },
            BindingTuple {
                authority_id: [0x12; 16],
                ..tuple()
            },
            BindingTuple {
                actor_scope: ActorScope::Tenant([0; 16]),
                ..tuple()
            },
            BindingTuple {
                actor: [0x23; 16],
                ..tuple()
            },
            BindingTuple {
                operation: "oq",
                ..tuple()
            },
            BindingTuple {
                target: "/u",
                ..tuple()
            },
            BindingTuple {
                if_match: None,
                ..tuple()
            },
            BindingTuple {
                schema_digest: Some([0; 32]),
                ..tuple()
            },
            BindingTuple {
                body_digest: [0x34; 32],
                ..tuple()
            },
            // the length prefix keeps the operation/target boundary: "op" + "/t" differs from "o" + "p/t"
            BindingTuple {
                operation: "o",
                target: "p/t",
                ..tuple()
            },
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(v.encode().unwrap(), base, "variant {i}");
        }
        let t = BindingTuple {
            actor_scope: ActorScope::Tenant([0x44; 16]),
            schema_digest: Some([0x55; 32]),
            if_match: None,
            ..tuple()
        }
        .encode()
        .unwrap();
        assert_eq!(&t[17..34], &[[1u8].as_slice(), &[0x44; 16]].concat()[..]);
        let tail = &t[t.len() - 65..];
        assert_eq!(tail[0], 0x01);
        assert_eq!(&tail[1..33], &[0x55; 32]);
    }

    /// DENY: a member over 65,535 bytes has no encoding.
    #[test]
    fn a_member_over_65535_bytes_is_refused() {
        let long = "x".repeat(65_536);
        assert_eq!(
            BindingTuple {
                target: &long,
                ..tuple()
            }
            .encode(),
            Err(TooLong("target"))
        );
        let ok = "x".repeat(65_535);
        assert!(
            BindingTuple {
                target: &ok,
                ..tuple()
            }
            .encode()
            .is_ok()
        );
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
