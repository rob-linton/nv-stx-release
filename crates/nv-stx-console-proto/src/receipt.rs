//! Desired-state receipts (SEAM-23 §3.15.3; WP-D1-01 T5, code first): the signed receipt the console sends as the
//! console-originated named operation `con.desired_state.put` (group `observe`, feature bit 5
//! `channel.desired-state-receipt`), and its request body.
//!
//! - **Payload** ([`DesiredStateReceipt`]): one `nvstx-dcbor-v1` map with exactly these keys, every one required:
//!   `{1: console_id id128, 2: node_id id128, 3: binding_generation uint >= 1, 4: revision uint >= 1,
//!   5: issued_at_ms uint (informational: never compared), 6: digest bstr .size 32 (SHA-256 of the
//!   `DeviceDesiredState` CBOR), 7: alg tstr = "ecdsa-p256-sha256"}`. It carries authority, so (as request key 14) an
//!   unknown key, key 0 or a missing key is refused, never ignored; a new key comes with a new feature bit.
//! - **Signature**: an untagged COSE_Sign1 of SEAM-02 §3.16b's profile, protected header `alg` ES256 and `content
//!   type` [`RECEIPT_CONTENT_TYPE`] (both required on verify: the desired-state key also signs §3.7.2 transfer
//!   authorizations, and the content type keeps one from being taken for the other), no external AAD, at most
//!   [`MAX_RECEIPT`] bytes. Verification runs in `nv-stx-dcbor`'s order: strict decode, header, signature, then the
//!   payload; this crate holds no key and no cryptography, the caller's closure checks the signature.
//! - **Request body** ([`DesiredStatePut`]): `{1: bstr}`, the COSE_Sign1 bytes, 1..=[`MAX_RECEIPT`], under the §3.9.3
//!   body rules ([`crate::cbor`]). The card answers an ordinary `RESPONSE`: 200 with no body, or a refusal.
//!
//! Each encoder refuses what its decoder refuses, and `decode(encode(x)) == x`. Choices the seam text owes a row for:
//! the key numbers above, the content type, the body shape and [`RECEIPT_TTL_MS`].

use std::num::NonZeroU64;

use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};
use nv_stx_types::id::{ConsoleId, NodeId};

use crate::cbor::{BodyError, body, bytes, decode_value, encode_body, u};

/// Payload key 7: the algorithm the console's desired-state key signs with (§3.4.4 `alg.desired_state_sig`).
pub const RECEIPT_ALG: &str = "ecdsa-p256-sha256";
/// The COSE_Sign1 protected `content type` of a receipt.
pub const RECEIPT_CONTENT_TYPE: &str = "application/vnd.nv-stx.desired-state-receipt.v1+cbor";
/// The largest receipt (the COSE_Sign1 bytes); a receipt is about 250 bytes.
pub const MAX_RECEIPT: usize = 1024;
/// How long the console waits for the card's answer to `con.desired_state.put` (`ttl_ms`, request key 12).
pub const RECEIPT_TTL_MS: u64 = 30_000;
/// The payload's keys, all required.
const PAYLOAD_KEYS: u64 = 7;
/// The request body's highest key.
const PUT_LAST: u64 = 1;

/// Why a receipt was refused or could not be built. No variant carries receipt bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    /// Not a COSE_Sign1 of the profile, or one whose signature the caller's key does not verify (an unsigned
    /// receipt, a receipt signed by another key and a payload altered after signing all land here).
    Unverified(Sign1Error),
    /// Signed, but the protected header's `alg` is not ES256 or its content type is not [`RECEIPT_CONTENT_TYPE`].
    WrongHeader,
    /// More than [`MAX_RECEIPT`] bytes.
    TooLarge,
    /// The payload breaks a rule; the text names it.
    Payload(&'static str),
}

impl ReceiptError {
    /// Whether the receipt is not proven to come from the key (as opposed to a signed payload that breaks a rule).
    pub fn is_unverified(&self) -> bool {
        !matches!(self, ReceiptError::Payload(_))
    }
}

impl std::fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReceiptError::Unverified(e) => write!(f, "desired-state receipt not verified: {e}"),
            ReceiptError::WrongHeader => {
                f.write_str("desired-state receipt: wrong alg or content type")
            }
            ReceiptError::TooLarge => f.write_str("desired-state receipt: too large"),
            ReceiptError::Payload(r) => write!(f, "desired-state receipt payload: {r}"),
        }
    }
}

impl std::error::Error for ReceiptError {}

/// The signed payload of one `DeviceDesiredState` revision (§3.15.3). `alg` (key 7) is always [`RECEIPT_ALG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DesiredStateReceipt {
    /// Key 1: the console that signed it.
    pub console_id: ConsoleId,
    /// Key 2: the card it is for.
    pub node_id: NodeId,
    /// Key 3: the binding generation it is for.
    pub binding_generation: NonZeroU64,
    /// Key 4: the `DeviceDesiredState` revision.
    pub revision: NonZeroU64,
    /// Key 5: the console's clock when it signed, Unix milliseconds; informational, never compared.
    pub issued_at_ms: u64,
    /// Key 6: SHA-256 of the revision's `DeviceDesiredState` CBOR.
    pub digest: [u8; 32],
}

fn rule(what: &'static str) -> ReceiptError {
    ReceiptError::Payload(what)
}

fn id_bytes(v: &DValue, what: &'static str) -> Result<[u8; 16], ReceiptError> {
    match v {
        DValue::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).map_err(|_| rule(what)),
        _ => Err(rule(what)),
    }
}

fn positive(v: &DValue, what: &'static str) -> Result<NonZeroU64, ReceiptError> {
    match v {
        DValue::Uint(n) => NonZeroU64::new(*n).ok_or(rule(what)),
        _ => Err(rule(what)),
    }
}

impl DesiredStateReceipt {
    /// The payload map (keys 1-7, ascending).
    pub fn to_value(&self) -> DValue {
        DValue::Map(vec![
            (u(1), bytes(self.console_id.as_bytes())),
            (u(2), bytes(self.node_id.as_bytes())),
            (u(3), u(self.binding_generation.get())),
            (u(4), u(self.revision.get())),
            (u(5), u(self.issued_at_ms)),
            (u(6), bytes(&self.digest)),
            (u(7), DValue::text(RECEIPT_ALG)),
        ])
    }

    /// The receipt of a decoded payload map.
    ///
    /// # Errors
    /// [`ReceiptError::Payload`]: not a map, a key outside 1-7 (key 0 included), a missing key, an ID that is not 16
    /// non-zero bytes, a generation or revision of 0, a digest that is not 32 bytes, or an `alg` other than
    /// [`RECEIPT_ALG`].
    pub fn from_value(v: &DValue) -> Result<Self, ReceiptError> {
        let DValue::Map(entries) = v else {
            return Err(rule("the payload is not a map"));
        };
        // SEAM-23 INV-CON-41: the payload carries authority, so an unknown key is refused, never ignored
        if entries
            .iter()
            .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=PAYLOAD_KEYS).contains(n)))
        {
            return Err(rule("a payload key is not 1-7"));
        }
        let need = |k: u64, what: &'static str| {
            entries
                .iter()
                .find(|(key, _)| *key == DValue::Uint(k))
                .map(|(_, v)| v)
                .ok_or(rule(what))
        };
        let alg = match need(7, "key 7 alg is missing")? {
            DValue::Text(t) => t.as_str(),
            _ => return Err(rule("key 7 alg is not text")),
        };
        if alg != RECEIPT_ALG {
            return Err(rule("key 7 alg is not ecdsa-p256-sha256"));
        }
        Ok(Self {
            console_id: ConsoleId::from_bytes(id_bytes(
                need(1, "key 1 console_id is missing")?,
                "key 1 console_id is not a 16-byte ID",
            )?)
            .map_err(|_| rule("key 1 console_id is not a 16-byte ID"))?,
            node_id: NodeId::from_bytes(id_bytes(
                need(2, "key 2 node_id is missing")?,
                "key 2 node_id is not a 16-byte ID",
            )?)
            .map_err(|_| rule("key 2 node_id is not a 16-byte ID"))?,
            binding_generation: positive(
                need(3, "key 3 binding_generation is missing")?,
                "key 3 binding_generation is not a uint >= 1",
            )?,
            revision: positive(
                need(4, "key 4 revision is missing")?,
                "key 4 revision is not a uint >= 1",
            )?,
            issued_at_ms: match need(5, "key 5 issued_at_ms is missing")? {
                DValue::Uint(n) => *n,
                _ => return Err(rule("key 5 issued_at_ms is not a uint")),
            },
            digest: match need(6, "key 6 digest is missing")? {
                DValue::Bytes(b) => <[u8; 32]>::try_from(b.as_slice())
                    .map_err(|_| rule("key 6 digest is not 32 bytes"))?,
                _ => return Err(rule("key 6 digest is not 32 bytes")),
            },
        })
    }

    /// The protected header every receipt carries.
    fn header() -> Sign1Header {
        let mut h = Sign1Header::new(CoseAlg::Es256);
        h.content_type = Some(RECEIPT_CONTENT_TYPE.to_owned());
        h
    }

    /// The COSE_Sign1 of this receipt; `sign` receives the Sig_structure and returns the fixed 64-byte `r || s` ES256
    /// signature (or `None`).
    ///
    /// # Errors
    /// [`ReceiptError::Unverified`] when `sign` fails or returns another length; [`ReceiptError::TooLarge`] past
    /// [`MAX_RECEIPT`] (not reachable with the fixed payload).
    pub fn sign(
        &self,
        sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ReceiptError> {
        let out = sign1(&Self::header(), &self.to_value(), &[], sign)
            .map_err(ReceiptError::Unverified)?;
        if out.len() > MAX_RECEIPT {
            return Err(ReceiptError::TooLarge);
        }
        Ok(out)
    }

    /// Verifies the COSE_Sign1 `bytes` and decodes its payload. `verify` receives the Sig_structure bytes and the
    /// fixed-length signature and says whether the pinned key verifies them; it runs only for a header with `alg`
    /// ES256 and the receipt content type.
    ///
    /// # Errors
    /// [`ReceiptError::TooLarge`], [`ReceiptError::Unverified`] (not a profile COSE_Sign1, or `verify` said no),
    /// [`ReceiptError::WrongHeader`], then [`ReceiptError::Payload`] for a verified payload that breaks a rule.
    pub fn verify(
        bytes_in: &[u8],
        mut verify: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<Self, ReceiptError> {
        if bytes_in.len() > MAX_RECEIPT {
            return Err(ReceiptError::TooLarge);
        }
        let mut header_ok = true;
        let verified = verify1(bytes_in, MAX_RECEIPT, &[], |header, tbs, signature| {
            header_ok = header.alg == CoseAlg::Es256
                && header.content_type.as_deref() == Some(RECEIPT_CONTENT_TYPE)
                && header.x5chain.is_empty();
            header_ok && verify(tbs, signature)
        });
        let verified = match verified {
            Ok(v) => v,
            Err(Sign1Error::BadSignature) if !header_ok => return Err(ReceiptError::WrongHeader),
            Err(e) => return Err(ReceiptError::Unverified(e)),
        };
        Self::from_value(&verified.payload)
    }
}

/// The `con.desired_state.put` request body: `{1: bstr}`, the receipt's COSE_Sign1 bytes (1..=[`MAX_RECEIPT`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesiredStatePut {
    /// Key 1: the COSE_Sign1 bytes, verified by the card, never by this codec.
    pub receipt: Vec<u8>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DesiredStatePut {
    fn check(&self) -> Result<(), BodyError> {
        if self.receipt.is_empty() || self.receipt.len() > MAX_RECEIPT {
            return Err(BodyError::Rule("key 1 receipt is not 1-1024 bytes"));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for an empty or oversized receipt; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        encode_body(
            vec![(u(1), bytes(&self.receipt))],
            &self.critical_keys,
            PUT_LAST,
        )
    }

    /// Decode the body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (key 1 missing, not a bstr, empty or over [`MAX_RECEIPT`]).
    pub fn decode(bytes_in: &[u8]) -> Result<DesiredStatePut, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, PUT_LAST, "the desired-state put is not a map")?;
        let receipt = match b.need(1, "key 1 receipt is missing")? {
            DValue::Bytes(r) => r.clone(),
            _ => return Err(BodyError::Rule("key 1 receipt is not a bstr")),
        };
        let r = DesiredStatePut {
            receipt,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn receipt() -> DesiredStateReceipt {
        DesiredStateReceipt {
            console_id: ConsoleId::from_bytes([0xc1; 16]).unwrap(),
            node_id: NodeId::from_bytes([0x51; 16]).unwrap(),
            binding_generation: NonZeroU64::new(3).unwrap(),
            revision: NonZeroU64::new(7).unwrap(),
            issued_at_ms: 1_700_000_000_000,
            digest: [0xd5; 32],
        }
    }

    /// A stand-in signature: the Sig_structure's first 64 bytes (the codec holds no crypto; the agent's and the
    /// console's tests use real ES256 keys).
    fn toy_sign(tbs: &[u8]) -> Option<Vec<u8>> {
        Some(tbs.iter().copied().cycle().take(64).collect())
    }

    #[test]
    fn a_receipt_round_trips_and_its_signature_is_the_closures_to_judge() {
        let r = receipt();
        let signed = r.sign(toy_sign).unwrap();
        let ok =
            DesiredStateReceipt::verify(&signed, |tbs, sig| toy_sign(tbs).as_deref() == Some(sig));
        assert_eq!(ok, Ok(r));
        // DENY: the closure says no
        assert!(matches!(
            DesiredStateReceipt::verify(&signed, |_, _| false),
            Err(ReceiptError::Unverified(Sign1Error::BadSignature))
        ));
        // DENY: the bare payload (unsigned) is not a COSE_Sign1
        let bare = nv_stx_dcbor::encode(&r.to_value()).unwrap();
        let e = DesiredStateReceipt::verify(&bare, |_, _| true).unwrap_err();
        assert!(e.is_unverified(), "{e:?}");
        // DENY: oversized
        assert_eq!(
            DesiredStateReceipt::verify(&vec![0; MAX_RECEIPT + 1], |_, _| true),
            Err(ReceiptError::TooLarge)
        );
    }

    #[test]
    fn a_payload_that_breaks_a_rule_is_refused_and_a_complete_one_is_accepted() {
        let good = receipt().to_value();
        assert_eq!(DesiredStateReceipt::from_value(&good), Ok(receipt()));
        let DValue::Map(entries) = good else { panic!() };
        let with = |k: u64, v: Option<DValue>| {
            let mut e: Vec<_> = entries
                .iter()
                .filter(|(key, _)| *key != u(k))
                .cloned()
                .collect();
            if let Some(v) = v {
                e.push((u(k), v));
            }
            e.sort_by_key(|(k, _)| nv_stx_dcbor::encode(k).unwrap());
            DValue::Map(e)
        };
        for (what, v) in [
            ("missing key 4", with(4, None)),
            ("revision 0", with(4, Some(u(0)))),
            ("generation 0", with(3, Some(u(0)))),
            ("console all-zero", with(1, Some(bytes(&[0; 16])))),
            ("node 15 bytes", with(2, Some(bytes(&[1; 15])))),
            ("digest 31 bytes", with(6, Some(bytes(&[1; 31])))),
            (
                "alg es384",
                with(7, Some(DValue::text("ecdsa-p384-sha384"))),
            ),
            ("unknown key 8", with(8, Some(u(1)))),
            ("key 0", with(0, Some(DValue::Array(vec![u(1)])))),
        ] {
            assert!(
                matches!(
                    DesiredStateReceipt::from_value(&v),
                    Err(ReceiptError::Payload(_))
                ),
                "{what}"
            );
        }
    }

    #[test]
    fn the_put_body_round_trips_and_refuses_an_empty_or_oversized_receipt() {
        let p = DesiredStatePut {
            receipt: vec![0x84; 200],
            critical_keys: Vec::new(),
        };
        assert_eq!(DesiredStatePut::decode(&p.encode().unwrap()), Ok(p));
        for bad in [Vec::new(), vec![1; MAX_RECEIPT + 1]] {
            let p = DesiredStatePut {
                receipt: bad,
                critical_keys: Vec::new(),
            };
            assert!(p.encode().is_err());
            let raw = nv_stx_dcbor::encode(&DValue::Map(vec![(u(1), bytes(&p.receipt))])).unwrap();
            assert!(DesiredStatePut::decode(&raw).is_err());
        }
        assert!(
            DesiredStatePut::decode(&nv_stx_dcbor::encode(&DValue::Map(vec![])).unwrap()).is_err()
        );
    }
}
