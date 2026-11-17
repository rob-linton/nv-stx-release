//! The `MK` rotation record (SEAM-13 §3.5): the payload of SEAM-19 host-journal record `0x8010 NodeIdentityRef`
//! (SEAM-17 §3.13.1 row `NodeIdentity`; the bytes are SEAM-13's, ruled by the SEAM-17/-19 co-owner, 15 November 2026).
//!
//! `node-identity-ref-v1` (`schemas/records/id/node-identity-ref.v1.cddl`) is one `nvstx-dcbor-v1` map with integer
//! keys, decoded strictly: a non-canonical encoding, an unknown key (at either level), a missing required key and any
//! `payload_version` other than 1 are refused, never skipped. Field numbers are append-only.
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `node_id` | bstr 16, not all zero |
//! | 2 | `key_epoch` | uint ≥ 1; 1 at activation, `prior.key_epoch + 1` at a rotation |
//! | 3 | `mk_fingerprint` | bstr 32, the floors' `NodeFingerprint(node_id, spki)` of the new `MK` |
//! | 4 | `reason` | uint: 1 activation, 2 recovery rotation, 3 continuity rotation |
//! | 5 | `prior` | map, absent exactly at activation: 1 `key_epoch`, 2 `mk_fingerprint` (bstr 32), 3 `prior_floors` (the last `0x8013` payload before the rotation, verbatim), 4 `prior_history_sha256` (bstr 32) |
//! | 6 | `sig` | bstr 64: ECDSA P-256 SHA-256, fixed `r ‖ s`, by the new `MK` |
//! | 7 | `issued_at_ms` | uint; informational, never authorizing |
//!
//! `sig` covers `"nv-stx/node-identity-ref/v1" ‖ 0x00 ‖ dcbor(the map of keys 1-5 and 7)`. A record is trusted only
//! through [`SignedNodeIdentityRef::verify`] against the current `MK`'s SubjectPublicKeyInfo, which also requires
//! key 3 to be that key's fingerprint. Only then are the carried prior floors read: their `floor_mac` is under the
//! old `MK`, which a rotation destroys, so the new key's signature is what authenticates them (SEAM-13 §3.3, the
//! rotated-history fold).
//!
//! `prior_history_sha256` = SHA-256(`"nv-stx/identity-floors-history/v1"` ‖ 0x00 ‖ for each `0x8013` frame before the
//! rotation, in sequence order: `u64_be(seq)` ‖ `u32_be(len)` ‖ payload) ([`history_digest`]).
//!
//! Golden vectors: `tests/vectors/node-identity-ref-v1.txt`, from the independent reference
//! `tools/fixture-ref/node_identity_ref_ref.py`.
// The decoder reads untrusted on-disk bytes: no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use aws_lc_rs::digest::{Context, SHA256};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_types::generation::KeyEpoch;
use nv_stx_types::id::NodeId;

use crate::cert::p256_point;
use crate::floors::{FloorError, IdentityFloors};
use crate::keystore::ServiceKeyStore;
use crate::node::NodeFingerprint;

/// SEAM-19 host-journal record type `0x8010 NodeIdentityRef` (critical).
pub const RECORD_TYPE: u16 = 0x8010;
/// The only payload version of `node-identity-ref-v1`.
pub const PAYLOAD_VERSION: u16 = 1;
/// The domain label in front of the signed bytes.
pub const SIG_LABEL: &[u8] = b"nv-stx/node-identity-ref/v1";
/// The domain label of [`history_digest`].
pub const HISTORY_LABEL: &[u8] = b"nv-stx/identity-floors-history/v1";

const K_NODE_ID: u64 = 1;
const K_KEY_EPOCH: u64 = 2;
const K_MK_FINGERPRINT: u64 = 3;
const K_REASON: u64 = 4;
const K_PRIOR: u64 = 5;
const K_SIG: u64 = 6;
const K_ISSUED_AT: u64 = 7;

const P_KEY_EPOCH: u64 = 1;
const P_MK_FINGERPRINT: u64 = 2;
const P_FLOORS: u64 = 3;
const P_HISTORY: u64 = 4;

type Res<T> = Result<T, FloorError>;

/// Why the record was written (key 4). Append-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationReason {
    /// 1: the first `MK` (no prior).
    Activation,
    /// 2: the recovery rotation (SEAM-13 §3.5): development exit, compromise, a corrupt store. A `Recovery`-class
    /// batch (§3.3 item 8).
    Recovery,
    /// 3: the continuity rotation (§3.5); `Ordinary`.
    Continuity,
}

impl RotationReason {
    /// The key-4 code.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            RotationReason::Activation => 1,
            RotationReason::Recovery => 2,
            RotationReason::Continuity => 3,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        match c {
            1 => Some(RotationReason::Activation),
            2 => Some(RotationReason::Recovery),
            3 => Some(RotationReason::Continuity),
            _ => None,
        }
    }
}

/// Key 5: the identity the rotation replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorIdentity {
    /// 5.1: the old key epoch.
    pub key_epoch: KeyEpoch,
    /// 5.2: the old `MK`'s fingerprint.
    pub mk_fingerprint: NodeFingerprint,
    /// 5.3: the last `0x8013` payload before the rotation, verbatim (its `floor_mac` is under the old `MK`).
    pub prior_floors: Vec<u8>,
    /// 5.4: [`history_digest`] over every `0x8013` frame before the rotation.
    pub prior_history_sha256: [u8; 32],
}

/// The `0x8010` record without its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentityRef {
    /// Key 1.
    pub node_id: NodeId,
    /// Key 2: the new key epoch.
    pub key_epoch: KeyEpoch,
    /// Key 3: the new `MK`'s fingerprint.
    pub mk_fingerprint: NodeFingerprint,
    /// Key 4.
    pub reason: RotationReason,
    /// Key 5: absent exactly at activation.
    pub prior: Option<PriorIdentity>,
    /// Key 7: informational.
    pub issued_at_ms: u64,
}

/// A decoded record whose signature is not checked yet. Its fields may be read (to find the latest record), but its
/// carried floors only through [`SignedNodeIdentityRef::verify`].
#[derive(Clone, Debug)]
pub struct SignedNodeIdentityRef {
    record: NodeIdentityRef,
    carried: Option<IdentityFloors>,
    tbs: Vec<u8>,
    sig: [u8; 64],
}

/// A record verified under the current `MK`, with the prior floors it carries (decoded, not MAC-checked: the old `MK`
/// is gone and the new one signed them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNodeIdentityRef {
    /// The record.
    pub record: NodeIdentityRef,
    /// The carried prior floors; `None` at activation.
    pub carried: Option<IdentityFloors>,
}

impl NodeIdentityRef {
    /// The map of keys 1-5 and 7, the signed body.
    fn body(&self) -> Vec<(DValue, DValue)> {
        let mut m = vec![
            (
                DValue::Uint(K_NODE_ID),
                DValue::Bytes(self.node_id.as_bytes().to_vec()),
            ),
            (
                DValue::Uint(K_KEY_EPOCH),
                DValue::Uint(self.key_epoch.get()),
            ),
            (
                DValue::Uint(K_MK_FINGERPRINT),
                DValue::Bytes(self.mk_fingerprint.as_bytes().to_vec()),
            ),
            (DValue::Uint(K_REASON), DValue::Uint(self.reason.code())),
            (DValue::Uint(K_ISSUED_AT), DValue::Uint(self.issued_at_ms)),
        ];
        if let Some(p) = &self.prior {
            m.push((
                DValue::Uint(K_PRIOR),
                DValue::Map(vec![
                    (DValue::Uint(P_KEY_EPOCH), DValue::Uint(p.key_epoch.get())),
                    (
                        DValue::Uint(P_MK_FINGERPRINT),
                        DValue::Bytes(p.mk_fingerprint.as_bytes().to_vec()),
                    ),
                    (
                        DValue::Uint(P_FLOORS),
                        DValue::Bytes(p.prior_floors.clone()),
                    ),
                    (
                        DValue::Uint(P_HISTORY),
                        DValue::Bytes(p.prior_history_sha256.to_vec()),
                    ),
                ]),
            ));
        }
        m
    }

    /// The rules between the fields (module doc); returns the carried floors, decoded without their MAC.
    fn validate(&self) -> Res<Option<IdentityFloors>> {
        match (self.reason, &self.prior) {
            (RotationReason::Activation, None) => {
                if self.key_epoch != KeyEpoch::FIRST {
                    return Err(FloorError::Damaged(
                        "an activation record is not key epoch 1",
                    ));
                }
                Ok(None)
            }
            (RotationReason::Activation, Some(_)) => {
                Err(FloorError::Damaged("an activation record carries a prior"))
            }
            (_, None) => Err(FloorError::Damaged("a rotation record carries no prior")),
            (_, Some(p)) => {
                // (SEAM-13 §3.5) A rotation is key epoch + 1 under a new MK, never a re-use
                if p.key_epoch.get().checked_add(1) != Some(self.key_epoch.get()) {
                    return Err(FloorError::Damaged("a rotation is not prior key epoch + 1"));
                }
                if p.mk_fingerprint == self.mk_fingerprint {
                    return Err(FloorError::Damaged("a rotation names the prior MK"));
                }
                let carried = IdentityFloors::decode_carried(&p.prior_floors).map_err(|_| {
                    FloorError::Damaged("the carried prior floors are not identity-floors-v1")
                })?;
                if carried.node_id != self.node_id
                    || carried.key_epoch != p.key_epoch
                    || carried.mk_fingerprint != p.mk_fingerprint
                {
                    return Err(FloorError::Damaged(
                        "the carried floors are not the prior identity's",
                    ));
                }
                Ok(Some(carried))
            }
        }
    }

    /// Encodes the payload with `sig` (the fixed `r ‖ s` over [`NodeIdentityRef::signed_bytes`]); refuses what
    /// [`NodeIdentityRef::decode`] refuses, except the signature itself.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] for a rule broken.
    pub fn encode_with_signature(&self, sig: &[u8; 64]) -> Res<Vec<u8>> {
        self.validate()?;
        let mut all = self.body();
        all.push((DValue::Uint(K_SIG), DValue::Bytes(sig.to_vec())));
        nv_stx_dcbor::encode(&DValue::Map(all)).map_err(|_| FloorError::Damaged("not encodable"))
    }

    /// `SIG_LABEL ‖ 0x00 ‖ dcbor(keys 1-5, 7)`.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] when not encodable.
    pub fn signed_bytes(&self) -> Res<Vec<u8>> {
        let enc = nv_stx_dcbor::encode(&DValue::Map(self.body()))
            .map_err(|_| FloorError::Damaged("not encodable"))?;
        let mut m = Vec::with_capacity(SIG_LABEL.len().saturating_add(1).saturating_add(enc.len()));
        m.extend_from_slice(SIG_LABEL);
        m.push(0);
        m.extend_from_slice(&enc);
        Ok(m)
    }

    /// Signs with key `key_name` of `store` (the new `MK`) and encodes. The key's fingerprint over `node_id` must be
    /// key 3, so a record never names one key and carries another's signature.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] for a rule broken or a key that is not key 3's; [`FloorError::Unavailable`] when the
    /// store cannot sign.
    pub fn sign<S: ServiceKeyStore + ?Sized>(&self, store: &S, key_name: &str) -> Res<Vec<u8>> {
        self.validate()?;
        let spki = store
            .public_key_spki(key_name)
            .map_err(|_| FloorError::Unavailable)?;
        let fp = NodeFingerprint::compute(self.node_id.as_bytes(), &spki)
            .map_err(|_| FloorError::Damaged("the signing key has no fingerprint"))?;
        if fp != self.mk_fingerprint {
            return Err(FloorError::Damaged(
                "the signing key is not the record's MK",
            ));
        }
        let der = store
            .sign(key_name, &self.signed_bytes()?)
            .map_err(|_| FloorError::Unavailable)?;
        let sig = der_to_fixed(&der).ok_or(FloorError::Damaged(
            "the key store's signature is not P-256 DER",
        ))?;
        self.encode_with_signature(&sig)
    }

    /// Decodes `payload_version` 1 bytes strictly (module doc). The signature is checked by
    /// [`SignedNodeIdentityRef::verify`].
    ///
    /// # Errors
    /// [`FloorError::Damaged`] for the first rule broken.
    pub fn decode(bytes: &[u8], payload_version: u16) -> Res<SignedNodeIdentityRef> {
        if payload_version != PAYLOAD_VERSION {
            return Err(FloorError::Damaged("0x8010 payload_version is not 1"));
        }
        let value = nv_stx_dcbor::decode(bytes, nv_stx_dcbor::MAX_CAP)
            .map_err(|_| FloorError::Damaged("0x8010 is not one nvstx-dcbor-v1 item"))?;
        let DValue::Map(entries) = value else {
            return Err(FloorError::Damaged("the 0x8010 payload is not a map"));
        };
        let mut fields: Vec<(u64, DValue)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            let DValue::Uint(key) = k else {
                return Err(FloorError::Damaged("a 0x8010 key is not a uint"));
            };
            if !(K_NODE_ID..=K_ISSUED_AT).contains(&key) {
                return Err(FloorError::Damaged("an unknown 0x8010 key"));
            }
            fields.push((key, v));
        }
        let get = |key: u64| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
        let need = |key: u64, what: &'static str| get(key).ok_or(FloorError::Damaged(what));

        let node_id = NodeId::from_bytes(bytes_n::<16>(
            need(K_NODE_ID, "0x8010 node_id is missing")?,
            "0x8010 node_id is not a 16-byte bstr",
        )?)
        .map_err(|_| FloorError::Damaged("0x8010 node_id is all-zero"))?;
        let key_epoch = epoch(need(K_KEY_EPOCH, "0x8010 key_epoch is missing")?)?;
        let mk_fingerprint = NodeFingerprint::from_bytes(bytes_n::<32>(
            need(K_MK_FINGERPRINT, "0x8010 mk_fingerprint is missing")?,
            "0x8010 mk_fingerprint is not a 32-byte bstr",
        )?);
        let reason = RotationReason::from_code(uint(
            need(K_REASON, "0x8010 reason is missing")?,
            "0x8010 reason is not a uint",
        )?)
        .ok_or(FloorError::Damaged("0x8010 reason is not 1, 2 or 3"))?;
        let issued_at_ms = uint(
            need(K_ISSUED_AT, "0x8010 issued_at_ms is missing")?,
            "0x8010 issued_at_ms is not a uint",
        )?;
        let sig = bytes_n::<64>(
            need(K_SIG, "0x8010 sig is missing")?,
            "0x8010 sig is not a 64-byte bstr",
        )?;
        let prior = get(K_PRIOR).map(decode_prior).transpose()?;
        let record = NodeIdentityRef {
            node_id,
            key_epoch,
            mk_fingerprint,
            reason,
            prior,
            issued_at_ms,
        };
        let carried = record.validate()?;
        let tbs = record.signed_bytes()?;
        Ok(SignedNodeIdentityRef {
            record,
            carried,
            tbs,
            sig,
        })
    }
}

impl SignedNodeIdentityRef {
    /// The record's fields, not yet authenticated.
    #[must_use]
    pub fn unverified(&self) -> &NodeIdentityRef {
        &self.record
    }

    /// Verifies the record under `mk_spki` (the current `MK`'s DER SubjectPublicKeyInfo): key 3 must be its
    /// fingerprint over key 1, and `sig` must verify.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] when either does not hold.
    pub fn verify(self, mk_spki: &[u8]) -> Res<VerifiedNodeIdentityRef> {
        let fp = NodeFingerprint::compute(self.record.node_id.as_bytes(), mk_spki)
            .map_err(|_| FloorError::Damaged("the MK has no fingerprint"))?;
        // SEAM-13 INV-ID-12: a rotation record is trusted only under the MK it names
        if fp != self.record.mk_fingerprint {
            return Err(FloorError::Damaged(
                "the 0x8010 record does not name the current MK",
            ));
        }
        let point =
            p256_point(mk_spki).map_err(|_| FloorError::Damaged("the MK is not a P-256 key"))?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&self.tbs, &self.sig)
            .map_err(|_| FloorError::Damaged("the 0x8010 signature does not verify"))?;
        Ok(VerifiedNodeIdentityRef {
            record: self.record,
            carried: self.carried,
        })
    }
}

impl VerifiedNodeIdentityRef {
    /// The pre-rotation floors records `frames` (`(seq, payload_version, payload)`, every `0x8013` frame before this
    /// rotation, in sequence order), decoded, when they are exactly the history this record signed: their
    /// [`history_digest`] is `prior_history_sha256` and the last one is `prior_floors` byte for byte. Their MACs are
    /// under the old `MK` and are not checked: the new `MK`'s signature over the digest authenticates them. A caller
    /// whose history lost frames to compaction cannot call this (the digest no longer matches); it has the carried
    /// floors alone.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] for an activation record (no history), a digest that differs, a last record that is not
    /// the carried floors, or a record that does not decode.
    pub fn attested_history(&self, frames: &[(u64, u16, &[u8])]) -> Res<Vec<IdentityFloors>> {
        let Some(p) = &self.record.prior else {
            return Err(FloorError::Damaged("an activation record signs no history"));
        };
        // SEAM-13 INV-ID-12: the old history is trusted only as the new MK signed it (the rotated-history fold)
        if history_digest(frames.iter().map(|(s, _, b)| (*s, *b)))? != p.prior_history_sha256 {
            return Err(FloorError::Damaged(
                "the floors before the rotation are not the history the rotation signed",
            ));
        }
        if frames.last().map(|(_, _, b)| *b) != Some(p.prior_floors.as_slice()) {
            return Err(FloorError::Damaged(
                "the last floors before the rotation are not the carried floors",
            ));
        }
        frames
            .iter()
            .map(|(_, v, b)| {
                if *v != crate::floors::PAYLOAD_VERSION {
                    return Err(FloorError::Damaged("payload_version is not 1"));
                }
                IdentityFloors::decode_carried(b)
            })
            .collect()
    }
}

/// [`HISTORY_LABEL`] ‖ 0x00 ‖ (`u64_be(seq)` ‖ `u32_be(len)` ‖ payload)* over `frames` in the order given (the caller
/// gives sequence order).
///
/// # Errors
/// [`FloorError::Damaged`] for a payload longer than `u32::MAX`.
pub fn history_digest<'a, I>(frames: I) -> Res<[u8; 32]>
where
    I: IntoIterator<Item = (u64, &'a [u8])>,
{
    let mut ctx = Context::new(&SHA256);
    ctx.update(HISTORY_LABEL);
    ctx.update(&[0]);
    for (seq, payload) in frames {
        let len = u32::try_from(payload.len())
            .map_err(|_| FloorError::Damaged("a payload is too long"))?;
        ctx.update(&seq.to_be_bytes());
        ctx.update(&len.to_be_bytes());
        ctx.update(payload);
    }
    let d = ctx.finish();
    <[u8; 32]>::try_from(d.as_ref()).map_err(|_| FloorError::Damaged("SHA-256 length"))
}

fn decode_prior(v: &DValue) -> Res<PriorIdentity> {
    let DValue::Map(entries) = v else {
        return Err(FloorError::Damaged("0x8010 prior is not a map"));
    };
    let mut fields: Vec<(u64, &DValue)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let DValue::Uint(key) = k else {
            return Err(FloorError::Damaged("a 0x8010 prior key is not a uint"));
        };
        if !(P_KEY_EPOCH..=P_HISTORY).contains(key) {
            return Err(FloorError::Damaged("an unknown 0x8010 prior key"));
        }
        fields.push((*key, v));
    }
    let need = |key: u64, what: &'static str| {
        fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
            .ok_or(FloorError::Damaged(what))
    };
    let key_epoch = epoch(need(P_KEY_EPOCH, "0x8010 prior.key_epoch is missing")?)?;
    let mk_fingerprint = NodeFingerprint::from_bytes(bytes_n::<32>(
        need(P_MK_FINGERPRINT, "0x8010 prior.mk_fingerprint is missing")?,
        "0x8010 prior.mk_fingerprint is not a 32-byte bstr",
    )?);
    let DValue::Bytes(prior_floors) = need(P_FLOORS, "0x8010 prior.prior_floors is missing")?
    else {
        return Err(FloorError::Damaged(
            "0x8010 prior.prior_floors is not a bstr",
        ));
    };
    let prior_history_sha256 = bytes_n::<32>(
        need(P_HISTORY, "0x8010 prior.prior_history_sha256 is missing")?,
        "0x8010 prior.prior_history_sha256 is not a 32-byte bstr",
    )?;
    Ok(PriorIdentity {
        key_epoch,
        mk_fingerprint,
        prior_floors: prior_floors.clone(),
        prior_history_sha256,
    })
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(FloorError::Damaged(what)),
    }
}

fn epoch(v: &DValue) -> Res<KeyEpoch> {
    KeyEpoch::new(uint(v, "0x8010 key_epoch is not a uint")?)
        .ok_or(FloorError::Damaged("0x8010 key_epoch is 0"))
}

fn bytes_n<const N: usize>(v: &DValue, what: &'static str) -> Res<[u8; N]> {
    match v {
        DValue::Bytes(b) => {
            <[u8; N]>::try_from(b.as_slice()).map_err(|_| FloorError::Damaged(what))
        }
        _ => Err(FloorError::Damaged(what)),
    }
}

/// An ECDSA P-256 signature from ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`, short-form lengths) to the fixed
/// 64-byte `r ‖ s`; `None` for anything else.
fn der_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    fn int(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let rest = b.strip_prefix(&[0x02])?;
        let (&len, rest) = rest.split_first()?;
        let (v, rest) = rest.split_at_checked(usize::from(len))?;
        let v = match v {
            [0, tail @ ..] if tail.first().is_some_and(|x| x & 0x80 != 0) => tail,
            _ => v,
        };
        (!v.is_empty() && v.len() <= 32).then_some((v, rest))
    }
    let rest = der.strip_prefix(&[0x30])?;
    let (&len, rest) = rest.split_first()?;
    if usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = int(rest)?;
    let (s, rest) = int(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    out.get_mut(32usize.checked_sub(r.len())?..32)?
        .copy_from_slice(r);
    out.get_mut(64usize.checked_sub(s.len())?..64)?
        .copy_from_slice(s);
    Some(out)
}
