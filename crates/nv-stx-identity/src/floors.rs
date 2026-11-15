//! Identity floors (SEAM-13 §3.3): the `IdentityFloors` value, the one codec of its host-journal payload (SEAM-19
//! record `0x8013`, `payload_version` 1), its `floor_mac`, and the no-decrease rules every load and every advance runs.
//!
//! `identity-floors-v1` (`schemas/records/id/identity-floors.v1.cddl`) is one `nvstx-dcbor-v1` map with integer keys
//! (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly: a non-canonical encoding, an unknown key, a missing
//! required key and any `payload_version` other than 1 are refused, never skipped.
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `node_id` | bstr 16, not all zero |
//! | 2 | `cluster_id` | bstr 16, not all zero; optional (absent = not joined) |
//! | 3 | `key_epoch` | uint ≥ 1 |
//! | 4 | `mk_fingerprint` | bstr 32 |
//! | 5 | `development_epoch` | uint ≥ 1 |
//! | 6 | `mode` | uint, a SEAM-19 §3.21 `NodeMode` tag |
//! | 7 | `trust_bundle_generation` | uint ≥ 1; optional |
//! | 8 | `revocation_feed_generation` | uint ≥ 1; optional |
//! | 9 | `role_admission` | map of `ServiceRole` code => uint ≥ 1 (canonical, so ascending); may be empty |
//! | 10 | `floor_mac` | bstr 32 |
//!
//! `floor_mac = HMAC-SHA-256(K, "nv-stx/identity-floors/v1" || 0x00 || dcbor(keys 1..9))`, with
//! `K = ServiceKeyStore::derive_secret("mk", "nv-stx/identity-floors-mac/v1")` (SEAM-13 §3.5 baseline item 3). It is
//! tamper evidence against corruption and casual edits, not a boundary against root on the card (§3.3).
//!
//! The codec takes the 32-byte key, so its golden vectors (`tests/vectors/identity-floors-v1.txt`, from the independent
//! reference `tools/fixture-ref/identity_floors_ref.py`) do not depend on a PKCS#8 document. `encode` refuses what
//! `decode` refuses, and `decode(encode(x)) == x`.
// The decoder reads untrusted on-disk bytes: no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use core::fmt;
use std::collections::BTreeMap;

use aws_lc_rs::hmac;
use nv_stx_config::devmode::NodeMode;
use nv_stx_dcbor::DValue;
use nv_stx_types::generation::{
    AdmissionGeneration, DevelopmentEpoch, KeyEpoch, RevocationFeedGeneration,
    TrustBundleGeneration,
};
use nv_stx_types::id::{ClusterId, NodeId};
use nv_stx_types::topology::ServiceRole;

use crate::evidence::IdCode;
use crate::node::NodeFingerprint;

/// SEAM-19 host-journal record type `0x8013 IdentityFloors` (critical).
pub const RECORD_TYPE: u16 = 0x8013;
/// The only payload version of `identity-floors-v1`; a new field is version 2.
pub const PAYLOAD_VERSION: u16 = 1;
/// The `derive_secret` info of the floor MAC key (SEAM-13 §3.5 baseline item 3).
pub const MAC_KEY_INFO: &[u8] = b"nv-stx/identity-floors-mac/v1";
/// The domain label in front of the MAC input.
pub const MAC_LABEL: &[u8] = b"nv-stx/identity-floors/v1";

const K_NODE_ID: u64 = 1;
const K_CLUSTER_ID: u64 = 2;
const K_KEY_EPOCH: u64 = 3;
const K_MK_FINGERPRINT: u64 = 4;
const K_DEVELOPMENT_EPOCH: u64 = 5;
const K_MODE: u64 = 6;
const K_TRUST_BUNDLE: u64 = 7;
const K_REVOCATION_FEED: u64 = 8;
const K_ROLE_ADMISSION: u64 = 9;
const K_FLOOR_MAC: u64 = 10;

/// The floors of one card (SEAM-13 §3.3). Every generation and epoch is monotonic ([`check_step`]); `node_id` is
/// immutable and `cluster_id` is set once. `mode` and `development_epoch` are the values at the last floor advance
/// ([`check_mode`]). `floor_mac` is a property of the encoded bytes, computed by [`IdentityFloors::encode`] and checked
/// by [`IdentityFloors::decode`], so it is not a field here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityFloors {
    /// The card's `NodeId`; never changes after the first record (INV-ID-13).
    pub node_id: NodeId,
    /// Set at cluster join, then immutable.
    pub cluster_id: Option<ClusterId>,
    /// The epoch of the current `MK`.
    pub key_epoch: KeyEpoch,
    /// The fingerprint of the current `MK` over `node_id` (§3.5).
    pub mk_fingerprint: NodeFingerprint,
    /// Never above SEAM-19 record `0x8050`'s epoch.
    pub development_epoch: DevelopmentEpoch,
    /// SEAM-19 §3.21 mode at the last floor advance.
    pub mode: NodeMode,
    /// The last accepted trust-bundle generation.
    pub trust_bundle_generation: Option<TrustBundleGeneration>,
    /// The last accepted revocation-feed generation.
    pub revocation_feed_generation: Option<RevocationFeedGeneration>,
    /// The last accepted admission generation per role, keyed by `ServiceRole::code()` (`ServiceRole` has no `Ord`).
    role_admission: BTreeMap<u16, AdmissionGeneration>,
}

/// A field named by a floor refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FloorField {
    /// `node_id`.
    NodeId,
    /// `cluster_id`.
    ClusterId,
    /// `key_epoch`.
    KeyEpoch,
    /// `mk_fingerprint`.
    MkFingerprint,
    /// `development_epoch`.
    DevelopmentEpoch,
    /// `mode`.
    Mode,
    /// `trust_bundle_generation`.
    TrustBundleGeneration,
    /// `revocation_feed_generation`.
    RevocationFeedGeneration,
    /// One role of `role_admission`.
    RoleAdmission(ServiceRole),
}

/// Why floors were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FloorError {
    /// A floor would decrease, was removed, or disagrees with the mode record: `ID_FLOOR_ROLLBACK`, and the node stays
    /// management-only until independent recovery (SEAM-13 §3.3, §3.22; INV-ID-12).
    Rollback {
        /// The field.
        field: FloorField,
    },
    /// An immutable field would change (`node_id`, a set `cluster_id`, the `MK` fingerprint without a new key epoch):
    /// the same management-only class, `ID_FLOOR_ROLLBACK`.
    Immutable {
        /// The field.
        field: FloorField,
    },
    /// The floors cannot be trusted: undecodable, a MAC that does not verify, a binding that does not hold (the
    /// fingerprint, the key store), or a journal that cannot be read. Never a fresh node (ADMIN §1.1 L36).
    Damaged(&'static str),
    /// No `MK` and no floors: a card that was never activated.
    NotActivated,
    /// A change this slice does not perform (`MK` rotation, §3.5 "MK rotation").
    Unsupported(&'static str),
    /// The journal refused the write before writing anything; nothing changed.
    Unavailable,
    /// A write or sync failed: the batch may be durable (SEAM-20 INV-ERR-13); a restart refolds and decides.
    OutcomeUnknown,
}

impl FloorError {
    /// The registered SEAM-13 §6.1 code, for the refusals that have one.
    #[must_use]
    pub fn code(&self) -> Option<IdCode> {
        match self {
            FloorError::Rollback { .. } | FloorError::Immutable { .. } => {
                Some(IdCode::FloorRollback)
            }
            _ => None,
        }
    }
}

impl fmt::Display for FloorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FloorError::Rollback { field } => write!(f, "identity floor rollback: {field:?}"),
            FloorError::Immutable { field } => {
                write!(f, "identity floor field is immutable: {field:?}")
            }
            FloorError::Damaged(why) => write!(f, "identity floors damaged: {why}"),
            FloorError::NotActivated => f.write_str("card not activated"),
            FloorError::Unsupported(what) => write!(f, "not supported: {what}"),
            FloorError::Unavailable => f.write_str("identity floor store unavailable"),
            FloorError::OutcomeUnknown => f.write_str("identity floor write outcome unknown"),
        }
    }
}

impl std::error::Error for FloorError {}

type Res<T> = Result<T, FloorError>;

impl IdentityFloors {
    /// The floors written at activation (SEAM-13 §3.5 step 3): key epoch 1, `Production` at `DevelopmentEpoch` 1, no
    /// cluster, generations or roles.
    #[must_use]
    pub fn initial(node_id: NodeId, mk_fingerprint: NodeFingerprint) -> Self {
        IdentityFloors {
            node_id,
            cluster_id: None,
            key_epoch: KeyEpoch::FIRST,
            mk_fingerprint,
            development_epoch: DevelopmentEpoch::FIRST,
            mode: NodeMode::Production,
            trust_bundle_generation: None,
            revocation_feed_generation: None,
            role_admission: BTreeMap::new(),
        }
    }

    /// The last accepted admission generation of `role`.
    #[must_use]
    pub fn role(&self, role: ServiceRole) -> Option<AdmissionGeneration> {
        self.role_admission.get(&role.code()).copied()
    }

    /// Records `generation` for `role` (checked against the previous floors by [`check_step`] when written).
    pub fn set_role(&mut self, role: ServiceRole, generation: AdmissionGeneration) {
        self.role_admission.insert(role.code(), generation);
    }

    /// Every role with a floor, in code order.
    pub fn roles(&self) -> impl Iterator<Item = (ServiceRole, AdmissionGeneration)> + '_ {
        self.role_admission
            .iter()
            .filter_map(|(c, g)| ServiceRole::from_code(*c).ok().map(|r| (r, *g)))
    }

    /// The map of keys 1..9, the MAC input body.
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
            (
                DValue::Uint(K_DEVELOPMENT_EPOCH),
                DValue::Uint(self.development_epoch.get()),
            ),
            (
                DValue::Uint(K_MODE),
                DValue::Uint(u64::from(self.mode.code())),
            ),
            (
                DValue::Uint(K_ROLE_ADMISSION),
                DValue::Map(
                    self.role_admission
                        .iter()
                        .map(|(c, g)| (DValue::Uint(u64::from(*c)), DValue::Uint(g.get())))
                        .collect(),
                ),
            ),
        ];
        if let Some(c) = &self.cluster_id {
            m.push((
                DValue::Uint(K_CLUSTER_ID),
                DValue::Bytes(c.as_bytes().to_vec()),
            ));
        }
        if let Some(g) = self.trust_bundle_generation {
            m.push((DValue::Uint(K_TRUST_BUNDLE), DValue::Uint(g.get())));
        }
        if let Some(g) = self.revocation_feed_generation {
            m.push((DValue::Uint(K_REVOCATION_FEED), DValue::Uint(g.get())));
        }
        m
    }

    /// Encodes the `payload_version` 1 bytes with `floor_mac` under `mac_key`.
    ///
    /// # Errors
    /// [`FloorError::Damaged`] when the value is not encodable (a role code no `ServiceRole` has), so the codec never
    /// writes a payload [`IdentityFloors::decode`] refuses.
    pub fn encode(&self, mac_key: &[u8; 32]) -> Res<Vec<u8>> {
        if self
            .role_admission
            .keys()
            .any(|c| ServiceRole::from_code(*c).is_err())
        {
            return Err(FloorError::Damaged("an unknown role code"));
        }
        let body = self.body();
        let tag = mac(mac_key, &body)?;
        let mut all = body;
        all.push((DValue::Uint(K_FLOOR_MAC), DValue::Bytes(tag.to_vec())));
        nv_stx_dcbor::encode(&DValue::Map(all)).map_err(|_| FloorError::Damaged("not encodable"))
    }

    /// Decodes and MAC-checks `payload_version` 1 bytes (strict; module doc).
    ///
    /// # Errors
    /// [`FloorError::Damaged`] for the first rule broken, including a MAC that does not verify under `mac_key`.
    pub fn decode(bytes: &[u8], payload_version: u16, mac_key: &[u8; 32]) -> Res<Self> {
        let (floors, tag) = Self::decode_fields(bytes, payload_version)?;
        // SEAM-13 INV-ID-12: floors whose MAC does not verify are never trusted (tamper evidence, §3.3)
        let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
        hmac::verify(&key, &mac_input(&floors.body())?, &tag)
            .map_err(|_| FloorError::Damaged("floor_mac does not verify"))?;
        Ok(floors)
    }

    /// Decodes the prior floors a verified `0x8010` rotation record carries ([`crate::node_ref`]): every rule of
    /// [`IdentityFloors::decode`] except the MAC, which is under the destroyed `MK`. Crate-private: only the rotation
    /// record's decoder calls it, and its result is trusted only after the new `MK`'s signature verifies
    /// ([`crate::node_ref::SignedNodeIdentityRef::verify`]).
    pub(crate) fn decode_carried(bytes: &[u8]) -> Res<Self> {
        Self::decode_fields(bytes, PAYLOAD_VERSION).map(|(f, _)| f)
    }

    /// The strict field decode; returns the floors and the unchecked `floor_mac`.
    fn decode_fields(bytes: &[u8], payload_version: u16) -> Res<(Self, [u8; 32])> {
        if payload_version != PAYLOAD_VERSION {
            return Err(FloorError::Damaged("payload_version is not 1"));
        }
        let value = nv_stx_dcbor::decode(bytes, nv_stx_dcbor::MAX_CAP)
            .map_err(|_| FloorError::Damaged("not one nvstx-dcbor-v1 item"))?;
        let DValue::Map(entries) = value else {
            return Err(FloorError::Damaged("the 0x8013 payload is not a map"));
        };
        let mut body = Vec::with_capacity(entries.len());
        let mut tag = None;
        for (k, v) in entries {
            let DValue::Uint(key) = k else {
                return Err(FloorError::Damaged("a key is not a uint"));
            };
            match key {
                K_FLOOR_MAC => tag = Some(v),
                K_NODE_ID..=K_ROLE_ADMISSION => body.push((key, v)),
                _ => return Err(FloorError::Damaged("an unknown key")),
            }
        }
        let get = |key: u64| body.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
        let need = |key: u64, what: &'static str| get(key).ok_or(FloorError::Damaged(what));

        let node_id = NodeId::from_bytes(bytes16(
            need(K_NODE_ID, "node_id is missing")?,
            "node_id is not a 16-byte bstr",
        )?)
        .map_err(|_| FloorError::Damaged("node_id is all-zero"))?;
        let cluster_id = get(K_CLUSTER_ID)
            .map(|v| {
                ClusterId::from_bytes(bytes16(v, "cluster_id is not a 16-byte bstr")?)
                    .map_err(|_| FloorError::Damaged("cluster_id is all-zero"))
            })
            .transpose()?;
        let key_epoch = KeyEpoch::new(uint(
            need(K_KEY_EPOCH, "key_epoch is missing")?,
            "key_epoch is not a uint",
        )?)
        .ok_or(FloorError::Damaged("key_epoch is 0"))?;
        let mk_fingerprint = NodeFingerprint::from_bytes(bytes32(
            need(K_MK_FINGERPRINT, "mk_fingerprint is missing")?,
            "mk_fingerprint is not a 32-byte bstr",
        )?);
        let development_epoch = DevelopmentEpoch::new(uint(
            need(K_DEVELOPMENT_EPOCH, "development_epoch is missing")?,
            "development_epoch is not a uint",
        )?)
        .ok_or(FloorError::Damaged("development_epoch is 0"))?;
        // the full decoded integer goes to from_code, never a narrowed one (256 would read as Production)
        let mode = NodeMode::from_code(uint(
            need(K_MODE, "mode is missing")?,
            "mode is not a uint",
        )?)
        .ok_or(FloorError::Damaged("mode is not a SEAM-19 §3.21 tag"))?;
        let trust_bundle_generation = get(K_TRUST_BUNDLE)
            .map(|v| {
                TrustBundleGeneration::new(uint(v, "trust_bundle_generation is not a uint")?)
                    .ok_or(FloorError::Damaged("trust_bundle_generation is 0"))
            })
            .transpose()?;
        let revocation_feed_generation = get(K_REVOCATION_FEED)
            .map(|v| {
                RevocationFeedGeneration::new(uint(v, "revocation_feed_generation is not a uint")?)
                    .ok_or(FloorError::Damaged("revocation_feed_generation is 0"))
            })
            .transpose()?;
        let DValue::Map(roles) = need(K_ROLE_ADMISSION, "role_admission is missing")? else {
            return Err(FloorError::Damaged("role_admission is not a map"));
        };
        let mut role_admission = BTreeMap::new();
        for (k, v) in roles {
            let code = u16::try_from(uint(k, "a role key is not a uint")?)
                .map_err(|_| FloorError::Damaged("a role code is out of range"))?;
            ServiceRole::from_code(code)
                .map_err(|_| FloorError::Damaged("a role code no ServiceRole has"))?;
            let g = AdmissionGeneration::new(uint(v, "an admission generation is not a uint")?)
                .ok_or(FloorError::Damaged("an admission generation is 0"))?;
            role_admission.insert(code, g);
        }
        let floors = IdentityFloors {
            node_id,
            cluster_id,
            key_epoch,
            mk_fingerprint,
            development_epoch,
            mode,
            trust_bundle_generation,
            revocation_feed_generation,
            role_admission,
        };
        let tag = bytes32(
            tag.as_ref()
                .ok_or(FloorError::Damaged("floor_mac is missing"))?,
            "floor_mac is not a 32-byte bstr",
        )?;
        Ok((floors, tag))
    }
}

/// `MAC_LABEL || 0x00 || dcbor(body)`.
fn mac_input(body: &[(DValue, DValue)]) -> Res<Vec<u8>> {
    let enc = nv_stx_dcbor::encode(&DValue::Map(body.to_vec()))
        .map_err(|_| FloorError::Damaged("not encodable"))?;
    let mut m = Vec::with_capacity(MAC_LABEL.len().saturating_add(1).saturating_add(enc.len()));
    m.extend_from_slice(MAC_LABEL);
    m.push(0);
    m.extend_from_slice(&enc);
    Ok(m)
}

fn mac(mac_key: &[u8; 32], body: &[(DValue, DValue)]) -> Res<[u8; 32]> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
    let tag = hmac::sign(&key, &mac_input(body)?);
    <[u8; 32]>::try_from(tag.as_ref()).map_err(|_| FloorError::Damaged("HMAC length"))
}

fn uint(v: &DValue, what: &'static str) -> Res<u64> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(FloorError::Damaged(what)),
    }
}

fn bytes16(v: &DValue, what: &'static str) -> Res<[u8; 16]> {
    match v {
        DValue::Bytes(b) => {
            <[u8; 16]>::try_from(b.as_slice()).map_err(|_| FloorError::Damaged(what))
        }
        _ => Err(FloorError::Damaged(what)),
    }
}

fn bytes32(v: &DValue, what: &'static str) -> Res<[u8; 32]> {
    match v {
        DValue::Bytes(b) => {
            <[u8; 32]>::try_from(b.as_slice()).map_err(|_| FloorError::Damaged(what))
        }
        _ => Err(FloorError::Damaged(what)),
    }
}

/// `None` may become `Some`; `Some` never becomes `None` or lower.
fn optional_step<T: Ord>(prev: Option<T>, next: Option<T>, field: FloorField) -> Res<()> {
    match (prev, next) {
        (Some(_), None) => Err(FloorError::Rollback { field }),
        (Some(p), Some(n)) if n < p => Err(FloorError::Rollback { field }),
        _ => Ok(()),
    }
}

/// The no-decrease rules between two consecutive floor states (SEAM-13 §3.3), used both when a load folds the journal's
/// records and before an advance writes one. `mode` may change freely here: its transitions are SEAM-19's (§3.21).
///
/// # Errors
/// [`FloorError::Rollback`] for a decrease or a removal, [`FloorError::Immutable`] for a changed immutable field.
pub fn check_step(prev: &IdentityFloors, next: &IdentityFloors) -> Res<()> {
    // SEAM-13 INV-ID-13: NodeId is immutable; a replacement card gets a new one and inherits no trust
    if next.node_id != prev.node_id {
        return Err(FloorError::Immutable {
            field: FloorField::NodeId,
        });
    }
    match (&prev.cluster_id, &next.cluster_id) {
        (Some(_), None) => {
            return Err(FloorError::Rollback {
                field: FloorField::ClusterId,
            });
        }
        (Some(p), Some(n)) if p != n => {
            return Err(FloorError::Immutable {
                field: FloorField::ClusterId,
            });
        }
        _ => {}
    }
    // SEAM-13 INV-ID-12: every generation and epoch is monotonic; a decrease keeps the node management-only
    if next.key_epoch < prev.key_epoch {
        return Err(FloorError::Rollback {
            field: FloorField::KeyEpoch,
        });
    }
    if next.key_epoch == prev.key_epoch && next.mk_fingerprint != prev.mk_fingerprint {
        return Err(FloorError::Immutable {
            field: FloorField::MkFingerprint,
        });
    }
    if next.key_epoch > prev.key_epoch && next.mk_fingerprint == prev.mk_fingerprint {
        // a new key epoch names a new MK (§3.5 rotation: the fingerprint changes, the NodeId does not)
        return Err(FloorError::Immutable {
            field: FloorField::MkFingerprint,
        });
    }
    if next.development_epoch < prev.development_epoch {
        return Err(FloorError::Rollback {
            field: FloorField::DevelopmentEpoch,
        });
    }
    optional_step(
        prev.trust_bundle_generation,
        next.trust_bundle_generation,
        FloorField::TrustBundleGeneration,
    )?;
    optional_step(
        prev.revocation_feed_generation,
        next.revocation_feed_generation,
        FloorField::RevocationFeedGeneration,
    )?;
    for (code, g) in &prev.role_admission {
        let field = FloorField::RoleAdmission(
            ServiceRole::from_code(*code)
                .map_err(|_| FloorError::Damaged("an unknown role code"))?,
        );
        match next.role_admission.get(code) {
            None => return Err(FloorError::Rollback { field }),
            Some(n) if n < g => return Err(FloorError::Rollback { field }),
            Some(_) => {}
        }
    }
    Ok(())
}

/// The floors against the mode record (SEAM-13 §3.3): a `development_epoch` above `epoch`, or a `mode` other than
/// `mode`, is a rollback. `(mode, epoch)` come from SEAM-19 record `0x8050`, or are `NEVER_ENTERED` when the journal
/// holds none (SEAM-19 §3.21).
///
/// # Errors
/// [`FloorError::Rollback`] naming the field.
pub fn check_mode(floors: &IdentityFloors, mode: NodeMode, epoch: DevelopmentEpoch) -> Res<()> {
    // SEAM-13 INV-ID-12: the development-epoch floor never exceeds the mode record's epoch
    if floors.development_epoch > epoch {
        return Err(FloorError::Rollback {
            field: FloorField::DevelopmentEpoch,
        });
    }
    if floors.mode != mode {
        return Err(FloorError::Rollback {
            field: FloorField::Mode,
        });
    }
    Ok(())
}

/// Applies `f` to a copy of `prev`, checks the step and returns the next floors with their payload bytes, or `None`
/// for the bytes when nothing changed (nothing to write). The one rule set for every writer: a single-record advance
/// and a later multi-record batch (console redeem, SEAM-19 §3.20) both use it.
///
/// # Errors
/// Whatever `f` returns, [`check_step`]'s refusals, and [`IdentityFloors::encode`]'s.
pub fn encode_next<F>(
    prev: &IdentityFloors,
    f: F,
    mac_key: &[u8; 32],
) -> Res<(IdentityFloors, Option<Vec<u8>>)>
where
    F: FnOnce(&mut IdentityFloors) -> Res<()>,
{
    let mut next = prev.clone();
    f(&mut next)?;
    check_step(prev, &next)?;
    if &next == prev {
        return Ok((next, None));
    }
    let bytes = next.encode(mac_key)?;
    Ok((next, Some(bytes)))
}

/// A crash-safe store of one card's floors (SEAM-13 §3.3). Not dyn-compatible (`advance` is generic); holders use the
/// concrete store.
pub trait FloorStore: Send + Sync {
    /// The current floors.
    ///
    /// # Errors
    /// [`FloorError::NotActivated`] on a card with no `MK` and no floors; [`FloorError::Rollback`] or
    /// [`FloorError::Damaged`] when the stored floors failed their checks (management-only, never a fresh node).
    fn load(&self) -> Res<IdentityFloors>;

    /// Applies `f`, rejects any decrease with `ID_FLOOR_ROLLBACK` before writing, and returns the new floors only
    /// after they are durable.
    ///
    /// A store may run `f` with its own lock held, so `f` must not call back into the store (a re-entrant call can
    /// deadlock). Compute what `f` needs before calling `advance`.
    ///
    /// # Errors
    /// As [`FloorStore::load`], plus [`encode_next`]'s refusals, [`FloorError::Unavailable`] and
    /// [`FloorError::OutcomeUnknown`].
    fn advance<F>(&self, f: F) -> Res<IdentityFloors>
    where
        F: FnOnce(&mut IdentityFloors) -> Res<()>;
}
