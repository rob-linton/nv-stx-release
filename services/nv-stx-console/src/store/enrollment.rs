//! The enrollment families of the console store (WP-D0-10 slice 2): `device_authorization` (SEAM-23 §3.4, §3.4.7)
//! and `registered_device` (§3.15.1). JSON payloads (serde, `deny_unknown_fields`); IDs, keys and digests as their
//! text or lowercase hex forms. The `device_code` is never stored, only its SHA-256 (§3.4.4).

use serde::{Deserialize, Serialize};

use super::{REC_DEVICE_AUTHORIZATION, REC_REGISTERED_DEVICE};

/// §3.4.7's states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthState {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
    Redeemed,
}

/// One device authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceAuthorization {
    /// `dz_…`.
    pub(crate) id: String,
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The card's `MK` SubjectPublicKeyInfo (P-256), hex.
    pub(crate) mk_spki_hex: String,
    /// The request nonce (32 B), hex.
    pub(crate) request_nonce_hex: String,
    /// The generation the console accepted: the card's `binding_floor` + 1 (§3.4.2).
    pub(crate) binding_generation: u64,
    /// `nvfp1:` display form, recomputed by the console.
    pub(crate) fingerprint: String,
    /// The card's ceiling.
    pub(crate) requested_actions: Vec<String>,
    /// `XXXX-XXXX`.
    pub(crate) user_code: String,
    /// SHA-256 of the `device_code`, hex.
    pub(crate) device_code_sha256_hex: String,
    /// Unix milliseconds (the console's system clock; no SEAM-06 trusted time yet).
    pub(crate) created_unix_ms: u64,
    /// Unix milliseconds.
    pub(crate) expires_unix_ms: u64,
    /// §3.4.7.
    pub(crate) state: AuthState,
    /// Set at approval.
    pub(crate) delegated_actions: Vec<String>,
    /// The approving administrator, `pr_…`.
    pub(crate) approved_by: Option<String>,
    /// Fingerprint mismatches at approval (three expire it, §3.4.6).
    pub(crate) failed_approvals: u32,
    /// The highest redeem `poll_seq` accepted.
    pub(crate) last_poll_seq: u64,
    /// When it was redeemed, Unix milliseconds.
    pub(crate) redeemed_unix_ms: Option<u64>,
}

/// One registered device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisteredDevice {
    /// `nd_…`.
    pub(crate) node_id: String,
    /// The card's `MK` SPKI, hex.
    pub(crate) mk_spki_hex: String,
    /// `nvfp1:…`.
    pub(crate) fingerprint: String,
    pub(crate) binding_generation: u64,
    pub(crate) credential_generation: u64,
    pub(crate) delegation_revision: u64,
    pub(crate) delegated_actions: Vec<String>,
    /// `registered` (the only state slice 2 writes).
    pub(crate) state: String,
    /// The authorization it was redeemed from, `dz_…`.
    pub(crate) device_authorization_id: String,
    /// Unix milliseconds.
    pub(crate) registered_unix_ms: u64,
}

/// A record of an enrollment batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rec {
    Authorization(DeviceAuthorization),
    Device(RegisteredDevice),
}

impl Rec {
    pub(crate) fn encode(&self) -> Option<(u16, Vec<u8>)> {
        match self {
            Self::Authorization(a) => Some((REC_DEVICE_AUTHORIZATION, serde_json::to_vec(a).ok()?)),
            Self::Device(d) => Some((REC_REGISTERED_DEVICE, serde_json::to_vec(d).ok()?)),
        }
    }

    pub(crate) fn decode(record_type: u16, payload: &[u8]) -> Option<Self> {
        match record_type {
            REC_DEVICE_AUTHORIZATION => serde_json::from_slice(payload)
                .ok()
                .map(Self::Authorization),
            REC_REGISTERED_DEVICE => serde_json::from_slice(payload).ok().map(Self::Device),
            _ => None,
        }
    }
}

/// The enrollment state the journal replays to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Enrollment {
    pub(crate) authorizations: Vec<DeviceAuthorization>,
    pub(crate) devices: Vec<RegisteredDevice>,
}

impl Enrollment {
    /// Upserts `r` (authorizations by `id`, devices by `node_id`).
    pub(crate) fn apply(&mut self, r: Rec) {
        match r {
            Rec::Authorization(a) => {
                if let Some(slot) = self.authorizations.iter_mut().find(|x| x.id == a.id) {
                    *slot = a;
                } else {
                    self.authorizations.push(a);
                }
            }
            Rec::Device(d) => {
                if let Some(slot) = self.devices.iter_mut().find(|x| x.node_id == d.node_id) {
                    *slot = d;
                } else {
                    self.devices.push(d);
                }
            }
        }
    }

    /// The authorization `id`.
    pub(crate) fn authorization(&self, id: &str) -> Option<&DeviceAuthorization> {
        self.authorizations.iter().find(|a| a.id == id)
    }

    /// The registered device `node_id`.
    pub(crate) fn device(&self, node_id: &str) -> Option<&RegisteredDevice> {
        self.devices.iter().find(|d| d.node_id == node_id)
    }
}

/// Why a [`super::ConsoleStore::transact`] failed.
#[derive(Debug)]
pub(crate) enum TxnError<E> {
    /// The transaction's own refusal; nothing written.
    Refused(E),
    /// The store's.
    Store(nv_stx_auth::local::StoreError),
}
