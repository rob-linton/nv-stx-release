//! SEAM-24 §3.8 `ObjectReceipt` and the input of its §3.9.3 `binding_mac`. In S4.18 T2-1 the kernel itself issues the
//! MAC when it writes a repository object for CP-005 (ruling R4, the loopback put), under a key only the kernel holds;
//! this module builds the MAC's canonical input and compares, and the caller supplies the MAC ([`ReceiptMac`]).
//!
//! The input binds a receipt to its scope, so it cannot move between namespaces, repositories, attempts or checkpoints
//! (§3.9.3): `"nvstx-bak-receipt-v1"` ‖ namespace [16] ‖ repository [16] ‖ attempt [16] ‖ seq u64 ‖ key_len u32 ‖ key
//! ‖ size u64 ‖ sha256 [32] ‖ dest_version_id (u8 0, or u8 1 ‖ len u32 ‖ bytes); integers big-endian.

use nv_stx_types::id::{BackupAttemptId, NamespaceId, RepositoryId};

use crate::destination::{DurabilityClass, ObjectLockMode};

/// The MAC input's domain (SEAM-24 §3.9.3 `"nvstx-bak-receipt-v1"`).
pub const DOMAIN: &[u8] = b"nvstx-bak-receipt-v1";

/// One stored repository object, as the destination acknowledged it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectReceipt {
    /// The key under the repository root (§3.10.1).
    pub key: String,
    /// Stored bytes.
    pub size: u64,
    /// SHA-256 of the stored bytes.
    pub sha256: [u8; 32],
    /// The destination's version ID, when it versions.
    pub dest_version_id: Option<String>,
    /// The destination's ETag (never a checksum, §3.9.3).
    pub etag: String,
    /// Absolute retention, only with qualified time (§3.10.1).
    pub retain_until_ms: Option<u64>,
    /// The object's lock mode, when locked.
    pub lock_mode: Option<ObjectLockMode>,
    /// The durability boundary the receipt was issued after (§3.9.3).
    pub durability: DurabilityClass,
    /// The kernel's MAC over [`mac_input`].
    pub binding_mac: [u8; 32],
}

/// What a receipt is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptScope {
    /// The ticket's namespace.
    pub namespace: NamespaceId,
    /// The policy's repository.
    pub repository: RepositoryId,
    /// The ticket's attempt.
    pub attempt: BackupAttemptId,
    /// The checkpoint's seq.
    pub seq: u64,
}

/// The MAC the kernel issues and checks (HMAC-SHA-256 under its own key, from the workspace crypto provider).
pub trait ReceiptMac {
    /// The MAC of `input`.
    fn mac(&self, input: &[u8]) -> [u8; 32];
}

/// The canonical MAC input of one object's receipt in `scope` (module docs).
#[must_use]
pub fn mac_input(
    scope: &ReceiptScope,
    key: &str,
    size: u64,
    sha256: &[u8; 32],
    dest_version_id: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + 128 + key.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(scope.namespace.as_bytes());
    out.extend_from_slice(scope.repository.as_bytes());
    out.extend_from_slice(scope.attempt.as_bytes());
    out.extend_from_slice(&scope.seq.to_be_bytes());
    push_str(&mut out, key);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(sha256);
    match dest_version_id {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            push_str(&mut out, v);
        }
    }
    out
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    // a length over u32 cannot be a repository key or version ID; saturating keeps the input total, never ambiguous for
    // anything a destination stores
    out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Whether `got` is `mac`'s MAC of `input`, compared in constant time.
#[must_use]
pub fn mac_matches(mac: &dyn ReceiptMac, input: &[u8], got: &[u8; 32]) -> bool {
    let want = mac.mac(input);
    want.iter().zip(got).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

impl ObjectReceipt {
    /// This receipt's MAC input in `scope`.
    #[must_use]
    pub fn mac_input(&self, scope: &ReceiptScope) -> Vec<u8> {
        mac_input(
            scope,
            &self.key,
            self.size,
            &self.sha256,
            self.dest_version_id.as_deref(),
        )
    }

    /// Whether this receipt's `binding_mac` is `mac`'s for `scope`.
    #[must_use]
    pub fn mac_valid(&self, scope: &ReceiptScope, mac: &dyn ReceiptMac) -> bool {
        mac_matches(mac, &self.mac_input(scope), &self.binding_mac)
    }
}
