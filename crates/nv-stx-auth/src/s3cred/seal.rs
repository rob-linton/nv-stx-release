//! `sealed_secret` AEAD (SEAM-14 0.8 §3.8; OD-AUZ-02 (a)): AES-256-GCM under a member of the SEAM-13 §3.19 ring
//! `s3-credential-seal`, `key_id` selecting the member.
//!
//! **Dev-only test credentials in this slice; no production-custody claim.** The ring keys are whatever the host
//! hands to [`RingSecretOpener`] and [`seal_secret`]. Delivery of the production ring (the SEAM-13 §3.19 HPKE envelope
//! to `storage/q/cp-019`) and the ring states (`Active` seals and opens, `VerifyOnly` only opens, `Retired` neither)
//! are the host's, and arrive with ring delivery. The host passes only `Active` and `VerifyOnly` members to the opener
//! and seals only with the `Active` one.
//!
//! The AAD binds the record, so a sealed secret copied into another record, namespace or tenant does not open:
//! `"nvstx-s3cred-seal-v1"` (20 bytes) ‖ tenant (16) ‖ namespace (16) ‖ credential_id (16) ‖ key_id (u32 BE) =
//! 72 bytes.

use std::collections::BTreeMap;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SecureRandom;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::CredentialId;
use zeroize::Zeroizing;

use super::{AuthError, SECRET_LEN, SealedSecret, SecretOpener, SecretSealer};

/// The AAD domain label.
pub const SEAL_AAD_LABEL: &[u8; 20] = b"nvstx-s3cred-seal-v1";
/// AAD length: label, tenant, namespace, credential and key ID.
pub const SEAL_AAD_LEN: usize = 72;

/// The AAD of one record's sealed secret.
pub fn seal_aad(
    scope: NamespaceScope,
    credential_id: CredentialId,
    key_id: u32,
) -> [u8; SEAL_AAD_LEN] {
    let mut aad = [0u8; SEAL_AAD_LEN];
    let parts: [&[u8]; 5] = [
        SEAL_AAD_LABEL,
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        credential_id.as_bytes(),
        &key_id.to_be_bytes(),
    ];
    let mut at = 0;
    for p in parts {
        if let Some(dst) = aad.get_mut(at..at + p.len()) {
            dst.copy_from_slice(p);
        }
        at += p.len();
    }
    aad
}

fn gcm_key(key: &[u8; 32]) -> Result<LessSafeKey, AuthError> {
    // SEAM-15 OD-KEY-23: the AES-256-GCM key schedule lives in aws-lc's heap, outside any locked arena.
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| AuthError::DependencyUnavailable)
}

/// Seal a 30-byte secret for one record under ring member `key_id`, with a fresh nonce from `rng` (the OS-backed
/// `SystemRandom` in production).
///
/// # Errors
/// [`AuthError::DependencyUnavailable`] if the key or the random source fails.
pub fn seal_secret(
    key: &[u8; 32],
    key_id: u32,
    scope: NamespaceScope,
    credential_id: CredentialId,
    secret: &[u8; SECRET_LEN],
    rng: &dyn SecureRandom,
) -> Result<SealedSecret, AuthError> {
    seal_with(&gcm_key(key)?, key_id, scope, credential_id, secret, rng)
}

fn seal_with(
    key: &LessSafeKey,
    key_id: u32,
    scope: NamespaceScope,
    credential_id: CredentialId,
    secret: &[u8; SECRET_LEN],
    rng: &dyn SecureRandom,
) -> Result<SealedSecret, AuthError> {
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| AuthError::DependencyUnavailable)?;
    let mut ct = *secret;
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(seal_aad(scope, credential_id, key_id)),
            &mut ct,
        )
        .map_err(|_| AuthError::DependencyUnavailable)?;
    let mut t = [0u8; 16];
    t.copy_from_slice(tag.as_ref());
    Ok(SealedSecret {
        key_id,
        nonce,
        ct,
        tag: t,
    })
}

/// A [`SecretOpener`] over the ring members the host supplies (see the module note on ring states).
pub struct RingSecretOpener {
    keys: BTreeMap<u32, LessSafeKey>,
}

impl RingSecretOpener {
    /// An opener over `(key_id, key)` members; the key bytes are dropped (and zeroized) after the schedule is built.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if a key is rejected.
    pub fn new(
        members: impl IntoIterator<Item = (u32, Zeroizing<[u8; 32]>)>,
    ) -> Result<Self, AuthError> {
        let mut keys = BTreeMap::new();
        for (id, k) in members {
            keys.insert(id, gcm_key(&k)?);
        }
        Ok(Self { keys })
    }
}

impl SecretOpener for RingSecretOpener {
    /// A single cluster ring: held iff it has at least one member, whatever `scope` is. Namespace rings arrive with
    /// ring delivery and must answer per scope then. An empty ring (`RingSecretOpener::new([])`) holds nothing.
    fn holds_ring(&self, _scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) the step-3a condition; an empty ring answers every key 503 alike
        !self.keys.is_empty()
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        // SEAM-14 INV-AUZ-18: the AAD binds tenant, namespace and credential; a secret moved to another record fails.
        // A member this ring lacks is the generation-skew residual (§3.8): 503, never the integrity answer.
        let key = self
            .keys
            .get(&sealed.key_id)
            .ok_or(AuthError::DependencyUnavailable)?;
        let mut buf = Zeroizing::new(sealed.ct);
        key.open_in_place_separate_tag(
            Nonce::assume_unique_for_key(sealed.nonce),
            Aad::from(seal_aad(scope, credential_id, sealed.key_id)),
            &sealed.tag,
            &mut buf[..],
        )
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) the member is held and the AEAD fails: a fault confined to this record,
        // answered exactly like an unknown key (the host raises the alarm)
        .map_err(|_| AuthError::SealIntegrity)?;
        Ok(buf)
    }
}

/// A [`SecretSealer`] over the ring's one `Active` member, or none. It holds only that member (a `VerifyOnly` member
/// never seals), and with none every seal is refused.
pub struct RingSecretSealer {
    active: Option<(u32, LessSafeKey)>,
    rng: aws_lc_rs::rand::SystemRandom,
}

impl RingSecretSealer {
    /// A sealer over the `Active` member `(key_id, key)`, or `None` when the host holds no `Active` member; the key
    /// bytes are dropped (and zeroized) after the schedule is built.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the key is rejected.
    pub fn new(active: Option<(u32, Zeroizing<[u8; 32]>)>) -> Result<Self, AuthError> {
        let active = match active {
            Some((id, k)) => Some((id, gcm_key(&k)?)),
            None => None,
        };
        Ok(Self {
            active,
            rng: aws_lc_rs::rand::SystemRandom::new(),
        })
    }
}

impl SecretSealer for RingSecretSealer {
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError> {
        // SEAM-14 INV-AUZ-42: a secret is stored only sealed, by the Active member alone; none held is a refusal, never
        // a VerifyOnly fallback
        let (key_id, key) = self
            .active
            .as_ref()
            .ok_or(AuthError::DependencyUnavailable)?;
        seal_with(key, *key_id, scope, credential_id, secret, &self.rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> NamespaceScope {
        NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap(),
        }
    }

    /// The sealer's output opens with the same member under the same record, and not under another credential.
    #[test]
    fn the_active_sealer_round_trips_through_the_opener_and_binds_the_record() {
        let cred = CredentialId::from_bytes([3; 16]).unwrap();
        let other = CredentialId::from_bytes([4; 16]).unwrap();
        let sealer = RingSecretSealer::new(Some((9, Zeroizing::new([7u8; 32])))).unwrap();
        let sealed = sealer
            .seal_active(scope(), cred, &[5u8; SECRET_LEN])
            .unwrap();
        assert_eq!(sealed.key_id, 9);
        let opener = RingSecretOpener::new([(9, Zeroizing::new([7u8; 32]))]).unwrap();
        assert_eq!(
            *opener.open(scope(), cred, &sealed).unwrap(),
            [5u8; SECRET_LEN]
        );
        assert!(matches!(
            opener.open(scope(), other, &sealed),
            Err(AuthError::SealIntegrity)
        ));
    }

    /// No Active member: every seal is refused.
    #[test]
    fn a_sealer_without_an_active_member_refuses() {
        let cred = CredentialId::from_bytes([3; 16]).unwrap();
        let sealer = RingSecretSealer::new(None).unwrap();
        assert!(matches!(
            sealer.seal_active(scope(), cred, &[5u8; SECRET_LEN]),
            Err(AuthError::DependencyUnavailable)
        ));
    }

    /// (0.28) An empty ring holds nothing; a ring with one member holds the (single, cluster) ring for every scope.
    #[test]
    fn an_empty_ring_is_not_held_and_one_member_is() {
        let scope = NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap(),
            namespace: nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap(),
        };
        let empty = RingSecretOpener::new([]).unwrap();
        assert!(!empty.holds_ring(scope));
        let one = RingSecretOpener::new([(1, Zeroizing::new([7u8; 32]))]).unwrap();
        assert!(one.holds_ring(scope));
    }
}
