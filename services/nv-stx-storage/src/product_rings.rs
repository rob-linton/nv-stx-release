//! S1.23 P3b-2 S3: the rings a product start installed (P9, [`crate::product_start`] step 3) as the product META host's
//! ports, mirroring what the bed builds from its file (CP-019's `BedConfigSource`), with the product's inputs:
//! - `s3-credential-seal` (SEAM-13 §3.19, SEAM-14 §3.8): [`CredentialSealRing`], the `SecretOpener` over the `Active`
//!   and `VerifyOnly` members and the `SecretSealer` over the `Active` member alone (none: every seal is refused, never
//!   a `VerifyOnly` fallback);
//! - `cp019-token-root` (SEAM-03 §3.10): [`TokenRoot`], CP-019's `TokenRootRing`, each member's state mapped from
//!   SEAM-13's `RingKeyState`; `active` names the `Active` member (none: no token is sealed).
//!
//! A `Retired` member opens nothing: it is never handed to the credential opener or sealer, and the token root reports
//! it `Retired`, which CP-019's `TokenSealer` neither seals nor opens with. The installed rings are moved in, so the key
//! bytes are held once, zeroized on drop.
// SEAM-13 INV-ID-14: ring key bytes are never rendered (no Debug of a member) and never copied out of these types

use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, RingSecretSealer};
use nv_stx_auth::s3cred::{SECRET_LEN, SealedSecret, SecretOpener, SecretSealer};
use nv_stx_cp_019_tikv_metadata::token_seal::{self, RingKey, TokenRootRing};
use nv_stx_identity::secrets::{RingInstall, RingKeyState, RingPurpose, RingScope};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::CredentialId;
use zeroize::Zeroizing;

/// The two cluster rings of a product start, as the META host's ports.
pub(crate) struct ProductRings {
    pub(crate) seal: CredentialSealRing,
    pub(crate) token_root: TokenRoot,
}

/// The `s3-credential-seal` ring: opener and sealer.
pub(crate) struct CredentialSealRing {
    opener: RingSecretOpener,
    sealer: RingSecretSealer,
    /// (S3.6 slice 2) Whether the delivery held an `Active` member, so the sealer seals at all.
    active: bool,
}

impl CredentialSealRing {
    /// (S3.6 slice 2) Whether new secrets can be sealed: the ring holds an `Active` member (never a `VerifyOnly` one).
    pub(crate) fn has_active(&self) -> bool {
        self.active
    }
}

/// The `cp019-token-root` ring: `(key_id, state, not_after_ms, key)` per member, and the `Active` member's ID.
pub(crate) struct TokenRoot {
    members: Vec<(u32, token_seal::RingKeyState, u64, Zeroizing<[u8; 32]>)>,
    active: Option<u32>,
}

/// SEAM-13's member state as CP-019's token root reads it (CP-019's type mirrors SEAM-13's, OD-MD-29).
fn token_state(s: RingKeyState) -> token_seal::RingKeyState {
    match s {
        RingKeyState::Active => token_seal::RingKeyState::Active,
        RingKeyState::VerifyOnly => token_seal::RingKeyState::VerifyOnly,
        RingKeyState::Retired => token_seal::RingKeyState::Retired,
    }
}

impl ProductRings {
    /// The rings of `installed` (the start's, `s3-credential-seal` and `cp019-token-root`, both cluster-scoped).
    ///
    /// # Errors
    /// The `identity.store.secret_rings` key that refuses: a ring missing, given twice or not cluster-scoped, or a key
    /// the AEAD refuses. The start maps it to 78.
    pub(crate) fn from_installed(installed: Vec<RingInstall>) -> Result<Self, String> {
        let mut seal = None;
        let mut token_root = None;
        for install in installed {
            let ring = match install {
                RingInstall::Advanced(r) | RingInstall::Unchanged(r) => r,
            };
            let key = match ring.purpose {
                RingPurpose::S3CredentialSeal => "identity.store.secret_rings.s3_credential_seal",
                RingPurpose::Cp019TokenRoot => "identity.store.secret_rings.cp019_token_root",
            };
            // SEAM-14 OD-AUZ-29: one cluster ring per purpose; `holds_ring` answers for every scope from it
            if ring.scope != RingScope::Cluster {
                return Err(format!("{key}: not a cluster ring"));
            }
            match ring.purpose {
                RingPurpose::S3CredentialSeal => {
                    if seal.is_some() {
                        return Err(format!("{key}: delivered twice"));
                    }
                    // SEAM-14 INV-AUZ-42: new secrets are sealed by the Active member alone
                    let active = ring
                        .keys
                        .iter()
                        .find(|k| k.state == RingKeyState::Active)
                        .map(|k| (k.key_id, k.secret.clone()));
                    // Active and VerifyOnly members open; a Retired one opens nothing (SEAM-13 §3.19)
                    let members = ring
                        .keys
                        .into_iter()
                        .filter(|k| k.state != RingKeyState::Retired)
                        .map(|k| (k.key_id, k.secret));
                    seal = Some(CredentialSealRing {
                        active: active.is_some(),
                        opener: RingSecretOpener::new(members)
                            .map_err(|_| format!("{key}: not a usable ring"))?,
                        sealer: RingSecretSealer::new(active)
                            .map_err(|_| format!("{key}: the Active member is not a usable key"))?,
                    });
                }
                RingPurpose::Cp019TokenRoot => {
                    if token_root.is_some() {
                        return Err(format!("{key}: delivered twice"));
                    }
                    let active = ring
                        .keys
                        .iter()
                        .find(|k| k.state == RingKeyState::Active)
                        .map(|k| k.key_id);
                    let members = ring
                        .keys
                        .into_iter()
                        .map(|k| (k.key_id, token_state(k.state), k.not_after_ms, k.secret))
                        .collect();
                    token_root = Some(TokenRoot { members, active });
                }
            }
        }
        Ok(Self {
            seal: seal.ok_or("identity.store.secret_rings.s3_credential_seal: not delivered")?,
            token_root: token_root
                .ok_or("identity.store.secret_rings.cp019_token_root: not delivered")?,
        })
    }
}

impl SecretOpener for CredentialSealRing {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        // SEAM-14 INV-AUZ-41 OD-AUZ-29: (0.28) forwarded to the delivered ring, never a default; a ring whose members
        // are all Retired holds none, so every key answers 503 alike
        self.opener.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.opener.open(scope, credential_id, sealed)
    }
}

impl SecretSealer for CredentialSealRing {
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError> {
        // SEAM-14 INV-AUZ-42: the Active member only; none delivered refuses
        self.sealer.seal_active(scope, credential_id, secret)
    }
}

/// P3b-2 S5: the one delivery shared by the product META host's adapter (its opener and token-root ports) and the
/// product exec server (`exec::source::ProductSource`): one `Arc`, so the key bytes are held once in the process.
#[derive(Clone)]
pub(crate) struct SharedRings(pub(crate) std::sync::Arc<ProductRings>);

impl SecretOpener for SharedRings {
    fn holds_ring(&self, scope: NamespaceScope) -> bool {
        self.0.seal.holds_ring(scope)
    }

    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.0.seal.open(scope, credential_id, sealed)
    }
}

/// (S3.6 slice 2) The same delivery's sealer, for the SCC tenant user create (`scc_metadata::tenant_user`): one `Arc`,
/// the key bytes still held once.
impl SecretSealer for SharedRings {
    fn seal_active(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        secret: &[u8; SECRET_LEN],
    ) -> Result<SealedSecret, AuthError> {
        self.0.seal.seal_active(scope, credential_id, secret)
    }
}

impl TokenRootRing for SharedRings {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.0.token_root.key(key_id)
    }

    fn active(&self) -> Option<u32> {
        self.0.token_root.active()
    }
}

// SEAM-03 OD-MD-18: the product's `cp019-token-root`, delivered by SEAM-13 §3.19 (P9) instead of the bed's key files
impl TokenRootRing for TokenRoot {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.members.iter().find(|(id, ..)| *id == key_id).map(
            |(_, state, not_after_ms, secret)| RingKey {
                secret,
                state: *state,
                not_after_ms: *not_after_ms,
            },
        )
    }

    fn active(&self) -> Option<u32> {
        self.active
    }
}
