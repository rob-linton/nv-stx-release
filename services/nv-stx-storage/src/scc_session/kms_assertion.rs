//! S4.14 keys-list e2e: storage's CP-018 role mints the SEAM-14 `KmsAdminAssertion` of a cluster key route (SEAM-14
//! §3.20.1 "Minted by": `storage` hosting CP-018 for cluster authority; SEAM-13 §3.19.1 signing use `authz-assertion`;
//! nv-stx7's SEAM-14 owner rulings R2 and R3 of 16 November 2026).
//!
//! Only after `internal.auz.evaluate` decided `ALLOW`, and only when the request carried `kms_op` (field 5). Every
//! field of the payload is storage's own except the op, the op body's digest and the session ID, which the agent takes
//! from the verified session and the route it is about to send:
//!
//! - `principal_id`: the evaluated principal; `roles`: the names of the principal's own Active namespace bindings that
//!   grant the action on their own (never an agent claim); `session_id`: the verified session's;
//! - `authority`: cluster, the verified catalog's cluster (no cluster identity, no mint);
//! - `audience` and `member`: the `KeyAuthorityId` and deciding `KmsMemberId` storage's own KMS client learned in
//!   `HELLO_ACK` for this namespace (R2). A storage with no KMS client, or one whose session cannot be opened, does not
//!   mint (R3);
//! - `op`, `op_digest`: the request's field 5; `scope`: the evaluated `[tenant, namespace]`; no `approval_id`;
//! - `issued_at_ms`: the lower bound of storage's trusted-time reading (R3), so the KMS never sees it in its future;
//!   with no reading of quality qualified, nothing is minted unless the node is in development mode, where a
//!   test-clock reading is accepted (R3). `ttl_ms` is 30 000, and the reading's upper bound plus it must not pass the
//!   earlier of the leaf's and its CA's `notAfter` (INV-ID-49), else no mint;
//! - `nonce`: 16 bytes from the system CSPRNG.
//!
//! The signature is storage's own `svc` leaf key inside its key store, `x5chain` [leaf, issuing CA]
//! (`nv_stx_identity::signing::sign_authz_assertion`). Any refusal is [`NoMint`]; evaluate then answers `UNAVAILABLE`
//! (`AUZ_DEPENDENCY_UNAVAILABLE`, the route's 503), never an `ALLOW` without the assertion. Nothing here logs the
//! payload, the assertion or the principal: the caller logs the refusal's reason only.

use std::collections::BTreeSet;
use std::sync::Arc;

use nv_stx_auth::assertion::{self, AssertionScope, KmsAdminAssertion, NONCE_LEN};
use nv_stx_auth::authz_evaluate::{EvaluateRequest, KmsOp};
use nv_stx_auth::cluster_session::wire;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::signing;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{ClusterId, KeyAuthorityId, KmsMemberId};
use nv_stx_types::principal::AuthorityScope;

/// The assertion's lifetime (R3): 30 s, half SEAM-14's 60 s ceiling.
pub(crate) const TTL_MS: u64 = 30_000;

/// What the minter needs of this process: its signing leaf, its KMS client and its CSPRNG.
pub(crate) trait KmsMinter: Send + Sync {
    /// Signs `a`'s payload as an `authz-assertion` with storage's own `svc` leaf (COSE_Sign1 bytes).
    ///
    /// # Errors
    /// [`NoMint::Payload`] for a payload outside the CDDL; [`NoMint::Sign`] for the key store's or the COSE layer's
    /// refusal.
    fn sign(&self, a: &KmsAdminAssertion) -> Result<Vec<u8>, NoMint>;
    /// The earlier of the signing leaf's and its issuing CA's `notAfter`, Unix ms; `None` when unreadable.
    fn not_after_ms(&self) -> Option<u64>;
    /// The KMS authority and member storage's KMS client learned for `scope` (R2); `None` without a KMS client or a
    /// session.
    fn key_authority(&self, scope: &NamespaceScope) -> Option<(KeyAuthorityId, KmsMemberId)>;
    /// A fresh 16-byte nonce from the CSPRNG; `None` if the generator failed.
    fn nonce(&self) -> Option<[u8; NONCE_LEN]>;
}

/// Why no assertion was minted (logged by its [`NoMint::as_str`] only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoMint {
    /// No minter configured on this process (no signing leaf or no KMS client).
    NoMinter,
    /// No verified cluster identity.
    NoCluster,
    /// No KMS authority learned for the namespace (no KMS client, or its session is not open).
    NoKeyAuthority,
    /// No reading of quality qualified, outside development mode (R3).
    TimeUnqualified,
    /// The assertion would outlive the leaf or its CA, or their validity is unreadable (INV-ID-49).
    LeafTooShort,
    /// None of the principal's bindings grants the action on its own (no role to name).
    NoRole,
    /// The CSPRNG failed.
    Nonce,
    /// The payload is outside the CDDL.
    Payload,
    /// The key store or the COSE layer refused.
    Sign,
    /// The op is not the one the evaluated action authorizes ([`KEY_ACTION_OPS`]).
    OpNotForAction,
}

/// (S4.14) The one SEAM-22 §3.19 op each cluster key action authorizes. An `ALLOW` for an action mints only for its own
/// op: a key-route caller can never turn a read's grant (op `0x0228`) into a rotation (`0x0220`) or a revocation
/// (`0x0222`), whatever op the request names. An action outside the table mints nothing.
pub(crate) const KEY_ACTION_OPS: &[(&str, u16)] = &[
    (nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_LIST, 0x0228),
    (nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_GET, 0x0228),
    (nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_ROTATE, 0x0220),
    (nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_REVOKE, 0x0222),
    // (S4.10b2-1b; nv-stx7's SEAM-14 ruling Q3 (b)) the registration action alone mints for RegisterSecurityDomain
    (
        nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_SECURITY_DOMAINS_REGISTER,
        0x0201,
    ),
];

impl NoMint {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NoMinter => "no_minter",
            Self::NoCluster => "no_cluster_identity",
            Self::NoKeyAuthority => "no_kms_authority",
            Self::TimeUnqualified => "time_unqualified",
            Self::LeafTooShort => "leaf_expires_first",
            Self::NoRole => "no_role",
            Self::Nonce => "nonce",
            Self::Payload => "payload",
            Self::Sign => "sign",
            Self::OpNotForAction => "op_not_for_action",
        }
    }
}

/// The minted assertion for `rq`'s `kms` op (module docs), on `now` (storage's reading, any quality) and `cluster`;
/// `development` is this node's own mode (never a request field).
///
/// # Errors
/// [`NoMint`].
pub(crate) fn mint(
    minter: Option<&dyn KmsMinter>,
    rq: &EvaluateRequest,
    kms: &KmsOp,
    roles: BTreeSet<String>,
    cluster: Option<ClusterId>,
    now: Option<&wire::ServedTime>,
    development: bool,
) -> Result<Vec<u8>, NoMint> {
    // SEAM-14 INV-AUZ-22: the assertion authorizes exactly the op of the action storage decided, never another
    if !KEY_ACTION_OPS
        .iter()
        .any(|(a, op)| *a == rq.action.as_str() && *op == kms.op)
    {
        return Err(NoMint::OpNotForAction);
    }
    let minter = minter.ok_or(NoMint::NoMinter)?;
    let cluster = cluster.ok_or(NoMint::NoCluster)?;
    // SEAM-14 OD-AUZ-05: (R3) issued_at on storage's trusted time; with no qualified reading nothing is minted, except
    // in development mode, where the test clock's reading stands in
    let now = now
        .filter(|t| {
            t.quality == wire::QUALITY_QUALIFIED
                || (development && t.quality == wire::QUALITY_TEST_CLOCK)
        })
        .ok_or(NoMint::TimeUnqualified)?;
    let scope = NamespaceScope {
        tenant: rq.tenant,
        namespace: rq.namespace,
    };
    // SEAM-14 OD-AUZ-27: (R2) the audience and member from storage's own KMS client HELLO, never configured or asked
    let (authority_id, member) = minter.key_authority(&scope).ok_or(NoMint::NoKeyAuthority)?;
    // SEAM-13 INV-ID-49: the assertion never outlives the leaf (or its CA) that signs it, judged on the latest the
    // present may be
    let not_after = minter.not_after_ms().ok_or(NoMint::LeafTooShort)?;
    if now.upper_ms.saturating_add(TTL_MS) > not_after {
        return Err(NoMint::LeafTooShort);
    }
    if roles.is_empty() {
        return Err(NoMint::NoRole);
    }
    let a = KmsAdminAssertion {
        principal_id: rq.principal,
        roles,
        session_id: kms.session_id,
        authority: AuthorityScope::Cluster(cluster),
        audience: assertion::audience_for(&authority_id),
        op: kms.op,
        op_digest: kms.op_digest,
        scope: AssertionScope::Namespace(scope),
        approval_id: None,
        issued_at_ms: now.lower_ms,
        ttl_ms: TTL_MS,
        nonce: minter.nonce().ok_or(NoMint::Nonce)?,
        member,
    };
    minter.sign(&a)
}

/// The product minter: storage's `svc` leaf key in its role key store, its chain's leaf and issuing CA, and its data-KMS
/// client.
pub(crate) struct ProductMinter {
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    key_name: &'static str,
    leaf: Vec<u8>,
    ca: Vec<u8>,
    keys: nv_stx_kms_client::KeyProviderHandle,
}

impl core::fmt::Debug for ProductMinter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProductMinter")
            .field("leaf_len", &self.leaf.len())
            .field("kms", &self.keys.status().as_str())
            .finish_non_exhaustive()
    }
}

impl ProductMinter {
    /// The minter over key `key_name` of `store`, whose chain is `chain` (DER, leaf first, then its issuing CA), with the
    /// KMS client `keys`. `None` without a KMS client (R3: no `KeyAuthorityId` can be learned) or without exactly a leaf
    /// and its issuing CA.
    pub(crate) fn new(
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
        key_name: &'static str,
        chain: &[Vec<u8>],
        keys: nv_stx_kms_client::KeyProviderHandle,
    ) -> Option<Self> {
        if matches!(keys, nv_stx_kms_client::KeyProviderHandle::Absent) {
            return None;
        }
        let [leaf, ca, ..] = chain else {
            return None;
        };
        Some(Self {
            store,
            key_name,
            leaf: leaf.clone(),
            ca: ca.clone(),
            keys,
        })
    }
}

impl crate::scc_metadata::security_domain_registration::RegistrationSource for ProductMinter {
    fn own_leaf(&self) -> &[u8] {
        &self.leaf
    }
    fn key_authority_ref(
        &self,
        scope: &NamespaceScope,
    ) -> Option<(nv_stx_types::profile::KeyAuthorityRef, KmsMemberId)> {
        match &self.keys {
            // (nv-stx7's SEAM-15 condition Q4 (b)) the current session's HELLO_ACK values only
            nv_stx_kms_client::KeyProviderHandle::Present(p) => p.key_authority_ref(scope).ok(),
            _ => None,
        }
    }
}

impl KmsMinter for ProductMinter {
    fn sign(&self, a: &KmsAdminAssertion) -> Result<Vec<u8>, NoMint> {
        let payload = assertion::payload_value(a).map_err(|_| NoMint::Payload)?;
        signing::sign_authz_assertion(&*self.store, self.key_name, &self.leaf, &self.ca, &payload)
            .map_err(|_| NoMint::Sign)
    }
    fn not_after_ms(&self) -> Option<u64> {
        Some(signing::not_after_ms(&self.leaf)?.min(signing::not_after_ms(&self.ca)?))
    }
    fn key_authority(&self, scope: &NamespaceScope) -> Option<(KeyAuthorityId, KmsMemberId)> {
        match &self.keys {
            nv_stx_kms_client::KeyProviderHandle::Present(p) => p.key_authority(scope).ok(),
            _ => None,
        }
    }
    fn nonce(&self) -> Option<[u8; NONCE_LEN]> {
        use aws_lc_rs::rand::SecureRandom as _;
        let mut n = [0u8; NONCE_LEN];
        aws_lc_rs::rand::SystemRandom::new().fill(&mut n).ok()?;
        Some(n)
    }
}

#[cfg(test)]
pub(crate) mod tests;
