//! Signing use `authz-assertion`: the signer check nv-stx-kms runs on every SEAM-14 `KmsAdminAssertion` (SEAM-13 §3.2
//! `src/signing.rs`, §3.19.1; INV-ID-49; CT-ID-52; WP-D3-14 task 6 slice 3a).
//!
//! The assertion is an untagged `nvstx-dcbor-v1` COSE_Sign1 (SEAM-02 §3.16b): ES256, protected content type
//! [`CONTENT_TYPE`], `x5chain` = [signer leaf DER, its `svc` issuing CA DER], external_aad empty, at most
//! [`ASSERTION_CAP`] bytes. [`verify_authz_assertion`] runs §3.19.1's steps in order, and the first failure wins:
//!
//! 1. trusted time: none is SEAM-14 `AUZ_TIME_UNTRUSTED` (§3.19.1), before anything is read;
//! 0. then the object parses as such a COSE_Sign1 (alg ES256, content type [`CONTENT_TYPE`]); otherwise
//!    `ID_KEY_POSSESSION_FAILED`, the code of the signature step, because nothing that does not parse can verify
//!    (a choice: §3.19.1 names no step for an unparseable object); nothing read here is trusted yet;
//! 2. §3.15 check 1: `x5chain` holds exactly the leaf and one issuing CA, the CA is one of the KMS's current `svc`
//!    issuing CAs ([`SignerEnv::svc_issuing_cas`]), and the leaf chains to that CA (`ID_CERT_CHAIN_INVALID`);
//! 3. check 2: the leaf and its issuing CA are inside their validity at now (`ID_CERT_EXPIRED`). webpki checks the
//!    leaf's window but never a trust anchor's, so the matched CA's `notBefore`/`notAfter` are read and checked here;
//! 4. check 3: the leaf's trust domain and cluster are the KMS's own; a production KMS passes `prod`, so every
//!    `dev-*` leaf is refused (INV-ID-17; `ID_TRUST_DOMAIN_MISMATCH`);
//! 5. check 4: the role per INV-ID-49: `agent` with this card's `node_id` for [`SignerAuthority::Node`], `storage` for
//!    [`SignerAuthority::Cluster`], unqualified, anything else `ID_ROLE_MISMATCH`;
//! 6. the leaf's serial, admission lineage (SAN URI 2) and node are unrevoked at the feed generation
//!    (`ID_ADMISSION_REVOKED`); no feed configured, or a feed older than `identity.feed.max_staleness_s`, refuses
//!    (`ID_REVOCATION_FEED_STALE`, §3.16 rule 3; XO: fail closed, a stand-in feed only in tests);
//! 7. the COSE signature verifies with the leaf key (`ID_KEY_POSSESSION_FAILED`); only then is the payload decoded.
//!
//! The authority a check applies is the caller's, from the request's op (SEAM-22 §3.19 table), never read from the
//! unverified payload; the payload's own `authority` is then held equal to it by SEAM-14's payload check. After the
//! payload is decoded, [`VerifiedAssertion::check_lifetime`] refuses an assertion whose expiry exceeds the earlier of
//! its leaf's and its CA's `notAfter` ([`VerifiedAssertion::not_after_ms`]; INV-ID-49 "an assertion that outlives its
//! leaf"; `ID_CERT_EXPIRED`).
//!
//! The KMS verifies with public material only and presents no `svc` leaf of its own here. (S4.14) The minter's half,
//! [`sign_authz_assertion`], signs through the minter's own [`ServiceKeyStore`](crate::keystore::ServiceKeyStore)
//! (storage's CP-018 role for cluster authority) and converts the store's DER signature to COSE's fixed `r ‖ s`.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, verify1};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};
use rustls::pki_types::{CertificateDer, UnixTime};

use crate::cert::p256_point;
use crate::evidence::IdCode;
use crate::names::{LeafUsage, SvcUri, VerifiedLeaf, lineage_of, validity_window_s};
use crate::revocation::RevocationView;

/// The protected-header content type (SEAM-14 §3.20.1 "Form"; §3.19.1 "Encoding"). `nv_stx_auth::assertion` holds
/// the same value; nv-stx-kms-core's tests hold the two equal.
pub const CONTENT_TYPE: &str = "application/nvstx-kms-admin-assertion+cbor;v=1";
/// The largest assertion, in bytes ([PROPOSED] in `schemas/rpc/auz/kms-admin-assertion.v1.cddl`): two certificates
/// and a payload of at most 1024 bytes.
pub const ASSERTION_CAP: usize = 8192;
/// The COSE external_aad: empty.
pub const EXTERNAL_AAD: &[u8] = b"";

/// Which authority minted the assertion, as the request's op needs it (SEAM-13 §3.19.1 "Signers").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerAuthority {
    /// Member-local ops: the `agent` leaf of this KMS card (`NodeAdminEvaluator`).
    Node,
    /// Cluster ops: a `storage` leaf (CP-018 in nv-stx-storage).
    Cluster,
}

/// The revocation knowledge the signer check reads: [`RevocationView`] in production. A test may supply a stand-in;
/// a product caller passes the feed it holds, or none (refused).
pub trait LeafRevocation {
    /// Whether a snapshot is held and the feed is at most `max_staleness_ms` old at `now_ms` (§3.16 rule 3).
    fn is_fresh(&self, now_ms: u64, max_staleness_ms: u64) -> bool;
    /// Whether an installed entry revokes the leaf ([`RevocationView::revokes_leaf`]).
    fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], lineage: &[[u8; 16]]) -> bool;
}

impl LeafRevocation for RevocationView {
    fn is_fresh(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        RevocationView::is_fresh(self, now_ms, max_staleness_ms)
    }
    fn revokes_leaf(&self, serial: &[u8], node: &[u8; 16], lineage: &[[u8; 16]]) -> bool {
        RevocationView::revokes_leaf(self, serial, node, lineage)
    }
}

/// What the KMS knows about itself for the check.
#[derive(Clone, Copy)]
pub struct SignerEnv<'a> {
    /// Trusted time in Unix milliseconds (SEAM-06 `QualifiedNow.upper`), `None` when unavailable.
    pub now_ms: Option<u64>,
    /// The `svc` issuing CAs of the KMS's current trust bundle (never a `meta`, `kms` or retired CA).
    pub svc_issuing_cas: &'a [CertificateDer<'a>],
    /// The KMS's own trust domain (`prod` in production).
    pub trust_domain: &'a str,
    /// The KMS's own cluster.
    pub cluster: ClusterId,
    /// This KMS card's node.
    pub own_node: NodeId,
    /// The revocation feed held, `None` when none is configured.
    pub feed: Option<&'a dyn LeafRevocation>,
    /// `identity.feed.max_staleness_s`, in milliseconds.
    pub max_feed_staleness_ms: u64,
}

impl core::fmt::Debug for SignerEnv<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignerEnv")
            .field("now_ms", &self.now_ms)
            .field("svc_issuing_cas", &self.svc_issuing_cas.len())
            .field("trust_domain", &self.trust_domain)
            .field("feed", &self.feed.is_some())
            .finish_non_exhaustive()
    }
}

/// Why the signer check refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerRefusal {
    /// Step 1: no trusted time (SEAM-14 `AUZ_TIME_UNTRUSTED`, as §3.19.1 names it).
    TimeUntrusted,
    /// Steps 0 and 2-7: the SEAM-13 §6.1 code.
    Id(IdCode),
    /// The signature verified but the payload is not a `nvstx-dcbor-v1` item: SEAM-14's malformed-payload refusal,
    /// which the caller maps (`nv_stx_auth::assertion::AssertionRefusal::Malformed`).
    PayloadNotDcbor,
}

impl SignerRefusal {
    /// The registered code, `None` for [`SignerRefusal::PayloadNotDcbor`] (SEAM-14's to name).
    pub fn code(&self) -> Option<&'static str> {
        match self {
            SignerRefusal::TimeUntrusted => Some("AUZ_TIME_UNTRUSTED"),
            SignerRefusal::Id(c) => Some(c.as_str()),
            SignerRefusal::PayloadNotDcbor => None,
        }
    }
}

impl core::fmt::Display for SignerRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "authz-assertion signer check: {self:?}")
    }
}

impl std::error::Error for SignerRefusal {}

/// An assertion whose signer check passed: the signer's identity and the strictly decoded payload. Built only by
/// [`verify_authz_assertion`].
#[derive(Debug, Clone)]
pub struct VerifiedAssertion {
    signer: SvcUri,
    payload: DValue,
    leaf: Vec<u8>,
    ca: Vec<u8>,
    /// The earlier of the leaf's and the CA's `notAfter`, Unix seconds.
    not_after_s: u64,
}

impl VerifiedAssertion {
    /// The earlier of the leaf's and its issuing CA's `notAfter`, in Unix milliseconds: nothing this assertion
    /// authorizes may outlive it (INV-ID-49).
    pub fn not_after_ms(&self) -> u64 {
        self.not_after_s.saturating_mul(1000)
    }

    /// The signer's identity URI.
    pub fn signer(&self) -> &SvcUri {
        &self.signer
    }

    /// The payload, for SEAM-14's codec (`nv_stx_auth::assertion::decode_payload_value`).
    pub fn payload(&self) -> &DValue {
        &self.payload
    }

    /// INV-ID-49 "an assertion that outlives its leaf" (§3.19.1 "Lifetime"): `expires_at_ms` (the payload's
    /// `issued_at_ms + ttl_ms`), rounded up to the second, must not exceed the earlier of the leaf's and its CA's
    /// `notAfter`. The chain is also verified again at that instant, against the same CA, which must still be in the
    /// bundle.
    ///
    /// # Errors
    /// `ID_CERT_EXPIRED` when the chain is not valid at the expiry; `ID_CERT_CHAIN_INVALID` should the CAs no longer
    /// verify it.
    pub fn check_lifetime(
        &self,
        env: &SignerEnv<'_>,
        expires_at_ms: u64,
    ) -> Result<(), SignerRefusal> {
        let at_s = expires_at_ms.div_ceil(1000);
        // SEAM-13 INV-ID-49: bounded by the CA's notAfter as well as the leaf's (webpki never checks the anchor's)
        if at_s > self.not_after_s {
            return Err(id(IdCode::CertExpired));
        }
        let at = UnixTime::since_unix_epoch(core::time::Duration::from_secs(at_s));
        let chain = [CertificateDer::from(self.leaf.as_slice())];
        // the CA must still be one of the current svc issuing CAs
        if !env
            .svc_issuing_cas
            .iter()
            .any(|c| c.as_ref() == self.ca.as_slice())
        {
            return Err(id(IdCode::CertChainInvalid));
        }
        let anchor = [CertificateDer::from(self.ca.as_slice())];
        // SEAM-13 INV-ID-49: an assertion never outlives the leaf that signed it
        VerifiedLeaf::verify(&chain, &anchor, at, LeafUsage::ClientAuth)
            .map(|_| ())
            .map_err(SignerRefusal::Id)
    }
}

const fn id(c: IdCode) -> SignerRefusal {
    SignerRefusal::Id(c)
}

/// The §3.19.1 signer check (module docs: step 1, then 0, then 2-7) of one assertion for an op needing `authority`.
///
/// # Errors
/// The first [`SignerRefusal`] in step order.
pub fn verify_authz_assertion(
    bytes: &[u8],
    env: &SignerEnv<'_>,
    authority: SignerAuthority,
) -> Result<VerifiedAssertion, SignerRefusal> {
    // Step 1. SEAM-14 OD-AUZ-05: no trusted time, no validity decision; checked before anything is read
    let now_ms = env.now_ms.ok_or(SignerRefusal::TimeUntrusted)?;
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_millis(now_ms));
    // Step 0: read the protected header without trusting it (the closure refuses, so nothing verifies here)
    let mut header: Option<Sign1Header> = None;
    match verify1(bytes, ASSERTION_CAP, EXTERNAL_AAD, |h, _, _| {
        header = Some(h.clone());
        false
    }) {
        Err(Sign1Error::BadSignature) => {}
        _ => return Err(id(IdCode::KeyPossessionFailed)),
    }
    let header = header.ok_or(id(IdCode::KeyPossessionFailed))?;
    // SEAM-13 INV-ID-49: ES256 under the authz-assertion content type only; another content type (a decision, a
    // feed message) signed by the same key is never read as an assertion
    if header.alg != CoseAlg::Es256 || header.content_type.as_deref() != Some(CONTENT_TYPE) {
        return Err(id(IdCode::KeyPossessionFailed));
    }
    // Step 2. SEAM-13 INV-ID-49: exactly [leaf, its svc issuing CA], and that CA is one of this KMS's current svc
    // issuing CAs (never a meta, kms or retired CA)
    let [leaf, ca] = header.x5chain.as_slice() else {
        return Err(id(IdCode::CertChainInvalid));
    };
    if !env
        .svc_issuing_cas
        .iter()
        .any(|c| c.as_ref() == ca.as_slice())
    {
        return Err(id(IdCode::CertChainInvalid));
    }
    // Steps 2-3 (§3.15 checks 1-2): the leaf chains to that CA (the one x5chain names, not another of the bundle),
    // then the leaf's validity at now
    let chain = [CertificateDer::from(leaf.as_slice())];
    let anchor = [CertificateDer::from(ca.as_slice())];
    let verified = VerifiedLeaf::verify(&chain, &anchor, now, LeafUsage::ClientAuth)
        .map_err(SignerRefusal::Id)?;
    // Step 3, the CA's half. SEAM-13 INV-ID-49: webpki ignores a trust anchor's validity, so an expired or not yet
    // valid svc issuing CA still in the bundle is refused here, at the same second resolution as the leaf
    let (ca_not_before, ca_not_after) =
        validity_window_s(ca).ok_or(id(IdCode::CertChainInvalid))?;
    let now_s = now_ms / 1000;
    // a CA not yet valid means this clock is behind: ID_TIME_UNTRUSTED, as for the leaf (XO ruling, 14 November 2026)
    if now_s < ca_not_before {
        return Err(id(IdCode::TimeUntrusted));
    }
    if now_s > ca_not_after {
        return Err(id(IdCode::CertExpired));
    }
    let (_, leaf_not_after) = validity_window_s(leaf).ok_or(id(IdCode::CertChainInvalid))?;
    // Step 4 (check 3). SEAM-13 INV-ID-17: the KMS's own trust domain and cluster
    verified
        .require_domain(env.trust_domain, env.cluster)
        .map_err(SignerRefusal::Id)?;
    // Step 5 (check 4). SEAM-13 INV-ID-49: exactly two signers: this card's agent (node) or storage (cluster)
    let uri = verified.uri();
    let role_ok = uri.qualifier().is_none()
        && match authority {
            SignerAuthority::Node => uri.role() == ServiceRole::Agent && uri.node() == env.own_node,
            SignerAuthority::Cluster => uri.role() == ServiceRole::Storage,
        };
    if !role_ok {
        return Err(id(IdCode::RoleMismatch));
    }
    // Step 6. SEAM-13 INV-ID-10: no current feed, no acceptance (fail closed)
    let feed = env.feed.ok_or(id(IdCode::RevocationFeedStale))?;
    if !feed.is_fresh(now_ms, env.max_feed_staleness_ms) {
        return Err(id(IdCode::RevocationFeedStale));
    }
    let leaf_der = CertificateDer::from(leaf.as_slice());
    let ee =
        webpki::EndEntityCert::try_from(&leaf_der).map_err(|_| id(IdCode::CertChainInvalid))?;
    // SEAM-13 INV-ID-49: a revoked serial, lineage or node
    if feed.revokes_leaf(ee.serial(), uri.node().as_bytes(), &lineage_of(leaf)) {
        return Err(id(IdCode::AdmissionRevoked));
    }
    // Step 7. SEAM-13 INV-ID-49: proof of possession of the leaf key; the payload is decoded only after it
    let spki = ee.subject_public_key_info();
    let point = p256_point(spki.as_ref()).map_err(|_| id(IdCode::KeyPossessionFailed))?;
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
    let v = verify1(bytes, ASSERTION_CAP, EXTERNAL_AAD, |_, tbs, sig| {
        key.verify(tbs, sig).is_ok()
    })
    .map_err(|e| match e {
        Sign1Error::Payload(_) => SignerRefusal::PayloadNotDcbor,
        _ => id(IdCode::KeyPossessionFailed),
    })?;
    Ok(VerifiedAssertion {
        signer: uri.clone(),
        payload: v.payload,
        leaf: leaf.clone(),
        ca: ca.clone(),
        not_after_s: leaf_not_after.min(ca_not_after),
    })
}

/// (S4.10b2-1, nv-stx7's SEAM-14 ruling Q2 (a)) The minter's own check of an assertion it signed and got back relayed:
/// ES256 under [`CONTENT_TYPE`], `x5chain` exactly `[own_leaf, issuing CA]` with the leaf byte for byte this process's
/// own, and the signature under that leaf's key. No chain, role, feed or time check runs here: the leaf is the
/// caller's own current one, so only proof that its key signed these bytes matters, and the caller judges the
/// payload (op, digest, scope, principal, expiry on its trusted time). The payload is decoded only after the
/// signature verifies.
///
/// # Errors
/// `ID_KEY_POSSESSION_FAILED` for an unreadable object, another algorithm or content type, or a signature that is not
/// the own leaf's; `ID_CERT_CHAIN_INVALID` for an `x5chain` that is not `[own_leaf, one CA]` or an unreadable own
/// leaf; [`SignerRefusal::PayloadNotDcbor`].
pub fn verify_own_authz_assertion(bytes: &[u8], own_leaf: &[u8]) -> Result<DValue, SignerRefusal> {
    let mut header: Option<Sign1Header> = None;
    match verify1(bytes, ASSERTION_CAP, EXTERNAL_AAD, |h, _, _| {
        header = Some(h.clone());
        false
    }) {
        Err(Sign1Error::BadSignature) => {}
        _ => return Err(id(IdCode::KeyPossessionFailed)),
    }
    let header = header.ok_or(id(IdCode::KeyPossessionFailed))?;
    // SEAM-13 INV-ID-49: ES256 under the authz-assertion content type only
    if header.alg != CoseAlg::Es256 || header.content_type.as_deref() != Some(CONTENT_TYPE) {
        return Err(id(IdCode::KeyPossessionFailed));
    }
    // SEAM-13 INV-ID-49: the chain names this process's own leaf, never another storage leaf
    match header.x5chain.as_slice() {
        [leaf, _ca] if leaf.as_slice() == own_leaf => {}
        _ => return Err(id(IdCode::CertChainInvalid)),
    }
    let leaf_der = CertificateDer::from(own_leaf);
    let ee =
        webpki::EndEntityCert::try_from(&leaf_der).map_err(|_| id(IdCode::CertChainInvalid))?;
    let spki = ee.subject_public_key_info();
    let point = p256_point(spki.as_ref()).map_err(|_| id(IdCode::CertChainInvalid))?;
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
    // SEAM-13 INV-ID-49: proof that the own leaf's key signed these bytes; the payload is decoded only after it
    let v = verify1(bytes, ASSERTION_CAP, EXTERNAL_AAD, |_, tbs, sig| {
        key.verify(tbs, sig).is_ok()
    })
    .map_err(|e| match e {
        Sign1Error::Payload(_) => SignerRefusal::PayloadNotDcbor,
        _ => id(IdCode::KeyPossessionFailed),
    })?;
    Ok(v.payload)
}

// ---------------------------------------------------------------------------------------------------------------
// The minting half (S4.14 keys-list e2e): storage's CP-018 role signs a cluster-authority assertion with its own `svc`
// leaf key, in its role key store (§3.19.1 "Signers"; INV-ID-14: the key never leaves the store).

/// The earlier of a certificate's `notAfter` and nothing else, in Unix milliseconds (what [`verify_authz_assertion`]
/// will bound an assertion by on the leaf's side); `None` for DER webpki does not parse.
pub fn not_after_ms(der: &[u8]) -> Option<u64> {
    validity_window_s(der).map(|(_, not_after)| not_after.saturating_mul(1000))
}

/// Why an assertion was not signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintRefusal {
    /// The key store did not sign (no key, an I/O failure).
    Store,
    /// The store's signature is not an ECDSA P-256 DER signature.
    Signature,
    /// The COSE layer refused the header or the payload (over [`ASSERTION_CAP`] included).
    Encoding,
}

/// Signs `payload` as an `authz-assertion` (module docs' form): ES256, content type [`CONTENT_TYPE`], `x5chain`
/// `[leaf, issuing_ca]`, external_aad [`EXTERNAL_AAD`], with key `key_name` of `store` (the leaf's key). The store's
/// ASN.1 DER signature is converted to the fixed `r ‖ s` COSE needs. The result is at most [`ASSERTION_CAP`] bytes, so
/// [`verify_authz_assertion`] can read it.
///
/// # Errors
/// [`MintRefusal`].
pub fn sign_authz_assertion(
    store: &dyn crate::keystore::ServiceKeyStore,
    key_name: &str,
    leaf: &[u8],
    issuing_ca: &[u8],
    payload: &DValue,
) -> Result<Vec<u8>, MintRefusal> {
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(CONTENT_TYPE.to_owned());
    header.x5chain = vec![leaf.to_vec(), issuing_ca.to_vec()];
    let mut failed = None;
    let out = nv_stx_dcbor::cose::sign1(&header, payload, EXTERNAL_AAD, |tbs| {
        // SEAM-13 INV-ID-14: the signature is made inside the key store; only the input and the output cross
        match store.sign(key_name, tbs) {
            Ok(der) => {
                let fixed = der_to_fixed(&der);
                if fixed.is_none() {
                    failed = Some(MintRefusal::Signature);
                }
                fixed.map(|f| f.to_vec())
            }
            Err(_) => {
                failed = Some(MintRefusal::Store);
                None
            }
        }
    })
    .map_err(|_| failed.unwrap_or(MintRefusal::Encoding))?;
    if out.len() > ASSERTION_CAP {
        return Err(MintRefusal::Encoding);
    }
    Ok(out)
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

#[cfg(test)]
mod tests;
