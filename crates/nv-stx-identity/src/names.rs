//! Service identity names: trust domains and the SAN URI codec (SEAM-13 §3.2 `src/names.rs`, §3.1, §3.12, §3.15).
//!
//! * [`is_dev_trust_domain`] and [`is_prod_trust_domain`] are the one implementation of the §3.12 `domain` rule
//!   (SEAM-13 L1106); `decision::signers` (§3.15a) calls them too.
//! * [`parse_svc_uri`] parses SAN URI 1, the identity URI, exactly as the §3.12 ABNF writes `svc-uri` (L1101-L1114).
//! * [`svc_uri_of`] reads the one identity URI of a leaf certificate through `webpki`; no ASN.1 is parsed here.
//! * [`VerifiedLeaf::verify`] verifies a `svc`/`meta` chain (§3.15 checks 1 and 2) and then reads its identity URI
//!   (the parse half of check 3). Comparing the domain and cluster with the caller's own is the caller's (check 3's
//!   second half); [`VerifiedLeaf::require_domain`] is that comparison against the caller's own domain and cluster, and
//!   [`require_dev`] the one for development peers (INV-ID-17).
//!
//! **Case.** RFC 5234 §2.3 makes quoted ABNF literals case-insensitive. This codec matches every literal of the §3.12
//! grammar (`nvstx://`, `prod`, `dev-`, `/node/`, `/role/`, `/q/`, `/admission/` and the role names) exactly as
//! written, in lowercase, because the rest of the grammar is lowercase-only (`%x61-7A`, SEAM-02's lowercase canonical
//! ID text) and the URI is compared byte for byte by peers. An uppercase spelling is refused, never folded.
//!
//! **Error mapping** (§6.1 L2308-L2311, §3.15 L1355-L1357): a URI that does not parse is `ID_TRUST_DOMAIN_MISMATCH`
//! (check 3, "SAN URI parses"); a leaf with no identity URI or with two is `ID_CERT_CHAIN_INVALID` (it is not a leaf
//! of the §3.12 profile); a chain that does not verify is `ID_CERT_CHAIN_INVALID` (check 1), or, when webpki reports
//! it outside its validity (check 2), `ID_CERT_EXPIRED` past its notAfter and `ID_TIME_UNTRUSTED` before its notBefore
//! (the XO's SEAM-13 ruling of 14 November 2026: a leaf not yet valid means this clock is behind).

use core::fmt;

use nv_stx_types::ServiceRole;
use nv_stx_types::id::{AdmissionId, ClusterId, NodeId};
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};

use crate::evidence::IdCode;

/// The production trust domain (§3.12 L1106 `"prod"`).
pub const PROD_TRUST_DOMAIN: &str = "prod";
/// The prefix of every development trust domain (§3.12 L1106 `"dev-"`).
pub const DEV_TRUST_DOMAIN_PREFIX: &str = "dev-";
/// Largest `<id>` of a `dev-<id>` trust domain (§3.12 L1106: `"dev-" 1*16( %x61-7A / DIGIT )`).
pub const MAX_DEV_ID_LEN: usize = 16;
/// Largest qualifier (§3.12 L1112: `1*63( %x61-7A / DIGIT / "-" / "." / "_" )`).
pub const MAX_QUALIFIER_LEN: usize = 63;

/// The URI scheme and authority separator (§3.12 L1104-L1105).
const SCHEME: &str = "nvstx://";

/// Whether `td` is a development trust domain exactly as §3.12 L1106 writes it: `"dev-" 1*16( %x61-7A / DIGIT )`, so
/// `<id>` is 1 to [`MAX_DEV_ID_LEN`] lowercase ASCII letters or digits, with no `-`, no uppercase and nothing else.
pub fn is_dev_trust_domain(td: &str) -> bool {
    td.strip_prefix(DEV_TRUST_DOMAIN_PREFIX).is_some_and(|id| {
        (1..=MAX_DEV_ID_LEN).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

/// Whether `td` is the production trust domain, exactly `prod` (§3.12 L1106).
pub fn is_prod_trust_domain(td: &str) -> bool {
    td == PROD_TRUST_DOMAIN
}

/// Whether `td` is a trust domain at all: the whole §3.12 `domain` production (L1106).
pub fn is_trust_domain(td: &str) -> bool {
    is_prod_trust_domain(td) || is_dev_trust_domain(td)
}

/// The URI token of `role`: the §3.12 `role` production (L1110-L1111). `ServiceRole` is exhaustive, so a new SEAM-02
/// role does not compile here until the grammar names its token.
pub const fn role_token(role: ServiceRole) -> &'static str {
    match role {
        ServiceRole::Agent => "agent",
        ServiceRole::Lb => "lb",
        ServiceRole::Storage => "storage",
        ServiceRole::Kms => "kms",
        ServiceRole::Console => "console",
        ServiceRole::Verifier => "verifier",
        ServiceRole::PluginWorker => "plugin-worker",
        ServiceRole::MetadataTikv => "metadata-tikv",
        ServiceRole::MetadataPd => "metadata-pd",
        ServiceRole::Frontend => "frontend",
    }
}

fn parse_role(s: &str) -> Option<ServiceRole> {
    ServiceRole::ALL.into_iter().find(|r| role_token(*r) == s)
}

/// The §3.12 `qualifier` production (L1112): 1 to 63 of lowercase letters, digits, `-`, `.` and `_`.
pub(crate) fn is_qualifier(s: &str) -> bool {
    (1..=MAX_QUALIFIER_LEN).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'_')
        })
}

/// A parsed SAN URI 1 (`svc-uri`, §3.12 L1064, L1104): who a service leaf is. Built only by [`parse_svc_uri`], so every
/// value matches the grammar, and [`fmt::Display`] writes back the exact URI it was parsed from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SvcUri {
    trust_domain: String,
    cluster: ClusterId,
    node: NodeId,
    role: ServiceRole,
    qualifier: Option<String>,
}

impl SvcUri {
    /// The trust domain, `prod` or `dev-<id>` (§3.1 "Trust domains", §3.12 L1106).
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Whether the trust domain is a development domain ([`is_dev_trust_domain`]).
    pub fn is_dev(&self) -> bool {
        is_dev_trust_domain(&self.trust_domain)
    }

    /// Whether the trust domain is `prod`.
    pub fn is_prod(&self) -> bool {
        is_prod_trust_domain(&self.trust_domain)
    }

    /// The cluster (§3.12 L1107).
    pub fn cluster(&self) -> ClusterId {
        self.cluster
    }

    /// The node (§3.12 L1108).
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The role (§3.12 L1110).
    pub fn role(&self) -> ServiceRole {
        self.role
    }

    /// The qualifier, if the URI has `/q/<qualifier>` (§3.12 L1112).
    pub fn qualifier(&self) -> Option<&str> {
        self.qualifier.as_deref()
    }
}

impl fmt::Display for SvcUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SCHEME}{}/{}/node/{}/role/{}",
            self.trust_domain,
            self.cluster,
            self.node,
            role_token(self.role)
        )?;
        if let Some(q) = &self.qualifier {
            write!(f, "/q/{q}")?;
        }
        Ok(())
    }
}

/// Splits `nvstx://<domain>/<cl_…>/<rest…>` into the domain, the cluster and the remaining segments; `None` unless the
/// scheme, domain and cluster match §3.12 L1104-L1107. Every grammar token excludes `/`, `?`, `#` and `%`, so a query,
/// a fragment, a percent-escape, an empty segment or a trailing slash leaves a segment that matches no production.
fn split_common(s: &str) -> Option<(&str, ClusterId, Vec<&str>)> {
    let rest = s.strip_prefix(SCHEME)?;
    let mut segs = rest.split('/');
    let domain = segs.next()?;
    if !is_trust_domain(domain) {
        return None;
    }
    // the cluster in canonical ID text (SEAM-02 §3.2; L1107): "cl_" + 26 lowercase Crockford base32, first digit 0-7,
    // not all zero
    let cluster = ClusterId::parse_text(segs.next()?).ok()?;
    Some((domain, cluster, segs.collect()))
}

/// Parses SAN URI 1 exactly as the §3.12 ABNF writes `svc-uri` (L1104), with no leniency:
///
/// ```text
/// svc-uri = "nvstx://" domain "/" cluster "/node/" node "/role/" role [ "/q/" qualifier ]
/// ```
///
/// `domain` per L1106 ([`is_trust_domain`]); `cluster` and `node` in SEAM-02's canonical text form (L1107-L1108,
/// parsed by `nv_stx_types`' `TypedId::parse_text`); `role` one of the ten tokens of L1110-L1111; `qualifier` per L1112.
/// No other segment, no query, no fragment, no trailing slash, no uppercase.
///
/// # Errors
/// `ID_TRUST_DOMAIN_MISMATCH` for any string that is not a `svc-uri` (§3.15 check 3, "SAN URI parses", L1357).
pub fn parse_svc_uri(s: &str) -> Result<SvcUri, IdCode> {
    // SEAM-13 INV-ID-37: an identity URI outside the §3.12 grammar is refused, never repaired or partially read
    parse_svc(s).ok_or(IdCode::TrustDomainMismatch)
}

fn parse_svc(s: &str) -> Option<SvcUri> {
    let (domain, cluster, segs) = split_common(s)?;
    let (node, role, qualifier) = match segs.as_slice() {
        ["node", node, "role", role] => (*node, *role, None),
        ["node", node, "role", role, "q", q] if is_qualifier(q) => {
            (*node, *role, Some((*q).to_owned()))
        }
        _ => return None,
    };
    // the node in canonical ID text (SEAM-02 §3.2; L1108): "nd_" + 26 lowercase Crockford base32
    let node = NodeId::parse_text(node).ok()?;
    let role = parse_role(role)?;
    Some(SvcUri {
        trust_domain: domain.to_owned(),
        cluster,
        node,
        role,
        qualifier,
    })
}

/// Parses SAN URI 2 (`adm-uri`, §3.12 L1065, L1105) and returns its domain, cluster and admission.
fn parse_adm(s: &str) -> Option<(&str, ClusterId, AdmissionId)> {
    let (domain, cluster, segs) = split_common(s)?;
    let ["admission", adm] = segs.as_slice() else {
        return None;
    };
    let adm = AdmissionId::parse_text(adm).ok()?;
    Some((domain, cluster, adm))
}

/// The admission lineage of a leaf certificate (§3.12 SAN URI 2, `adm-uri`): the `AdmissionId` its one admission URI
/// names. Read through `webpki::EndEntityCert` like [`svc_uri_of`]; this function does not verify the chain and does
/// not compare the URI's domain and cluster with the identity's ([`svc_uri_of`] does).
///
/// # Errors
/// `ID_CERT_CHAIN_INVALID`: the DER is not a certificate webpki accepts, or the leaf has no admission URI or two or
/// more (it is not a leaf of the §3.12 `svc` profile, which carries exactly one).
pub fn admission_uri_of(leaf_der: &[u8]) -> Result<AdmissionId, IdCode> {
    let der = CertificateDer::from(leaf_der);
    let cert = webpki::EndEntityCert::try_from(&der).map_err(|_| IdCode::CertChainInvalid)?;
    let mut found: Option<AdmissionId> = None;
    for uri in cert.valid_uri_names() {
        if !has_nvstx_scheme(uri) {
            continue;
        }
        if let Some((_, _, adm)) = parse_adm(uri)
            && found.replace(adm).is_some()
        {
            // SEAM-13 INV-ID-37: two lineages make the leaf's admission ambiguous; it is not a §3.12 leaf
            return Err(IdCode::CertChainInvalid);
        }
    }
    found.ok_or(IdCode::CertChainInvalid)
}

/// The admission lineages a leaf names (every SAN URI 2, §3.12 L1065), as 16-byte `AdmissionId`s; empty when it names
/// none or does not parse. For the §3.13.1 and §3.19.1 revocation step, which checks the lineage without decision
/// bytes; call it only on a leaf [`VerifiedLeaf::verify`] accepted (which already refused an `adm-uri` of another
/// domain or cluster). Public for the agent's `KmsAdmin` relay (S4.17), which runs the §3.13.1 step on a CP-023 leaf.
pub fn lineage_of(leaf_der: &[u8]) -> Vec<[u8; 16]> {
    let der = CertificateDer::from(leaf_der);
    let Ok(cert) = webpki::EndEntityCert::try_from(&der) else {
        return Vec::new();
    };
    cert.valid_uri_names()
        .filter(|u| has_nvstx_scheme(u))
        .filter_map(|u| parse_adm(u).map(|(_, _, id)| *id.as_bytes()))
        .collect()
}

/// The validity window `(notBefore, notAfter)` of any certificate, a CA included, in Unix seconds, as webpki reads it.
/// webpki checks a certificate's own validity before anything else (signature, basic constraints, issuer), so a
/// verification at time 0 and at the end of time reports exactly those two bounds; this is how a trust anchor's
/// validity, which webpki otherwise never checks, is read. `None` for DER webpki does not parse, an inverted window or
/// one that starts at the epoch. It reads times only and verifies nothing.
pub(crate) fn validity_window_s(der: &[u8]) -> Option<(u64, u64)> {
    let der = CertificateDer::from(der);
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    let at = |secs: u64| {
        cert.verify_for_usage(
            SVC_META_SIG_ALGS,
            &[],
            &[],
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(secs)),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map(|_| ())
    };
    let not_before = match at(0) {
        Err(webpki::Error::CertNotValidYet { not_before, .. }) => not_before.as_secs(),
        _ => return None,
    };
    let not_after = match at(u64::MAX) {
        Err(webpki::Error::CertExpired { not_after, .. }) => not_after.as_secs(),
        _ => return None,
    };
    (not_before <= not_after).then_some((not_before, not_after))
}

/// Whether a SAN URI uses the `nvstx` scheme, compared case-insensitively (RFC 3986 §3.1), so that an `NVSTX://` URI
/// cannot pass unread beside the real identity URI.
fn has_nvstx_scheme(uri: &str) -> bool {
    uri.split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("nvstx"))
}

/// The identity URI of a leaf certificate (§3.12 SAN URI 1), read through `webpki::EndEntityCert` (SAN URIs from
/// `Cert::valid_uri_names`); this function does not verify the chain (use [`VerifiedLeaf::verify`] for that).
///
/// Rules, in order:
/// 1. Every SAN URI with the `nvstx` scheme must be a `svc-uri` or an `adm-uri` of the §3.12 grammar.
/// 2. Exactly one is a `svc-uri`: the identity.
/// 3. Every `adm-uri` (SAN URI 2, the admission lineage) names the identity's trust domain and cluster (§3.12 L1065);
///    it is otherwise ignored here (HELLO checks the lineage, §3.15 check 5).
///
/// URIs of other schemes carry no nv-stx identity and are ignored.
///
/// # Errors
/// * `ID_CERT_CHAIN_INVALID`: the DER is not a certificate webpki accepts, or the leaf has zero or two or more
///   identity URIs.
/// * `ID_TRUST_DOMAIN_MISMATCH`: an `nvstx` URI that is not in the grammar (for example `nvstx://dev/…`), or an
///   `adm-uri` in another domain or cluster than the identity (§3.15 check 3).
pub fn svc_uri_of(leaf_der: &[u8]) -> Result<SvcUri, IdCode> {
    let der = CertificateDer::from(leaf_der);
    let cert = webpki::EndEntityCert::try_from(&der).map_err(|_| IdCode::CertChainInvalid)?;
    let mut identity: Option<SvcUri> = None;
    let mut lineage: Vec<(String, ClusterId)> = Vec::new();
    for uri in cert.valid_uri_names() {
        if !has_nvstx_scheme(uri) {
            continue;
        }
        if let Some((domain, cluster, _)) = parse_adm(uri) {
            lineage.push((domain.to_owned(), cluster));
            continue;
        }
        let parsed = parse_svc_uri(uri)?;
        if identity.replace(parsed).is_some() {
            // SEAM-13 INV-ID-37: two identity URIs make the leaf's identity ambiguous; it is not a §3.12 leaf
            return Err(IdCode::CertChainInvalid);
        }
    }
    let identity = identity.ok_or(IdCode::CertChainInvalid)?;
    if lineage
        .iter()
        .any(|(d, c)| d != identity.trust_domain() || *c != identity.cluster())
    {
        return Err(IdCode::TrustDomainMismatch);
    }
    Ok(identity)
}

/// The certificate-signature algorithms of the `svc` and `meta` planes: ECDSA P-256 with SHA-256 and ECDSA P-384 with
/// SHA-384 (§3.13 L1141 "Certificate signatures": `svc-mtls-v1` "ECDSA P-256 / P-384", `meta-mtls-v1` "same"; §3.12
/// L1062: P-256 leaves under P-384 issuing CAs). Separate from `tls::KMS_SIG_ALGS`, which is the `kms` profile's.
static SVC_META_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
];

/// `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2), DER OID content.
const EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1), DER OID content.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// The extended key usage the verifier requires of the leaf. The §3.12 `svc`/`meta` leaf carries both serverAuth and
/// clientAuth (L1067) and `frontend-client-v1` clientAuth only (L1073), so the caller names the side it verifies: a
/// server verifying its client asks for [`LeafUsage::ClientAuth`], a client verifying its server for
/// [`LeafUsage::ServerAuth`]. The EKU extension must be present and list that purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LeafUsage {
    /// `id-kp-clientAuth`: the leaf authenticates a TLS client.
    ClientAuth,
    /// `id-kp-serverAuth`: the leaf authenticates a TLS server.
    ServerAuth,
}

impl LeafUsage {
    fn key_usage(self) -> webpki::KeyUsage {
        match self {
            LeafUsage::ClientAuth => webpki::KeyUsage::required(EKU_CLIENT_AUTH),
            LeafUsage::ServerAuth => webpki::KeyUsage::required(EKU_SERVER_AUTH),
        }
    }
}

/// A leaf whose chain verified to a caller-supplied anchor and whose identity URI parsed. [`VerifiedLeaf::verify`] is
/// the only constructor, so holding one proves both (§3.15 checks 1, 2 and the parse half of 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLeaf {
    uri: SvcUri,
}

impl VerifiedLeaf {
    /// Verifies `chain` (`[leaf, intermediates…]`, as presented in TLS) to one of `trust_anchors_der` at `now`, for
    /// `usage`, with the `svc`/`meta` signature algorithms (ECDSA P-256 and P-384, §3.13 L1141), then reads the
    /// identity URI with [`svc_uri_of`].
    ///
    /// `now` is the caller's trusted time (SEAM-06): this function reads no clock, and refusing on an untrusted clock
    /// (`ID_TIME_UNTRUSTED`, §3.15 check 2) is the caller's. The ±300 s skew is already in the profile's `notBefore`
    /// (§3.12 L1069); webpki applies none of its own. No revocation list is consulted: revocation is by the signed
    /// feed (§3.12 L1070, §3.16), checked by the caller.
    ///
    /// # Errors
    /// * `ID_CERT_CHAIN_INVALID`: an empty chain or anchor list, an anchor that is not a certificate, or any chain
    ///   failure other than time (unknown issuer, bad signature, a disallowed algorithm, a missing EKU, a CA leaf).
    /// * `ID_CERT_EXPIRED`: webpki reports a certificate of the chain expired at `now` (§6.1, "outside validity").
    /// * `ID_TIME_UNTRUSTED`: webpki reports a certificate of the chain not yet valid at `now` (the XO's SEAM-13 ruling
    ///   of 14 November 2026: this clock is behind, so the retry is "backoff, after time recovers", not renewal).
    /// * the errors of [`svc_uri_of`].
    pub fn verify(
        chain: &[CertificateDer<'_>],
        trust_anchors_der: &[CertificateDer<'_>],
        now: UnixTime,
        usage: LeafUsage,
    ) -> Result<Self, IdCode> {
        let (leaf, intermediates) = chain.split_first().ok_or(IdCode::CertChainInvalid)?;
        let anchors = trust_anchors_der
            .iter()
            .map(|a| webpki::anchor_from_trusted_cert(a).map_err(|_| IdCode::CertChainInvalid))
            .collect::<Result<Vec<_>, _>>()?;
        if anchors.is_empty() {
            return Err(IdCode::CertChainInvalid);
        }
        let ee = webpki::EndEntityCert::try_from(leaf).map_err(|_| IdCode::CertChainInvalid)?;
        // SEAM-13 INV-ID-30: only the svc/meta signature algorithms; a weaker or foreign algorithm fails the chain
        ee.verify_for_usage(
            SVC_META_SIG_ALGS,
            &anchors,
            intermediates,
            now,
            usage.key_usage(),
            None,
            None,
        )
        .map_err(chain_error)?;
        let uri = svc_uri_of(leaf.as_ref())?;
        Ok(Self { uri })
    }

    /// The identity URI.
    pub fn uri(&self) -> &SvcUri {
        &self.uri
    }

    /// The identity URI's trust domain.
    pub fn trust_domain(&self) -> &str {
        self.uri.trust_domain()
    }

    /// The comparison half of §3.15 check 3: the leaf's trust domain and cluster are the verifier's own
    /// (`expected_domain`, `expected_cluster`). A production verifier passes `prod`, so every `dev-*` leaf is refused;
    /// a development verifier passes its own `dev-<id>`, so a leaf of another development domain is refused too.
    ///
    /// # Errors
    /// `ID_TRUST_DOMAIN_MISMATCH` when either differs.
    pub fn require_domain(
        &self,
        expected_domain: &str,
        expected_cluster: ClusterId,
    ) -> Result<(), IdCode> {
        // SEAM-13 INV-ID-17: a credential of another trust domain (dev in prod, prod in dev, or another dev domain) is
        // refused before any role or admission check
        if self.uri.trust_domain() != expected_domain || self.uri.cluster() != expected_cluster {
            return Err(IdCode::TrustDomainMismatch);
        }
        Ok(())
    }
}

fn chain_error(e: webpki::Error) -> IdCode {
    match e {
        webpki::Error::CertExpired { .. } => IdCode::CertExpired,
        // SEAM-13 INV-ID-31: a leaf not yet valid means this clock is behind, not an expired credential (XO ruling of
        // 14 November 2026)
        webpki::Error::CertNotValidYet { .. } => IdCode::TimeUntrusted,
        _ => IdCode::CertChainInvalid,
    }
}

/// Requires every leaf to be in one development trust domain and returns it: each domain must be `dev-<id>` per
/// §3.12 L1106 and all must be equal (§3.1 "Trust domains": development peers reject `prod` credentials for
/// development grants; §3.15 check 3).
///
/// # Errors
/// * `ID_CERT_CHAIN_INVALID`: no leaf at all.
/// * `ID_TRUST_DOMAIN_MISMATCH`: a `prod` leaf, or two leaves in different development domains.
pub fn require_dev(leaves: &[&VerifiedLeaf]) -> Result<String, IdCode> {
    let (first, rest) = leaves.split_first().ok_or(IdCode::CertChainInvalid)?;
    let domain = first.trust_domain();
    if !first.uri.is_dev() {
        // SEAM-13 INV-ID-17: a prod credential never authenticates in a development domain
        return Err(IdCode::TrustDomainMismatch);
    }
    for leaf in rest {
        if leaf.trust_domain() != domain {
            // SEAM-13 INV-ID-17: development domains are isolated from prod and from each other
            return Err(IdCode::TrustDomainMismatch);
        }
    }
    Ok(domain.to_owned())
}

#[cfg(test)]
#[path = "names_tests.rs"]
mod tests;
