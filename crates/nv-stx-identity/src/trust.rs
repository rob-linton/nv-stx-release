//! The signed trust bundle (SEAM-13 §3.4): the product trust root that replaces the bed's unsigned admission-signers
//! file (§3.15a, INV-ID-56). Schema: `schemas/records/id/trust-bundle.v1.cddl`.
//!
//! A bundle is an untagged COSE_Sign1 (`nvstx-dcbor-v1`, SEAM-02 §3.16b) signed ES384 by the cluster identity root.
//! - **The root is pinned, never trusted because the bundle names it.** The protected `x5chain` holds exactly one
//!   certificate, the root. It counts only if SHA-256 of its DER SubjectPublicKeyInfo equals the caller's pin, and the
//!   signature verifies under that key (ECDSA P-384 SHA-384, fixed `r || s`). The pin comes from authenticated
//!   enrollment, or interim from configuration; it is never read from the bundle.
//! - **The payload is strict.** Keys 1-10 are required and 11-12 optional; any other key, a duplicate, a wrong type or
//!   an out-of-range value refuses the whole bundle. Planes are `svc`, `meta`, `kms` and `frontend`. Members are at
//!   most [`MAX_MEMBERS`], with unique ids and unique certificates, each key ECDSA P-256 (decisions and the feed are
//!   ES256). An extension is `name => [critical, value]`; this version knows none, so a critical one refuses the bundle
//!   and a non-critical one is ignored.
//! - **Usable member keys.** [`VerifiedTrustBundle::member_keys`] gives the members that hold a capability, minus every
//!   member whose certificate's SPKI digest is in `retired`. A feed-signing key must also be listed in `feed_signers`
//!   (0.30 r11).
//! - Only [`verify_trust_bundle`] builds a [`VerifiedTrustBundle`]. Every refusal is `ID_CERT_CHAIN_INVALID` (the bundle
//!   does not reach the pinned root), except a generation below the held one, which is `ID_FLOOR_ROLLBACK`
//!   ([`TrustBundleError::id_code`]).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};
use rustls::pki_types::{CertificateDer, TrustAnchor};

use crate::decision::MemberKey;
use crate::evidence::IdCode;
use crate::names;

/// The COSE `content type` of a v1 trust bundle.
pub const CONTENT_TYPE: &str = "application/nvstx-trust-bundle+cbor;v=1";
/// The COSE `external_aad`: empty; the content type separates bundles from decisions and feeds.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest encoded bundle.
pub const TRUST_BUNDLE_CAP: usize = nv_stx_dcbor::MAX_CAP;
/// The most verifier members a bundle names (the consumer tries at most this many keys, OD-ID-30 (a)).
pub const MAX_MEMBERS: usize = crate::decision::codec::MAX_MEMBER_KEYS;
/// The most certificates one plane, `nvidia_roots`, `feed_signers` or `retired` lists.
pub const MAX_LIST: usize = 16;
/// The longest certificate the bundle carries.
pub const MAX_CERT_LEN: usize = 4096;

/// DER prefix of an ECDSA P-384 SubjectPublicKeyInfo (`id-ecPublicKey`, `secp384r1`, then the BIT STRING header of a
/// 97-byte uncompressed point).
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// A plane whose issuing CAs the bundle carries (§3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Plane {
    /// Service leaves (`svc`).
    Svc,
    /// Metadata-plane leaves (`meta`).
    Meta,
    /// KMS member leaves (`kms`).
    Kms,
    /// Operator CAs for customer-managed HAProxy readiness certificates (`frontend`).
    Frontend,
}

impl Plane {
    /// The plane's wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Plane::Svc => "svc",
            Plane::Meta => "meta",
            Plane::Kms => "kms",
            Plane::Frontend => "frontend",
        }
    }
    fn of(s: &str) -> Option<Self> {
        [Plane::Svc, Plane::Meta, Plane::Kms, Plane::Frontend]
            .into_iter()
            .find(|p| p.name() == s)
    }
}

/// A verifier member capability (§3.4 key 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    /// Signs admission decisions.
    AdmissionSign,
    /// Signs the revocation feed.
    FeedSign,
    /// Issues `svc` leaves.
    IssueSvc,
    /// Issues `meta` leaves.
    IssueMeta,
    /// Issues `kms` leaves.
    IssueKms,
    /// Signs the cluster's one first-tenant bootstrap statement ([`crate::bootstrap`]); the cluster root never does.
    TenantBootstrap,
}

impl Capability {
    /// The capability's wire name.
    pub const fn name(self) -> &'static str {
        match self {
            Capability::AdmissionSign => "admission-sign",
            Capability::FeedSign => "feed-sign",
            Capability::IssueSvc => "issue-svc",
            Capability::IssueMeta => "issue-meta",
            Capability::IssueKms => "issue-kms",
            Capability::TenantBootstrap => "tenant-bootstrap",
        }
    }
    fn of(s: &str) -> Option<Self> {
        [
            Capability::AdmissionSign,
            Capability::FeedSign,
            Capability::IssueSvc,
            Capability::IssueMeta,
            Capability::IssueKms,
            Capability::TenantBootstrap,
        ]
        .into_iter()
        .find(|c| c.name() == s)
    }
}

/// One verifier member (§3.4 key 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMember {
    /// The `VerifierMemberId`.
    pub id: [u8; 16],
    /// The member's node.
    pub node: [u8; 16],
    /// The member's certificate, DER; its key signs decisions and the feed (0.30 r11).
    pub cert: Vec<u8>,
    /// Its capabilities, sorted and unique.
    pub capabilities: Vec<Capability>,
}

/// What a bundle says, before signing or after verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustBundleContent {
    /// `prod` or `dev-<id>`.
    pub trust_domain: String,
    /// The `ClusterId`.
    pub cluster_id: [u8; 16],
    /// `TrustBundleGeneration`, at least 1, strictly increasing.
    pub generation: u64,
    /// The issuer's clock, informational only.
    pub issued_at_ms: u64,
    /// DER issuing-CA certificates per plane.
    pub planes: Vec<(Plane, Vec<Vec<u8>>)>,
    /// The verifier members.
    pub members: Vec<BundleMember>,
    /// SHA-256 SPKI digests allowed to sign the feed.
    pub feed_signers: Vec<[u8; 32]>,
    /// SHA-256 SPKI digests no longer accepted.
    pub retired: Vec<[u8; 32]>,
    /// Peers with an older bundle are asked to refresh.
    pub min_peer_bundle: u64,
    /// NVIDIA attestation roots (the verifier's copy only).
    pub nvidia_roots: Vec<Vec<u8>>,
}

/// A bundle that verified under the pinned root. Only [`verify_trust_bundle`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTrustBundle {
    content: TrustBundleContent,
    /// SHA-256 of each member's certificate SPKI, in member order.
    member_spki: Vec<[u8; 32]>,
    /// Each member's ES256 public key (uncompressed P-256 point), in member order.
    member_points: Vec<Vec<u8>>,
    /// (S1.23 P6) The root pin the bundle verified under, so a document signed by the root (a catalog) is checked
    /// under this same pin and never under one the caller pairs separately.
    root_pin: [u8; 32],
}

/// Why a bundle was refused or could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustBundleError {
    /// The COSE_Sign1 is malformed or its signature does not verify.
    Cose(Sign1Error),
    /// The algorithm is not ES384 or the content type is not [`CONTENT_TYPE`].
    WrongHeader,
    /// `x5chain` is not exactly one certificate whose SPKI digest is the pin.
    NotPinned,
    /// The payload breaks the v1 schema.
    Malformed(&'static str),
    /// An extension marked critical (this version knows none).
    UnknownCriticalExtension,
    /// The bundle's generation is below the held one.
    Rollback {
        /// The held floor.
        held: u64,
        /// The offered generation.
        offered: u64,
    },
}

impl core::fmt::Display for TrustBundleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TrustBundleError::Cose(e) => write!(f, "trust bundle COSE_Sign1 refused: {e:?}"),
            TrustBundleError::WrongHeader => {
                f.write_str("trust bundle is not ES384 with the v1 content type")
            }
            TrustBundleError::NotPinned => {
                f.write_str("trust bundle is not signed by the pinned cluster identity root")
            }
            TrustBundleError::Malformed(w) => write!(f, "trust bundle malformed: {w}"),
            TrustBundleError::UnknownCriticalExtension => {
                f.write_str("trust bundle has a critical extension")
            }
            TrustBundleError::Rollback { held, offered } => {
                write!(
                    f,
                    "trust bundle generation {offered} is below the held {held}"
                )
            }
        }
    }
}

impl std::error::Error for TrustBundleError {}

impl TrustBundleError {
    /// The §6.1 code: `ID_FLOOR_ROLLBACK` for a lower generation, `ID_CERT_CHAIN_INVALID` for everything else.
    pub fn id_code(&self) -> IdCode {
        match self {
            TrustBundleError::Rollback { .. } => IdCode::FloorRollback,
            _ => IdCode::CertChainInvalid,
        }
    }
}

/// SHA-256 of `spki` (a DER SubjectPublicKeyInfo).
pub fn spki_sha256(spki: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, spki).as_ref());
    out
}

/// The SPKI digest of a DER certificate (the root pin's form), `None` when it does not parse.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    crate::peer_binding::leaf_spki(cert_der).map(|s| spki_sha256(&s))
}

fn bytes(b: &[u8]) -> DValue {
    DValue::Bytes(b.to_vec())
}

fn uint(n: u64) -> DValue {
    DValue::Uint(n)
}

fn encode_payload(c: &TrustBundleContent) -> DValue {
    let planes = c
        .planes
        .iter()
        .map(|(p, certs)| {
            (
                DValue::Text(p.name().to_owned()),
                DValue::Array(certs.iter().map(|d| bytes(d)).collect()),
            )
        })
        .collect();
    let members = c
        .members
        .iter()
        .map(|m| {
            DValue::Map(vec![
                (uint(1), bytes(&m.id)),
                (uint(2), bytes(&m.node)),
                (uint(3), bytes(&m.cert)),
                (
                    uint(4),
                    DValue::Array(
                        m.capabilities
                            .iter()
                            .map(|k| DValue::Text(k.name().to_owned()))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let digests = |v: &[[u8; 32]]| DValue::Array(v.iter().map(|d| bytes(d)).collect());
    let mut entries = vec![
        (uint(1), uint(1)),
        (uint(2), DValue::Text(c.trust_domain.clone())),
        (uint(3), bytes(&c.cluster_id)),
        (uint(4), uint(c.generation)),
        (uint(5), uint(c.issued_at_ms)),
        (uint(6), DValue::Map(planes)),
        (uint(7), DValue::Array(members)),
        (uint(8), digests(&c.feed_signers)),
        (uint(9), digests(&c.retired)),
        (uint(10), uint(c.min_peer_bundle)),
    ];
    if !c.nvidia_roots.is_empty() {
        entries.push((
            uint(11),
            DValue::Array(c.nvidia_roots.iter().map(|d| bytes(d)).collect()),
        ));
    }
    DValue::Map(entries)
}

/// Signs `content` as a v1 bundle under the cluster identity root `root_cert_der`, whose key signs the Sig_structure
/// through `sign` (ECDSA P-384 SHA-384, fixed `r || s`). For the offline root holder and its provisioning tool. The
/// output is verified under the root's own pin before it is returned, so this never emits a bundle
/// [`verify_trust_bundle`] refuses.
///
/// # Errors
/// [`TrustBundleError`]: the content breaks the schema, the signer fails, or the self-check refuses.
pub fn sign_trust_bundle(
    content: &TrustBundleContent,
    root_cert_der: &[u8],
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, TrustBundleError> {
    let header = Sign1Header {
        alg: CoseAlg::Es384,
        content_type: Some(CONTENT_TYPE.to_owned()),
        x5chain: vec![root_cert_der.to_vec()],
    };
    let out = sign1(&header, &encode_payload(content), EXTERNAL_AAD, sign)
        .map_err(TrustBundleError::Cose)?;
    let pin = cert_spki_sha256(root_cert_der).ok_or(TrustBundleError::NotPinned)?;
    verify_trust_bundle(&out, &pin)?;
    Ok(out)
}

/// Verifies `bytes` as a v1 bundle signed by the root whose SPKI digest is `root_spki_sha256` (module docs).
///
/// # Errors
/// [`TrustBundleError`], in order: COSE shape and size, header, pin, signature, payload schema.
pub fn verify_trust_bundle(
    bytes: &[u8],
    root_spki_sha256: &[u8; 32],
) -> Result<VerifiedTrustBundle, TrustBundleError> {
    let payload = verify_root_signed(bytes, root_spki_sha256, CONTENT_TYPE)?;
    let content = decode_payload(&payload)?;
    let mut member_spki = Vec::with_capacity(content.members.len());
    let mut member_points = Vec::with_capacity(content.members.len());
    for m in &content.members {
        let spki = crate::peer_binding::leaf_spki(&m.cert).ok_or(TrustBundleError::Malformed(
            "member certificate does not parse",
        ))?;
        let point = spki
            .strip_prefix(crate::cert::P256_SPKI_PREFIX.as_slice())
            .filter(|p| p.len() == 65)
            .ok_or(TrustBundleError::Malformed("member key is not ECDSA P-256"))?;
        member_points.push(point.to_vec());
        member_spki.push(spki_sha256(&spki));
    }
    for (i, d) in member_spki.iter().enumerate() {
        if member_spki.get(..i).unwrap_or_default().contains(d) {
            return Err(TrustBundleError::Malformed("two members share a key"));
        }
    }
    Ok(VerifiedTrustBundle {
        content,
        member_spki,
        member_points,
        root_pin: *root_spki_sha256,
    })
}

/// The COSE `content type` of a v1 metadata catalog (S1.23 P6): the root-signed static catalog CP-019 serves its
/// OD-MD-29 stand-ins from. Its own type, so a bundle is never read as a catalog nor a catalog as a bundle.
pub const CATALOG_CONTENT_TYPE: &str = "application/nvstx-metadata-catalog+cbor;v=1";

/// A catalog that verified under the bundle's root (see [`verify_catalog`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCatalog {
    /// The signed catalog generation, at least 1. The reader refuses one below its floor (rollback).
    pub generation: u64,
    /// The signed document, opaque here.
    pub document: Vec<u8>,
}

/// Signs `document` (the catalog's bytes, opaque here) at catalog `generation` (at least 1) as a v1 metadata catalog
/// under the cluster identity root, as [`sign_trust_bundle`] does for a bundle, and verifies the output under the
/// root's own pin before returning it. The payload is the map `{1: generation, 2: document}`.
///
/// # Errors
/// [`TrustBundleError`]: generation 0, the signer fails, or the self-check refuses.
pub fn sign_catalog(
    generation: u64,
    document: &[u8],
    root_cert_der: &[u8],
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, TrustBundleError> {
    if generation == 0 {
        return Err(TrustBundleError::Malformed("catalog generation is 0"));
    }
    let header = Sign1Header {
        alg: CoseAlg::Es384,
        content_type: Some(CATALOG_CONTENT_TYPE.to_owned()),
        x5chain: vec![root_cert_der.to_vec()],
    };
    let payload = DValue::Map(vec![
        (uint(1), uint(generation)),
        (uint(2), bytes(document)),
    ]);
    let out = sign1(&header, &payload, EXTERNAL_AAD, sign).map_err(TrustBundleError::Cose)?;
    let pin = cert_spki_sha256(root_cert_der).ok_or(TrustBundleError::NotPinned)?;
    verify_catalog(&out, &pin)?;
    Ok(out)
}

/// Verifies `signed` as a v1 metadata catalog signed by the root whose SPKI digest is `root_spki_sha256` and returns
/// its generation and document. A reader passes the pin its trust bundle verified under
/// ([`VerifiedTrustBundle::root_pin`]), never a second one. Only the signature, the root and the payload shape are
/// checked here; the document's rules, its trust domain and cluster against the bundle's, and the generation floor are
/// the reader's (CP-019's `catalog`).
///
/// # Errors
/// [`TrustBundleError`], in order: COSE shape and size, header (ES384 and [`CATALOG_CONTENT_TYPE`]), pin, signature,
/// and a payload that is not exactly `{1: generation >= 1, 2: document}`.
pub fn verify_catalog(
    signed: &[u8],
    root_spki_sha256: &[u8; 32],
) -> Result<VerifiedCatalog, TrustBundleError> {
    let bad = TrustBundleError::Malformed("catalog payload is not {1: generation, 2: document}");
    let DValue::Map(entries) = verify_root_signed(signed, root_spki_sha256, CATALOG_CONTENT_TYPE)?
    else {
        return Err(bad);
    };
    match entries.as_slice() {
        [
            (DValue::Uint(1), DValue::Uint(generation)),
            (DValue::Uint(2), DValue::Bytes(document)),
        ] if *generation >= 1 => Ok(VerifiedCatalog {
            generation: *generation,
            document: document.clone(),
        }),
        _ => Err(bad),
    }
}

/// The one root-signature check of a bundle, a catalog and (S5.4 P3) a verifier bootstrap artefact
/// ([`crate::verifier_bootstrap`]): an untagged COSE_Sign1 within [`TRUST_BUNDLE_CAP`], ES384 with exactly
/// `content_type`, `x5chain` exactly one certificate whose SPKI digest is the pin, and the signature verifying under
/// that P-384 key. Returns the payload.
pub(crate) fn verify_root_signed(
    bytes: &[u8],
    root_spki_sha256: &[u8; 32],
    content_type: &str,
) -> Result<DValue, TrustBundleError> {
    let mut header_ok = false;
    let mut pinned = false;
    let verified = verify1(bytes, TRUST_BUNDLE_CAP, EXTERNAL_AAD, |h, tbs, sig| {
        header_ok = h.alg == CoseAlg::Es384 && h.content_type.as_deref() == Some(content_type);
        // SEAM-13 INV-ID-57: the root key is the pinned one, never one the bundle introduces
        let [root] = h.x5chain.as_slice() else {
            return false;
        };
        let Some(spki) = crate::peer_binding::leaf_spki(root) else {
            return false;
        };
        pinned = spki_sha256(&spki) == *root_spki_sha256;
        let point = spki.strip_prefix(P384_SPKI_PREFIX.as_slice());
        match point {
            Some(p) if header_ok && pinned && p.len() == 97 => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, p)
                    .verify(tbs, sig)
                    .is_ok()
            }
            _ => false,
        }
    });
    let v = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) if !header_ok => return Err(TrustBundleError::WrongHeader),
        Err(Sign1Error::BadSignature) if !pinned => return Err(TrustBundleError::NotPinned),
        Err(e) => return Err(TrustBundleError::Cose(e)),
    };
    Ok(v.payload)
}

fn want_uint(v: &DValue, what: &'static str) -> Result<u64, TrustBundleError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(TrustBundleError::Malformed(what)),
    }
}

fn want_bytes<'a>(v: &'a DValue, what: &'static str) -> Result<&'a [u8], TrustBundleError> {
    match v {
        DValue::Bytes(b) => Ok(b),
        _ => Err(TrustBundleError::Malformed(what)),
    }
}

fn want_16(v: &DValue, what: &'static str) -> Result<[u8; 16], TrustBundleError> {
    want_bytes(v, what)?
        .try_into()
        .map_err(|_| TrustBundleError::Malformed(what))
}

fn want_array<'a>(v: &'a DValue, what: &'static str) -> Result<&'a [DValue], TrustBundleError> {
    match v {
        DValue::Array(a) if a.len() <= MAX_LIST => Ok(a),
        _ => Err(TrustBundleError::Malformed(what)),
    }
}

fn certs(v: &DValue, what: &'static str) -> Result<Vec<Vec<u8>>, TrustBundleError> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for c in want_array(v, what)? {
        let c = want_bytes(c, what)?;
        if c.is_empty() || c.len() > MAX_CERT_LEN || out.iter().any(|o| o.as_slice() == c) {
            return Err(TrustBundleError::Malformed(what));
        }
        out.push(c.to_vec());
    }
    Ok(out)
}

fn digests(v: &DValue, what: &'static str) -> Result<Vec<[u8; 32]>, TrustBundleError> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for d in want_array(v, what)? {
        let d: [u8; 32] = want_bytes(d, what)?
            .try_into()
            .map_err(|_| TrustBundleError::Malformed(what))?;
        if out.contains(&d) {
            return Err(TrustBundleError::Malformed(what));
        }
        out.push(d);
    }
    Ok(out)
}

fn member(v: &DValue) -> Result<BundleMember, TrustBundleError> {
    let DValue::Map(e) = v else {
        return Err(TrustBundleError::Malformed("member is not a map"));
    };
    let [
        (DValue::Uint(1), id),
        (DValue::Uint(2), node),
        (DValue::Uint(3), cert),
        (DValue::Uint(4), caps),
    ] = e.as_slice()
    else {
        return Err(TrustBundleError::Malformed(
            "member keys are not exactly 1-4",
        ));
    };
    let cert = want_bytes(cert, "member cert")?;
    if cert.is_empty() || cert.len() > MAX_CERT_LEN {
        return Err(TrustBundleError::Malformed("member cert"));
    }
    let mut capabilities = Vec::new();
    for c in want_array(caps, "member capabilities")? {
        let DValue::Text(t) = c else {
            return Err(TrustBundleError::Malformed("member capability"));
        };
        let k = Capability::of(t).ok_or(TrustBundleError::Malformed("unknown capability"))?;
        if capabilities.contains(&k) {
            return Err(TrustBundleError::Malformed("capability named twice"));
        }
        capabilities.push(k);
    }
    capabilities.sort();
    Ok(BundleMember {
        id: want_16(id, "member id")?,
        node: want_16(node, "member node")?,
        cert: cert.to_vec(),
        capabilities,
    })
}

fn decode_payload(v: &DValue) -> Result<TrustBundleContent, TrustBundleError> {
    let DValue::Map(entries) = v else {
        return Err(TrustBundleError::Malformed("payload is not a map"));
    };
    let mut fields: [Option<&DValue>; 13] = [None; 13];
    for (k, val) in entries {
        let DValue::Uint(k) = k else {
            return Err(TrustBundleError::Malformed("payload key is not a uint"));
        };
        // SEAM-13 INV-ID-57: an unknown key refuses the bundle (v1 is closed; extensions go under key 12)
        let slot = usize::try_from(*k)
            .ok()
            .filter(|k| (1..=12).contains(k))
            .and_then(|k| fields.get_mut(k))
            .ok_or(TrustBundleError::Malformed("unknown payload key"))?;
        *slot = Some(val);
    }
    let req = |k: usize, what: &'static str| -> Result<&DValue, TrustBundleError> {
        fields
            .get(k)
            .copied()
            .flatten()
            .ok_or(TrustBundleError::Malformed(what))
    };
    if want_uint(req(1, "version")?, "version")? != 1 {
        return Err(TrustBundleError::Malformed("version is not 1"));
    }
    let DValue::Text(trust_domain) = req(2, "trust_domain")? else {
        return Err(TrustBundleError::Malformed("trust_domain"));
    };
    if !names::is_trust_domain(trust_domain) {
        return Err(TrustBundleError::Malformed("trust_domain"));
    }
    let generation = want_uint(req(4, "generation")?, "generation")?;
    if generation == 0 {
        return Err(TrustBundleError::Malformed("generation is 0"));
    }
    let DValue::Map(plane_entries) = req(6, "planes")? else {
        return Err(TrustBundleError::Malformed("planes"));
    };
    let mut planes = Vec::new();
    for (p, list) in plane_entries {
        let DValue::Text(p) = p else {
            return Err(TrustBundleError::Malformed("plane name"));
        };
        let plane = Plane::of(p).ok_or(TrustBundleError::Malformed("unknown plane"))?;
        planes.push((plane, certs(list, "plane certificates")?));
    }
    let raw_members = match req(7, "verifier_members")? {
        DValue::Array(a) if !a.is_empty() && a.len() <= MAX_MEMBERS => a,
        _ => return Err(TrustBundleError::Malformed("verifier_members")),
    };
    let mut members: Vec<BundleMember> = Vec::with_capacity(raw_members.len());
    for m in raw_members {
        let m = member(m)?;
        // SEAM-13 INV-ID-10: each member counts once
        if members.iter().any(|o| o.id == m.id) {
            return Err(TrustBundleError::Malformed("member named twice"));
        }
        members.push(m);
    }
    if let Some(ext) = fields.get(12).copied().flatten() {
        let DValue::Map(ext) = ext else {
            return Err(TrustBundleError::Malformed("extensions"));
        };
        for (name, val) in ext {
            match (name, val) {
                (DValue::Text(_), DValue::Array(a)) => match a.as_slice() {
                    [DValue::Bool(true), _] => {
                        return Err(TrustBundleError::UnknownCriticalExtension);
                    }
                    [DValue::Bool(false), _] => {}
                    _ => return Err(TrustBundleError::Malformed("extension")),
                },
                _ => return Err(TrustBundleError::Malformed("extension")),
            }
        }
    }
    Ok(TrustBundleContent {
        trust_domain: trust_domain.clone(),
        cluster_id: want_16(req(3, "cluster_id")?, "cluster_id")?,
        generation,
        issued_at_ms: want_uint(req(5, "issued_at_ms")?, "issued_at_ms")?,
        planes,
        members,
        feed_signers: digests(req(8, "feed_signers")?, "feed_signers")?,
        retired: digests(req(9, "retired")?, "retired")?,
        min_peer_bundle: want_uint(req(10, "min_peer_bundle")?, "min_peer_bundle")?,
        nvidia_roots: match fields.get(11).copied().flatten() {
            Some(v) => certs(v, "nvidia_roots")?,
            None => Vec::new(),
        },
    })
}

impl VerifiedTrustBundle {
    /// The verified content.
    pub fn content(&self) -> &TrustBundleContent {
        &self.content
    }
    /// The trust domain.
    pub fn trust_domain(&self) -> &str {
        &self.content.trust_domain
    }
    /// The cluster.
    pub fn cluster_id(&self) -> [u8; 16] {
        self.content.cluster_id
    }
    /// The generation.
    pub fn generation(&self) -> u64 {
        self.content.generation
    }
    /// The root pin this bundle verified under (S1.23 P6): the pin a root-signed catalog is verified under.
    pub fn root_pin(&self) -> &[u8; 32] {
        &self.root_pin
    }
    /// The DER issuing-CA certificates of `plane` (empty when the bundle lists none).
    pub fn plane(&self, plane: Plane) -> &[Vec<u8>] {
        self.content
            .planes
            .iter()
            .find(|(p, _)| *p == plane)
            .map_or(&[], |(_, c)| c.as_slice())
    }
    /// `plane`'s issuing CAs, DER, minus every CA whose SPKI digest is in `retired` (the certificates
    /// [`Self::plane_anchors`] reads): what a rustls verifier built on [`crate::service_peer::ServicePeerPolicy`] takes
    /// (S5.6-3a).
    pub fn plane_anchor_certs(&self, plane: Plane) -> Vec<Vec<u8>> {
        // SEAM-13 INV-ID-12: a retired CA anchors nothing
        self.plane(plane)
            .iter()
            .filter(|c| cert_spki_sha256(c).is_some_and(|d| !self.content.retired.contains(&d)))
            .cloned()
            .collect()
    }
    /// `plane`'s issuing CAs as webpki trust anchors, minus every CA whose SPKI digest is in `retired`.
    ///
    /// # Errors
    /// `ID_CERT_CHAIN_INVALID` when no CA of the plane is left or a certificate is not an anchor webpki reads.
    pub fn plane_anchors(&self, plane: Plane) -> Result<Vec<TrustAnchor<'static>>, IdCode> {
        // SEAM-13 INV-ID-12: a retired CA anchors nothing
        let certs: Vec<&Vec<u8>> = self
            .plane(plane)
            .iter()
            .filter(|c| cert_spki_sha256(c).is_some_and(|d| !self.content.retired.contains(&d)))
            .collect();
        if certs.is_empty() {
            return Err(IdCode::CertChainInvalid);
        }
        certs
            .into_iter()
            .map(|c| {
                let der = CertificateDer::from(c.as_slice());
                webpki::anchor_from_trusted_cert(&der)
                    .map(|a| a.to_owned())
                    .map_err(|_| IdCode::CertChainInvalid)
            })
            .collect()
    }
    /// The usable keys of the members holding `cap`: never a retired one, and for [`Capability::FeedSign`] only one
    /// listed in `feed_signers` (0.30 r11).
    pub fn member_keys(&self, cap: Capability) -> Vec<MemberKey<'_>> {
        self.content
            .members
            .iter()
            .zip(self.member_spki.iter().zip(&self.member_points))
            .filter(|(m, (spki, _))| {
                m.capabilities.contains(&cap)
                    && !self.content.retired.contains(spki)
                    && (cap != Capability::FeedSign || self.content.feed_signers.contains(spki))
            })
            .map(|(m, (_, point))| MemberKey {
                member_id: m.id,
                public_key: point,
            })
            .collect()
    }
}
