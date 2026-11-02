//! The evidence-bundle wire form (SEAM-13 §3.8, 0.20; D35.2 slice 3d): the bytes the agent forwards in
//! `SubmitEvidence` and the verifier worker opens before any vendor parser runs.
//!
//! **Four parts.** A bundle carries up to 256 KiB of vendor evidence and eight 8 KiB certificates, more than the
//! 64 KiB any `nvstx-dcbor-v1` item may hold (SEAM-02 §3.16b D1). So the CBOR part is a small **manifest** that commits
//! to each blob by length and SHA-256, and the blobs travel beside it unencoded. Untrusted CBOR parsing stays within
//! [`MAX_MANIFEST_LEN`].
//!
//! **Bundle digest.** SHA-256 of the manifest bytes: "the canonical evidence bundle", the decision's `evidence_digest`.
//! Since the manifest commits to the blobs, the digest identifies them too.
//!
//! **Forwarder signature.** `MK`'s ES256 signature, fixed 64-byte `r || s`, over [`forwarder_message`]: a context string
//! that separates it from every other `MK` signature, then the digest. §3.8 row 9 checks it (`attest::verify_evidence`).
//!
//! **Feature-free:** the agent seals and the verifier opens; nothing here parses the vendor blobs (INV-ID-32).

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_dcbor::{DValue, DcborError};
use nv_stx_types::ClaimClass;

use super::{EvidenceFormat, IdCode, limits};
use crate::decision::codec::{DecisionClaim, DecisionError, as_claims, claims_value};

/// Largest manifest the verifier decodes.
pub const MAX_MANIFEST_LEN: usize = 8192;
/// Most observations one bundle carries.
pub const MAX_OBSERVATIONS: usize = 32;
/// The fixed ES256 signature length (`r || s`, RFC 9053 §2.1).
pub const FORWARDER_SIG_LEN: usize = 64;
/// The context the forwarder signs before the digest (then one zero byte).
pub const FORWARDER_CONTEXT: &[u8] = b"nv-stx/evidence-bundle/v1";
/// Longest `collection.task_id`.
pub const MAX_TASK_ID_LEN: usize = 128;
/// Longest `collection.source`.
pub const MAX_SOURCE_LEN: usize = 256;

const K_VERSION: u64 = 1;
const K_EVIDENCE_ID: u64 = 2;
const K_CHALLENGE_ID: u64 = 3;
const K_NODE_ID: u64 = 4;
const K_FORMAT: u64 = 5;
const K_FORMAT_VERSION: u64 = 6;
const K_KEY_EPOCH: u64 = 7;
const K_VENDOR_EVIDENCE: u64 = 8;
const K_VENDOR_CERT_CHAIN: u64 = 9;
const K_COLLECTION: u64 = 10;
const K_OBSERVATIONS: u64 = 11;
const K_EXTENSIONS: u64 = 21;
const KNOWN: [u64; 12] = [
    K_VERSION,
    K_EVIDENCE_ID,
    K_CHALLENGE_ID,
    K_NODE_ID,
    K_FORMAT,
    K_FORMAT_VERSION,
    K_KEY_EPOCH,
    K_VENDOR_EVIDENCE,
    K_VENDOR_CERT_CHAIN,
    K_COLLECTION,
    K_OBSERVATIONS,
    K_EXTENSIONS,
];

const C_ELAPSED_MS: u64 = 1;
const C_TASK_ID: u64 = 2;
const C_SOURCE: u64 = 3;

/// A bundle as it travels: the manifest and the forwarder signature, then the blobs the manifest commits to.
#[derive(Clone, PartialEq, Eq)]
pub struct BundleWire {
    /// The `nvstx-dcbor-v1` manifest.
    pub manifest: Vec<u8>,
    /// `MK`'s ES256 signature over [`forwarder_message`] of the manifest digest.
    pub forwarder_sig: Vec<u8>,
    /// The opaque vendor evidence (parsed only by the verifier worker, after [`open_bundle`]).
    pub vendor_evidence: Vec<u8>,
    /// The DER device chain, leaf first.
    pub vendor_cert_chain: Vec<Vec<u8>>,
}

impl core::fmt::Debug for BundleWire {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Raw evidence needs its own grant (INV-ID-35): lengths only.
        f.debug_struct("BundleWire")
            .field("manifest_len", &self.manifest.len())
            .field("forwarder_sig_len", &self.forwarder_sig.len())
            .field("vendor_evidence_len", &self.vendor_evidence.len())
            .field("vendor_cert_chain_len", &self.vendor_cert_chain.len())
            .finish()
    }
}

/// The collection report (key 10): RuntimeObserved and informational, it never decides anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    /// How long collection took, on the agent's monotonic clock (never its wall clock).
    pub elapsed_ms: u64,
    /// The collector's task identifier (a Redfish task), printable ASCII.
    pub task_id: Option<String>,
    /// The evidence source as the collector observed it (a BMC address or certificate fingerprint), printable ASCII.
    pub source: Option<String>,
}

/// The manifest fields the agent chooses; the blob descriptors (keys 8 and 9) are computed from the blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleManifest {
    /// Key 2: the `EvidenceId` (SEAM-02 kind 0x00E1).
    pub evidence_id: [u8; 16],
    /// Key 3: the challenge this answers.
    pub challenge_id: [u8; 16],
    /// Key 4: the forwarding node.
    pub node_id: [u8; 16],
    /// Key 5.
    pub format: EvidenceFormat,
    /// Key 6: 1..=65535.
    pub format_version: u16,
    /// Key 7: the forwarder's `MK` key epoch.
    pub key_epoch: u64,
    /// Key 10.
    pub collection: Collection,
    /// Key 11: RuntimeObserved claims only (INV-ID-04).
    pub observations: Vec<DecisionClaim>,
    /// Key 21: non-critical extensions, kept opaque.
    pub extensions: Vec<(DValue, DValue)>,
}

/// An opened bundle: the manifest, checked and bound to the blobs, and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedBundle {
    /// The manifest fields.
    pub manifest: BundleManifest,
    /// SHA-256 of the manifest bytes: the bundle digest, the decision's `evidence_digest` and
    /// `attest::VerifyInputs::bundle_digest`.
    pub digest: [u8; 32],
}

/// Why a bundle could not be sealed or opened. Every variant is `ID_EVIDENCE_MALFORMED` ([`BundleError::code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundleError {
    /// A part is over its limit, or the signature is not 64 bytes.
    TooLarge,
    /// The manifest is not a `nvstx-dcbor-v1` item.
    Encoding(DcborError),
    /// Not a map, a required key missing, or a value of the wrong type or length; the detail names it.
    Malformed(&'static str),
    /// A key v1 does not define.
    UnknownKey,
    /// `version` is not 1.
    UnsupportedVersion,
    /// A format code this release does not know (0 included).
    UnknownFormat,
    /// A blob's length or digest differs from its descriptor, or the certificate count differs.
    BlobMismatch,
    /// `collection` text that is empty, too long or not printable ASCII.
    BadText,
    /// More than [`MAX_OBSERVATIONS`] observations.
    TooManyObservations,
    /// An observation whose key is not `RuntimeObserved` (INV-ID-04).
    NotObserved,
    /// An observation whose stated class is not its key's registry class.
    ClaimClassMismatch,
    /// An observation with an unregistered key.
    UnknownClaimKey,
    /// A critical (negative-key) extension: v1 knows none (§5 item 2).
    CriticalExtension,
    /// `evidence_id`, `challenge_id` or `node_id` is all zero, which no SEAM-02 identifier ever is (INV-DM-24).
    ZeroId,
}

impl BundleError {
    /// The §6.1 code: a bundle that does not open is malformed evidence (§3.8 row 3's malformed clause).
    pub const fn code(self) -> IdCode {
        IdCode::EvidenceMalformed
    }
}

/// The bytes the forwarder signs: [`FORWARDER_CONTEXT`], a zero byte, then the bundle digest.
pub fn forwarder_message(digest: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(FORWARDER_CONTEXT.len() + 1 + 32);
    m.extend_from_slice(FORWARDER_CONTEXT);
    m.push(0);
    m.extend_from_slice(digest);
    m
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

fn printable(t: &str, max: usize) -> Result<(), BundleError> {
    // SEAM-13 INV-ID-35: collector text reaches logs and audit, so it is printable ASCII only
    if t.is_empty() || t.len() > max || !t.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(BundleError::BadText);
    }
    Ok(())
}

/// The size limits, checked before any parsing (INV-ID-32).
fn check_sizes(manifest_len: usize, evidence: &[u8], chain: &[Vec<u8>]) -> Result<(), BundleError> {
    if manifest_len > MAX_MANIFEST_LEN
        || evidence.len() > limits::MAX_VENDOR_EVIDENCE
        || chain.len() > limits::MAX_CHAIN_CERTS
        || chain
            .iter()
            .any(|c| c.is_empty() || c.len() > limits::MAX_CERT_LEN)
    {
        return Err(BundleError::TooLarge);
    }
    Ok(())
}

/// The manifest rules the encoder and the decoder both hold, so the agent never forwards a bundle the verifier refuses.
fn check(m: &BundleManifest) -> Result<(), BundleError> {
    // SEAM-02 INV-DM-24: an all-zero identifier is never valid
    if [&m.evidence_id, &m.challenge_id, &m.node_id]
        .iter()
        .any(|id| id.iter().all(|b| *b == 0))
    {
        return Err(BundleError::ZeroId);
    }
    if m.format_version == 0 {
        return Err(BundleError::Malformed("format_version"));
    }
    if let Some(t) = &m.collection.task_id {
        printable(t, MAX_TASK_ID_LEN)?;
    }
    if let Some(s) = &m.collection.source {
        printable(s, MAX_SOURCE_LEN)?;
    }
    if m.observations.len() > MAX_OBSERVATIONS {
        return Err(BundleError::TooManyObservations);
    }
    for o in &m.observations {
        // SEAM-13 INV-ID-04: the agent reports what it observed; it can never send a measured or authorized claim
        if o.class() != ClaimClass::RuntimeObserved {
            return Err(BundleError::NotObserved);
        }
    }
    for (k, _) in &m.extensions {
        match k {
            DValue::Uint(_) | DValue::Text(_) => {}
            DValue::Nint(_) => return Err(BundleError::CriticalExtension),
            _ => return Err(BundleError::Malformed("extension key type")),
        }
    }
    Ok(())
}

fn descriptor(blob: &[u8]) -> DValue {
    DValue::Array(vec![
        DValue::Uint(blob.len() as u64),
        DValue::Bytes(sha256(blob).to_vec()),
    ])
}

fn manifest_value(m: &BundleManifest, evidence: &[u8], chain: &[Vec<u8>]) -> DValue {
    let mut collection = vec![(
        DValue::Uint(C_ELAPSED_MS),
        DValue::Uint(m.collection.elapsed_ms),
    )];
    if let Some(t) = &m.collection.task_id {
        collection.push((DValue::Uint(C_TASK_ID), DValue::Text(t.clone())));
    }
    if let Some(s) = &m.collection.source {
        collection.push((DValue::Uint(C_SOURCE), DValue::Text(s.clone())));
    }
    let mut map = vec![
        (DValue::Uint(K_VERSION), DValue::Uint(1)),
        (
            DValue::Uint(K_EVIDENCE_ID),
            DValue::Bytes(m.evidence_id.to_vec()),
        ),
        (
            DValue::Uint(K_CHALLENGE_ID),
            DValue::Bytes(m.challenge_id.to_vec()),
        ),
        (DValue::Uint(K_NODE_ID), DValue::Bytes(m.node_id.to_vec())),
        (DValue::Uint(K_FORMAT), DValue::Uint(m.format.code())),
        (
            DValue::Uint(K_FORMAT_VERSION),
            DValue::Uint(u64::from(m.format_version)),
        ),
        (DValue::Uint(K_KEY_EPOCH), DValue::Uint(m.key_epoch)),
        (DValue::Uint(K_VENDOR_EVIDENCE), descriptor(evidence)),
        (
            DValue::Uint(K_VENDOR_CERT_CHAIN),
            DValue::Array(chain.iter().map(|c| descriptor(c)).collect()),
        ),
        (DValue::Uint(K_COLLECTION), DValue::Map(collection)),
        (DValue::Uint(K_OBSERVATIONS), claims_value(&m.observations)),
    ];
    if !m.extensions.is_empty() {
        map.push((
            DValue::Uint(K_EXTENSIONS),
            DValue::Map(m.extensions.clone()),
        ));
    }
    DValue::Map(map)
}

/// Seal a bundle (the agent): build the manifest over the blobs, then sign [`forwarder_message`] of its digest with
/// `sign` (`MK`, ES256, fixed `r || s`). `sign` returning `None` is a refusal.
pub fn seal_bundle(
    m: &BundleManifest,
    vendor_evidence: Vec<u8>,
    vendor_cert_chain: Vec<Vec<u8>>,
    sign: impl FnOnce(&[u8]) -> Option<[u8; FORWARDER_SIG_LEN]>,
) -> Result<BundleWire, BundleError> {
    check_sizes(0, &vendor_evidence, &vendor_cert_chain)?;
    check(m)?;
    let manifest = nv_stx_dcbor::encode(&manifest_value(m, &vendor_evidence, &vendor_cert_chain))
        .map_err(BundleError::Encoding)?;
    if manifest.len() > MAX_MANIFEST_LEN {
        return Err(BundleError::TooLarge);
    }
    let sig = sign(&forwarder_message(&sha256(&manifest)))
        .ok_or(BundleError::Malformed("forwarder signature"))?;
    Ok(BundleWire {
        manifest,
        forwarder_sig: sig.to_vec(),
        vendor_evidence,
        vendor_cert_chain,
    })
}

fn b16(v: &DValue, what: &'static str) -> Result<[u8; 16], BundleError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| BundleError::Malformed(what)),
        _ => Err(BundleError::Malformed(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Result<u64, BundleError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(BundleError::Malformed(what)),
    }
}

/// A descriptor `[len, sha256]` must describe `blob` exactly.
fn bind(v: &DValue, blob: &[u8]) -> Result<(), BundleError> {
    let DValue::Array(a) = v else {
        return Err(BundleError::Malformed("descriptor"));
    };
    let [DValue::Uint(len), DValue::Bytes(d)] = a.as_slice() else {
        return Err(BundleError::Malformed("descriptor"));
    };
    if d.len() != 32 {
        return Err(BundleError::Malformed("descriptor digest"));
    }
    // SEAM-13 INV-ID-06: the forwarder's signature covers the blobs only through these descriptors
    if *len != blob.len() as u64 || d.as_slice() != sha256(blob) {
        return Err(BundleError::BlobMismatch);
    }
    Ok(())
}

fn collection(v: &DValue) -> Result<Collection, BundleError> {
    let DValue::Map(entries) = v else {
        return Err(BundleError::Malformed("collection"));
    };
    let mut c = Collection {
        elapsed_ms: 0,
        task_id: None,
        source: None,
    };
    let mut elapsed = false;
    for (k, val) in entries {
        let text = |what| match val {
            DValue::Text(t) => Ok(t.clone()),
            _ => Err(BundleError::Malformed(what)),
        };
        match k {
            DValue::Uint(C_ELAPSED_MS) => {
                c.elapsed_ms = uint(val, "elapsed_ms")?;
                elapsed = true;
            }
            DValue::Uint(C_TASK_ID) => c.task_id = Some(text("task_id")?),
            DValue::Uint(C_SOURCE) => c.source = Some(text("source")?),
            _ => return Err(BundleError::UnknownKey),
        }
    }
    if !elapsed {
        return Err(BundleError::Malformed("elapsed_ms"));
    }
    Ok(c)
}

fn observations(v: &DValue) -> Result<Vec<DecisionClaim>, BundleError> {
    let DValue::Array(items) = v else {
        return Err(BundleError::Malformed("observations"));
    };
    if items.len() > MAX_OBSERVATIONS {
        return Err(BundleError::TooManyObservations);
    }
    as_claims(v).map_err(|e| match e {
        DecisionError::UnknownClaimKey => BundleError::UnknownClaimKey,
        DecisionError::ClaimClassMismatch => BundleError::ClaimClassMismatch,
        DecisionError::Malformed(what) => BundleError::Malformed(what),
        _ => BundleError::Malformed("observation"),
    })
}

/// Open a bundle (the verifier worker), failing closed, before any vendor parser runs: the size limits, a strict
/// manifest decode with every rule of the encoder, then each blob bound to its descriptor. The forwarder signature is
/// checked by §3.8 row 9 over [`forwarder_message`] of the returned digest. Opening consumes no challenge.
pub fn open_bundle(w: &BundleWire) -> Result<OpenedBundle, BundleError> {
    // SEAM-13 INV-ID-32: every limit before any parsing
    check_sizes(w.manifest.len(), &w.vendor_evidence, &w.vendor_cert_chain)?;
    if w.forwarder_sig.len() != FORWARDER_SIG_LEN {
        return Err(BundleError::TooLarge);
    }
    let v = nv_stx_dcbor::decode(&w.manifest, MAX_MANIFEST_LEN).map_err(BundleError::Encoding)?;
    let DValue::Map(entries) = v else {
        return Err(BundleError::Malformed("not a map"));
    };
    for (k, _) in &entries {
        let DValue::Uint(k) = k else {
            return Err(BundleError::UnknownKey);
        };
        if !KNOWN.contains(k) {
            return Err(BundleError::UnknownKey);
        }
    }
    let get = |key: u64| {
        entries.iter().find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
    };
    let req = |key: u64, what: &'static str| get(key).ok_or(BundleError::Malformed(what));
    if uint(req(K_VERSION, "version")?, "version")? != 1 {
        return Err(BundleError::UnsupportedVersion);
    }
    let format = EvidenceFormat::from_code(uint(req(K_FORMAT, "format")?, "format")?)
        .ok_or(BundleError::UnknownFormat)?;
    let format_version = u16::try_from(uint(
        req(K_FORMAT_VERSION, "format_version")?,
        "format_version",
    )?)
    .map_err(|_| BundleError::Malformed("format_version"))?;
    let extensions = match get(K_EXTENSIONS) {
        None => Vec::new(),
        Some(DValue::Map(e)) => e.clone(),
        Some(_) => return Err(BundleError::Malformed("extensions")),
    };
    let m = BundleManifest {
        evidence_id: b16(req(K_EVIDENCE_ID, "evidence_id")?, "evidence_id")?,
        challenge_id: b16(req(K_CHALLENGE_ID, "challenge_id")?, "challenge_id")?,
        node_id: b16(req(K_NODE_ID, "node_id")?, "node_id")?,
        format,
        format_version,
        key_epoch: uint(req(K_KEY_EPOCH, "key_epoch")?, "key_epoch")?,
        collection: collection(req(K_COLLECTION, "collection")?)?,
        observations: observations(req(K_OBSERVATIONS, "observations")?)?,
        extensions,
    };
    check(&m)?;
    // Bind the blobs to the descriptors the forwarder signed.
    bind(
        req(K_VENDOR_EVIDENCE, "vendor_evidence")?,
        &w.vendor_evidence,
    )?;
    let DValue::Array(certs) = req(K_VENDOR_CERT_CHAIN, "vendor_cert_chain")? else {
        return Err(BundleError::Malformed("vendor_cert_chain"));
    };
    if certs.len() > limits::MAX_CHAIN_CERTS {
        return Err(BundleError::TooLarge);
    }
    if certs.len() != w.vendor_cert_chain.len() {
        return Err(BundleError::BlobMismatch);
    }
    for (d, c) in certs.iter().zip(&w.vendor_cert_chain) {
        bind(d, c)?;
    }
    Ok(OpenedBundle {
        manifest: m,
        digest: sha256(&w.manifest),
    })
}
