//! Streaming `.nvx` verification, SEAM-19 §3.15 steps 2-14 (steps 1 and 15, upload binding and the journal append,
//! belong to the agent).
//!
//! Memory is bounded: the container is read block by block; file payloads are hashed incrementally and handed to the
//! caller's [`StagingSink`] in 64 KiB chunks; `zstd` payloads are decoded with a capped window and an output limit of
//! `size + 1`. Only bounded items are buffered: `manifest.json` (≤ 1 MiB), each envelope (≤ 64 KiB), each build-record
//! file (≤ 64 KiB, at most 64 records), the first 64 bytes of each entrypoint and, for a `plugin`/`provider`, the
//! packed configuration descriptor (≤ 256 KiB, SEAM-17 §3.16.8; SEAM-16 V9). Peak heap is at most about
//! 1 MiB + 16 × 64 KiB + 64 × 64 KiB + 256 KiB + the zstd window (≤ 8 MiB) + 128 KiB of buffers, i.e. under 15 MiB.
//!
//! Step 2 fails at the first layout fault in stream order; steps 3-14 are evaluated after the stream ends, in order,
//! so the reported step is the first that fails, as in `tools/fixture-ref/nvx.py`.

use crate::digest::{
    ArtifactDigest, Hasher, Sha256Bytes, artifact_digest, hex, parse_artifact_digest, parse_hex64,
};
use crate::dsse::{
    Envelope, PROVENANCE_TYPE, RELEASE_STATEMENT_SCHEMA, RELEASE_STATEMENT_TYPE, ReleaseStatement,
    pae, verify_signature,
};
use crate::elf::{ElfCapture, NeededClass};
use crate::error::{DepCode, Rejection, VerifyError, reject};
use crate::extension::HookCatalogue;
use crate::extension::ceilings::{
    CAPABILITY_CEILING, CapabilityRegistry, Ceilings, InstallAuthority, check_authority,
    check_ceilings,
};
use crate::extension::manifest::{ExtensionManifest, HostingModeKind, Privileges};
use crate::generated::vendor_pins::VENDOR_PINNED_NAMES;
use crate::json::{jcs, parse_strict};
use crate::manifest::{
    ArtifactKind, ArtifactManifest, DeploymentProfile, Encoding, FileMode, MAX_ARTIFACT_BYTES,
    MAX_FILES, TargetTriple, buffered_paths, file_shapes,
};
use crate::tar::{TarError, TarReader};
use crate::trust::{SigAlg, TrustKeyRef, TrustPolicy};
use nv_stx_mgmt_api::pcfg::{self, MAX_DESCRIPTOR_BYTES};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::num::NonZeroU64;

/// Largest `manifest.json` entry.
pub const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Largest signature envelope entry.
pub const MAX_ENVELOPE_BYTES: u64 = 64 << 10;
/// Largest number of signature envelopes.
pub const MAX_ENVELOPES: usize = 16;
/// Largest build-record file (container spec §5; a SEAM-01 record is about 2 KiB).
pub const MAX_BUILD_RECORD_BYTES: u64 = 64 << 10;
/// Largest zstd window the decoder accepts (bounded memory on the card).
pub const MAX_ZSTD_WINDOW: u64 = 8 << 20;
/// Step 11's provenance build type of a first-party Rust build (`cargo xtask dist`), admitted for every kind.
pub const BUILD_TYPE_XTASK_DIST: &str = "https://nv-stx.invalid/build/xtask-dist/v1";
/// Step 11's provenance build type of a native CMake build (the NVIDIA shim), admitted only for a
/// `native-dependency` (owner ruling R37 of nv-stx3 with nv-stx, SEAM-19, 16 November 2026).
pub const BUILD_TYPE_NATIVE_CMAKE: &str = "https://nv-stx.invalid/build/native-cmake/v1";
const CHUNK: usize = 64 << 10;

/// The admission mode, computed from the card's persisted mode record, never from a request (SEAM-19 §3.15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionMode {
    Production,
    Development { epoch: NonZeroU64 },
}

/// Facts of the node (a card, or a generic host) the artifact is verified for.
///
/// `Serialize` only, with these field names: the agent's `FootprintReport.platform` (SEAM-19 0.36 §3.23,
/// `schemas/telemetry/footprint-report.v1.schema.json`). Nothing decodes it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PlatformFacts {
    /// The node's deployment profile (SEAM-19 0.16 §3.28.2).
    pub deployment_profile: DeploymentProfile,
    /// `generic-x86_64-nvme` or `generic-aarch64-nvme` on a `generic-host` node; `None` on a BlueField. Step 5 refuses
    /// facts where this, `card`, the profile and the triple disagree (fail closed).
    pub host_class: Option<String>,
    pub triple: String,
    pub cpu_features: Vec<String>,
    pub glibc: String,
    pub kernel: String,
    pub os: String,
    pub bsp: String,
    pub doca: Option<String>,
    pub card: String,
    /// Installed ABI versions by manifest `abi` key (`sdk`, `mgmt_api`, ...).
    pub installed_abis: BTreeMap<String, Vec<String>>,
    /// Admitted dependency artifact digests.
    pub installed_dependencies: Vec<ArtifactDigest>,
    /// SEAM-19 §3.28.2 step 7: the dependency digests whose own verification found them vendor-linked
    /// ([`Verified::vendor_linked`]), and every installed or supplied digest whose status the caller does not know
    /// (unknown counts as linked, fail closed). A generic-host core artifact pinning one is refused at step 7; every
    /// artifact pinning one is itself vendor-linked, which makes the rule transitive. Verification input only, never a
    /// node fact: the footprint report's closed `platform` object never shows it.
    #[serde(skip)]
    pub vendor_linked_dependencies: Vec<ArtifactDigest>,
}

/// SEAM-19 0.16 §3.28.2: `bluefield` ⇒ a card and no host class; `generic-host` ⇒ no card and the host class of the
/// node's own triple. Anything else is refused at step 5 (fail closed).
fn platform_consistent(pf: &PlatformFacts) -> bool {
    match pf.deployment_profile {
        DeploymentProfile::Bluefield => pf.host_class.is_none() && !pf.card.is_empty(),
        DeploymentProfile::GenericHost => {
            pf.card.is_empty()
                && TargetTriple::parse(&pf.triple)
                    .is_some_and(|t| pf.host_class.as_deref() == Some(t.generic_host_class()))
        }
    }
}

/// SEAM-19 0.32 §3.15 "Version facts": a release version is 2 to `max_parts` dot-separated parts of 1-9 ASCII digits.
/// Anything else is `None`; step 5 refuses it and never reads it as a number.
pub(crate) fn release_version(s: &str, max_parts: usize) -> Option<Vec<u64>> {
    // At most `max_parts + 1` pieces: a longer value is refused by the count without being split further, so the cost
    // is bounded whatever the input length (the last piece then holds a '.', which no part may contain anyway).
    let parts: Vec<&str> = s.splitn(max_parts.saturating_add(1), '.').collect();
    if !(2..=max_parts).contains(&parts.len()) {
        return None;
    }
    parts
        .iter()
        .map(|p| {
            ((1..=9).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse::<u64>().ok())
                .flatten()
        })
        .collect()
}

/// The node's kernel release, as the BOM's `os.kernel` and `uname -r` give it: the release version (2-4 parts) before
/// the first `-`. If a `-` is present, the rest must be non-empty and in `[A-Za-z0-9._+~-]`; it is ignored, so
/// `6.8.0-1030-bluefield` reads as 6.8.0 and `6.8-rc1` as 6.8.
fn node_kernel_version(s: &str) -> Option<Vec<u64>> {
    let (head, rest) = match s.split_once('-') {
        Some((head, rest)) => (head, Some(rest)),
        None => (s, None),
    };
    let suffix_ok = rest.is_none_or(|r| {
        !r.is_empty()
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
    });
    suffix_ok.then(|| release_version(head, 4)).flatten()
}

/// The node's glibc, in `gnu_get_libc_version()` form: a release version of 2-3 parts with no suffix.
fn node_glibc_version(s: &str) -> Option<Vec<u64>> {
    release_version(s, 3)
}

/// `a <= b`, compared numerically part by part, with a missing trailing part reading as 0 (`6.8` = `6.8.0`).
pub(crate) fn version_le(a: &[u64], b: &[u64]) -> bool {
    let n = a.len().max(b.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    (0..n)
        .map(|i| (at(a, i), at(b, i)))
        .find(|(x, y)| x != y)
        .is_none_or(|(x, y)| x < y)
}

/// What step 5's target half gives its ELF half: the manifest triple, the node's glibc, the target's `glibc_max` and
/// the facts matched.
type Step5Target = (TargetTriple, Vec<u64>, Vec<u64>, Vec<&'static str>);

/// Step 5's target half (the manifest's `target` against the node's facts, before the entrypoints' ELF bytes).
fn step5_target(m: &ArtifactManifest, pf: &PlatformFacts) -> Result<Step5Target, Rejection> {
    let t = &m.target;
    // SEAM-19 INV-DEP-58: the (profile, triple) pair, the node's facts and the profile match, before the target
    // fields (0.16 §3.28.2); every refusal is DEP_TARGET_MISMATCH and the agent discards the staged bytes
    let profile = t.deployment_profile.unwrap_or_default();
    let Some(triple) = TargetTriple::parse(&t.triple).filter(|tr| tr.pair_allowed(profile)) else {
        return reject(
            DepCode::TargetMismatch,
            format!(
                "target pair ({}, {}) is not allowed",
                profile.as_str(),
                t.triple
            ),
        );
    };
    if !platform_consistent(pf) {
        return reject(
            DepCode::TargetMismatch,
            "the node's platform facts are inconsistent",
        );
    }
    if profile != pf.deployment_profile {
        return reject(
            DepCode::TargetMismatch,
            format!(
                "deployment profile {} does not match the node ({})",
                profile.as_str(),
                pf.deployment_profile.as_str()
            ),
        );
    }
    if profile == DeploymentProfile::GenericHost && (!t.cards.is_empty() || t.doca.is_some()) {
        return reject(
            DepCode::TargetMismatch,
            "a generic-host target names cards or doca",
        );
    }
    let mut matched = vec![
        "deployment_profile",
        "triple",
        "cpu_features",
        "glibc",
        "kernel",
        "os",
        "bsp",
    ];
    matched.push(match profile {
        DeploymentProfile::Bluefield => "card",
        DeploymentProfile::GenericHost => "host_class",
    });
    // SEAM-19 INV-DEP-12: every version is read strictly before it is compared (0.32 §3.15 "Version facts"); an
    // unparsable node fact or target value is refused, never read as a number that passes every target
    let Some(node_kernel) = node_kernel_version(&pf.kernel) else {
        return reject(
            DepCode::TargetMismatch,
            "the node's kernel fact is not a kernel release",
        );
    };
    let Some(node_glibc) = node_glibc_version(&pf.glibc) else {
        return reject(
            DepCode::TargetMismatch,
            "the node's glibc fact is not a release version",
        );
    };
    let (Some(glibc_max), Some(kernel_min)) = (
        release_version(&t.glibc_max, 3),
        release_version(&t.kernel_min, 4),
    ) else {
        return reject(
            DepCode::TargetMismatch,
            "the target's glibc_max or kernel_min is not a release version",
        );
    };
    if t.triple != pf.triple
        || !t.cpu_features.iter().all(|c| pf.cpu_features.contains(c))
        || !version_le(&glibc_max, &node_glibc)
        || !version_le(&kernel_min, &node_kernel)
        || (!t.os.is_empty() && !t.os.contains(&pf.os))
        || (!t.bsp.is_empty() && !t.bsp.contains(&pf.bsp))
        || (!t.cards.is_empty() && !t.cards.contains(&pf.card))
        || t.doca.as_ref().is_some_and(|d| Some(d) != pf.doca.as_ref())
    {
        return reject(DepCode::TargetMismatch, "target does not match the card");
    }
    if t.doca.is_some() {
        matched.push("doca");
    }
    Ok((triple, node_glibc, glibc_max, matched))
}

/// Step 6: every declared `abi` key is in the inventory `basis` names (ruling R2).
fn step6_abis(
    m: &ArtifactManifest,
    pf: &PlatformFacts,
    basis: AbiBasis<'_>,
) -> Result<(), Rejection> {
    let abis = match basis {
        AbiBasis::PlatformRelease(release) => release,
        AbiBasis::InstalledHost => &pf.installed_abis,
    };
    for (k, v) in m.abi.declared() {
        if !abis.get(k).is_some_and(|vs| vs.iter().any(|x| x == v)) {
            return reject(DepCode::AbiIncompatible, format!("abi {k} {v}"));
        }
    }
    Ok(())
}

/// SEAM-19 §3.15 step 5's target half and step 6 over an already verified manifest (WP-D1-03 task 1: a core upgrade's
/// plan re-checks the staged core's CPU, BSP and ABI targets against the node's facts now). The same functions the
/// streaming verifier runs, in the same order, with the same codes; the entrypoints' ELF half of step 5 needs the
/// artifact's bytes and is not re-run here.
///
/// # Errors
/// The [`Rejection`] the verifier would give: `DEP_TARGET_MISMATCH` (an unprobed or unparsable fact included) or
/// `DEP_ABI_INCOMPATIBLE`.
pub fn check_target(
    m: &ArtifactManifest,
    pf: &PlatformFacts,
    basis: AbiBasis<'_>,
) -> Result<(), Rejection> {
    step5_target(m, pf)?;
    step6_abis(m, pf, basis)
}

/// Which ABI inventory step 6 checks an artifact's declared `abi` keys against (nv-stx ruling R2, 7 November 2026; ADMIN
/// §5.2 L196, L200: verified staging is separate from separately authorised installation). Every caller states it;
/// there is no default.
#[derive(Clone, Copy, Debug)]
pub enum AbiBasis<'a> {
    /// Staging (the upload complete path, which is inert): the host ABIs the nv-stx release defines, by manifest `abi`
    /// key. A plugin declaring `worker_rpc` stages on a node with no worker host installed.
    PlatformRelease(&'a BTreeMap<String, Vec<String>>),
    /// Installation: [`PlatformFacts::installed_abis`], the host and services actually installed. A key with no
    /// installed entry is `DEP_ABI_INCOMPATIBLE`; no compatible host is never "nothing to check".
    InstalledHost,
}

impl AbiBasis<'_> {
    /// The basis's wire name (`platform_release` or `installed_host`), as the served upload view names it.
    pub fn as_str(self) -> &'static str {
        match self {
            AbiBasis::PlatformRelease(_) => "platform_release",
            AbiBasis::InstalledHost => "installed_host",
        }
    }
}

/// Everything one verification uses; never accepted from a request.
#[derive(Clone, Copy, Debug)]
pub struct VerificationPolicy<'a> {
    pub mode: AdmissionMode,
    /// The card's trust policy (required in production).
    pub trust: Option<&'a TrustPolicy>,
    pub platform: &'a PlatformFacts,
    /// The inventory step 6 reads (ruling R2): the platform release's host ABIs at staging, the installed host's at
    /// installation. Every caller states it; there is no default.
    pub abi_basis: AbiBasis<'a>,
    pub staging_budget_bytes: u64,
    /// The digest the upload reservation expects (step 4).
    pub expected_digest: Option<ArtifactDigest>,
    /// Trusted time (SEAM-06), seconds since the Unix epoch; this crate never reads a clock. Absent in production ⇒
    /// step 12 fails closed.
    pub now_unix_s: Option<u64>,
    /// Who installs (SEAM-16 §3.6 V10's authority half). Every caller states it; there is no default.
    pub install_authority: InstallAuthority,
    /// The capability and worker-resource ceilings of V11 (SEAM-16 OD-EXT-34 (a), interim). `None` refuses every
    /// `plugin`/`provider` artifact at step 8 (`capability_ceiling`): a missing input never passes (INV-EXT-08).
    pub ceilings: Option<&'a Ceilings>,
}

impl VerificationPolicy<'_> {
    /// `allow_unsigned` is derived from the mode, never stored or settable (ADMIN §9.5 L344).
    pub fn allow_unsigned(&self) -> bool {
        matches!(self.mode, AdmissionMode::Development { .. })
    }
}

/// Signature status (PDE §3 L62).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureStatus {
    Verified,
    NotRequiredDevelopment,
}

impl SignatureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureStatus::Verified => "verified",
            SignatureStatus::NotRequiredDevelopment => "not_required_development",
        }
    }
}

/// Provenance status (PDE §3 L62).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvenanceStatus {
    Verified,
    Unverified,
}

impl ProvenanceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProvenanceStatus::Verified => "verified",
            ProvenanceStatus::Unverified => "unverified",
        }
    }
}

/// An admitted signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSigner {
    pub key_id: String,
    pub alg: SigAlg,
    pub publisher_id: String,
}

/// A verified artifact: the content of the `VerificationRecord` (journal record 0x8030) minus the journal fields.
#[derive(Clone, Debug)]
pub struct Verified {
    pub artifact_digest: ArtifactDigest,
    pub manifest: ArtifactManifest,
    /// The exact (JCS) `manifest.json` bytes that `artifact_digest` hashes: what the agent keeps beside the staged
    /// tree (`staged/<digest>.manifest.json`) for the core updater and the debug-tool installer to re-check.
    pub manifest_bytes: Vec<u8>,
    pub mode: AdmissionMode,
    pub signature_status: SignatureStatus,
    pub provenance_status: ProvenanceStatus,
    pub signers: Vec<VerifiedSigner>,
    pub builder: Option<String>,
    pub trust_generation: u64,
    pub trust_timestamp_sequence: Option<u64>,
    pub platform_match: Vec<&'static str>,
    /// SEAM-19 §3.28.2 step 7, computed for every kind and profile: a shipped file's base name, or an ELF's
    /// `DT_SONAME` or `DT_NEEDED`, is vendor-pinned, or an ELF's names cannot be read (fail closed); or one of its
    /// `dependencies[]` digests is in [`PlatformFacts::vendor_linked_dependencies`] (transitive). What the agent puts
    /// in that set for an artifact that pins this one.
    pub vendor_linked: bool,
}

impl Verified {
    /// The canonical text form, `"sha256:"` + 64 lowercase hex (`ArtifactDigest`'s `Display`).
    pub fn artifact_digest_text(&self) -> String {
        self.artifact_digest.to_string()
    }
}

/// Where verified file bytes go while streaming. The agent stages them and discards everything on any error, so a
/// partial package never becomes executable (SEAM-19 INV-DEP-13).
// SEAM-19 INV-DEP-13: verification only streams bytes to the sink; the caller makes nothing executable unless
// verify_stream returns Ok, and the whole-artifact digest is checked (step 4) before it does
pub trait StagingSink {
    fn begin_file(&mut self, path: &str, size: u64) -> io::Result<()>;
    fn write(&mut self, data: &[u8]) -> io::Result<()>;
    fn end_file(&mut self) -> io::Result<()>;
}

/// A sink that keeps nothing (hash-only verification, tests, off-card tools).
#[derive(Clone, Copy, Debug, Default)]
pub struct DiscardSink;

impl StagingSink for DiscardSink {
    fn begin_file(&mut self, _: &str, _: u64) -> io::Result<()> {
        Ok(())
    }
    fn write(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn end_file(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Verifies an in-memory artifact with a [`DiscardSink`].
pub fn verify_slice(
    bytes: &[u8],
    policy: &VerificationPolicy<'_>,
) -> Result<Verified, VerifyError> {
    verify_stream(bytes, policy, &mut DiscardSink)
}

// ------------------------------------------------------------------------------------------------- streaming (step 2)

fn layout(detail: impl Into<String>) -> VerifyError {
    VerifyError::Rejected(Rejection::new(DepCode::ArtifactLayoutInvalid, detail))
}

fn tar_err(e: TarError) -> VerifyError {
    match e {
        TarError::Layout(r) => VerifyError::Rejected(r),
        TarError::Io(e) => VerifyError::Io(e),
    }
}

struct HashingReader<R> {
    inner: R,
    hasher: Hasher,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or(&[]));
        Ok(n)
    }
}

#[derive(Default)]
struct FileSeen {
    decoded_sha: Sha256Bytes,
    stored_sha: Sha256Bytes,
    full: Option<Vec<u8>>,
    /// Entrypoints only: the first 64 decoded bytes (step 5).
    head: Vec<u8>,
    /// Entrypoints only: step 9's verdict, decided when the file ended (the bounded capture is already dropped).
    elf_check: Option<Result<(), &'static str>>,
    /// Entrypoints only: the highest `GLIBC_x.y` its `DT_VERNEED` names, or why it cannot be read (step 5).
    glibc_need: Option<Result<Option<Vec<u64>>, &'static str>>,
    /// Every file: its first (up to) four decoded bytes, for SEAM-16 V8 rule d (§3.6.1).
    magic: Vec<u8>,
    /// Entrypoints only: the first `DT_NEEDED` C++ runtime and the first other name that is neither in the V8 base set
    /// nor a declared `soname` (V8 rules b and c), decided when the file ended.
    undeclared_cxx: Option<String>,
    undeclared_other: Option<String>,
    /// Every ELF file of every artifact (step 7, SEAM-19 §3.28.2): its first vendor-pinned `DT_SONAME` or `DT_NEEDED`
    /// name, or why its names cannot be read; decided when the file ended. Step 7 refuses on it for a generic-host core
    /// artifact, and every artifact's [`Verified::vendor_linked`] reads it.
    pinned_link: Option<Result<Option<&'static str>, &'static str>>,
    /// Every ELF file: `(EI_CLASS, EI_DATA, e_type, e_machine)` from its header (`e_type`/`e_machine` read little
    /// endian; `EI_DATA` says whether that is right), or `None` for a file without the ELF magic. A cdylib
    /// native-dependency must hold exactly one ELF, an ELF64 LE `ET_DYN` of the manifest's arch ([`cdylib_library`]).
    elf_ident: Option<(u8, u8, u16, u16)>,
}

impl FileSeen {
    fn head(&self) -> &[u8] {
        &self.head
    }
}

fn read_small<R: Read>(
    tr: &mut TarReader<R>,
    size: u64,
    max: u64,
    what: &str,
) -> Result<Vec<u8>, VerifyError> {
    if size > max {
        return Err(layout(format!("{what} larger than {max} bytes")));
    }
    let mut v = Vec::new();
    let n = tr.data(size).read_to_end(&mut v).map_err(VerifyError::Io)?;
    if u64::try_from(n).ok() != Some(size) {
        return Err(layout(format!("{what} runs past the end")));
    }
    tr.finish_data(0, size).map_err(tar_err)?;
    Ok(v)
}

struct Collect<'a> {
    sink: &'a mut dyn StagingSink,
    decoded: Hasher,
    full: Option<Vec<u8>>,
    elf: Option<ElfCapture>,
    magic: Vec<u8>,
    out: u64,
    limit: u64,
}

impl Collect<'_> {
    fn push(&mut self, data: &[u8]) -> Result<(), VerifyError> {
        let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.out = self.out.saturating_add(n);
        if self.out > self.limit {
            return Err(layout(
                "decoded size exceeds the declared size (expansion defence)",
            ));
        }
        self.decoded.update(data);
        let want = 4usize.saturating_sub(self.magic.len());
        if want > 0 {
            self.magic
                .extend_from_slice(data.get(..want.min(data.len())).unwrap_or(&[]));
        }
        if let Some(f) = self.full.as_mut() {
            f.extend_from_slice(data);
        }
        if let Some(e) = self.elf.as_mut() {
            e.push(data);
        }
        self.sink.write(data).map_err(VerifyError::Sink)
    }
}

struct Streamed {
    manifest_value: Value,
    /// The exact (JCS) `manifest.json` bytes `digest` hashes.
    manifest_bytes: Vec<u8>,
    digest: ArtifactDigest,
    files: HashMap<String, FileSeen>,
    envelopes: HashMap<String, Envelope>,
}

fn stream<R: Read>(reader: R, sink: &mut dyn StagingSink) -> Result<Streamed, VerifyError> {
    // SEAM-19 INV-DEP-10: tar of regular files only, normalized names, listed order, bounded sizes
    let mut tr = TarReader::new(
        reader,
        MAX_FILES.saturating_add(2).saturating_add(MAX_ENVELOPES),
    );
    let first = tr
        .next_entry()
        .map_err(tar_err)?
        .ok_or_else(|| layout("empty archive"))?;
    if first.path != "nvx-layout" {
        return Err(layout("first entry is not nvx-layout"));
    }
    if read_small(&mut tr, first.size, 16, "nvx-layout")? != b"nvx 1\n" {
        return Err(layout("unsupported nvx-layout"));
    }
    let second = tr
        .next_entry()
        .map_err(tar_err)?
        .ok_or_else(|| layout("no manifest.json"))?;
    if second.path != "manifest.json" {
        return Err(layout("second entry is not manifest.json"));
    }
    let mb = read_small(&mut tr, second.size, MAX_MANIFEST_BYTES, "manifest.json")?;
    let mv =
        parse_strict(&mb, false).map_err(|e| layout(format!("manifest is not I-JSON: {e}")))?;
    if jcs(&mv).map_err(layout)? != mb {
        return Err(layout("manifest bytes are not JCS-canonical"));
    }
    let digest = artifact_digest(&mb);
    let shapes = file_shapes(&mv).ok_or_else(|| layout("files table malformed"))?;
    let (record_paths, ep_paths) = buffered_paths(&mv);
    // V9 (SEAM-16 §3.6) reads a plugin's or provider's packed descriptor at step 8; nothing else is buffered for it
    let descriptor_path = mv
        .get("artifact_kind")
        .and_then(Value::as_str)
        .filter(|k| matches!(*k, "plugin" | "provider"))
        .and_then(|_| mv.get("config"))
        .and_then(|c| c.get("descriptor_path"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    // the manifest triple keys step 9's loader; step 3 has not run yet, so an unknown triple gives `None` (fail closed)
    let triple = mv
        .get("target")
        .and_then(|t| t.get("triple"))
        .and_then(Value::as_str)
        .and_then(TargetTriple::parse);
    // V8 (SEAM-16 §3.6.1) classes each entrypoint's DT_NEEDED names while it streams, against the declared sonames;
    // read before step 3, so a malformed entry here only ever narrows what is declared (V8 runs after step 3)
    let declared: Vec<Vec<u8>> = mv
        .get("extension")
        .and_then(|x| x.get("native_dependencies"))
        .and_then(Value::as_array)
        .map(|deps| {
            deps.iter()
                .filter_map(|d| d.get("soname").and_then(Value::as_str))
                .map(|s| s.as_bytes().to_vec())
                .collect()
        })
        .unwrap_or_default();
    let mut files: HashMap<String, FileSeen> = HashMap::new();
    let mut stored_total: u64 = 0;
    let mut buf = vec![0u8; CHUNK];
    for shape in &shapes {
        let e = tr
            .next_entry()
            .map_err(tar_err)?
            .ok_or_else(|| layout("fewer entries than listed files"))?;
        if e.path != shape.path {
            return Err(layout(format!(
                "entry {:?} where {:?} is listed",
                e.path, shape.path
            )));
        }
        if files.contains_key(&e.path) {
            return Err(layout(format!("duplicate {:?}", e.path)));
        }
        if e.size != shape.stored_size {
            return Err(layout(format!(
                "{}: tar size {} differs from the manifest",
                e.path, e.size
            )));
        }
        stored_total = stored_total
            .checked_add(e.size)
            .ok_or_else(|| layout("total size overflow"))?;
        let keep_full = (record_paths.contains(&e.path) && shape.size <= MAX_BUILD_RECORD_BYTES)
            || (descriptor_path.as_deref() == Some(e.path.as_str())
                && shape.size <= MAX_DESCRIPTOR_BYTES as u64);
        sink.begin_file(&e.path, shape.size)
            .map_err(VerifyError::Sink)?;
        let mut col = Collect {
            sink: &mut *sink,
            decoded: Hasher::new(),
            full: keep_full.then(Vec::new),
            // every file: step 7's vendor-pins read covers any shipped ELF of any artifact (SEAM-19 §3.28.2); one
            // bounded capture at a time (SEAM-19 §3.23)
            elf: Some(ElfCapture::new(triple)),
            magic: Vec::with_capacity(4),
            out: 0,
            limit: shape.size,
        };
        let mut hashing = HashingReader {
            inner: tr.data(e.size),
            hasher: Hasher::new(),
        };
        if shape.zstd {
            let mut dec = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                &mut hashing,
                MAX_ZSTD_WINDOW,
            )
            .map_err(|err| layout(format!("{}: zstd frame: {err}", e.path)))?;
            loop {
                let n = dec
                    .read(&mut buf)
                    .map_err(|err| layout(format!("{}: zstd: {err}", e.path)))?;
                if n == 0 {
                    break;
                }
                col.push(buf.get(..n).unwrap_or(&[]))?;
            }
        } else {
            loop {
                let n = hashing.read(&mut buf).map_err(VerifyError::Io)?;
                if n == 0 {
                    break;
                }
                col.push(buf.get(..n).unwrap_or(&[]))?;
            }
        }
        if col.out != shape.size {
            return Err(layout(format!(
                "{}: decoded {} bytes, declared {}",
                e.path, col.out, shape.size
            )));
        }
        let remaining = hashing.inner.limit();
        if remaining != 0 {
            return Err(layout(format!(
                "{}: {} bytes after the end of the payload",
                e.path, remaining
            )));
        }
        let stored_sha = hashing.hasher.finish();
        tr.finish_data(0, e.size).map_err(tar_err)?;
        let Collect {
            decoded,
            full,
            elf,
            magic,
            ..
        } = col;
        sink.end_file().map_err(VerifyError::Sink)?;
        // step 7's vendor-pins read of any ELF file (SEAM-19 §3.28.2), from the same capture
        let pinned_link = elf
            .as_ref()
            .filter(|c| c.prefix.starts_with(b"\x7fELF"))
            .map(|c| c.pinned_link(vendor_pinned));
        let elf_ident = elf
            .as_ref()
            .filter(|c| c.prefix.starts_with(b"\x7fELF"))
            .map(|c| {
                let b = |i: usize| c.prefix.get(i).copied().unwrap_or(0);
                (
                    b(4),
                    b(5),
                    u16::from_le_bytes([b(16), b(17)]),
                    u16::from_le_bytes([b(18), b(19)]),
                )
            });
        // decide the entrypoint's ELF verdict and V8 classes now and drop its capture: one capture at a time (SEAM-19
        // §3.23); a non-entrypoint capture is dropped here with nothing else kept
        let is_entrypoint = ep_paths.contains(&e.path);
        let (head, elf_check, glibc_need, undeclared_cxx, undeclared_other) = match elf
            .filter(|_| is_entrypoint)
            .map(|c| c.finish_classified(|name| v8_class(name, triple, &declared)))
        {
            Some(f) => (
                f.head,
                Some(f.verdict),
                Some(f.glibc_need),
                f.undeclared_cxx,
                f.undeclared_other,
            ),
            None => (Vec::new(), None, None, None, None),
        };
        files.insert(
            e.path,
            FileSeen {
                decoded_sha: decoded.finish(),
                stored_sha,
                full,
                head,
                elf_check,
                glibc_need,
                magic,
                undeclared_cxx,
                undeclared_other,
                pinned_link,
                elf_ident,
            },
        );
    }
    let mut envelopes: HashMap<String, Envelope> = HashMap::new();
    let mut j: usize = 0;
    while let Some(e) = tr.next_entry().map_err(tar_err)? {
        if j >= MAX_ENVELOPES {
            return Err(layout("too many signatures"));
        }
        if e.path != format!("signatures/{j:03}.dsse.json") {
            return Err(layout(format!("unexpected entry {:?}", e.path)));
        }
        let bytes = read_small(&mut tr, e.size, MAX_ENVELOPE_BYTES, "envelope")?;
        let v = parse_strict(&bytes, false).map_err(|err| layout(format!("{}: {err}", e.path)))?;
        let env: Envelope =
            serde_json::from_value(v).map_err(|err| layout(format!("{}: {err}", e.path)))?;
        env.validate_shape()
            .map_err(|err| layout(format!("{}: {err}", e.path)))?;
        if envelopes.contains_key(&env.payload_type) {
            return Err(layout(format!(
                "second envelope of type {}",
                env.payload_type
            )));
        }
        envelopes.insert(env.payload_type.clone(), env);
        j = j.saturating_add(1);
    }
    let declared_total = mv.get("total_size_bytes").and_then(Value::as_u64);
    if declared_total != Some(stored_total) || stored_total > MAX_ARTIFACT_BYTES {
        return Err(layout(format!(
            "total_size_bytes {declared_total:?} differs from the stored total {stored_total}"
        )));
    }
    Ok(Streamed {
        manifest_value: mv,
        manifest_bytes: mb,
        digest,
        files,
        envelopes,
    })
}

// --------------------------------------------------------------------------------------------- build-record binding

// A typed mirror of SEAM-01 `schemas/workspace/build-record.v1.schema.json`: every object the schema closes is
// `deny_unknown_fields`, every enum is an enum, and `BuildRecord::conforms` checks the remaining patterns, so a record
// the schema refuses is refused here too (the reference validates against the schema file itself).

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSource {
    revision: String,
    dirty: bool,
    tree_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)] // fields are schema-checked by deserialization; only rustc is compared
struct RecordToolchain {
    rustc: String,
    cargo: String,
    host: String,
    linker: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RecordNetwork {
    Offline,
    CargoOffline,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RecordBuilderKind {
    NativeAarch64,
    #[serde(rename = "x86_64-cross")]
    X8664Cross,
    #[serde(rename = "x86_64-native")]
    X8664Native,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RecordBuilder {
    image: String,
    network: RecordNetwork,
    kind: RecordBuilderKind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RecordBinary {
    sha256: String,
    size_bytes: u64,
    build_id: String,
    elf_machine: String,
    glibc_max: String,
    needed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDebug {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDigest {
    sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RecordClass {
    Card,
    Ws,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RecordProfile {
    Release,
    Dev,
}

/// SEAM-01 0.6 `artifact_kind` (INV-WS-50): `bin` when absent; an unknown value is a schema violation. `cdylib` (an
/// in-process provider library, `xtask dist --cdylib`) is admitted only as the one record of a native-dependency with
/// `xtask-dist` provenance (SEAM-19 owner ruling (A), nv-stx, 23 November 2026; [`cdylib_library`]).
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum RecordKind {
    Bin,
    Example,
    Cdylib,
}

/// A present `artifact_kind` must be one of the enum's strings: the schema has no `null`, so `null` is refused here
/// too (a plain `Option` would read it as absent). Absent stays `None` through `#[serde(default)]`.
fn record_kind_present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<RecordKind>, D::Error> {
    RecordKind::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RecordCheck {
    Pass,
    Fail,
}

/// SEAM-01 `nv-stx.workspace.build-record.v1`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct BuildRecord {
    schema: String,
    artifact: String,
    #[serde(default, deserialize_with = "record_kind_present")]
    artifact_kind: Option<RecordKind>,
    package: String,
    version: String,
    artifact_class: RecordClass,
    /// SEAM-01 0.14 §3.22: optional, absent = `bluefield`; bound to the manifest's profile at step 4.
    #[serde(default)]
    deployment_profile: Option<DeploymentProfile>,
    profile: RecordProfile,
    target: String,
    cpu_baseline: String,
    features: Vec<String>,
    source: RecordSource,
    lockfile_sha256: String,
    dependency_closure_sha256: String,
    toolchain: RecordToolchain,
    builder: RecordBuilder,
    native_sdk: Option<serde_json::Map<String, Value>>,
    binary: RecordBinary,
    debug: RecordDebug,
    sbom: RecordDigest,
    unsafe_inventory: RecordDigest,
    checks: BTreeMap<String, RecordCheck>,
}

impl BuildRecord {
    /// The schema's patterns that the types above do not express.
    fn conforms(&self) -> Result<(), &'static str> {
        let hex = |s: &str| parse_hex64(s).is_some();
        let lower_hex = |s: &str| {
            s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        };
        if self.schema != "nv-stx.workspace.build-record.v1" {
            return Err("schema");
        }
        if ![
            &self.source.tree_sha256,
            &self.lockfile_sha256,
            &self.dependency_closure_sha256,
            &self.binary.sha256,
            &self.debug.sha256,
            &self.sbom.sha256,
            &self.unsafe_inventory.sha256,
        ]
        .iter()
        .all(|s| hex(s))
        {
            return Err("a sha256 field is not 64 lowercase hex");
        }
        if self.binary.build_id.len() < 8 || !lower_hex(&self.binary.build_id) {
            return Err("binary.build_id");
        }
        // ^\.build-id/[0-9a-f]{2}/[0-9a-f]+\.debug$
        let ok_debug = self
            .debug
            .path
            .strip_prefix(".build-id/")
            .and_then(|r| r.strip_suffix(".debug"))
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(d, f)| d.len() == 2 && lower_hex(d) && !f.is_empty() && lower_hex(f));
        if !ok_debug {
            return Err("debug.path");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------- steps 3-14

/// Verifies an artifact stream (SEAM-19 §3.15 steps 2-14).
pub fn verify_stream<R: Read>(
    reader: R,
    policy: &VerificationPolicy<'_>,
    sink: &mut dyn StagingSink,
) -> Result<Verified, VerifyError> {
    let s = stream(reader, sink)?;
    Ok(evaluate(s, policy, true)?)
}

/// What [`verify_target_independent`] is given: no platform facts, ABI basis, ceilings or install authority, because a
/// console precheck has no target (SEAM-23 §3.16.3, nv-stx3's C-PRE-1).
#[derive(Clone, Copy, Debug)]
pub struct PrecheckPolicy<'a> {
    /// The console role's mode: `Production` refuses an unsigned or `development_only` artifact.
    pub mode: AdmissionMode,
    /// The console's trust policy (required in production).
    pub trust: Option<&'a TrustPolicy>,
    /// Trusted time, seconds since the Unix epoch (absent in production ⇒ step 12 fails closed).
    pub now_unix_s: Option<u64>,
    /// The digest the upload reservation expects (step 4).
    pub expected_digest: Option<ArtifactDigest>,
    /// The most bytes the reader may yield; one more is `DEP_ARTIFACT_LAYOUT_INVALID`, so the read is always bounded.
    pub max_bytes: u64,
}

/// One SEAM-19 §3.15 step's precheck outcome. `NotEvaluated` is never a pass: the card decides that step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    /// The step ran and passed.
    Pass,
    /// The step ran and refused (a precheck that returns `Ok` holds none; kept for per-target evaluation).
    Fail(DepCode),
    /// The step needs a target's facts and did not run here.
    NotEvaluated,
}

/// The SEAM-19 steps a target-independent precheck never runs: 5 (platform), 6-7 (ABI, dependencies), 8 (SEAM-16
/// V8-V12, privileges, preset fit, staging budget).
pub const TARGET_STEPS: [u8; 4] = [5, 6, 7, 8];

/// A console precheck (SEAM-23 §3.16.3): the target-independent half of SEAM-19 §3.15. It is not a [`Verified`], has no
/// conversion to one, and is never an admission, a verification record, a staging or installation input or an
/// `allow_unsigned` input: every card runs the full [`verify_stream`] (INV-CON-20; nv-stx-59's and nv-stx6's
/// conditions, 8 November 2026). There is no aggregate "ok": steps 5-8 are always [`StepResult::NotEvaluated`].
#[derive(Clone, Debug)]
pub struct Precheck {
    pub artifact_digest: ArtifactDigest,
    pub manifest: ArtifactManifest,
    pub mode: AdmissionMode,
    pub signature_status: SignatureStatus,
    pub provenance_status: ProvenanceStatus,
    /// Step 10's admitted signers, as [`Verified::signers`] (empty when no signature was required). S5.3 T2: the
    /// offline `nv-stxctl package verify` names the publisher key that verified.
    pub signers: Vec<VerifiedSigner>,
    pub trust_generation: u64,
    /// Each step 2-14 in order with its outcome.
    pub steps: Vec<(u8, StepResult)>,
}

/// Runs SEAM-19 §3.15 steps 2, 3, 4 and 9-14 (container, manifest, digest and build binding, source rules, signature,
/// provenance, revocation, freshness, anti-rollback, development-only) over at most `policy.max_bytes` bytes, and
/// records steps 5-8 as [`StepResult::NotEvaluated`], and steps 12-13 too when `policy.trust` is `None` (their checks
/// read the trust policy, so without one they never ran). The order and codes of the steps it runs are
/// [`verify_stream`]'s, which is unchanged.
///
/// # Errors
/// The first failing step's rejection, a read error, or `DEP_ARTIFACT_LAYOUT_INVALID` past `max_bytes`.
pub fn verify_target_independent<R: Read>(
    reader: R,
    policy: &PrecheckPolicy<'_>,
    sink: &mut dyn StagingSink,
) -> Result<Precheck, VerifyError> {
    let s = stream(
        Bounded {
            inner: reader,
            left: policy.max_bytes,
        },
        sink,
    )
    .map_err(|e| match e {
        VerifyError::Io(io) if io.kind() == io::ErrorKind::FileTooLarge => {
            VerifyError::Rejected(Rejection::new(
                DepCode::ArtifactLayoutInvalid,
                "artifact larger than the precheck bound",
            ))
        }
        other => other,
    })?;
    // unused by the post-target steps: evaluate reads these only in steps 5-8, which `false` skips
    let none = PlatformFacts::default();
    let p = VerificationPolicy {
        mode: policy.mode,
        trust: policy.trust,
        platform: &none,
        abi_basis: AbiBasis::InstalledHost,
        staging_budget_bytes: 0,
        expected_digest: policy.expected_digest,
        now_unix_s: policy.now_unix_s,
        install_authority: InstallAuthority::Node,
        ceilings: None,
    };
    let v = evaluate(s, &p, false)?;
    // with no trust policy the revocation, freshness (12) and anti-rollback (13) checks never ran: never a pass
    let unrun: &[u8] = if policy.trust.is_none() {
        &[12, 13]
    } else {
        &[]
    };
    let steps = (2..=14)
        .map(|n| {
            if TARGET_STEPS.contains(&n) || unrun.contains(&n) {
                (n, StepResult::NotEvaluated)
            } else {
                (n, StepResult::Pass)
            }
        })
        .collect();
    Ok(Precheck {
        artifact_digest: v.artifact_digest,
        manifest: v.manifest,
        mode: v.mode,
        signature_status: v.signature_status,
        provenance_status: v.provenance_status,
        signers: v.signers,
        trust_generation: v.trust_generation,
        steps,
    })
}

/// A reader that fails with `FileTooLarge` once more than `left` bytes would be read.
struct Bounded<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        if n64 > self.left {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "past the precheck bound",
            ));
        }
        self.left = self.left.saturating_sub(n64);
        Ok(n)
    }
}

/// Steps 3-14 over a streamed artifact. `target` runs steps 5-8, which read the node's facts; without it they are
/// skipped (a console precheck, [`verify_target_independent`]). Every step that runs keeps its order and code.
fn evaluate(s: Streamed, p: &VerificationPolicy<'_>, target: bool) -> Result<Verified, Rejection> {
    let prod = p.mode == AdmissionMode::Production;
    if prod && p.trust.is_none() {
        return reject(
            DepCode::SignatureRequired,
            "production verification without a trust policy",
        );
    }
    // ---- step 3
    // SEAM-19 INV-DEP-12: the manifest core is deny_unknown_fields; unknown critical extensions are refused
    let m: ArtifactManifest = serde_json::from_value(s.manifest_value)
        .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e.to_string()))?;
    m.validate_schema()
        .and_then(|()| m.validate_references())
        .map_err(|e| Rejection::new(DepCode::ManifestUnknownRequired, e))?;
    // V3 of SEAM-16 0.9 §3.6, run inside this step: a plugin's or provider's `privileges` and `extension` against
    // schemas/records/ext-package-manifest.v1.schema.json, then the two registry checks v1 can decide
    let extension = if matches!(
        m.artifact_kind,
        ArtifactKind::Plugin | ArtifactKind::Provider
    ) {
        extension_step3(&m)?
    } else {
        None
    };
    let eps: HashMap<&str, &crate::manifest::Entrypoint> =
        m.entrypoints.iter().map(|e| (e.name.as_str(), e)).collect();
    // ---- step 4
    if p.expected_digest.is_some_and(|want| want != s.digest) {
        return reject(
            DepCode::ArtifactDigestMismatch,
            "artifact digest differs from the reserved digest",
        );
    }
    let seen = |path: &str| s.files.get(path);
    for f in &m.files {
        let Some(got) = seen(&f.path) else {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{} not streamed", f.path),
            );
        };
        if parse_hex64(&f.sha256) != Some(got.decoded_sha) {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{}: sha256", f.path),
            );
        }
        if f.encoding == Encoding::Zstd
            && f.stored_sha256.as_deref().and_then(parse_hex64) != Some(got.stored_sha)
        {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{}: stored_sha256", f.path),
            );
        }
    }
    for u in &m.units {
        if seen(&u.path).map(|f| f.decoded_sha) != parse_hex64(&u.sha256) {
            return reject(DepCode::ArtifactDigestMismatch, format!("unit {}", u.unit));
        }
    }
    // SEAM-19 INV-DEP-51: each first-party Rust entrypoint is bound to its build record
    let mut dirty = false;
    // a cdylib record was bound (step 11 then requires xtask-dist provenance)
    let mut cdylib_record = false;
    // step 5 compares each entrypoint's DT_VERNEED with its record's `binary.glibc_max`
    let mut record_glibc: HashMap<&str, String> = HashMap::new();
    for r in &m.build.records {
        let Some(bytes) = seen(&r.path).and_then(|f| f.full.as_ref()) else {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{}: build record missing or larger than the bound", r.path),
            );
        };
        let v = parse_strict(bytes, true).map_err(|e| {
            Rejection::new(DepCode::ArtifactDigestMismatch, format!("{}: {e}", r.path))
        })?;
        let rec: BuildRecord = serde_json::from_value(v).map_err(|e| {
            Rejection::new(
                DepCode::ArtifactDigestMismatch,
                format!("{} is not a build record: {e}", r.path),
            )
        })?;
        if let Err(what) = rec.conforms() {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{} is not a build-record.v1: {what}", r.path),
            );
        }
        // SEAM-19 INV-DEP-56: an `xtask dist --example` record is test tooling, never an artifact (SEAM-01 INV-WS-50)
        if rec.artifact_kind == Some(RecordKind::Example) {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!(
                    "{}: an example build record (artifact_kind = \"example\") is never packaged (SEAM-01 INV-WS-50)",
                    r.path
                ),
            );
        }
        // the SEAM-19 owner's ruling (A), nv-stx, 23 November 2026: a cdylib record is admitted only as the one record of a
        // native-dependency, bound to its one library ([`cdylib_library`]), and step 11 ties it to `xtask-dist`
        // provenance. A native-dependency's other shapes (no record, R37; or entrypoints with bin records) are
        // unchanged.
        let cdylib = rec.artifact_kind == Some(RecordKind::Cdylib);
        if cdylib && m.artifact_kind != ArtifactKind::NativeDependency {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!(
                    "{}: a cdylib build record is admitted only on a native-dependency, not {}",
                    r.path,
                    m.artifact_kind.as_str()
                ),
            );
        }
        cdylib_record |= cdylib;
        let ep_sha = if cdylib {
            let lib = cdylib_library(&m, r, &rec, &seen)?;
            seen(lib).map(|f| f.decoded_sha)
        } else {
            record_glibc.insert(r.entrypoint.as_str(), rec.binary.glibc_max.clone());
            eps.get(r.entrypoint.as_str())
                .and_then(|e| seen(&e.path))
                .map(|f| f.decoded_sha)
        };
        if parse_hex64(&rec.binary.sha256).is_none() || parse_hex64(&rec.binary.sha256) != ep_sha {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!(
                    "{}: binary digest differs from entrypoint {}",
                    r.path, r.entrypoint
                ),
            );
        }
        let b = &m.build;
        if rec.source.revision != b.source_revision
            || rec.source.tree_sha256 != b.source_tree_sha256
            || rec.lockfile_sha256 != b.lockfile_sha256
            || Some(&rec.toolchain.rustc) != b.toolchain_rustc.as_ref()
        {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!("{}: differs from the manifest build projection", r.path),
            );
        }
        // SEAM-19 INV-DEP-58: the record's profile is the manifest's (absent = bluefield on both sides, 0.16 §3.28.2)
        if rec.deployment_profile.unwrap_or_default()
            != m.target.deployment_profile.unwrap_or_default()
        {
            return reject(
                DepCode::ArtifactDigestMismatch,
                format!(
                    "{}: build record deployment_profile differs from the manifest",
                    r.path
                ),
            );
        }
        dirty |= rec.source.dirty;
    }
    let mut matched: Vec<&'static str> = Vec::new();
    // steps 5-8 read the node's facts: a target-independent precheck skips them (SEAM-23 §3.16.3)
    if target {
        // ---- step 5
        let pf = p.platform;
        let (triple, node_glibc, glibc_max, facts) = step5_target(&m, pf)?;
        matched = facts;
        for e in &m.entrypoints {
            let head = seen(&e.path).map(FileSeen::head).unwrap_or(&[]);
            if head.starts_with(b"\x7fELF") && head.len() >= 20 {
                if !matched.contains(&"elf_machine") {
                    matched.push("elf_machine");
                }
                let machine = head.get(18..20).map(|b| {
                    u16::from_le_bytes([
                        b.first().copied().unwrap_or(0),
                        b.get(1).copied().unwrap_or(0),
                    ])
                });
                // SEAM-19 INV-DEP-58: e_machine keyed by the manifest triple (0.16 §3.28.2)
                if head.get(4) != Some(&2)
                    || head.get(5) != Some(&1)
                    || machine != Some(triple.elf_machine())
                {
                    return reject(
                        DepCode::TargetMismatch,
                        format!(
                            "{} is not an {} ELF64 LE executable",
                            e.path,
                            triple.arch_name()
                        ),
                    );
                }
            }
        }
        // WP-D0-02 (XO ruling, 7 November 2026): the GLIBC versions each ELF entrypoint needs (DT_VERNEED) are at most the
        // node's glibc, the manifest's glibc_max and its build record's binary.glibc_max ("" = none needed), so a package
        // that understates its needs is refused here instead of failing to load
        for e in &m.entrypoints {
            let Some(need) = seen(&e.path).and_then(|f| f.glibc_need.as_ref()) else {
                continue;
            };
            let need = match need {
                Err(why) => return reject(DepCode::TargetMismatch, format!("{}: {why}", e.path)),
                Ok(None) => continue,
                Ok(Some(v)) => v,
            };
            let shown = format!(
                "GLIBC_{}",
                need.iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(".")
            );
            let above = |what: &str| {
                reject(
                    DepCode::TargetMismatch,
                    format!("{} needs {shown}, above {what}", e.path),
                )
            };
            if !version_le(need, &node_glibc) {
                return above("the node's glibc");
            }
            if !version_le(need, &glibc_max) {
                return above("the manifest's glibc_max");
            }
            if let Some(rg) = record_glibc.get(e.name.as_str()) {
                let rv = rg
                    .strip_prefix("GLIBC_")
                    .and_then(|r| release_version(r, 3));
                if rv.is_none_or(|rv| !version_le(need, &rv)) {
                    return above("its build record's glibc_max");
                }
            }
        }
        // ---- steps 6, 7
        // ruling R2 (ADMIN §5.2 L196, L200): staging checks the platform release's host ABIs, installation the installed
        // host's; the policy names which, and a key the selected inventory lacks refuses either way
        step6_abis(&m, pf, p.abi_basis)?;
        // SEAM-19 INV-DEP-58: a generic-host core artifact carries no DOCA, cuObject, verbs/UCX stack or NVIDIA shim
        // (§3.28.2 step 7, D35 item 2), checked before any dependency's presence
        if vendor_pins_apply(
            m.artifact_kind,
            m.target.deployment_profile.unwrap_or_default(),
        ) {
            step7_vendor_pins(&m, &seen, pf)?;
        }
        for d in &m.dependencies {
            if !parse_artifact_digest(&d.artifact_digest)
                .is_some_and(|x| pf.installed_dependencies.contains(&x))
            {
                return reject(DepCode::DependencyMissing, d.name.clone());
            }
        }
        // ---- step 8 (SEAM-16 V8-V12 for plugin/provider, in §3.6 order: V8's extension part, V9, V10's class
        // consistency and cross-field rules, V10's authority half, V11, V12; then SEAM-19's preset fit)
        // SEAM-16 INV-EXT-08: the first failed extension check rejects, and a missing input refuses rather than passes.
        let is_extension = matches!(
            m.artifact_kind,
            ArtifactKind::Plugin | ArtifactKind::Provider
        );
        if is_extension {
            // V8's extension part runs first in step 8 (SEAM-16 §3.6 order; §3.6.1 byte rules, 0.11)
            if v8_applies(m.artifact_kind, extension.as_ref()) {
                extension_v8(&m, &seen)?;
            }
            extension_v9(&m, &seen)?;
            if let Err(p) = crate::extension::check_class_consistency(
                m.artifact_kind,
                m.execution_class,
                &m.privileges,
                m.extension.as_ref(),
            ) {
                return reject(
                    DepCode::ExtPackageRejected,
                    format!("manifest_inconsistent: {p}"),
                );
            }
            // check_class_consistency refused a plugin/provider without `extension`, and step 3 parsed every present one
            let Some(x) = &extension else {
                return reject(
                    DepCode::ExtPackageRejected,
                    "manifest_inconsistent: extension object missing",
                );
            };
            let catalogue = HookCatalogue::v1().map_err(|e| {
                Rejection::new(
                    DepCode::ExtPackageRejected,
                    format!("manifest_inconsistent: hook catalogue unavailable: {e}"),
                )
            })?;
            // SEAM-16 INV-EXT-18: hooks, bundles and failure modes against the catalogue; a required gate never fails open
            if let Err(p) = x.check_consistency(&catalogue) {
                return reject(
                    DepCode::ExtPackageRejected,
                    format!("manifest_inconsistent: {p}"),
                );
            }
            // V10's authority half and V11 read the capability registry (§3.14.1); without it nothing can be admitted
            let registry = CapabilityRegistry::v1().map_err(|e| {
                Rejection::new(
                    DepCode::ExtPackageRejected,
                    format!("{CAPABILITY_CEILING}: capability registry unavailable: {e}"),
                )
            })?;
            // SEAM-16 INV-EXT-01: tenant authority never admits a privileged class, an unsafe exception or unqualified
            // native code (a privileged capability is V11's, below)
            check_authority(p.install_authority, x, p.ceilings)
                .map_err(|e| Rejection::new(DepCode::ExtPackageRejected, e.to_string()))?;
            // SEAM-16 INV-EXT-14: requested capabilities and resources stay inside the installing authority's ceiling
            check_ceilings(p.install_authority, x, &m.resources, registry, p.ceilings)
                .map_err(|e| Rejection::new(DepCode::ExtPackageRejected, e.to_string()))?;
            if let Some(ext) = &m.extension
                && let Err(p) = crate::extension::check_error_declarations(ext)
            {
                return reject(
                    DepCode::ExtPackageRejected,
                    format!("error_declaration_invalid: {p}"),
                );
            }
            if let Err(p) = x.check_declared_text() {
                return reject(
                    DepCode::ExtPackageRejected,
                    format!("declared_text_invalid: {p}"),
                );
            }
        }
        // SEAM-19 INV-DEP-49: a `.path` trigger unit is within only the core's privilege ceiling (0.9, CT-DEP-48)
        if m.artifact_kind != ArtifactKind::Core
            && m.units.iter().any(|u| u.unit.ends_with(".path"))
        {
            return reject(
                DepCode::PrivilegeExceeded,
                "a .path trigger unit is beyond this artifact kind's privilege ceiling",
            );
        }
        // for a plugin or provider the extension checks above are the privilege-ceiling check (SEAM-16 §3.6)
        if !is_extension && !m.privileges.is_empty() {
            return reject(
                DepCode::PrivilegeExceeded,
                "privileges above the class ceiling (the ceiling table is not defined yet)",
            );
        }
        if m.total_size_bytes > p.staging_budget_bytes {
            return reject(DepCode::PresetUnfit, "staging budget");
        }
    }
    // ---- step 9: SEAM-19 INV-DEP-10 no source, scripts or interpreters
    for f in &m.files {
        let base = f.path.rsplit('/').next().unwrap_or(&f.path);
        if base.ends_with(".crate") || base.ends_with(".rs") || base == "Cargo.toml" {
            return reject(
                DepCode::SourceArtifactRejected,
                format!("source content {}", f.path),
            );
        }
    }
    for e in &m.entrypoints {
        let Some(f) = seen(&e.path).filter(|f| f.head().starts_with(b"\x7fELF")) else {
            return reject(
                DepCode::SourceArtifactRejected,
                format!("{} is not ELF", e.path),
            );
        };
        // SEAM-19 INV-DEP-10: no embedded interpreter runtime, no foreign loader (0.9, CT-DEP-48)
        if let Some(Err(why)) = f.elf_check {
            return reject(
                DepCode::SourceArtifactRejected,
                format!("{}: {why}", e.path),
            );
        }
    }
    // ---- step 10
    // SEAM-19 INV-DEP-11: production requires the admitted publisher signature (and, below, builder provenance, fresh
    // revocation state and development_only == false)
    let mut signature_status = SignatureStatus::NotRequiredDevelopment;
    let mut signers = Vec::new();
    let mut pubs: HashMap<&str, (&TrustKeyRef, &crate::trust::PublisherRule)> = HashMap::new();
    for rule in p.trust.map(|t| t.publishers.as_slice()).unwrap_or(&[]) {
        for k in &rule.keys {
            pubs.insert(k.key_id.as_str(), (k, rule));
        }
    }
    match s.envelopes.get(RELEASE_STATEMENT_TYPE) {
        None if prod => return reject(DepCode::SignatureRequired, "no release envelope"),
        None => {}
        Some(env) => {
            let body = env.payload_bytes().unwrap_or_default();
            let msg = pae(RELEASE_STATEMENT_TYPE, &body);
            for sig in &env.signatures {
                let Some((k, rule)) = pubs.get(sig.keyid.as_str()) else {
                    continue;
                };
                let raw = crate::dsse::b64_decode(&sig.sig).unwrap_or_default();
                match verify_signature(k, &msg, &raw) {
                    None => continue,
                    Some(false) => {
                        return reject(
                            DepCode::SignerNotTrusted,
                            format!("invalid signature by listed key {}", sig.keyid),
                        );
                    }
                    Some(true) => {}
                }
                // SEAM-19 INV-DEP-52: a fixture- key is never admitted outside a fixture policy
                if !p.trust.is_some_and(|t| t.admits_key_id(&sig.keyid)) {
                    continue;
                }
                if rule.publisher_id == m.publisher.id
                    && rule.allowed_kinds.contains(&m.artifact_kind)
                    && rule.allowed_classes.contains(&m.execution_class)
                {
                    signers.push(VerifiedSigner {
                        key_id: sig.keyid.clone(),
                        alg: k.alg,
                        publisher_id: rule.publisher_id.clone(),
                    });
                }
            }
            if !signers.is_empty() {
                let st: ReleaseStatement = parse_strict(&body, false)
                    .ok()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .ok_or_else(|| {
                        Rejection::new(DepCode::SignerNotTrusted, "release statement invalid")
                    })?;
                let want = ReleaseStatement {
                    schema: RELEASE_STATEMENT_SCHEMA.into(),
                    artifact_digest: s.digest.to_string(),
                    artifact_kind: m.artifact_kind,
                    name: m.name.clone(),
                    version: m.version.clone(),
                    security_version: m.security_version,
                    release_id: m.release_id.clone(),
                };
                if st != want {
                    return reject(
                        DepCode::SignerNotTrusted,
                        "release statement is for another artifact",
                    );
                }
                signature_status = SignatureStatus::Verified;
            } else if prod {
                return reject(
                    DepCode::SignerNotTrusted,
                    "no signature by an admitted publisher key",
                );
            }
        }
    }
    // ---- step 11
    let prov = check_provenance(
        s.envelopes.get(PROVENANCE_TYPE),
        p.trust,
        &s.digest,
        &m,
        cdylib_record,
    );
    let (provenance_status, builder) = match prov {
        Ok(b) => (ProvenanceStatus::Verified, Some(b)),
        Err(e) if prod => return reject(DepCode::ProvenanceInvalid, e),
        Err(_) => (ProvenanceStatus::Unverified, None),
    };
    if prod && dirty {
        return reject(DepCode::ProvenanceInvalid, "build record from a dirty tree");
    }
    // ---- steps 12, 13
    // SEAM-19 INV-DEP-22: security_version below the anti-rollback floor is refused in both modes
    if let Some(t) = p.trust {
        let f = &t.freshness;
        if prod {
            let Some(now) = p.now_unix_s else {
                return reject(DepCode::RevocationStale, "no trusted time");
            };
            if now < f.issued_at_s
                || now > f.expires_at_s
                || now.saturating_sub(f.issued_at_s) > u64::from(t.freshness_max_age_s)
            {
                return reject(
                    DepCode::RevocationStale,
                    "trust timestamp outside its validity window",
                );
            }
        }
        if f.revoked_digests.contains(&s.digest)
            || signers.iter().any(|x| f.revoked_keys.contains(&x.key_id))
        {
            return reject(DepCode::ArtifactRevoked, "revoked");
        }
        let floor = t
            .anti_rollback
            .get(&m.name)
            .copied()
            .unwrap_or(0)
            .max(f.min_security_version.get(&m.name).copied().unwrap_or(0));
        if m.security_version < floor {
            return reject(
                DepCode::RollbackRefused,
                format!("security_version below {floor}"),
            );
        }
    }
    // ---- step 14
    if prod && m.development_only {
        return reject(DepCode::DevOnlyArtifact, "development_only artifact");
    }
    matched.sort_unstable();
    // SEAM-19 INV-DEP-58: every kind and profile reports whether it carries or links vendor-pinned code, itself or
    // through a dependency the caller knows to be linked, so a core artifact pinning it can be refused at step 7
    let vendor_linked = m
        .files
        .iter()
        .any(|f| file_vendor_link(&f.path, seen(&f.path).and_then(|s| s.pinned_link)).is_some())
        || m.dependencies
            .iter()
            .any(|d| dependency_vendor_linked(&d.artifact_digest, p.platform));
    Ok(Verified {
        artifact_digest: s.digest,
        manifest: m,
        manifest_bytes: s.manifest_bytes,
        mode: p.mode,
        signature_status,
        provenance_status,
        signers,
        builder,
        trust_generation: p.trust.map_or(0, |t| t.generation),
        trust_timestamp_sequence: p.trust.map(|t| t.freshness.sequence),
        platform_match: matched,
        vendor_linked,
    })
}

/// The libraries a glibc Rust binary needs, for SEAM-16 V8 rule c (§3.6.1): the triple's loader, then `libc`, `libm`,
/// `libgcc_s` and the four libraries glibc 2.34 merged into `libc` (an older link still names them).
const V8_BASE: [&[u8]; 7] = [
    b"libc.so.6",
    b"libm.so.6",
    b"libgcc_s.so.1",
    b"libpthread.so.0",
    b"libdl.so.2",
    b"librt.so.1",
    b"libutil.so.1",
];
/// `DT_NEEDED` prefixes of C++ runtimes, V8 rule b.
const V8_CXX_RUNTIMES: [&[u8]; 3] = [b"libstdc++.so", b"libc++.so", b"libc++abi.so"];

/// `name` exactly as one of the SEAM-10 vendor-pins names (the set compiled from `native/nvidia-shim/vendor-pins.toml`
/// by `cargo xtask codegen`; never read at run time), or `None`.
fn vendor_pinned(name: &[u8]) -> Option<&'static str> {
    let name = std::str::from_utf8(name).ok()?;
    let i = VENDOR_PINNED_NAMES.binary_search(&name).ok()?;
    VENDOR_PINNED_NAMES.get(i).copied()
}

/// The kinds SEAM-19 §3.28.2 step 7's vendor-pins rule covers on a `generic-host` target: the core (owner ruling nv-stx
/// with the XO, 12 Nov 2026; the zero-plugin core carries no vendor code, while plugins and providers, generic
/// EFA/libfabric ones included, may). Selected by the declared kind and target, never by name.
const STEP7_CORE_KINDS: [ArtifactKind; 4] = [
    ArtifactKind::Core,
    ArtifactKind::DataService,
    ArtifactKind::KmsService,
    ArtifactKind::ManagementService,
];

/// Whether step 7's vendor-pins rule applies: a [`STEP7_CORE_KINDS`] artifact (core, data-service, kms-service,
/// management-service) on a `generic-host` target. The agent asks this before it builds
/// [`PlatformFacts::vendor_linked_dependencies`], which only this rule reads.
pub fn vendor_pins_apply(kind: ArtifactKind, profile: DeploymentProfile) -> bool {
    profile == DeploymentProfile::GenericHost && STEP7_CORE_KINDS.contains(&kind)
}

/// How one shipped file meets step 7's rule (c) (SEAM-19 §3.28.2).
enum VendorLink {
    /// Its base name is vendor-pinned.
    Named(&'static str),
    /// It is an ELF whose `DT_SONAME` or `DT_NEEDED` is vendor-pinned.
    Links(&'static str),
    /// It is an ELF whose names cannot be read within step 9's bounds (fail closed).
    Unreadable(&'static str),
}

/// Rule (c) for the file at `path`, given its ELF read (`None` for a file that is not an ELF): `None` when it is clean.
/// The one classification step 7's refusal, [`Verified::vendor_linked`] and [`files_vendor_linked`] share.
fn file_vendor_link(
    path: &str,
    link: Option<Result<Option<&'static str>, &'static str>>,
) -> Option<VendorLink> {
    let base = path.rsplit('/').next().unwrap_or(path);
    if let Some(p) = vendor_pinned(base.as_bytes()) {
        return Some(VendorLink::Named(p));
    }
    match link {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(p))) => Some(VendorLink::Links(p)),
        Some(Err(why)) => Some(VendorLink::Unreadable(why)),
    }
}

/// Whether the dependency pinned at `digest` is in the caller's vendor-linked set. A digest that does not parse never
/// gets here (step 3 refuses it); it counts as linked all the same (fail closed).
fn dependency_vendor_linked(digest: &str, pf: &PlatformFacts) -> bool {
    parse_artifact_digest(digest).is_none_or(|x| pf.vendor_linked_dependencies.contains(&x))
}

/// SEAM-19 §3.28.2 step 7's own-file half of [`Verified::vendor_linked`], over an already verified and unpacked tree:
/// whether a file `m` lists has a vendor-pinned base name, or is an ELF (magic `\x7fELF`) whose `DT_SONAME` or
/// `DT_NEEDED` is vendor-pinned or whose names cannot be read within step 9's bounds. `open(path)` gives each listed
/// file's decoded bytes; a file that cannot be opened or read counts as linked (fail closed). The same ELF reader and
/// rules as verification; the dependency half (the caller's [`PlatformFacts::vendor_linked_dependencies`]) is the
/// caller's, so the agent can compute a staged dependency's status on demand.
pub fn files_vendor_linked<R: Read>(
    m: &ArtifactManifest,
    mut open: impl FnMut(&str) -> io::Result<R>,
) -> bool {
    let triple = TargetTriple::parse(&m.target.triple);
    m.files.iter().any(|f| {
        if file_vendor_link(&f.path, None).is_some() {
            return true;
        }
        let Ok(mut r) = open(&f.path) else {
            return true;
        };
        let mut cap = ElfCapture::new(triple);
        let mut buf = vec![0u8; CHUNK];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => cap.push(buf.get(..n).unwrap_or(&[])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return true,
            }
            if (cap.prefix.len() >= 4 && !cap.prefix.starts_with(b"\x7fELF")) || cap.complete() {
                break;
            }
        }
        let link = cap
            .prefix
            .starts_with(b"\x7fELF")
            .then(|| cap.pinned_link(vendor_pinned));
        file_vendor_link(&f.path, link).is_some()
    })
}

/// SEAM-19 §3.28.2 step 7 (D35 item 2) for a core artifact on a `generic-host` target ([`vendor_pins_apply`]):
/// `DEP_PRIVILEGE_EXCEEDED` at step 7 when (a) any `dependencies[]` entry, whatever its kind, has a vendor-pinned name,
/// so nothing reaches the core through a non-core kind; or (c) a shipped file, entrypoint or not, has a pinned base
/// name, or is an ELF with a pinned `DT_SONAME` or `DT_NEEDED` or names that cannot be read within step 9's bounds
/// (fail closed). Rule (c) covers every file of every dependency the artifact pins, transitively, whatever the
/// dependency's kind or name (XO ruling, 12 Nov 2026): a `dependencies[]` digest in `pf.vendor_linked_dependencies`
/// (its own verification found it vendor-linked, or the caller does not know its status) is refused, checked after
/// (a) and before the artifact's own files. Every match is exact; dependencies and files in manifest order;
/// `tools/fixture-ref/nvx.py` applies the same rule. Every other kind and every `bluefield` artifact passes step 7
/// whatever it carries or pins.
fn step7_vendor_pins<'a>(
    m: &ArtifactManifest,
    seen: &impl Fn(&str) -> Option<&'a FileSeen>,
    pf: &PlatformFacts,
) -> Result<(), Rejection> {
    let refuse = |detail: String| {
        let mut r = Rejection::new(DepCode::PrivilegeExceeded, detail);
        r.raised_at = Some(7);
        Err(r)
    };
    for d in &m.dependencies {
        if let Some(p) = vendor_pinned(d.name.as_bytes()) {
            return refuse(format!(
                "dependency {p} ({}) is vendor-pinned (SEAM-10), not allowed on a generic-host core artifact",
                d.artifact_kind.as_str()
            ));
        }
    }
    for d in &m.dependencies {
        if dependency_vendor_linked(&d.artifact_digest, pf) {
            return refuse(format!(
                "dependency {} ({}) carries or links vendor-pinned code (SEAM-10), itself or through its own \
                 dependencies, or its status is unknown; not allowed on a generic-host core artifact",
                d.name,
                d.artifact_kind.as_str()
            ));
        }
    }
    for f in &m.files {
        match file_vendor_link(&f.path, seen(&f.path).and_then(|s| s.pinned_link)) {
            None => {}
            Some(VendorLink::Named(p)) => {
                return refuse(format!(
                    "{} ships vendor-pinned {p} (SEAM-10), not allowed on a generic-host core artifact",
                    f.path
                ));
            }
            Some(VendorLink::Links(p)) => {
                return refuse(format!(
                    "{} links vendor-pinned {p} (DT_SONAME or DT_NEEDED; SEAM-10), not allowed on a generic-host core artifact",
                    f.path
                ));
            }
            Some(VendorLink::Unreadable(why)) => {
                return refuse(format!(
                    "{}: its DT_SONAME and DT_NEEDED names cannot be checked against the vendor pins: {why}",
                    f.path
                ));
            }
        }
    }
    Ok(())
}

/// V8's class for one `DT_NEEDED` name: `None` when it is in the base set or names a declared `soname` exactly
/// (OD-EXT-33 (a)), else a C++ runtime (rule b) or another library (rule c). The loader is the triple's own; with no
/// supported triple no loader is in the base set (step 5 refuses that artifact anyway).
fn v8_class(
    name: &[u8],
    triple: Option<TargetTriple>,
    declared: &[Vec<u8>],
) -> Option<NeededClass> {
    let loader = triple.and_then(|t| t.elf_loader().rsplit(|c| *c == b'/').next());
    if V8_BASE.contains(&name) || loader == Some(name) || declared.iter().any(|d| d == name) {
        return None;
    }
    if V8_CXX_RUNTIMES.iter().any(|r| name.starts_with(r)) {
        Some(NeededClass::CxxRuntime)
    } else {
        Some(NeededClass::Other)
    }
}

/// V8's extension part covers plugins, and providers unless every declared hosting mode is in-process (§3.6.1). A
/// provider with no `extension` object is covered (V10 refuses it next).
fn v8_applies(kind: ArtifactKind, extension: Option<&ExtensionManifest>) -> bool {
    match kind {
        ArtifactKind::Plugin => true,
        ArtifactKind::Provider => extension.is_none_or(|x| {
            x.hosting.modes.iter().any(|h| {
                !matches!(
                    h,
                    HostingModeKind::StaticLinked | HostingModeKind::CAbiModule
                )
            })
        }),
        _ => false,
    }
}

/// SEAM-16 V8, extension part (§3.6.1): (a) every entrypoint bound to a build record, (b) no undeclared C++ runtime,
/// (c) every other `DT_NEEDED` in the base set or declared, per entrypoint in manifest order; then (d) no ELF or `#!`
/// file outside `bin/` and `lib/`, in `files[]` order. The first failure decides.
/// V9 (SEAM-16 §3.6, §3.22.6): SEAM-17's descriptor admission lint on the packed descriptor at
/// `config.descriptor_path`, then its schema digest against `config.schema_sha256` (SEAM-19 §3.14) and against the
/// SHA-256 of the canonical scopes (`nv_stx_mgmt_api::pcfg`).
fn extension_v9<'a>(
    m: &ArtifactManifest,
    seen: &impl Fn(&str) -> Option<&'a FileSeen>,
) -> Result<(), Rejection> {
    let refuse = |r: pcfg::Refusal| Rejection::new(DepCode::ExtPackageRejected, r.to_string());
    let path = &m.config.descriptor_path;
    // SEAM-16 INV-EXT-45: every plugin and provider carries a descriptor; a missing or unbounded one refuses
    let Some(bytes) = seen(path).and_then(|f| f.full.as_ref()) else {
        return Err(refuse(pcfg::Refusal::DescriptorInvalid(format!(
            "{path}: missing, or larger than {MAX_DESCRIPTOR_BYTES} bytes"
        ))));
    };
    let v = parse_strict(bytes, false).map_err(|e| {
        refuse(pcfg::Refusal::DescriptorInvalid(format!(
            "{path} is not I-JSON: {e}"
        )))
    })?;
    // SEAM-16 INV-EXT-46: the lint and its limits are SEAM-17's; this crate supplies only JCS and SHA-256
    pcfg::admit_packed_descriptor(
        bytes.len(),
        &v,
        &m.name,
        &m.config.schema_sha256,
        |scopes| jcs(scopes).ok().map(|c| crate::digest::sha256(&c)),
    )
    .map_err(refuse)
}

fn extension_v8<'a>(
    m: &ArtifactManifest,
    seen: &impl Fn(&str) -> Option<&'a FileSeen>,
) -> Result<(), Rejection> {
    let refuse = |subcode: &str, why: String| {
        Rejection::new(DepCode::ExtPackageRejected, format!("{subcode}: {why}"))
    };
    for e in &m.entrypoints {
        // SEAM-16 INV-EXT-10: a worker that is not first-party Rust (no build record) is a foreign-language worker
        if !m.build.records.iter().any(|r| r.entrypoint == e.name) {
            return Err(refuse(
                "foreign_language_worker",
                format!("entrypoint {} is not bound to a build record", e.name),
            ));
        }
        let f = seen(&e.path);
        if let Some(name) = f.and_then(|f| f.undeclared_cxx.as_deref()) {
            return Err(refuse(
                "foreign_language_worker",
                format!(
                    "entrypoint {} needs the C++ runtime {name}, which no native dependency declares",
                    e.name
                ),
            ));
        }
        // SEAM-16 INV-EXT-10: native dependencies are admitted only when declared
        if let Some(name) = f.and_then(|f| f.undeclared_other.as_deref()) {
            return Err(refuse(
                "undeclared_native_dependency",
                format!("entrypoint {} needs {name}, which is not declared", e.name),
            ));
        }
    }
    for file in &m.files {
        if file.path.starts_with("bin/") || file.path.starts_with("lib/") {
            continue;
        }
        let magic = seen(&file.path).map(|f| f.magic.as_slice()).unwrap_or(&[]);
        if magic.starts_with(b"\x7fELF") || magic.starts_with(b"#!") {
            return Err(refuse(
                "foreign_language_worker",
                format!(
                    "{} outside bin/ and lib/ is an executable or script (packaged interpreter)",
                    file.path
                ),
            ));
        }
    }
    Ok(())
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |acc, k| acc.get(*k))?.as_str()
}

/// SEAM-16 0.9 §3.6 V3 inside SEAM-19 step 3, for a `plugin` or `provider` artifact: `privileges` against the
/// schema's `$defs/privileges`; a present `extension` against the schema root; then no `required_features` entry and
/// no critical `extensions` entry, since v1 defines none. Returns the typed `extension` (absent: V10 refuses it at
/// step 8). Every failure is `DEP_MANIFEST_UNKNOWN_REQUIRED`.
fn extension_step3(m: &ArtifactManifest) -> Result<Option<ExtensionManifest>, Rejection> {
    let unknown = |what: String| Rejection::new(DepCode::ManifestUnknownRequired, what);
    // SEAM-16 INV-EXT-05: unknown fields, values and shapes are refused, never stripped
    Privileges::from_value(&Value::Object(m.privileges.clone()))
        .map_err(|e| unknown(format!("privileges: {e}")))?;
    let Some(ext) = &m.extension else {
        return Ok(None);
    };
    let x = ExtensionManifest::from_value(&Value::Object(ext.clone()))
        .map_err(|e| unknown(format!("extension: {e}")))?;
    // SEAM-16 INV-EXT-05: v1 knows no required feature and no critical extension, so any one is unknown
    if !x.required_features.is_empty() {
        return Err(unknown(
            "extension.required_features: an entry this verifier does not know".into(),
        ));
    }
    if x.extensions
        .as_ref()
        .is_some_and(|e| e.values().any(|v| v.critical))
    {
        return Err(unknown(
            "extension.extensions: a critical entry this verifier does not know".into(),
        ));
    }
    Ok(Some(x))
}

/// The one library a cdylib native-dependency ships, which its one build record binds (SEAM-19 owner ruling (A),
/// nv-stx, 23 November 2026): the record names the manifest's `name` as its `entrypoint` (a native-dependency has no
/// entrypoints) and is the only record; the payload holds exactly one ELF, `lib/*.so`, an ELF64 LE `ET_DYN` of the
/// manifest triple's machine, with no entrypoint, executable file or `bin/` entry beside it; and the record was built
/// for the manifest's triple. The record's own `path` is a listed file whose digest step 4 checked like every file.
fn cdylib_library<'m, 'a>(
    m: &'m ArtifactManifest,
    r: &crate::manifest::BuildRecordRef,
    rec: &BuildRecord,
    seen: &impl Fn(&str) -> Option<&'a FileSeen>,
) -> Result<&'m str, Rejection> {
    let refuse = |why: String| Err(Rejection::new(DepCode::ArtifactDigestMismatch, why));
    if m.build.records.len() != 1 || r.entrypoint != m.name {
        return refuse(format!(
            "{}: a native-dependency carries exactly one build record, naming the artifact {}",
            r.path, m.name
        ));
    }
    if !m.entrypoints.is_empty() {
        return refuse("a cdylib native-dependency has no entrypoint (SEAM-19 INV-DEP-36)".into());
    }
    if let Some(f) = m
        .files
        .iter()
        .find(|f| f.mode == FileMode::Executable || f.path.starts_with("bin/"))
    {
        return refuse(format!(
            "{}: a cdylib native-dependency ships no executable and nothing under bin/",
            f.path
        ));
    }
    let elves: Vec<&crate::manifest::FileEntry> = m
        .files
        .iter()
        .filter(|f| seen(&f.path).is_some_and(|s| s.elf_ident.is_some()))
        .collect();
    let [lib] = elves.as_slice() else {
        return refuse(format!(
            "a cdylib native-dependency ships exactly one ELF file, not {}",
            elves.len()
        ));
    };
    if !(lib.path.starts_with("lib/") && lib.path.ends_with(".so")) {
        return refuse(format!(
            "{}: the library of a cdylib native-dependency is lib/*.so",
            lib.path
        ));
    }
    let Some(triple) = TargetTriple::parse(&m.target.triple) else {
        return Err(Rejection::new(
            DepCode::TargetMismatch,
            format!("target triple {} is not a known triple", m.target.triple),
        ));
    };
    if seen(&lib.path).and_then(|s| s.elf_ident) != Some((2, 1, 3, triple.elf_machine())) {
        return Err(Rejection::new(
            DepCode::TargetMismatch,
            format!(
                "{} is not an {} ELF64 LE shared object (ET_DYN)",
                lib.path,
                triple.arch_name()
            ),
        ));
    }
    if rec.target != triple.as_str() {
        return Err(Rejection::new(
            DepCode::TargetMismatch,
            format!(
                "{}: built for {}, not the manifest's {}",
                r.path,
                rec.target,
                triple.as_str()
            ),
        ));
    }
    Ok(lib.path.as_str())
}

/// Step 11: the in-toto envelope, signed by an admitted builder, naming this artifact and an allowed repository.
fn check_provenance(
    env: Option<&Envelope>,
    trust: Option<&TrustPolicy>,
    digest: &ArtifactDigest,
    m: &ArtifactManifest,
    cdylib_record: bool,
) -> Result<String, String> {
    let env = env.ok_or("no provenance envelope")?;
    let body = env.payload_bytes().ok_or("payload")?;
    let st = parse_strict(&body, false)?;
    let subjects = st
        .get("subject")
        .and_then(Value::as_array)
        .ok_or("subject")?;
    let ok_len =
        |s: Option<&str>, max: usize| s.is_some_and(|x| (1..=max).contains(&x.chars().count()));
    let [subject] = subjects.as_slice() else {
        return Err("exactly one subject required".into());
    };
    let build_type = str_at(&st, &["predicate", "buildDefinition", "buildType"]);
    if str_at(&st, &["_type"]) != Some("https://in-toto.io/Statement/v1")
        || str_at(&st, &["predicateType"]) != Some("https://slsa.dev/provenance/v1")
        || !matches!(
            build_type,
            Some(BUILD_TYPE_XTASK_DIST | BUILD_TYPE_NATIVE_CMAKE)
        )
        || !ok_len(str_at(subject, &["name"]), 256)
    {
        return Err("provenance statement does not match the schema".into());
    }
    // Rule (SEAM-19 R37, nv-stx3/nv-stx): the native CMake build type is admitted only for a native-dependency
    if build_type == Some(BUILD_TYPE_NATIVE_CMAKE)
        && m.artifact_kind != ArtifactKind::NativeDependency
    {
        return Err(format!(
            "build type {BUILD_TYPE_NATIVE_CMAKE} is admitted only for a native-dependency, not {}",
            m.artifact_kind.as_str()
        ));
    }
    // the SEAM-19 owner's ruling (A) (nv-stx, 23 November 2026): a cdylib record (step 4 bound it to the native-dependency's
    // one library) is built by `xtask dist --cdylib`, so its provenance is xtask-dist, never native-cmake
    if cdylib_record && build_type != Some(BUILD_TYPE_XTASK_DIST) {
        return Err(format!(
            "a cdylib build record is admitted only with build type {BUILD_TYPE_XTASK_DIST}"
        ));
    }
    let subject_sha = str_at(subject, &["digest", "sha256"])
        .and_then(parse_hex64)
        .ok_or("subject digest")?;
    let repo = str_at(
        &st,
        &[
            "predicate",
            "buildDefinition",
            "externalParameters",
            "source_repository",
        ],
    )
    .filter(|s| ok_len(Some(s), 512))
    .ok_or("source_repository")?;
    let rev = str_at(
        &st,
        &[
            "predicate",
            "buildDefinition",
            "externalParameters",
            "source_revision",
        ],
    )
    .ok_or("source_revision")?;
    let bid = str_at(&st, &["predicate", "runDetails", "builder", "id"])
        .filter(|s| ok_len(Some(s), 256))
        .ok_or("builder id")?;
    let t = trust.ok_or("no trust policy")?;
    let rule = t
        .builders
        .iter()
        .find(|b| b.builder_id == bid)
        .ok_or_else(|| format!("builder {bid} not admitted"))?;
    let msg = pae(PROVENANCE_TYPE, &body);
    let signed = env.signatures.iter().any(|sig| {
        rule.keys
            .iter()
            .find(|k| k.key_id == sig.keyid)
            .is_some_and(|k| {
                t.admits_key_id(&k.key_id)
                    && verify_signature(
                        k,
                        &msg,
                        &crate::dsse::b64_decode(&sig.sig).unwrap_or_default(),
                    ) == Some(true)
            })
    });
    if !signed {
        return Err("no valid builder signature".into());
    }
    // in-toto subjects carry the bare hex SHA-256 (no "sha256:" prefix), so compare the raw bytes
    if subject_sha != digest.0 {
        return Err(format!(
            "subject is another artifact ({})",
            hex(&subject_sha)
        ));
    }
    if !rule.allowed_source_repos.iter().any(|r| r == repo) {
        return Err(format!("source repository {repo} not allowed"));
    }
    if rev != m.build.source_revision {
        return Err("provenance revision differs from the manifest".into());
    }
    Ok(bid.to_owned())
}

/// Lets callers check that the set of staged paths equals the manifest's (used by tests and the agent).
pub fn listed_paths(m: &ArtifactManifest) -> HashSet<&str> {
    m.files.iter().map(|f| f.path.as_str()).collect()
}

/// SEAM-01 CT-WS-53 (0.15, INV-WS-56): the producer's record type (`nv_stx_build::record`, a dev-dependency only)
/// and this verifier's own step-4 mirror are two independent types on purpose, so a record one writes the other must
/// accept, and both refuse the same malformed records. The golden record is SEAM-01's committed fixture.
#[cfg(test)]
mod ct_ws_53 {
    use super::{BuildRecord, parse_strict};
    use nv_stx_build::record as producer;

    const GOLDEN: &str =
        include_str!("../../../schemas/workspace/fixtures/build-record.valid.json");

    fn mirror_accepts(bytes: &[u8]) -> Result<(), String> {
        let v = parse_strict(bytes, true)?;
        let r: BuildRecord = serde_json::from_value(v).map_err(|e| e.to_string())?;
        r.conforms().map_err(str::to_owned)
    }

    #[test]
    fn ct_ws_53_golden_record_round_trips_through_both_types() {
        // PRESERVE: the golden passes both; the producer's own serialisation passes the mirror and parses back equal
        mirror_accepts(GOLDEN.as_bytes()).unwrap();
        let produced: producer::BuildRecord = serde_json::from_str(GOLDEN).unwrap();
        assert!(
            producer::build_record_errors(&produced).is_empty(),
            "{:?}",
            producer::build_record_errors(&produced)
        );
        let written = serde_json::to_vec_pretty(&produced).unwrap();
        mirror_accepts(&written).unwrap();
        let back: producer::BuildRecord = serde_json::from_slice(&written).unwrap();
        assert_eq!(back, produced);
        // DENY: an unknown field is refused by both types
        let mut extra: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
        extra
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_owned(), serde_json::json!(1));
        let extra = serde_json::to_vec(&extra).unwrap();
        assert!(mirror_accepts(&extra).is_err());
        assert!(serde_json::from_slice::<producer::BuildRecord>(&extra).is_err());
        // DENY: a check value outside `pass | fail` is refused by both (the producer's rules refuse any non-`pass`)
        let mut odd: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
        *odd.pointer_mut("/checks/elf").unwrap() = serde_json::json!("not_run");
        let odd = serde_json::to_vec(&odd).unwrap();
        assert!(mirror_accepts(&odd).is_err());
        let parsed: producer::BuildRecord = serde_json::from_slice(&odd).unwrap();
        assert!(!producer::build_record_errors(&parsed).is_empty());
        // DENY: a wrong schema ID is refused by both
        let wrong = GOLDEN.replace(
            "nv-stx.workspace.build-record.v1",
            "nv-stx.workspace.build-record.v9",
        );
        assert!(mirror_accepts(wrong.as_bytes()).is_err());
        let parsed: producer::BuildRecord = serde_json::from_str(&wrong).unwrap();
        assert!(!producer::build_record_errors(&parsed).is_empty());
    }
}

/// SEAM-19 0.32 §3.15 "Version facts" (CT-DEP-11): step 5 reads the node's kernel and glibc facts, and the target's
/// `kernel_min` and `glibc_max`, strictly. An unparsable version is `DEP_TARGET_MISMATCH` at step 5, never a number
/// (before 0.32 an unparsable part read as `u64::MAX`, above every target). The artifacts are the reference's
/// committed goldens (`tools/fixture-ref/nvx.py` v10); the facts are `platform-fixture.json`'s with one field changed.
#[cfg(test)]
mod ct_dep_11_step5 {
    use super::{
        AdmissionMode, PlatformFacts, VerificationPolicy, node_glibc_version, node_kernel_version,
        release_version, verify_slice, version_le,
    };
    use crate::error::DepCode;
    use crate::manifest::DeploymentProfile;
    use std::num::NonZeroU64;

    const FIXTURES: &str = "../../schemas/formats/fixtures/artifact/";
    /// `kernel_min` 5.15, `glibc_max` 2.35, no bsp/os/cards.
    const VALID: &[u8] =
        include_bytes!("../../../schemas/formats/fixtures/artifact/valid-unsigned-development.nvx");
    /// `kernel_min` 6.9.
    const TOO_OLD: &[u8] = include_bytes!(
        "../../../schemas/formats/fixtures/artifact/node-kernel-release-too-old.nvx"
    );
    const NOW: u64 = 1_793_491_200; // the reference's default, 2026-11-01T00:00:00Z

    /// `platform-fixture.json` (BF3 B3220 card facts modelled on fsp01).
    fn card() -> PlatformFacts {
        PlatformFacts {
            deployment_profile: DeploymentProfile::Bluefield,
            host_class: None,
            triple: "aarch64-unknown-linux-gnu".into(),
            cpu_features: ["aes", "crc", "lse", "neon", "sha2"]
                .map(String::from)
                .to_vec(),
            glibc: "2.39".into(),
            kernel: "6.8".into(),
            os: "ubuntu-24.04".into(),
            bsp: "BF-BSP-4.16.0".into(),
            doca: Some("3.5.0".into()),
            card: "bf3-b3220".into(),
            installed_abis: [("mgmt_api", "1.0"), ("supervisor", "1.0")]
                .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
                .into(),
            installed_dependencies: Vec::new(),
            vendor_linked_dependencies: Vec::new(),
        }
    }

    /// `Ok(())`, or the refusal's code and step.
    fn verdict(blob: &[u8], pf: &PlatformFacts) -> Result<(), (DepCode, u8)> {
        let vp = VerificationPolicy {
            mode: AdmissionMode::Development {
                epoch: NonZeroU64::MIN.saturating_add(1),
            },
            trust: None,
            platform: pf,
            // the fixtures' facts are the node's installed host
            abi_basis: super::AbiBasis::InstalledHost,
            staging_budget_bytes: 2_147_483_648,
            expected_digest: None,
            now_unix_s: Some(NOW),
            // core artifacts only: no extension check reads these, and None would refuse a plugin (fail closed)
            install_authority: super::InstallAuthority::Node,
            ceilings: None,
        };
        match verify_slice(blob, &vp) {
            Ok(_) => Ok(()),
            Err(e) => {
                let r = e
                    .rejection()
                    .unwrap_or_else(|| panic!("{FIXTURES}: not a verdict: {e}"));
                Err((r.code, r.step()))
            }
        }
    }

    fn with(f: impl FnOnce(&mut PlatformFacts)) -> PlatformFacts {
        let mut pf = card();
        f(&mut pf);
        pf
    }

    #[test]
    fn ct_dep_11_step5_unparsable_node_versions_are_refused() {
        // positive control first: without it a red run cannot be told from a fixture that fails earlier
        assert_eq!(
            verdict(VALID, &card()),
            Ok(()),
            "the card fixture must pass"
        );
        for kernel in ["", "6.x", "v6.8", "6", "6.8.0.1.2", "6.8.0-", "6.8.0+"] {
            let pf = with(|p| p.kernel = kernel.into());
            assert_eq!(
                verdict(VALID, &pf),
                Err((DepCode::TargetMismatch, 5)),
                "kernel {kernel:?} must be refused at step 5"
            );
        }
        for glibc in ["", "2.39ubuntu", "2.39-0ubuntu8", "2"] {
            let pf = with(|p| p.glibc = glibc.into());
            assert_eq!(
                verdict(VALID, &pf),
                Err((DepCode::TargetMismatch, 5)),
                "glibc {glibc:?} must be refused at step 5"
            );
        }
    }

    #[test]
    fn ct_dep_11_step5_release_forms_are_read_as_their_release() {
        // PRESERVE: the r2 BOM's kernel release form and a prerelease meet kernel_min 5.15
        for kernel in ["6.8.0-1030-bluefield", "6.8-rc1", "6.8"] {
            let pf = with(|p| p.kernel = kernel.into());
            assert_eq!(
                verdict(VALID, &pf),
                Ok(()),
                "kernel {kernel:?} must pass kernel_min 5.15"
            );
        }
        // DENY: none of them meets kernel_min 6.9 (before 0.32, "6.8-rc1" read [6, MAX] and passed)
        for kernel in ["6.8.0-1030-bluefield", "6.8-rc1", "6.8"] {
            let pf = with(|p| p.kernel = kernel.into());
            assert_eq!(
                verdict(TOO_OLD, &pf),
                Err((DepCode::TargetMismatch, 5)),
                "kernel {kernel:?} must not meet kernel_min 6.9"
            );
        }
    }

    /// The parsers against the rule text (the same table as `nvx.py selftest`).
    #[test]
    fn ct_dep_11_step5_parsers_follow_the_rule() {
        let v = |x: &[u64]| Some(x.to_vec());
        for (s, want) in [
            ("6.8.0-1030-bluefield", v(&[6, 8, 0])),
            ("6.8-rc1", v(&[6, 8])),
            ("6.8", v(&[6, 8])),
            ("5.15.0-1060-aws", v(&[5, 15, 0])),
            ("", None),
            ("6", None),
            ("6.x", None),
            ("v6.8", None),
            ("6.8.0-", None),
            ("6.8.0+", None),
            ("6.8.0.1.2", None),
            ("-1030", None),
            ("6..8", None),
            ("6.8.0-a b", None),
            ("６.8", None),
            ("1234567890.1", None),
        ] {
            assert_eq!(node_kernel_version(s), want, "kernel {s:?}");
        }
        for (s, want) in [
            ("2.39", v(&[2, 39])),
            ("2.35.1", v(&[2, 35, 1])),
            ("", None),
            ("2.39ubuntu", None),
            ("2.39-0ubuntu8", None),
            ("2", None),
            ("2.39.1.1", None),
        ] {
            assert_eq!(node_glibc_version(s), want, "glibc {s:?}");
        }
        // every target value step 3 admits (kernel_min N.N, glibc_max 2.N) parses
        assert_eq!(release_version("5.15", 4), v(&[5, 15]));
        assert_eq!(release_version("2.35", 3), v(&[2, 35]));
        // zero padding: 6.8.0 and 6.8 are equal both ways; plain Vec ordering would put [6, 8, 0] above [6, 8]
        assert!(version_le(&[6, 8, 0], &[6, 8]));
        assert!(version_le(&[6, 8], &[6, 8, 0]));
        assert!(!version_le(&[6, 9], &[6, 8, 0]));
        assert!(!version_le(&[6, 8, 1], &[6, 8]));
        assert!(version_le(&[2, 35], &[2, 39]));
        assert!(!version_le(&[2, 40], &[2, 39]));
    }
}

/// SEAM-19 §3.28.2 step 7 (D35 item 2): vendor-pinned names on a `generic-host` artifact, on the reference's goldens
/// (`tools/fixture-ref/nvx.py` v15; `tests/ct_dep_11_nvx_golden.rs` holds every run equal to the reference).
#[cfg(test)]
mod step7_vendor_pins {
    use super::{
        AbiBasis, AdmissionMode, InstallAuthority, PlatformFacts, VENDOR_PINNED_NAMES,
        VerificationPolicy, verify_slice,
    };
    use crate::error::DepCode;
    use crate::manifest::DeploymentProfile;
    use std::num::NonZeroU64;

    macro_rules! golden {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../schemas/formats/fixtures/artifact/",
                $name,
                ".nvx"
            ))
        };
    }

    /// `platform-generic-x86_64-nvme.json`.
    fn generic_x86() -> PlatformFacts {
        PlatformFacts {
            deployment_profile: DeploymentProfile::GenericHost,
            host_class: Some("generic-x86_64-nvme".into()),
            triple: "x86_64-unknown-linux-gnu".into(),
            cpu_features: ["aes", "avx2", "sse4.2"].map(String::from).to_vec(),
            glibc: "2.35".into(),
            kernel: "6.8".into(),
            os: "ubuntu-22.04".into(),
            installed_abis: [("mgmt_api", "1.0"), ("supervisor", "1.0")]
                .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
                .into(),
            ..PlatformFacts::default()
        }
    }

    /// `platform-fixture.json` (the card).
    fn card() -> PlatformFacts {
        PlatformFacts {
            deployment_profile: DeploymentProfile::Bluefield,
            triple: "aarch64-unknown-linux-gnu".into(),
            cpu_features: ["aes", "crc", "lse", "neon", "sha2"]
                .map(String::from)
                .to_vec(),
            glibc: "2.39".into(),
            kernel: "6.8".into(),
            os: "ubuntu-24.04".into(),
            bsp: "BF-BSP-4.16.0".into(),
            doca: Some("3.5.0".into()),
            card: "bf3-b3220".into(),
            installed_abis: [("mgmt_api", "1.0"), ("supervisor", "1.0")]
                .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
                .into(),
            ..PlatformFacts::default()
        }
    }

    /// `Ok(())`, or the refusal's code and step.
    fn verdict(blob: &[u8], pf: &PlatformFacts) -> Result<(), (DepCode, u8)> {
        let vp = VerificationPolicy {
            mode: AdmissionMode::Development {
                epoch: NonZeroU64::MIN.saturating_add(1),
            },
            trust: None,
            platform: pf,
            abi_basis: AbiBasis::InstalledHost,
            staging_budget_bytes: 2_147_483_648,
            expected_digest: None,
            now_unix_s: Some(1_793_491_200),
            // step 7 refuses the providers before step 8 would read ceilings; native-dependency needs none
            install_authority: InstallAuthority::Node,
            ceilings: None,
        };
        verify_slice(blob, &vp).map(|_| ()).map_err(|e| {
            let r = e
                .rejection()
                .unwrap_or_else(|| panic!("not a verdict: {e}"));
            (r.code, r.step())
        })
    }

    const REFUSED: Result<(), (DepCode, u8)> = Err((DepCode::PrivilegeExceeded, 7));

    /// The compiled set is sorted and duplicate-free, as `binary_search` needs, and holds the vendor names.
    #[test]
    fn step7_the_compiled_set_is_sorted_and_holds_the_vendor_names() {
        assert!(
            VENDOR_PINNED_NAMES
                .windows(2)
                .all(|w| matches!(w, [a, b] if a < b))
        );
        for n in [
            "libdoca_common.so.2",
            "libdoca-common",
            "libcuobjserver.so.2",
            "libibverbs.so.1",
            "libnvstx_nvidia_shim.so.1",
        ] {
            assert_eq!(super::vendor_pinned(n.as_bytes()), Some(n), "{n}");
        }
        for n in ["libzstd.so.1", "libdoca_common.so.20", "libdoca_common.so"] {
            assert_eq!(super::vendor_pinned(n.as_bytes()), None, "{n}");
        }
        // the owner ruling of 12 Nov 2026: no form of libnuma, libnl-3 or libnl-route-3 is pinned; liburing likewise
        // (XO ruling of 20 Nov 2026 (i): a generic host may link it)
        for n in VENDOR_PINNED_NAMES {
            assert!(
                !(n.starts_with("libnuma") || n.starts_with("libnl-") || n.starts_with("liburing")),
                "{n} is pinned"
            );
        }
        // 52, plus 39 forms of the 14 NIXL 1.5.2 pins (S0.9 task 4, XO ruling of 20 Nov 2026 (d): every installed
        // NIXL shared object; a soname equal to its file name counts once), less liburing's 3 forms ((i))
        assert_eq!(VENDOR_PINNED_NAMES.len(), 88);
    }

    /// XO ruling of 20 Nov 2026 (i). ALLOW: a generic-host artifact whose ELF NEEDs liburing (a general Linux library
    /// NIXL also ships) is not refused for it. DENY: the NIXL-only names stay pinned, so an artifact NEEDing one is.
    #[test]
    fn step7_liburing_is_generic_and_the_nixl_only_names_stay_pinned() {
        for n in ["liburing", "liburing.so.2", "liburing.so.2.14"] {
            assert_eq!(super::vendor_pinned(n.as_bytes()), None, "{n}");
        }
        for n in [
            "libnixl.so",
            "libplugin_UCX.so",
            "libserdes.so",
            "libstream.so",
            "libcore.so.1.3",
            "libpull.so.1.3",
        ] {
            assert_eq!(super::vendor_pinned(n.as_bytes()), Some(n), "{n}");
        }
    }

    /// The rule covers exactly the core kinds on a generic-host target.
    #[test]
    fn step7_applies_to_generic_host_core_kinds_only() {
        use crate::manifest::ArtifactKind;
        for k in ArtifactKind::ALL {
            let core = matches!(
                k,
                ArtifactKind::Core
                    | ArtifactKind::DataService
                    | ArtifactKind::KmsService
                    | ArtifactKind::ManagementService
            );
            assert_eq!(
                super::vendor_pins_apply(k, DeploymentProfile::GenericHost),
                core,
                "{k:?}"
            );
            assert!(!super::vendor_pins_apply(k, DeploymentProfile::Bluefield));
        }
    }

    /// DENY (a): a generic-host data-service pinning the native-dependency libdoca-common, and one pinning a
    /// third-party-runtime named libibverbs (any dependency kind). PRESERVE: the same data-service pinning libzstd
    /// passes the rule and is refused only for the missing dependency.
    #[test]
    fn step7_deny_generic_core_dependency_with_a_pinned_name() {
        let pf = generic_x86();
        assert_eq!(
            verdict(golden!("generic-step7-dependency-unpinned"), &pf),
            Err((DepCode::DependencyMissing, 7)),
            "paired control"
        );
        assert_eq!(
            verdict(golden!("generic-step7-dependency-pinned"), &pf),
            REFUSED
        );
        assert_eq!(
            verdict(golden!("generic-step7-dependency-third-party-pinned"), &pf),
            REFUSED
        );
        // a soname-shaped dependency name never reaches step 7: it is not an artifact name
        assert_eq!(
            verdict(golden!("generic-step7-dependency-soname-text"), &pf),
            Err((DepCode::ManifestUnknownRequired, 3))
        );
    }

    /// DENY (c): a generic-host data-service shipping a renamed .so (lib/libfoo.so.1) whose DT_SONAME is pinned, one
    /// shipping a file named libcuobjserver.so.2, and one whose ELF names cannot be read (fail closed).
    #[test]
    fn step7_deny_generic_data_service_shipping_a_pinned_library() {
        let pf = generic_x86();
        for g in [
            golden!("generic-step7-data-service-renamed-soname").as_slice(),
            golden!("generic-step7-data-service-ships-pinned-name"),
            golden!("generic-step7-data-service-unreadable"),
        ] {
            assert_eq!(verdict(g, &pf), REFUSED);
        }
    }

    /// DENY (c): a generic-host data-service whose entrypoint has DT_NEEDED libibverbs.so.1. PRESERVE: the same with
    /// libnuma.so.1 (excluded from the set) is admitted.
    #[test]
    fn step7_deny_generic_core_entrypoint_needing_libibverbs() {
        let pf = generic_x86();
        assert_eq!(
            verdict(golden!("generic-step7-data-service-needs-libnuma"), &pf),
            Ok(()),
            "paired control"
        );
        assert_eq!(
            verdict(golden!("generic-step7-entrypoint-needs-pinned"), &pf),
            REFUSED
        );
    }

    /// ALLOW: a generic-host provider whose entrypoint links libibverbs.so.1 is not refused at step 7 (not a core
    /// kind); SEAM-16 V8 then refuses the undeclared library at step 8.
    #[test]
    fn step7_allow_generic_provider_linking_libibverbs() {
        assert_eq!(
            verdict(
                golden!("generic-step7-provider-needs-libibverbs"),
                &generic_x86()
            ),
            Err((DepCode::ExtPackageRejected, 8))
        );
    }

    /// ALLOW: generic-host native-dependencies pass step 7 whatever they ship: a file named libcuobjserver.so.2, a
    /// renamed .so whose DT_SONAME is pinned, an ELF with unreadable names, and libzstd.
    #[test]
    fn step7_allow_generic_native_dependencies() {
        let pf = generic_x86();
        for g in [
            golden!("generic-step7-native-dep-ships-cuobjserver").as_slice(),
            golden!("generic-step7-native-dep-renamed-soname"),
            golden!("generic-step7-native-dep-unreadable"),
            golden!("generic-step7-native-dep-libzstd"),
        ] {
            assert_eq!(verdict(g, &pf), Ok(()));
        }
    }

    /// ALLOW: a bluefield native-dependency shipping libcuobjserver.so.2 (pinned soname and DT_NEEDED) is admitted on
    /// the card: step 7's rule is generic-host only.
    #[test]
    fn step7_allow_bluefield_native_dependency_shipping_a_pinned_library() {
        assert_eq!(
            verdict(golden!("bluefield-step7-native-dep-pinned"), &card()),
            Ok(())
        );
    }

    /// The accepted outcome of `blob` on `pf`, with every decoded file it shipped (path → bytes).
    fn verified(
        blob: &[u8],
        pf: &PlatformFacts,
    ) -> (super::Verified, std::collections::HashMap<String, Vec<u8>>) {
        #[derive(Default)]
        struct Keep {
            files: std::collections::HashMap<String, Vec<u8>>,
            at: Option<String>,
        }
        impl super::StagingSink for Keep {
            fn begin_file(&mut self, path: &str, _: u64) -> std::io::Result<()> {
                self.files.insert(path.to_owned(), Vec::new());
                self.at = Some(path.to_owned());
                Ok(())
            }
            fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
                if let Some(f) = self.at.as_ref().and_then(|p| self.files.get_mut(p)) {
                    f.extend_from_slice(data);
                }
                Ok(())
            }
            fn end_file(&mut self) -> std::io::Result<()> {
                self.at = None;
                Ok(())
            }
        }
        // the interim node ceilings, as the reference's default run and the agent's node-scope staging (a provider
        // is refused without them)
        let ceilings = crate::Ceilings::interim_node().expect("interim node ceilings");
        let vp = VerificationPolicy {
            mode: AdmissionMode::Development {
                epoch: NonZeroU64::MIN.saturating_add(1),
            },
            trust: None,
            platform: pf,
            abi_basis: AbiBasis::InstalledHost,
            staging_budget_bytes: 2_147_483_648,
            expected_digest: None,
            now_unix_s: Some(1_793_491_200),
            install_authority: InstallAuthority::Node,
            ceilings: Some(&ceilings),
        };
        let mut keep = Keep::default();
        let v = super::verify_stream(blob, &vp, &mut keep).expect("accepted");
        (v, keep.files)
    }

    /// The generic-host x86_64 node with `installed`, and the vendor-linked set an agent builds from their outcomes.
    fn with_deps(installed: &[&super::Verified]) -> PlatformFacts {
        PlatformFacts {
            installed_dependencies: installed.iter().map(|v| v.artifact_digest).collect(),
            vendor_linked_dependencies: installed
                .iter()
                .filter(|v| v.vendor_linked)
                .map(|v| v.artifact_digest)
                .collect(),
            ..generic_x86()
        }
    }

    /// DENY (the XO's ruling, 12 Nov 2026): a generic-host data-service pinning rdma-helper, a native-dependency with
    /// an unpinned name whose ELF NEEDs libibverbs.so.1, is refused at step 7 once rdma-helper's own outcome
    /// (`vendor_linked`) puts its digest in the set. PRESERVE: the same bytes with rdma-helper installed and the set
    /// empty are admitted, so the set is the cause.
    #[test]
    fn step7_deny_generic_data_service_pinning_a_native_dependency_that_needs_libibverbs() {
        let (rdma, _) = verified(
            golden!("generic-step7-native-dep-needs-libibverbs"),
            &generic_x86(),
        );
        assert!(rdma.vendor_linked, "rdma-helper's own outcome");
        let pf = with_deps(&[&rdma]);
        assert_eq!(pf.vendor_linked_dependencies, vec![rdma.artifact_digest]);
        let ds = golden!("generic-step7-data-service-pins-linked-dep");
        assert_eq!(verdict(ds, &pf), REFUSED);
        let unlinked = PlatformFacts {
            vendor_linked_dependencies: Vec::new(),
            ..pf
        };
        assert_eq!(verdict(ds, &unlinked), Ok(()), "paired control");
    }

    /// DENY transitive: data-service → storage-helper (clean files) → verbs-wrap (NEEDs libibverbs.so.1).
    /// storage-helper's outcome is vendor_linked because verbs-wrap's digest is in the set (and not with an empty
    /// set), and the data-service is refused at step 7.
    #[test]
    fn step7_deny_generic_data_service_pinning_a_transitively_linked_native_dependency() {
        let (verbs, _) = verified(
            golden!("generic-step7-native-dep-verbs-wrap"),
            &generic_x86(),
        );
        assert!(verbs.vendor_linked);
        let helper = golden!("generic-step7-native-dep-transitive");
        let (a, files) = verified(helper, &with_deps(&[&verbs]));
        assert!(a.vendor_linked, "transitive through verbs-wrap");
        // its own files are clean: the dependency alone makes it linked
        assert!(!super::files_vendor_linked(&a.manifest, |p| Ok(
            std::io::Cursor::new(files.get(p).cloned().unwrap_or_default())
        )));
        let (a_unlinked, _) = verified(
            helper,
            &PlatformFacts {
                vendor_linked_dependencies: Vec::new(),
                ..with_deps(&[&verbs])
            },
        );
        assert!(!a_unlinked.vendor_linked);
        let ds = golden!("generic-step7-data-service-pins-transitive-dep");
        assert_eq!(verdict(ds, &with_deps(&[&a, &verbs])), REFUSED);
        assert_eq!(
            verdict(
                ds,
                &PlatformFacts {
                    vendor_linked_dependencies: Vec::new(),
                    ..with_deps(&[&a, &verbs])
                }
            ),
            Ok(()),
            "paired control"
        );
    }

    /// ALLOW: the same linked rdma-helper pinned by a generic-host provider: not a core kind, so step 7 passes and the
    /// provider is admitted; its own outcome is vendor_linked through the dependency.
    #[test]
    fn step7_allow_generic_provider_pinning_a_linked_native_dependency() {
        let (rdma, _) = verified(
            golden!("generic-step7-native-dep-needs-libibverbs"),
            &generic_x86(),
        );
        let pf = with_deps(&[&rdma]);
        assert!(
            pf.vendor_linked_dependencies
                .contains(&rdma.artifact_digest)
        );
        let (prov, _) = verified(golden!("generic-step7-provider-pins-linked-dep"), &pf);
        assert!(prov.vendor_linked);
    }

    /// ALLOW: a generic-host data-service pinning numa-helper, whose ELF NEEDs only libnuma.so.1, is admitted: the
    /// dependency's own outcome is not vendor_linked, so the set the agent builds stays empty.
    #[test]
    fn step7_allow_generic_data_service_pinning_a_libnuma_native_dependency() {
        let (numa, _) = verified(
            golden!("generic-step7-native-dep-needs-libnuma"),
            &generic_x86(),
        );
        assert!(!numa.vendor_linked);
        let pf = with_deps(&[&numa]);
        assert!(pf.vendor_linked_dependencies.is_empty());
        let (ds, _) = verified(golden!("generic-step7-data-service-pins-numa-dep"), &pf);
        assert!(!ds.vendor_linked);
    }

    /// The agent's on-demand path ([`super::files_vendor_linked`] over an unpacked tree) gives the verifier's own-file
    /// answer on every rule-(c) form: a pinned NEEDED, a pinned base name, a pinned SONAME, unreadable names, and clean
    /// files. A file that cannot be opened counts as linked (fail closed).
    #[test]
    fn step7_files_vendor_linked_agrees_with_the_verifier() {
        let gx = generic_x86();
        for (g, pf, want) in [
            (
                golden!("generic-step7-native-dep-needs-libibverbs").as_slice(),
                &gx,
                true,
            ),
            (
                golden!("generic-step7-native-dep-ships-cuobjserver").as_slice(),
                &gx,
                true,
            ),
            (
                golden!("generic-step7-native-dep-renamed-soname").as_slice(),
                &gx,
                true,
            ),
            (
                golden!("generic-step7-native-dep-unreadable").as_slice(),
                &gx,
                true,
            ),
            (
                golden!("generic-step7-native-dep-libzstd").as_slice(),
                &gx,
                false,
            ),
            (
                golden!("generic-step7-native-dep-needs-libnuma").as_slice(),
                &gx,
                false,
            ),
            (
                golden!("bluefield-step7-native-dep-pinned").as_slice(),
                &card(),
                true,
            ),
        ] {
            let (v, files) = verified(g, pf);
            assert_eq!(v.vendor_linked, want, "{}", v.manifest.name);
            let tree = super::files_vendor_linked(&v.manifest, |p| {
                files
                    .get(p)
                    .cloned()
                    .map(std::io::Cursor::new)
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
            });
            assert_eq!(tree, want, "{}: the tree reader", v.manifest.name);
        }
        let (v, _) = verified(golden!("generic-step7-native-dep-libzstd"), &gx);
        assert!(super::files_vendor_linked(&v.manifest, |_| Err::<
            std::io::Cursor<Vec<u8>>,
            _,
        >(
            std::io::Error::from(std::io::ErrorKind::NotFound)
        )));
    }
}
