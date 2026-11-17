//! The bed seed tool's logic (the XO's Q1 (b) ruling of 3 November 2026; SEAM-03 0.21 OD-MD-29). Bed tooling only: an
//! example built with the `bed-config-source` feature, never packaged (SEAM-01 INV-WS-50), and its evidence never counts
//! for T1-100 or a DoD row (C4).
//!
//! In order, and stopping at the first refusal:
//! 1. **Arguments.** Every flag takes a value, every secret is a path to a file, and no flag carries a secret (C5).
//! 2. **Trust-domain gate (C2), before any connection.** The meta-plane client chain (`--cert`) must verify to `--ca`
//!    (SEAM-13 `VerifiedLeaf`), and its SAN URI 1 must name a `dev-*` domain. `--trust-domain`, if given, must equal the
//!    verified domain; it is a second check, never the gate.
//! 3. **Private files.** `--secret-file` holds the S3 secret's 40-character base64 text form (SEAM-14: 30 raw bytes),
//!    canonical, with one trailing newline allowed. `--seal-key-file` and `--token-root-key-file` hold a 32-byte key as
//!    64 lowercase hex characters. All three are 0600, owned by this uid and not symlinks; the operator fills them by
//!    SSM parameter name
//!    (`ssm-secrets.py get <name> --out <file>`).
//! 4. **Records.** The tool mints the tenant and namespace IDs (unless `--tenant` and `--namespace` name the pair, both
//!    or neither: S1.23's latched first tenant), the principal and credential IDs and the access key ID from the OS
//!    random source, then seals the secret under the `s3-credential-seal` key. With `--principal <pr_…>` (bed e2e:
//!    an nv-stx-agent session's principal, so that session owns the namespace and the bucket) it uses that principal
//!    ID instead of minting one; everything else is minted as before.
//! 5. **TiKV.** It writes the real `0x08` record and its `0x45` row in one transaction, each insert-if-absent
//!    (`bed_source::seed_credential`, R17 + R18).
//! 6. **Fragment.** It writes the bed-source fragment (`nv-stx.bed-metadata-source.v1`, 0600, a new file) that storage
//!    loads in a `bed-config-source` build. The fragment holds the endpoint → namespace map, the lb assignment, the
//!    mirrors at generation 1, the owner (the minted or given principal) and the default bucket profile `none`, and (SEAM-03
//!    0.25) the namespace authority stand-in: a minted profile ID, version, epoch, storage format and storage provider
//!    profile generation 1, `trusted-infrastructure`, the explicit none selection, and `--read-audit` as given. It
//!    names the key files by path, never their bytes, and is loaded back through `BedConfigSource` before the tool
//!    reports success.
//! 7. **Report.** It prints one JSON line of IDs.
//!
//! The secret and the keys are never printed.
//!
//! Exit codes: 0 written, 1 refused, 2 usage.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::s3cred::seal::seal_secret;
use nv_stx_auth::s3cred::{
    CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, secret_text,
};
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BED_NAMESPACE_EPOCH, BedConfigSource, DevTrustDomain, read_key_file, read_private_file,
    seed_credential_with,
};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProtectionRequest;
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::{
    CredentialId, EndpointId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::profile::{MetadataValueProtection, TrustClass};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use zeroize::Zeroizing;

/// Every flag the tool accepts, each with one value. None carries a secret: secrets are files (C5).
pub(crate) const FLAGS: &[&str] = &[
    "--pd",
    "--ca",
    "--cert",
    "--key",
    "--endpoint-id",
    "--endpoint-generation",
    "--lb-node",
    "--secret-file",
    "--seal-key-file",
    "--seal-key-id",
    "--token-root-key-file",
    "--read-audit",
    "--emit-bed-source",
    "--trust-domain",
    "--meta-link",
    "--principal",
    "--tenant",
    "--namespace",
    "--metadata-value",
];

pub(crate) const USAGE: &str = "usage: bed-seed-credential --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
--endpoint-id <ep_…> --endpoint-generation <n> --lb-node <nd_…> --secret-file <0600 file> \
--seal-key-file <0600 file> --seal-key-id <u32> --token-root-key-file <0600 file> \
--read-audit <not-required|required> --emit-bed-source <new path> [--trust-domain <dev-…>] \
[--meta-link mtls|loopback-plaintext] [--principal <pr_…>] [--tenant <tn_…> --namespace <ns_…>] \
[--metadata-value none|sealed]";

pub(crate) const EXIT_WRITTEN: i32 = 0;
pub(crate) const EXIT_REFUSED: i32 = 1;
pub(crate) const EXIT_USAGE: i32 = 2;

/// How long the TiKV connection and write may take before the tool gives up. A timeout during the commit can leave the
/// record stored (TiKV may apply a commit whose answer never arrives); the tool then reports a refusal and removes the
/// fragment, and the orphaned credential sits in a fresh random namespace nothing names. Seed again.
const STORE_LIMIT: Duration = Duration::from_secs(30);

/// The parsed arguments.
pub(crate) struct Args {
    pub(crate) pd: String,
    pub(crate) ca: PathBuf,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) endpoint: EndpointId,
    pub(crate) endpoint_generation: EndpointGeneration,
    pub(crate) lb_node: NodeId,
    pub(crate) secret_file: PathBuf,
    pub(crate) seal_key_file: PathBuf,
    pub(crate) seal_key_id: u32,
    pub(crate) token_root_key_file: PathBuf,
    /// SEAM-03 0.25: the namespace's read-audit requirement, `not-required` or `required`. Required, so the bed value
    /// is always the operator's explicit configuration, never a tool default (lane nv-stx8's C3).
    pub(crate) read_audit: &'static str,
    pub(crate) emit: PathBuf,
    pub(crate) trust_domain: Option<String>,
    /// F: `--meta-link` (`mtls` when absent): how the write reaches PD/TiKV. The `--ca`/`--cert` trust-domain gate
    /// runs either way.
    pub(crate) meta_link: Option<String>,
    /// Bed e2e (S4.2 h): `--principal` seeds this principal ID (an nv-stx-agent session's principal, so the agent's
    /// search runs as the namespace and bucket owner) instead of minting one. Absent: minted, as before.
    pub(crate) principal: Option<PrincipalId>,
    /// S1.23 (XO, 10 November 2026): `--tenant` and `--namespace`, both or neither. Given, the credential lands in
    /// that pair (the generic profile's first tenant, as storage latched it and `read-latch` reads it back) instead
    /// of a freshly minted one; the tool never checks the latch itself (the launcher passes `read-latch`'s pair).
    pub(crate) scope: Option<NamespaceScope>,
    /// S4.15 MV-c: `--metadata-value none|sealed` (`none` when absent), the new namespace's metadata-value protection
    /// (SEAM-03 §3.22), fixed at its creation; for an existing namespace it must equal the stored one.
    pub(crate) metadata_value: MetadataValueProtection,
}

/// Parses the command line (without the program name).
///
/// # Errors
/// A usage message naming the flag, never a value.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let mut seen: Vec<(&'static str, String)> = Vec::new();
    while let Some(flag) = it.next() {
        let flag = flag
            .into_string()
            .map_err(|_| "a flag is not UTF-8".to_string())?;
        let known = FLAGS
            .iter()
            .find(|f| **f == flag)
            .ok_or_else(|| format!("unknown flag {flag}"))?;
        if seen.iter().any(|(f, _)| f == known) {
            return Err(format!("{known} given twice"));
        }
        let value = it
            .next()
            .and_then(|v| v.into_string().ok())
            .ok_or_else(|| format!("{known} needs a UTF-8 value"))?;
        seen.push((known, value));
    }
    let get = |f: &str| {
        seen.iter()
            .find(|(k, _)| *k == f)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("{f} is required"))
    };
    let path = |f: &str| get(f).map(PathBuf::from);
    let given = |f: &str| seen.iter().find(|(k, _)| *k == f).map(|(_, v)| v.clone());
    let scope = match (given("--tenant"), given("--namespace")) {
        (None, None) => None,
        (Some(t), Some(n)) => Some(NamespaceScope {
            tenant: t
                .parse()
                .map_err(|_| "--tenant is not a tenant ID".to_string())?,
            namespace: n
                .parse()
                .map_err(|_| "--namespace is not a namespace ID".to_string())?,
        }),
        _ => return Err("--tenant and --namespace are given together or not at all".into()),
    };
    let metadata_value = match given("--metadata-value").as_deref() {
        None | Some("none") => MetadataValueProtection::None,
        Some("sealed") => MetadataValueProtection::Sealed,
        Some(_) => return Err("--metadata-value must be none or sealed".into()),
    };
    Ok(Args {
        scope,
        metadata_value,
        pd: get("--pd")?,
        ca: path("--ca")?,
        cert: path("--cert")?,
        key: path("--key")?,
        endpoint: get("--endpoint-id")?
            .parse()
            .map_err(|_| "--endpoint-id is not an endpoint ID".to_string())?,
        endpoint_generation: get("--endpoint-generation")?
            .parse::<u64>()
            .ok()
            .and_then(EndpointGeneration::new)
            .ok_or("--endpoint-generation is not a generation (≥ 1)")?,
        lb_node: get("--lb-node")?
            .parse()
            .map_err(|_| "--lb-node is not a node ID".to_string())?,
        secret_file: path("--secret-file")?,
        seal_key_file: path("--seal-key-file")?,
        seal_key_id: get("--seal-key-id")?
            .parse()
            .map_err(|_| "--seal-key-id is not a u32".to_string())?,
        token_root_key_file: path("--token-root-key-file")?,
        read_audit: match get("--read-audit")?.as_str() {
            "not-required" => "not-required",
            "required" => "required",
            _ => return Err("--read-audit is not not-required or required".into()),
        },
        emit: path("--emit-bed-source")?,
        trust_domain: seen
            .iter()
            .find(|(k, _)| *k == "--trust-domain")
            .map(|(_, v)| v.clone()),
        meta_link: match seen.iter().find(|(k, _)| *k == "--meta-link") {
            None => None,
            Some((_, v)) if v == "mtls" || v == "loopback-plaintext" => Some(v.clone()),
            Some(_) => return Err("--meta-link must be mtls or loopback-plaintext".into()),
        },
        principal: match seen.iter().find(|(k, _)| *k == "--principal") {
            None => None,
            Some((_, v)) => Some(
                v.parse()
                    .map_err(|_| "--principal is not a principal ID".to_string())?,
            ),
        },
    })
}

pub(crate) fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let v = CertificateDer::pem_file_iter(path)
        .map_err(|_| format!("{} is not readable PEM", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{} is not readable PEM", path.display()))?;
    if v.is_empty() {
        return Err(format!("{} holds no certificate", path.display()));
    }
    Ok(v)
}

/// RFC 4648 §4 base64 of exactly 30 bytes (40 characters, no padding), decoded; canonical by construction when
/// [`secret_text`] of the result gives the same text back (checked by the caller).
pub(crate) fn decode_secret_text(text: &[u8]) -> Option<Zeroizing<[u8; SECRET_LEN]>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if text.len() != 40 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; SECRET_LEN]);
    for (i, chunk) in text.chunks(4).enumerate() {
        let mut acc: u32 = 0;
        for &c in chunk {
            let v = ALPHABET.iter().position(|a| *a == c)?;
            acc = (acc << 6) | u32::try_from(v).ok()?;
        }
        let [_, a, b, c] = acc.to_be_bytes();
        out[i * 3..i * 3 + 3].copy_from_slice(&[a, b, c]);
    }
    Some(out)
}

fn mint16(rng: &SystemRandom) -> Result<[u8; 16], String> {
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "the OS random source failed".to_string())?;
        // SEAM-02 INV-DM-24: an all-zero ID is invalid; draw again
        if b != [0u8; 16] {
            return Ok(b);
        }
    }
}

/// `NX` + 18 RFC 4648 base32 characters from the OS random source (SEAM-14 §3.8; 256 is a multiple of 32, so taking a
/// byte modulo 32 is uniform).
fn mint_access_key_id(rng: &SystemRandom) -> Result<String, String> {
    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut b = [0u8; 18];
    rng.fill(&mut b)
        .map_err(|_| "the OS random source failed".to_string())?;
    let mut s = String::from("NX");
    s.extend(b.iter().map(|x| char::from(B32[usize::from(*x) % 32])));
    Ok(s)
}

fn now_ms() -> Result<u64, String> {
    // the creation stamp of a bed record: the host clock (bed-only; SEAM-06 trusted time has no implementation yet)
    #[allow(clippy::disallowed_methods)]
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the host clock is before 1970".to_string())?;
    u64::try_from(d.as_millis()).map_err(|_| "the host clock is out of range".to_string())
}

/// Where step 5 writes the record. The tool uses [`TikvWriter`]; the success-path test records the rows instead, so
/// the whole tool (gate, files, records, fragment, report) runs to exit 0 without a metadata store.
pub(crate) trait CredentialWriter {
    /// Writes `rec` as its coupled `0x08` + `0x45` rows, insert-if-absent; nothing is written on a refusal.
    ///
    /// # Errors
    /// A message naming the class of the store's refusal, never a value.
    fn write(&self, a: &Args, rec: &S3CredentialRecord) -> Result<(), String>;
}

/// The real write: `bed_source::seed_credential` over the meta-plane mTLS client of `--pd`, `--ca`, `--cert`, `--key`.
pub(crate) struct TikvWriter;

impl CredentialWriter for TikvWriter {
    fn write(&self, a: &Args, rec: &S3CredentialRecord) -> Result<(), String> {
        install_crypto_provider()
            .map_err(|_| "the aws-lc-rs crypto provider cannot be installed")?;
        let tls = MetaTls {
            // the seed tool's --ca is the meta-plane CA it verifies PD/TiKV against
            ca: MetaCaBundle::from_meta_plane_pem(a.ca.clone()),
            cert: a.cert.clone(),
            key: a.key.clone(),
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| "no async runtime")?;
        let link = MetaLink::named(a.meta_link.as_deref(), tls)?;
        let pd = vec![a.pd.clone()];
        let cfg = link_config(&link, &pd, Duration::from_secs(10))
            .ok_or("--meta-link loopback-plaintext needs a loopback --pd")?;
        rt.block_on(async {
            let write = async {
                let client = tikv_client::TransactionClient::new_with_config(pd, cfg)
                    .await
                .map_err(|_| "the metadata store cannot be reached".to_string())?;
                // the namespace's stripes are written (a new namespace) or kept (an existing one) in the same
                // transaction; either way the credential is stored
                // S4.15 MV-c: a bed namespace is of the trusted-infrastructure class (the bed has no confidential one)
                let protection = ProtectionRequest::Select {
                    protection: a.metadata_value,
                    trust_class: TrustClass::TrustedInfrastructure,
                };
                seed_credential_with(&client, rec, protection).await.map(|_| ()).map_err(|e| {
                    format!(
                        "the metadata store refused the record: {}",
                        e.code().name().unwrap_or("an unregistered code")
                    )
                })
            };
            tokio::time::timeout(STORE_LIMIT, write)
                .await
                .unwrap_or_else(|_| {
                    Err("the metadata store did not answer in time (a record may have been stored in an unnamed \
                         namespace; seed again)"
                        .into())
                })
        })
    }
}

/// Runs the tool; returns its exit code. Messages go to `err`, the one result line to `out`.
pub(crate) fn run(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    run_with(args, out, err, &TikvWriter)
}

/// [`run`] with the store write supplied. The private files are always judged by this process's own uid view: the
/// bed source exposes no other (SEAM-13 INV-ID-14; R1-T6).
pub(crate) fn run_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    writer: &dyn CredentialWriter,
) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "bed-seed-credential: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match seed(&a, writer) {
        Ok(line) => {
            let _ = writeln!(out, "{line}");
            EXIT_WRITTEN
        }
        Err(m) => {
            let _ = writeln!(err, "bed-seed-credential: refused: {m}");
            EXIT_REFUSED
        }
    }
}

fn seed(a: &Args, writer: &dyn CredentialWriter) -> Result<String, String> {
    // 2. the gate, before any connection or file write
    let chain = certs(&a.cert)?;
    let anchors = certs(&a.ca)?;
    let now = UnixTime::now();
    let leaf = VerifiedLeaf::verify(&chain, &anchors, now, LeafUsage::ClientAuth)
        .map_err(|c| format!("the meta-plane leaf does not verify: {}", c.as_str()))?;
    // SEAM-13 INV-ID-17: a production identity never seeds a bed record; the domain comes from the verified leaf only
    let domain = DevTrustDomain::from_verified(&leaf, None).map_err(|e| e.to_string())?;
    if let Some(td) = &a.trust_domain
        && td != domain.as_str()
    {
        return Err("--trust-domain differs from the verified leaf's trust domain".into());
    }
    // 3. the private files
    let mut text = read_private_file(&a.secret_file, 41).map_err(|e| e.to_string())?;
    if text.last() == Some(&b'\n') {
        text.pop();
    }
    let secret = decode_secret_text(&text)
        .filter(|s| secret_text(s)[..] == text[..])
        .ok_or("--secret-file is not the 40-character canonical base64 text of a 30-byte secret")?;
    let seal_key = read_key_file(&a.seal_key_file).map_err(|e| e.to_string())?;
    read_key_file(&a.token_root_key_file).map_err(|e| e.to_string())?;
    let absolute = |p: &Path| -> Result<PathBuf, String> {
        if p.is_absolute() {
            Ok(p.to_path_buf())
        } else {
            Err(format!("{} must be an absolute path", p.display()))
        }
    };
    let (seal_path, token_path) = (
        absolute(&a.seal_key_file)?,
        absolute(&a.token_root_key_file)?,
    );
    // the fragment is a new 0600 file, created now so a later failure cannot leave a record without one
    let mut fragment = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&a.emit)
        .map_err(|_| format!("{} cannot be created as a new file", a.emit.display()))?;
    let result = seed_and_emit(
        a,
        &leaf,
        &domain,
        &secret,
        &seal_key,
        &seal_path,
        &token_path,
        &mut fragment,
        writer,
    );
    if result.is_err() {
        let _ = std::fs::remove_file(&a.emit);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn seed_and_emit(
    a: &Args,
    leaf: &VerifiedLeaf,
    domain: &DevTrustDomain,
    secret: &Zeroizing<[u8; SECRET_LEN]>,
    seal_key: &Zeroizing<[u8; 32]>,
    seal_path: &Path,
    token_path: &Path,
    fragment: &mut std::fs::File,
    writer: &dyn CredentialWriter,
) -> Result<String, String> {
    // 4. the records
    let rng = SystemRandom::new();
    let id = |what: &str| -> Result<[u8; 16], String> {
        mint16(&rng).map_err(|e| format!("{what}: {e}"))
    };
    let scope = match a.scope {
        Some(s) => s,
        None => NamespaceScope {
            tenant: TenantId::from_bytes(id("tenant")?).map_err(|_| "tenant ID")?,
            namespace: NamespaceId::from_bytes(id("namespace")?).map_err(|_| "namespace ID")?,
        },
    };
    let principal = match a.principal {
        Some(p) => p,
        None => PrincipalId::from_bytes(id("principal")?).map_err(|_| "principal ID")?,
    };
    let credential = CredentialId::from_bytes(id("credential")?).map_err(|_| "credential ID")?;
    let profile = NamespaceProfileId::from_bytes(id("profile")?).map_err(|_| "profile ID")?;
    let access_key_id = mint_access_key_id(&rng)?;
    let created = now_ms()?;
    let rec = S3CredentialRecord {
        credential_id: credential,
        access_key_id: access_key_id.clone(),
        scope,
        principal_id: principal,
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: seal_secret(seal_key, a.seal_key_id, scope, credential, secret, &rng)
            .map_err(|_| "sealing the secret failed")?,
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(1).ok_or("generation")?,
        created_at_ms: created,
        expires_at_ms: None,
    };
    // the fragment is built and loaded back before anything reaches TiKV: a fragment storage would refuse is caught
    // here, while nothing is written yet
    let doc = serde_json::json!({
        "schema": nv_stx_cp_019_tikv_metadata::bed_source::SCHEMA,
        "trust_domain": domain.as_str(),
        "cluster": leaf.uri().cluster().to_text(),
        "endpoints": [{
            "endpoint": a.endpoint.to_text(),
            "generation": a.endpoint_generation.get(),
            "tenant": scope.tenant.to_text(),
            "namespace": scope.namespace.to_text(),
        }],
        "assignments": [{
            "node": a.lb_node.to_text(),
            "tenant": scope.tenant.to_text(),
            "namespace": scope.namespace.to_text(),
        }],
        "namespaces": [{
            "tenant": scope.tenant.to_text(),
            "namespace": scope.namespace.to_text(),
            "tenant_mirror": 1,
            // (SEAM-03 0.32) the seeded principal's facts, every one explicit: a local user of the seeded tenant
            // (the tenant root, so homed in that tenant, INV-DM-30), membership active
            "principal_mirrors": [{
                "principal": principal.to_text(),
                "generation": 1,
                "kind": "local-user",
                "home": format!("tenant:{}", scope.tenant.to_text()),
                "membership": "active",
            }],
            "owner": principal.to_text(),
            "default_bucket_profile": "none",
            // (SEAM-03 0.25, OD-MD-36) every field explicit; a fresh namespace's first values, the explicit none
            // selection (owner-only, no authorization provider in the bed) and the operator's --read-audit
            "namespace_authority": {
                "profile_id": profile.to_text(),
                "profile_version": 1,
                "trust_class": "trusted-infrastructure",
                // the epoch of the NamespaceFence seed_credential writes (WP-D0-13 task 5): the two must agree
                "namespace_epoch": BED_NAMESPACE_EPOCH,
                "storage_format_version": 1,
                "authz_selection": "0001",
                "read_audit": a.read_audit,
                "storage_provider_profile_generation": 1,
            },
        }],
        "token_root": [{
            "key_id": 1,
            "state": "active",
            "not_after_ms": created.saturating_add(30 * 24 * 3600 * 1000),
            "key_file": token_path,
        }],
        "token_root_active": 1,
        "s3_credential_seal": [{ "key_id": a.seal_key_id, "key_file": seal_path }],
        // S1.14 task 3: the member CreateTenantPrincipal seals new secrets under (the one seal member)
        "s3_credential_seal_active": a.seal_key_id,
    });
    let bytes = serde_json::to_vec_pretty(&doc).map_err(|_| "the fragment does not encode")?;
    BedConfigSource::from_json(&bytes, domain)
        .map_err(|e| format!("the fragment does not load: {e}"))?;
    // 5. TiKV
    writer.write(a, &rec)?;
    // 6. the fragment
    fragment
        .write_all(&bytes)
        .and_then(|()| fragment.sync_all())
        .map_err(|_| {
            "the record is written but the fragment could not be; seed a new credential".to_string()
        })?;
    // 7. the report: IDs only
    Ok(serde_json::json!({
        "tenant": scope.tenant.to_text(),
        "namespace": scope.namespace.to_text(),
        "principal": principal.to_text(),
        "credential": credential.to_text(),
        "access_key_id": access_key_id,
        "trust_domain": domain.as_str(),
    })
    .to_string())
}
