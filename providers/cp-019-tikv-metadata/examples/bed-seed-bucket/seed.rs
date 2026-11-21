//! The bed bucket seed's logic (D36 P5-3d Q9 PR-1; SEAM-03 OD-MD-29). Bed tooling only: an example built with the
//! `bed-config-source` feature, never packaged (SEAM-01 INV-WS-50), and its evidence never counts for T1-100 or a DoD
//! row (C4).
//!
//! In order, and stopping at the first refusal (the order of `bed-seed-credential`):
//! 1. **Arguments.** Every flag takes a value. `--tenant`, `--namespace` and `--principal` are the text IDs of
//!    `bed-seed-credential`'s JSON line; `--bucket` (default `p5-3d-seed`) must be a SEAM-02 §3.3 bucket name.
//! 2. **Trust-domain gate, before any connection.** The meta-plane client chain (`--cert`) must verify to `--ca`
//!    (SEAM-13 `VerifiedLeaf`), and its SAN URI 1 must name a `dev-*` domain. `--trust-domain`, if given, must equal
//!    the verified domain; it is a second check, never the gate.
//! 3. **Private files.** `--key`, the meta-plane TLS key, must be 0600 or tighter, owned by this uid and not a symlink.
//!    Known limit: the TiKV client takes key paths only (`Config::with_security`) and reopens the file by path, so the
//!    file it reads is not the descriptor checked here; a same-uid swap between the two opens is not caught.
//!    Follow-up: pass the checked key bytes once the client accepts them.
//! 4. **Records.** The tool draws the bucket, encryption-profile and security-domain IDs from the OS random source.
//! 5. **TiKV.** One transaction (`bed_source::seed_bucket`), with the bed's `S` (`PolicyStripes::BED_DEFAULT`). A
//!    namespace with none of its NsPolicy stripes is refused (seed it with `bed-seed-credential` first: this tool never
//!    writes a namespace record), and so is one whose stored stripes are not exactly `0..S`, and a name the namespace
//!    already has (naming the existing bucket ID); none of them writes anything. Otherwise it writes, each
//!    insert-if-absent: the catalog entry `0x02`, the record `0x03` (versioning `Unversioned`, `Active`, owner
//!    `--principal`, and a `BucketContext` whose encryption is the explicit `none` profile with its security domain and
//!    whose compression and deduplication are explicit `none`, or with `--compression lz4` compression the built-in
//!    CP-010 LZ4 selection, S6.21 T1), the `S` bucket PolicyStripes and the owner-only policy
//!    document `0x06`, all at generation 1. No BucketEncryptionProfile `0xC1` or BucketTransformConfig `0xC2` record is
//!    written: neither family has a body schema (`schemas/records/md/key-layout.v1.toml`). Nothing is written for
//!    `--principal` itself: no principal mirror, membership or other record.
//! 6. **Report.** It prints one JSON line of IDs.
//!
//! Exit codes: 0 written, 1 refused, 2 usage.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_019_tikv_metadata::bed_source::{
    self, BucketSeed, BucketSeedOutcome, DevTrustDomain, PolicyStripes, read_private_file,
    seed_bucket,
};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, NamespaceId, PrincipalId, SecurityDomainId, TenantId,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};

/// Every flag the tool accepts, each with one value. None carries a secret: the TLS key is a file.
pub(crate) const FLAGS: &[&str] = &[
    "--pd",
    "--ca",
    "--cert",
    "--key",
    "--tenant",
    "--namespace",
    "--principal",
    "--bucket",
    "--trust-domain",
    "--meta-link",
    "--compression",
];

pub(crate) const USAGE: &str = "usage: bed-seed-bucket --pd <host:port> --ca <pem> --cert <pem> --key <0600 pem> \
--tenant <tn_…> --namespace <ns_…> --principal <pi_…> [--bucket <name, default p5-3d-seed>] \
[--trust-domain <dev-…>] [--meta-link mtls|loopback-plaintext] [--compression none|lz4]";

pub(crate) const EXIT_WRITTEN: i32 = 0;
pub(crate) const EXIT_REFUSED: i32 = 1;
pub(crate) const EXIT_USAGE: i32 = 2;

/// The bucket name P5-3d-5a reads (nv-stx8, 5 November 2026).
pub(crate) const DEFAULT_BUCKET: &str = "p5-3d-seed";

/// The largest TLS key file read (a PEM private key is well under 1 KiB).
const MAX_KEY_FILE: usize = 16 * 1024;

/// How long the TiKV connection and write may take before the tool gives up. A timeout during the commit can leave the
/// bucket stored (TiKV may apply a commit whose answer never arrives); a re-run then refuses the taken name and names
/// the bucket ID.
const STORE_LIMIT: Duration = Duration::from_secs(30);

/// The parsed arguments.
pub(crate) struct Args {
    pub(crate) pd: String,
    pub(crate) ca: PathBuf,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) scope: NamespaceScope,
    pub(crate) principal: PrincipalId,
    pub(crate) bucket: String,
    pub(crate) trust_domain: Option<String>,
    /// F: `--meta-link` (`mtls` when absent): how the write reaches PD/TiKV. The trust-domain gate runs either way.
    pub(crate) meta_link: Option<String>,
    /// S6.21 T1: `--compression` (`none` when absent): `lz4` writes the bucket compressed with the built-in CP-010
    /// selection, the one value the namespace security-profile PATCH accepts (#3204), so a bench can measure a
    /// compressed bucket's PUT without the management API.
    pub(crate) compression: nv_stx_types::Selection<nv_stx_types::profile::CodecSelection>,
}

/// The bucket-name rule (SEAM-02 §3.3 `BucketName`), the library's (`bed_source::is_bucket_name`), so a bad name is
/// a usage error here and the library refuses it again.
pub(crate) fn is_bucket_name(s: &str) -> bool {
    bed_source::is_bucket_name(s.as_bytes())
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
    let opt = |f: &str| seen.iter().find(|(k, _)| *k == f).map(|(_, v)| v.clone());
    let get = |f: &str| opt(f).ok_or_else(|| format!("{f} is required"));
    let path = |f: &str| get(f).map(PathBuf::from);
    let bucket = opt("--bucket").unwrap_or_else(|| DEFAULT_BUCKET.to_string());
    if !is_bucket_name(&bucket) {
        return Err("--bucket is not a bucket name (SEAM-02 §3.3)".into());
    }
    Ok(Args {
        pd: get("--pd")?,
        ca: path("--ca")?,
        cert: path("--cert")?,
        key: path("--key")?,
        scope: NamespaceScope {
            tenant: get("--tenant")?
                .parse::<TenantId>()
                .map_err(|_| "--tenant is not a tenant ID".to_string())?,
            namespace: get("--namespace")?
                .parse::<NamespaceId>()
                .map_err(|_| "--namespace is not a namespace ID".to_string())?,
        },
        principal: get("--principal")?
            .parse()
            .map_err(|_| "--principal is not a principal ID".to_string())?,
        bucket,
        trust_domain: opt("--trust-domain"),
        meta_link: match opt("--meta-link") {
            None => None,
            Some(v) if v == "mtls" || v == "loopback-plaintext" => Some(v),
            Some(_) => return Err("--meta-link must be mtls or loopback-plaintext".into()),
        },
        compression: match opt("--compression").as_deref() {
            None | Some("none") => nv_stx_types::Selection::None,
            Some("lz4") => nv_stx_types::Selection::Selected(
                nv_stx_types::profile::CodecSelection::new(
                    nv_stx_types::profile::BUILTIN_CP010_PROVIDER,
                    nv_stx_types::profile::BUILTIN_CP010_CODEC,
                )
                .map_err(|_| "the built-in CP-010 codec is not selectable".to_string())?,
            ),
            Some(_) => return Err("--compression must be none or lz4".into()),
        },
    })
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let v = CertificateDer::pem_file_iter(path)
        .map_err(|_| format!("{} is not readable PEM", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{} is not readable PEM", path.display()))?;
    if v.is_empty() {
        return Err(format!("{} holds no certificate", path.display()));
    }
    Ok(v)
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

fn now_ns() -> Result<i64, String> {
    // the creation stamp of a bed record: the host clock (bed-only; SEAM-06 trusted time has no implementation yet)
    #[allow(clippy::disallowed_methods)]
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the host clock is before 1970".to_string())?;
    i64::try_from(d.as_nanos()).map_err(|_| "the host clock is out of range".to_string())
}

/// Where step 5 writes the bucket. The tool uses [`TikvWriter`]; the tests run the same library transaction over an
/// in-memory store instead, so the whole tool runs to its exit code without a metadata store.
pub(crate) trait BucketWriter {
    /// Runs `bed_source::seed_bucket`'s transaction for `seed`; only a `Written` outcome writes anything.
    ///
    /// # Errors
    /// A message naming the class of the store's refusal, never a value.
    fn write(&self, a: &Args, seed: &BucketSeed) -> Result<BucketSeedOutcome, String>;
}

/// The real write: `bed_source::seed_bucket` over the meta-plane mTLS client of `--pd`, `--ca`, `--cert`, `--key`.
pub(crate) struct TikvWriter;

impl BucketWriter for TikvWriter {
    fn write(&self, a: &Args, seed: &BucketSeed) -> Result<BucketSeedOutcome, String> {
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
                seed_bucket(&client, seed).await.map_err(|e| {
                    format!(
                        "the metadata store refused the bucket: {}",
                        e.code().name().unwrap_or("an unregistered code")
                    )
                })
            };
            tokio::time::timeout(STORE_LIMIT, write)
                .await
                .unwrap_or_else(|_| {
                    Err("the metadata store did not answer in time (the bucket may have been stored; a re-run \
                         names it)"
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

/// [`run`] with the store write supplied. The key file is always judged by this process's own uid view: the bed
/// source exposes no other (SEAM-13 INV-ID-14).
pub(crate) fn run_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    writer: &dyn BucketWriter,
) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "bed-seed-bucket: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match seed(&a, writer) {
        Ok(line) => {
            let _ = writeln!(out, "{line}");
            EXIT_WRITTEN
        }
        Err(m) => {
            let _ = writeln!(err, "bed-seed-bucket: refused: {m}");
            EXIT_REFUSED
        }
    }
}

fn seed(a: &Args, writer: &dyn BucketWriter) -> Result<String, String> {
    // 2. the gate, before any connection
    let chain = certs(&a.cert)?;
    let anchors = certs(&a.ca)?;
    let leaf = VerifiedLeaf::verify(&chain, &anchors, UnixTime::now(), LeafUsage::ClientAuth)
        .map_err(|c| format!("the meta-plane leaf does not verify: {}", c.as_str()))?;
    // SEAM-13 INV-ID-17: a production identity never seeds a bed record; the domain comes from the verified leaf only
    let domain = DevTrustDomain::from_verified(&leaf, None).map_err(|e| e.to_string())?;
    if let Some(td) = &a.trust_domain
        && td != domain.as_str()
    {
        return Err("--trust-domain differs from the verified leaf's trust domain".into());
    }
    // 3. the private file: the TLS key is judged by this process's own uid view, before any connection
    // SEAM-13 INV-ID-14: a key file another user could read or control is never used
    read_private_file(&a.key, MAX_KEY_FILE).map_err(|e| e.to_string())?;
    // 4. the records
    let rng = SystemRandom::new();
    let id = |what: &str| -> Result<[u8; 16], String> {
        mint16(&rng).map_err(|e| format!("{what}: {e}"))
    };
    let s = BucketSeed {
        scope: a.scope,
        bucket: BucketId::from_bytes(id("bucket")?).map_err(|_| "bucket ID")?,
        name: a.bucket.as_bytes().to_vec(),
        owner: a.principal,
        encryption_profile: BucketEncryptionProfileId::from_bytes(id("encryption profile")?)
            .map_err(|_| "encryption profile ID")?,
        security_domain: SecurityDomainId::from_bytes(id("security domain")?)
            .map_err(|_| "security domain ID")?,
        created_at_ns: now_ns()?,
        policy_stripes: PolicyStripes::BED_DEFAULT,
        compression: a.compression.clone(),
    };
    // 5. TiKV
    match writer.write(a, &s)? {
        BucketSeedOutcome::Written => {}
        BucketSeedOutcome::NameTaken(existing) => {
            return Err(format!(
                "the namespace already has a bucket named {}: {}; nothing written",
                a.bucket,
                existing.to_text()
            ));
        }
        BucketSeedOutcome::NamespaceUnseeded => {
            return Err("the namespace has no NsPolicy stripes: seed it with bed-seed-credential first (this \
                        tool never writes a namespace record); nothing written"
                .into());
        }
    }
    // 6. the report: IDs only
    Ok(serde_json::json!({
        "tenant": a.scope.tenant.to_text(),
        "namespace": a.scope.namespace.to_text(),
        "bucket": s.bucket.to_text(),
        "bucket_name": a.bucket,
        "owner": s.owner.to_text(),
        "trust_domain": domain.as_str(),
    })
    .to_string())
}
