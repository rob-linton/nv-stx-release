//! The bed binding seed's logic (WP-D1-07 task 3 (2b); SEAM-03 §3.6.11 R22/R23, OD-MD-29). Bed tooling only: an
//! example built with the `bed-config-source` feature, never packaged (SEAM-01 INV-WS-50).
//!
//! Four verbs, the first argument (`create` when absent):
//! - `create` writes a bucket's first binding (generation 1, `Enabled`, `Active`) and the bucket's head row.
//! - `enable` and `disable` change one binding's desired state (`--binding`; `disable` takes `--disable-mode drain`
//!   (default) or `cancel`). The binding's next generation replaces its current row and the bucket's head row
//!   advances (`bed_source::change_binding`); a binding already in that state is reported unchanged and nothing is
//!   written. On a bed the effective state follows at once (`Active`, `Disabled`).
//! - `grant` (s39cp8 step 8) writes one DestinationGrant `0x44` for `--bucket` and `--release-digest`, with the
//!   product create's own constructor (`nvstx:derived.create` only, no binding, `Active`, granted by the bucket's
//!   owner), under `--grant-id` (32 lower-case hex digits, not all zero), so `create --output-grant` can name it. It
//!   needs an `Active` bucket of the namespace and a grant ID the namespace does not hold. It writes no publication
//!   marker (bed tooling has no reconcile identity, like the other seeds).
//!
//! In order, and stopping at the first refusal (the order of `bed-seed-bucket`):
//! 1. **Arguments.** Every flag takes a value. `--tenant`, `--namespace` and `--bucket` are the text IDs of
//!    `bed-seed-bucket`'s JSON line, `--binding` that of `create`'s. `create` only: `--release-digest` is the release
//!    the binding pins, written as the storage `[dev_gate]` `release_digest` is (64 lower-case hex digits, not all
//!    zero), so a bed gate and its binding name one release; `--hooks` lists the subscribed hooks, from `put.admit`
//!    (sync, `--deadline-ms`, required unless `--gate optional`) and `object.committed` (async), default both;
//!    `--schema-digest` (64 hex) defaults to all zero (a bed release has no settings schema); `--settings <file>`
//!    (C2) holds the binding's settings values, one canonical JSON object under a `--schema-digest` that has settings,
//!    checked before any connection and written as PluginBinding field 32 with capability `md.binding-settings`;
//!    `--output-grant` (s39cp8 step 8) names the DestinationGrant the binding's derived output publishes under, 32
//!    lower-case hex digits, not all zero (the storage `[dev_gate] output_grant` form), written as PluginBinding field
//!    17 with capability `md.binding-output`. A flag of another verb is a usage error.
//! 2. **Trust-domain gate, before any connection.** The meta-plane client chain (`--cert`) must verify to `--ca`
//!    (SEAM-13 `VerifiedLeaf`), and its SAN URI 1 must name a `dev-*` domain. `--trust-domain`, if given, must equal
//!    the verified domain; it is a second check, never the gate.
//! 3. **Private files.** `--key`, the meta-plane TLS key, must be 0600 or tighter, owned by this uid and not a symlink
//!    (the same known limit as `bed-seed-bucket`: the TiKV client reopens the key by path).
//! 4. **Records.** `create` draws the binding and installation IDs from the OS random source.
//! 5. **TiKV.** One transaction. The bucket must be a bucket of the namespace. `create` needs a never-bound bucket (no
//!    head row) and, with `--output-grant`, a grant of the same namespace that covers an output of the release into
//!    the bucket and names no binding (the product create's rule); `enable`/`disable` need the binding. Otherwise
//!    nothing is written. Every write set passes CP-019's
//!    R22/R23 write-set rule first.
//! 6. **Report.** It prints one JSON line of IDs and generations.
//!
//! `--help` (or `-h`) prints the usage of every verb to stdout and exits 0, writing nothing.
//!
//! Exit codes: 0 written (or unchanged, or `--help`), 1 refused, 2 usage.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_019_tikv_metadata::bed_source::{
    BindingChange, BindingChangeOutcome, BindingEvent, BindingSeed, BindingSeedOutcome,
    DevTrustDomain, GrantSeed, GrantSeedOutcome, change_binding, read_private_file, seed_binding,
    seed_grant,
};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_metadata::records::binding_settings::{MAX_SETTINGS_LEN, check_settings};
use nv_stx_metadata::records::plugin_binding::{
    DisableMode, HookMode, MAX_DEADLINE_MS, Subscription,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BindingId, BucketId, DestinationGrantId, InstallationId, NamespaceId, OutboxEventId, TenantId,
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
    "--bucket",
    "--release-digest",
    "--schema-digest",
    "--hooks",
    "--gate",
    "--deadline-ms",
    "--binding",
    "--disable-mode",
    "--trust-domain",
    "--meta-link",
    "--settings",
    "--output-grant",
    "--grant-id",
];

/// The flags only `create` takes.
const CREATE_FLAGS: &[&str] = &[
    "--release-digest",
    "--schema-digest",
    "--hooks",
    "--gate",
    "--deadline-ms",
    "--settings",
    "--output-grant",
];

pub(crate) const USAGE: &str = "usage: bed-seed-binding [create] <common> --release-digest <64 hex> \
[--schema-digest <64 hex>] [--settings <file: one canonical JSON object>] [--output-grant <32 hex>] \
[--hooks put.admit,object.committed] [--gate required|optional] \
[--deadline-ms <1..=30000, default 5000>]\n       bed-seed-binding enable <common> --binding <bd_…>\n       \
bed-seed-binding disable <common> --binding <bd_…> [--disable-mode drain|cancel]\n       \
bed-seed-binding grant <common> --release-digest <64 hex> --grant-id <32 hex>\n  <common>: --pd <host:port> \
--ca <pem> --cert <pem> --key <0600 pem> --tenant <tn_…> --namespace <ns_…> --bucket <bk_…> \
[--trust-domain <dev-…>] [--meta-link mtls|loopback-plaintext]";

pub(crate) const EXIT_WRITTEN: i32 = 0;
pub(crate) const EXIT_REFUSED: i32 = 1;
pub(crate) const EXIT_USAGE: i32 = 2;

/// The `put.admit` deadline when `--deadline-ms` is absent.
pub(crate) const DEFAULT_DEADLINE_MS: u32 = 5_000;

/// SEAM-16 §3.9 hook codes of the two hooks the bed binds.
const PUT_ADMIT: u32 = 1;
const OBJECT_COMMITTED: u32 = 8;

/// The largest TLS key file read (a PEM private key is well under 1 KiB).
const MAX_KEY_FILE: usize = 16 * 1024;

/// How long the TiKV connection and write may take. A timeout during the commit can leave the change stored; a re-run
/// then reports the bucket as bound, or the binding as unchanged.
const STORE_LIMIT: Duration = Duration::from_secs(30);

/// What the run does.
pub(crate) enum Op {
    /// A bucket's first binding.
    Create {
        release_digest: [u8; 32],
        schema_digest: [u8; 32],
        /// In strictly increasing hook order (R22).
        subscriptions: Vec<Subscription>,
        /// `--settings`: the file holding the binding's settings values (C2), read and checked before any write.
        settings: Option<PathBuf>,
        /// `--output-grant`: the DestinationGrant the binding's derived output publishes under (PluginBinding field 17).
        output: Option<DestinationGrantId>,
    },
    /// One binding's desired state.
    Change {
        binding: BindingId,
        change: BindingChange,
    },
    /// (s39cp8 step 8) One DestinationGrant for the bucket and release, as the product create writes it.
    Grant {
        release_digest: [u8; 32],
        grant: DestinationGrantId,
    },
}

/// The parsed arguments.
pub(crate) struct Args {
    pub(crate) pd: String,
    pub(crate) ca: PathBuf,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) scope: NamespaceScope,
    pub(crate) bucket: BucketId,
    pub(crate) op: Op,
    pub(crate) trust_domain: Option<String>,
    /// `--meta-link` (`mtls` when absent): how the write reaches PD/TiKV. The trust-domain gate runs either way.
    pub(crate) meta_link: Option<String>,
}

/// 64 lower-case hex digits, the storage `[dev_gate]` form.
pub(crate) fn digest(s: &str) -> Option<[u8; 32]> {
    lower_hex(s)
}

/// 32 lower-case hex digits naming a DestinationGrant (not all zero), the storage `[dev_gate] output_grant` form.
pub(crate) fn grant_id(s: &str) -> Option<DestinationGrantId> {
    DestinationGrantId::from_bytes(lower_hex(s)?).ok()
}

/// Exactly `2 * N` lower-case hex digits.
fn lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (nib(hi)? << 4) | nib(lo)?;
    }
    Some(out)
}

fn subscriptions(
    hooks: &str,
    required: bool,
    deadline_ms: u32,
) -> Result<Vec<Subscription>, String> {
    let (mut admit, mut committed) = (false, false);
    for h in hooks.split(',') {
        let seen = match h {
            "put.admit" => &mut admit,
            "object.committed" => &mut committed,
            _ => return Err("--hooks takes put.admit and object.committed only".into()),
        };
        if *seen {
            return Err("--hooks names a hook twice".into());
        }
        *seen = true;
    }
    let mut v = Vec::new();
    if admit {
        v.push(Subscription {
            hook: PUT_ADMIT,
            mode: HookMode::Sync as i32,
            // SEAM-16 INV-EXT-18: a required gate never fails open; optional only when asked for by name
            required,
            deadline_ms,
        });
    }
    if committed {
        v.push(Subscription {
            hook: OBJECT_COMMITTED,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        });
    }
    Ok(v)
}

fn release_digest(opt: &dyn Fn(&str) -> Option<String>) -> Result<[u8; 32], &'static str> {
    opt("--release-digest")
        .ok_or("--release-digest is required")
        .and_then(|s| {
            digest(&s)
                .filter(|d| *d != [0u8; 32])
                .ok_or("--release-digest is not 64 lower-case hex digits naming a release")
        })
}

fn grant_op(opt: &dyn Fn(&str) -> Option<String>) -> Result<Op, String> {
    Ok(Op::Grant {
        release_digest: release_digest(opt)?,
        grant: opt("--grant-id")
            .ok_or("--grant-id is required")
            .and_then(|s| {
                grant_id(&s).ok_or("--grant-id is not 32 lower-case hex digits naming a grant")
            })?,
    })
}

fn create_op(opt: &dyn Fn(&str) -> Option<String>) -> Result<Op, String> {
    let release_digest = release_digest(opt)?;
    let schema_digest = match opt("--schema-digest") {
        None => [0u8; 32],
        Some(s) => digest(&s).ok_or("--schema-digest is not 64 lower-case hex digits")?,
    };
    let required = match opt("--gate").as_deref() {
        None | Some("required") => true,
        Some("optional") => false,
        Some(_) => return Err("--gate must be required or optional".into()),
    };
    let deadline_ms = match opt("--deadline-ms") {
        None => DEFAULT_DEADLINE_MS,
        Some(s) => s
            .parse::<u32>()
            .ok()
            .filter(|d| (1..=MAX_DEADLINE_MS).contains(d))
            .ok_or("--deadline-ms is not 1..=30000")?,
    };
    let hooks = opt("--hooks").unwrap_or_else(|| "put.admit,object.committed".into());
    Ok(Op::Create {
        release_digest,
        schema_digest,
        subscriptions: subscriptions(&hooks, required, deadline_ms)?,
        settings: opt("--settings").map(PathBuf::from),
        output: opt("--output-grant")
            .map(|s| {
                grant_id(&s).ok_or("--output-grant is not 32 lower-case hex digits naming a grant")
            })
            .transpose()?,
    })
}

/// Parses the command line (without the program name).
///
/// # Errors
/// A usage message naming the flag, never a value.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut it = args.into_iter().peekable();
    let verb = match it.peek().and_then(|v| v.to_str()) {
        Some(v @ ("create" | "enable" | "disable" | "grant")) => {
            let v = v.to_string();
            it.next();
            v
        }
        _ => "create".to_string(),
    };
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
    // a flag of another verb is refused, never ignored
    for (f, _) in &seen {
        let ok = match verb.as_str() {
            "create" => !["--binding", "--disable-mode", "--grant-id"].contains(f),
            "enable" => !CREATE_FLAGS.contains(f) && *f != "--disable-mode" && *f != "--grant-id",
            "grant" => {
                *f == "--release-digest"
                    || !(CREATE_FLAGS.contains(f) || *f == "--binding" || *f == "--disable-mode")
            }
            _ => !CREATE_FLAGS.contains(f) && *f != "--grant-id",
        };
        if !ok {
            return Err(format!("{f} is not a flag of {verb}"));
        }
    }
    let opt = |f: &str| seen.iter().find(|(k, _)| *k == f).map(|(_, v)| v.clone());
    let get = |f: &str| opt(f).ok_or_else(|| format!("{f} is required"));
    let path = |f: &str| get(f).map(PathBuf::from);
    let binding = || -> Result<BindingId, String> {
        get("--binding")?
            .parse::<BindingId>()
            .map_err(|_| "--binding is not a binding ID".to_string())
    };
    let op = match verb.as_str() {
        "create" => create_op(&opt)?,
        "grant" => grant_op(&opt)?,
        "enable" => Op::Change {
            binding: binding()?,
            change: BindingChange::Enable,
        },
        _ => Op::Change {
            binding: binding()?,
            change: BindingChange::Disable(match opt("--disable-mode").as_deref() {
                None | Some("drain") => DisableMode::Drain,
                Some("cancel") => DisableMode::Cancel,
                Some(_) => return Err("--disable-mode must be drain or cancel".into()),
            }),
        },
    };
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
        bucket: get("--bucket")?.parse::<BucketId>().map_err(|_| {
            "--bucket is not a bucket ID (bed-seed-bucket's \"bucket\")".to_string()
        })?,
        op,
        trust_domain: opt("--trust-domain"),
        meta_link: match opt("--meta-link") {
            None => None,
            Some(v) if v == "mtls" || v == "loopback-plaintext" => Some(v),
            Some(_) => return Err("--meta-link must be mtls or loopback-plaintext".into()),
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

/// The `binding.changed` event this run's write emits: a drawn ID and the wall time.
fn draw_event(rng: &SystemRandom) -> Result<BindingEvent, String> {
    // the event's advisory time (ordering uses commit_order): the host clock, bed-only, as bed-seed-bucket's stamp
    #[allow(clippy::disallowed_methods)]
    let time_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .ok_or("the host clock is before 1970 or past 2262")?;
    Ok(BindingEvent {
        id: OutboxEventId::from_bytes(mint16(rng)?).map_err(|_| "event ID")?,
        time_ns,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Where step 5 writes. The tool uses [`TikvWriter`]; the tests run the same library transactions over an in-memory
/// store instead.
pub(crate) trait BindingWriter {
    /// Runs `bed_source::seed_binding`'s transaction for `seed`; only a `Written` outcome writes anything.
    ///
    /// # Errors
    /// A message naming the class of the store's refusal, never a value.
    fn create(
        &self,
        a: &Args,
        seed: &BindingSeed,
        event: BindingEvent,
    ) -> Result<BindingSeedOutcome, String>;
    /// Runs `bed_source::change_binding`'s transaction; only a `Changed` outcome writes anything.
    ///
    /// # Errors
    /// As [`BindingWriter::create`].
    fn change(
        &self,
        a: &Args,
        binding: BindingId,
        change: BindingChange,
        event: BindingEvent,
    ) -> Result<BindingChangeOutcome, String>;
    /// Runs `bed_source::seed_grant`'s transaction for `seed`; only a `Written` outcome writes anything.
    ///
    /// # Errors
    /// As [`BindingWriter::create`].
    fn grant(&self, a: &Args, seed: &GrantSeed) -> Result<GrantSeedOutcome, String>;
}

/// The real write: the `bed_source` transactions over the meta-plane mTLS client of `--pd`, `--ca`, `--cert`, `--key`.
pub(crate) struct TikvWriter;

impl TikvWriter {
    /// Runs `f` against a client of `a`'s metadata store, within [`STORE_LIMIT`].
    fn with_client<T, F>(a: &Args, f: F) -> Result<T, String>
    where
        F: AsyncFnOnce(
            &tikv_client::TransactionClient,
        ) -> Result<T, nv_stx_metadata::authority::MdError>,
    {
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
                f(&client).await.map_err(|e| {
                    format!(
                        "the metadata store refused the binding: {}",
                        e.code().name().unwrap_or("an unregistered code")
                    )
                })
            };
            tokio::time::timeout(STORE_LIMIT, write)
                .await
                .unwrap_or_else(|_| {
                    Err("the metadata store did not answer in time (the change may have been stored; a re-run \
                         reports it)"
                        .into())
                })
        })
    }
}

impl BindingWriter for TikvWriter {
    fn create(
        &self,
        a: &Args,
        seed: &BindingSeed,
        event: BindingEvent,
    ) -> Result<BindingSeedOutcome, String> {
        Self::with_client(a, async |c| seed_binding(c, seed, event).await)
    }
    fn change(
        &self,
        a: &Args,
        binding: BindingId,
        change: BindingChange,
        event: BindingEvent,
    ) -> Result<BindingChangeOutcome, String> {
        Self::with_client(a, async |c| {
            change_binding(c, &a.scope, a.bucket, binding, change, event).await
        })
    }
    fn grant(&self, a: &Args, seed: &GrantSeed) -> Result<GrantSeedOutcome, String> {
        Self::with_client(a, async |c| seed_grant(c, seed).await)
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

/// [`run`] with the store write supplied. The key file is always judged by this process's own uid view.
pub(crate) fn run_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    writer: &dyn BindingWriter,
) -> i32 {
    let args: Vec<OsString> = args.into_iter().collect();
    // `--help` (or `-h`) anywhere prints the usage of every verb and does nothing else
    if args.iter().any(|a| a == "--help" || a == "-h") {
        let _ = writeln!(out, "{USAGE}");
        return EXIT_WRITTEN;
    }
    let a = match parse(args) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "bed-seed-binding: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match seed(&a, writer) {
        Ok(line) => {
            let _ = writeln!(out, "{line}");
            EXIT_WRITTEN
        }
        Err(m) => {
            let _ = writeln!(err, "bed-seed-binding: refused: {m}");
            EXIT_REFUSED
        }
    }
}

fn seed(a: &Args, writer: &dyn BindingWriter) -> Result<String, String> {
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
    // 3. the private file, before any connection
    // SEAM-13 INV-ID-14: a key file another user could read or control is never used
    read_private_file(&a.key, MAX_KEY_FILE).map_err(|e| e.to_string())?;
    match &a.op {
        Op::Create {
            release_digest,
            schema_digest,
            subscriptions,
            settings,
            output,
        } => {
            let settings = settings
                .as_deref()
                .map(|p| read_settings(p, schema_digest))
                .transpose()?;
            create(
                a,
                writer,
                domain.as_str(),
                *release_digest,
                *schema_digest,
                subscriptions,
                Optional {
                    settings,
                    output: *output,
                },
            )
        }
        Op::Grant {
            release_digest,
            grant,
        } => seed_one_grant(a, writer, domain.as_str(), *release_digest, *grant),
        Op::Change { binding, change } => {
            let event = draw_event(&SystemRandom::new())?;
            let out = writer.change(a, *binding, *change, event)?;
            let (generation, set_generation, changed) = match out {
                BindingChangeOutcome::Changed {
                    generation,
                    binding_set_generation,
                } => (generation, Some(binding_set_generation), true),
                BindingChangeOutcome::Unchanged { generation } => (generation, None, false),
                BindingChangeOutcome::BindingAbsent => {
                    return Err("the bucket has no such binding; nothing written".into());
                }
                BindingChangeOutcome::BucketAbsent => {
                    return Err("the namespace has no such bucket; nothing written".into());
                }
            };
            Ok(serde_json::json!({
                "tenant": a.scope.tenant.to_text(),
                "namespace": a.scope.namespace.to_text(),
                "bucket": a.bucket.to_text(),
                "binding": binding.to_text(),
                "desired": if *change == BindingChange::Enable { "enabled" } else { "disabled" },
                "changed": changed,
                "binding_generation": generation,
                "binding_set_generation": set_generation,
                // the binding.changed event written with the change; none when nothing changed
                "event": changed.then(|| event.id.to_text()),
                "trust_domain": domain.as_str(),
            })
            .to_string())
        }
    }
}

/// Reads `--settings` (at most [`MAX_SETTINGS_LEN`] bytes) and applies the MD rules a reader applies (C2 rule 2: one
/// canonical JSON object, never under a configless `schema_digest`), so the tool never writes what a reader refuses.
/// The values are tenant configuration, never a secret: the admission subset (SEAM-17 PCFG V9) has no secret class, so
/// no admitted schema declares a secret field (SEAM-16 §3.22.3). [DESIGN] interim: the values are not checked against
/// the release's schema here (the bed tool has no descriptor); the worker parses them at start (slice C2b).
///
/// # Errors
/// The file cannot be read, or the MD rules refuse it; nothing is written.
fn read_settings(path: &Path, schema_digest: &[u8; 32]) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let cap = u64::try_from(MAX_SETTINGS_LEN).map_or(u64::MAX, |n| n.saturating_add(1));
    std::fs::File::open(path)
        .and_then(|f| f.take(cap).read_to_end(&mut bytes))
        .map_err(|e| format!("--settings: {e}"))?;
    check_settings(&bytes, schema_digest)
        .map_err(|e| format!("--settings is refused: {e}; nothing written"))?;
    Ok(bytes)
}

/// The `grant` verb: one DestinationGrant for `--bucket` of the namespace and `--release-digest`.
fn seed_one_grant(
    a: &Args,
    writer: &dyn BindingWriter,
    domain: &str,
    release_digest: [u8; 32],
    grant: DestinationGrantId,
) -> Result<String, String> {
    // the grant's creation time: the host clock, bed-only, as the binding event's stamp
    #[allow(clippy::disallowed_methods)]
    let created_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .filter(|ms| *ms != 0)
        .ok_or("the host clock is before 1970")?;
    let s = GrantSeed {
        scope: a.scope,
        bucket: a.bucket,
        grant,
        release_digest,
        created_ms,
    };
    match writer.grant(a, &s)? {
        GrantSeedOutcome::Written => {}
        GrantSeedOutcome::BucketAbsent => {
            return Err(
                "the namespace has no such active bucket: seed it with bed-seed-bucket first; nothing written"
                    .into(),
            );
        }
        GrantSeedOutcome::GrantExists => {
            return Err(
                "the namespace already has a grant of this --grant-id; nothing written".into(),
            );
        }
    }
    Ok(serde_json::json!({
        "tenant": a.scope.tenant.to_text(),
        "namespace": a.scope.namespace.to_text(),
        "bucket": a.bucket.to_text(),
        "grant": hex(grant.as_bytes()),
        "release_digest": hex(&release_digest),
        "created_ms": created_ms,
        "trust_domain": domain,
    })
    .to_string())
}

/// `create`'s optional binding fields, read and checked before any connection.
struct Optional {
    /// The settings values (C2, field 32).
    settings: Option<Vec<u8>>,
    /// The output grant (field 17), checked against the store in the write's transaction.
    output: Option<DestinationGrantId>,
}

fn create(
    a: &Args,
    writer: &dyn BindingWriter,
    domain: &str,
    release_digest: [u8; 32],
    schema_digest: [u8; 32],
    subscriptions: &[Subscription],
    optional: Optional,
) -> Result<String, String> {
    let Optional { settings, output } = optional;
    // 4. the records
    let rng = SystemRandom::new();
    let s = BindingSeed {
        scope: a.scope,
        bucket: a.bucket,
        binding: BindingId::from_bytes(mint16(&rng)?).map_err(|_| "binding ID")?,
        installation: InstallationId::from_bytes(mint16(&rng)?).map_err(|_| "installation ID")?,
        release_digest,
        schema_digest,
        subscriptions: subscriptions.to_vec(),
        settings,
        output,
    };
    let event = draw_event(&rng)?;
    // 5. TiKV
    match writer.create(a, &s, event)? {
        BindingSeedOutcome::Written => {}
        BindingSeedOutcome::AlreadyBound => {
            return Err(
                "the bucket has been bound before (it has a binding-set head row); create writes a bucket's \
                 first binding only (use enable or disable); nothing written"
                    .into(),
            );
        }
        BindingSeedOutcome::BucketAbsent => {
            return Err(
                "the namespace has no such bucket: seed it with bed-seed-bucket first; nothing written"
                    .into(),
            );
        }
        BindingSeedOutcome::GrantAbsent => {
            return Err(
                "--output-grant names no DestinationGrant of this namespace; nothing written"
                    .into(),
            );
        }
        BindingSeedOutcome::GrantNotCovering => {
            return Err(
                "--output-grant does not cover this binding (revoked, expired, another bucket or release, no \
                 nvstx:derived.create, or tied to a binding); nothing written"
                    .into(),
            );
        }
    }
    // 6. the report: IDs only
    let hooks: Vec<&str> = subscriptions
        .iter()
        .map(|s| {
            if s.hook == PUT_ADMIT {
                "put.admit"
            } else {
                "object.committed"
            }
        })
        .collect();
    Ok(serde_json::json!({
        "tenant": a.scope.tenant.to_text(),
        "namespace": a.scope.namespace.to_text(),
        "bucket": a.bucket.to_text(),
        "binding": s.binding.to_text(),
        "installation": s.installation.to_text(),
        "binding_generation": 1,
        "binding_set_generation": 1,
        "event": event.id.to_text(),
        "release_digest": hex(&release_digest),
        "hooks": hooks,
        "output_grant": output.map(|g| hex(g.as_bytes())),
        "trust_domain": domain,
    })
    .to_string())
}
