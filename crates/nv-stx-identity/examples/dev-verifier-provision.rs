//! `dev-verifier-provision`: provisions a loopback "verifier bed" from a development `nv-stx-verifier serve` (test
//! tooling for card row 47, SEAM-13 CT-ID-12; an `example`, never packaged, never a product path).
//!
//! It is the provisioning half of `services/nv-stx-storage/tests/storage_revocation_feed.rs` as a command-line tool, so
//! a card run can give the real `nv-stx-lb` and `nv-stx-storage` identities that one development verifier issued
//! (and later revokes through its own feed). Every identity comes from that verifier's admission flow:
//!
//! - the card's `MK` opens a challenge and submits `DevelopmentNone` evidence (the device decision);
//! - the card's `agent` identity (`DevRoot::issue_agent_identity`, as the agent makes it at development-mode entry)
//!   asks `RequestServiceAdmission` for a fresh service key of the role;
//! - the admission-signers file names the verifier's member key, published in its run file.
//!
//! ```text
//! dev-verifier-provision root DIR
//! dev-verifier-provision card DIR NODE
//! dev-verifier-provision admit --run-file R --root DIR --card DIR --role lb|storage --out PREFIX [--new-key]
//! dev-verifier-provision signers --run-file R --root DIR --card DIR --out FILE --trust-out FILE
//! dev-verifier-provision feed --run-file R --root DIR --card DIR [--expect-node NODE] [--timeout-ms N]
//! ```
//!
//! - `root DIR` creates a fresh development root (`DevRoot::create`) in the new directory DIR (an existing path is
//!   refused, never replaced) for `nv-stx-verifier serve --dir DIR`. Line: `{"trust_domain", "root_sha256"}`.
//! - `card DIR NODE` creates a card's file-backed key store in the new directory DIR (`FileKeyStore::create`, 0700),
//!   its `MK` key in it and the `MK` certificate (`cert::issue_mgmt_chain`) as `DIR/mk.der`, and records the card in
//!   `DIR/card.json`. NODE is the SEAM-02 text form (`nd_…`). Line (also `card.json`): `{"node", "fingerprint",
//!   "key_epoch": 1, "association", "cluster", "cluster_hex"}`; `association` is the `--associations` line
//!   `<node> <fingerprint> 1`, and `cluster`/`cluster_hex` the card's development cluster (`dev_cluster`), the
//!   cluster of every decision the verifier makes for it.
//! - `admit` asks the verifier at `--run-file`'s `listen` for a device decision of `--card` and then a service decision
//!   for a fresh P-256 key of `--role`, and writes `PREFIX.key` (PKCS#8 PEM), `PREFIX.crt` (the issued leaf, PEM) and
//!   `PREFIX.cose` (the decision). It verifies the decision against the run file's member key, bound to the leaf,
//!   before anything but the key is written. Line: `{"role", "node", "admission_id", "generation", "device_admission_id",
//!   "t_send_ns", "t_reply_ns", "supersedes", "key", "cert", "decision"}`; `t_send_ns` is taken before the
//!   `RequestServiceAdmission` frame is written and `t_reply_ns` when its reply has been read, both CLOCK_REALTIME
//!   nanoseconds (the bed system clock, the logs' clock). The verifier appends a superseding feed entry after it reads
//!   the request and before it replies (`serve/dev.rs`), so the publication lies in `[t_send_ns, t_reply_ns]`: a
//!   publish → close bound measured from `t_send_ns` is never shorter than the true one, one from `t_reply_ns` can be.
//!   - The re-admission interlock. A second admission of a `(node, role)` with a new key makes the verifier append a
//!     `Service` revocation entry covering every earlier decision of that role (while the same verifier process
//!     remembers the earlier one). So `admit` records each admitted role in `DIR/admitted-<role>.json` and refuses a
//!     second admission of that role unless `--new-key` is given; `--new-key` is refused when the role was never
//!     admitted from this card directory (nothing to supersede). `supersedes` is the recorded earlier admission ID
//!     (hex) or null.
//! - `signers` writes the admission-signers file (`decision::signers`, the verifier's one member in the card's
//!   development cluster) to `--out`, and the development root's certificate as a PEM trust bundle to `--trust-out`.
//!   Line: `{"signers", "trust", "member_id", "cluster_hex"}`.
//! - `feed` reads the verifier's revocation feed as the card (its `MK` session: the verifier serves the feed reads to an
//!   associated, unrevoked node's `MK`, `serve.rs` `mk_feed_method`), through the crate's own consumer client
//!   (`revocation::client::FeedClient`: the restart read, then the watch), every message verified under the run file's
//!   member key and applied by `RevocationView`. The server check names the verifier's node, which a development
//!   verifier's feed cluster is (`dev_cluster(node)`, the node's 128 bits; `serve/dev.rs` `identity`), under the
//!   development root at `--root`. It waits (polling every 20 ms, at most `--timeout-ms`, default 5000, 1..=120000) for
//!   the restart read and, with `--expect-node`, for an applied entry whose subject names that node (`Node` or
//!   `Service`). Line: `{"card", "verifier_node", "member_id", "restart_read", "feed_generation", "last_applied_seq",
//!   "entries", "expect_node", "seen", "matched", "t_start_ns", "t_seen_ns", "timeout_ms"}`, where each entry is
//!   `{"id", "kind" (node | service | device_decision | certificate), "node", "node_hex", "role", "role_name",
//!   "qualifier", "below_key_epoch", "below_generation", "admission_id", "serial", "reason", "effective_generation",
//!   "effective_from_ms", "issued_by"}` (a field the kind does not carry is null; an entry has no sequence number of its
//!   own: `effective_generation` is its place in the feed, `last_applied_seq` the generation the client last applied),
//!   `matched` the IDs of the entries naming `--expect-node`, and `t_seen_ns` the bed clock (CLOCK_REALTIME ns) at the
//!   first poll that saw what was waited for. Seen: exit 0. Not seen within the timeout: the same line with
//!   `"seen": false` and `"t_seen_ns": null`, exit 3 (a missing read is never reported as an absent entry: check
//!   `restart_read`).
//!
//! **Files and secrets.** Every file this tool writes is created 0600 with `O_EXCL` (`create_new`), so nothing is ever
//! overwritten; `admit` creates its three outputs before it contacts the verifier and removes them on any failure. The
//! service key is generated in memory, held in zeroizing buffers and written only to `PREFIX.key`. No secret is read
//! from or written to argv, stdout or stderr. The `MK` and the root key stay in their key stores.
//!
//! **Output.** Exactly one JSON line on stdout on success (exit 0) and on a `feed` timeout (exit 3); on failure one line
//! on stderr naming the step and never key bytes (exit 1), and on a usage error the usage (exit 2). The tool installs no log subscriber
//! (`tracing-subscriber` is confined to the services, `dependency-policy.toml`), so its only report is that line.
//!
//! **Time.** The bed system clock (SEAM-13 §3.15a's bed-only stand-in for SEAM-06 trusted time), read for the issue
//! times and for the two measurement points; this tool is test tooling and never a product clock.
//!
//! Built with `--features bed-files` (`decision::signers`). `cargo test -p nv-stx-identity --all-features` runs its
//! unit tests; the end-to-end test against a real `serve` is
//! `services/nv-stx-verifier/tests/dev_verifier_provision_e2e.rs`.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line test tool: one JSON line on stdout, one error line on stderr"
)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, svc_pop_message};
use nv_stx_identity::cert::{IssueTime, issue_mgmt_chain, trust_anchors};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::evidence::EvidenceFormat;
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::revocation::client::{FeedClient, FeedClientConfig, FeedVoter};
use nv_stx_identity::revocation::{RevocationEntry, Subject};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, MgmtPin};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, ServiceAdmissionRequest, decode_body,
    encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, StreamOwned};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  dev-verifier-provision root DIR
  dev-verifier-provision card DIR NODE
  dev-verifier-provision admit --run-file R --root DIR --card DIR --role lb|storage --out PREFIX [--new-key]
  dev-verifier-provision signers --run-file R --root DIR --card DIR --out FILE --trust-out FILE
  dev-verifier-provision feed --run-file R --root DIR --card DIR [--expect-node NODE] [--timeout-ms N]";

/// The `MK` key's name in a card's key store.
const MK: &str = "mk";
/// The `MTK` key's name (`issue_mgmt_chain` draws one per issuance; this tool issues once, at `card`).
const MTK: &str = "mtk";
/// The `MK` certificate, DER, beside the store's keys.
const MK_CERT: &str = "mk.der";
/// The card record.
const CARD_JSON: &str = "card.json";
/// The `MK` key epoch every association line names (the verifier's `--associations` third column).
const KEY_EPOCH: u64 = 1;
/// The `config_generation` of every service admission request.
const CONFIG_GENERATION: u64 = 1;
/// A verifier call's read deadline.
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
/// The largest run file or card record read.
const MAX_SMALL_FILE: u64 = 64 * 1024;
/// `feed`: the default and the largest `--timeout-ms`, and the poll interval.
const FEED_TIMEOUT_MS: u64 = 5_000;
const FEED_TIMEOUT_MAX_MS: u64 = 120_000;
const FEED_POLL: Duration = Duration::from_millis(20);
/// `feed`'s client settings: the staleness the kit's `[identity.feed]` gives both roles (`max_staleness_s` 120), the
/// skew the e2e test's storage reader uses, and the one trust-bundle generation a development verifier announces.
const FEED_MAX_STALENESS_MS: u64 = 120_000;
const FEED_MAX_SKEW_MS: u64 = 300_000;
const FEED_BUNDLE_GENERATION: u64 = 1;

/// Why a run stopped: a usage error (exit 2), a failure (exit 1), or a `feed` wait that timed out (exit 3, its line still
/// printed on stdout).
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    Usage(String),
    Run(String),
    Timeout(Value),
}

fn run_err(what: &str, e: impl core::fmt::Display) -> Fail {
    Fail::Run(format!("{what}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(line) => {
            // the documented one JSON line (module doc), never key bytes
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(Fail::Usage(m)) => {
            eprintln!("dev-verifier-provision: {m}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Run(m)) => {
            eprintln!("dev-verifier-provision: {m}");
            ExitCode::from(1)
        }
        Err(Fail::Timeout(line)) => {
            // the same one JSON line, `"seen": false`
            println!("{line}");
            ExitCode::from(3)
        }
    }
}

fn run(args: &[String]) -> Result<Value, Fail> {
    let (cmd, rest) = args
        .split_first()
        .ok_or_else(|| Fail::Usage("no subcommand".to_owned()))?;
    match cmd.as_str() {
        "root" => match rest {
            [dir] => root(Path::new(dir)),
            _ => Err(Fail::Usage("root takes DIR".to_owned())),
        },
        "card" => match rest {
            [dir, node] => card(Path::new(dir), node),
            _ => Err(Fail::Usage("card takes DIR NODE".to_owned())),
        },
        "admit" => admit(&Flags::parse(
            rest,
            &["--run-file", "--root", "--card", "--role", "--out"],
            &["--new-key"],
        )?),
        "signers" => signers(&Flags::parse(
            rest,
            &["--run-file", "--root", "--card", "--out", "--trust-out"],
            &[],
        )?),
        "feed" => feed(&Flags::parse_with(
            rest,
            &["--run-file", "--root", "--card"],
            &["--expect-node", "--timeout-ms"],
            &[],
        )?),
        other => Err(Fail::Usage(format!("unknown subcommand {other}"))),
    }
}

// ---- arguments

/// `--flag value` pairs (each at most once; the required ones must be given) and value-less switches.
#[derive(Debug)]
struct Flags {
    values: HashMap<String, String>,
    switches: Vec<String>,
}

impl Flags {
    fn parse(args: &[String], required: &[&str], switches: &[&str]) -> Result<Flags, Fail> {
        Self::parse_with(args, required, &[], switches)
    }

    fn parse_with(
        args: &[String],
        required: &[&str],
        optional: &[&str],
        switches: &[&str],
    ) -> Result<Flags, Fail> {
        let mut values = HashMap::new();
        let mut on = Vec::new();
        let mut it = args.iter();
        while let Some(k) = it.next() {
            if switches.contains(&k.as_str()) {
                if on.contains(k) {
                    return Err(Fail::Usage(format!("{k} given twice")));
                }
                on.push(k.clone());
                continue;
            }
            if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
                return Err(Fail::Usage(format!("unknown argument {k}")));
            }
            let v = it
                .next()
                .ok_or_else(|| Fail::Usage(format!("{k} needs a value")))?;
            if values.insert(k.clone(), v.clone()).is_some() {
                return Err(Fail::Usage(format!("{k} given twice")));
            }
        }
        if let Some(missing) = required.iter().find(|k| !values.contains_key(**k)) {
            return Err(Fail::Usage(format!("{missing} is required")));
        }
        Ok(Flags {
            values,
            switches: on,
        })
    }

    fn get(&self, k: &str) -> &str {
        self.values.get(k).map_or("", String::as_str)
    }

    /// An optional flag's value, if given.
    fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }

    fn path(&self, k: &str) -> PathBuf {
        PathBuf::from(self.get(k))
    }

    fn on(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
}

// ---- small helpers

/// The bed system clock, Unix nanoseconds (module doc, "Time").
#[allow(
    clippy::disallowed_methods,
    reason = "test tooling on the bed system clock (SEAM-13 §3.15a), the clock the bed's logs carry"
)]
fn now_ns() -> Result<u64, Fail> {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| run_err("system clock", e))?;
    u64::try_from(d.as_nanos()).map_err(|e| run_err("system clock", e))
}

fn now_s() -> Result<u64, Fail> {
    Ok(now_ns()? / 1_000_000_000)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex<const N: usize>(s: &str, what: &str) -> Result<[u8; N], Fail> {
    let bad = || Fail::Run(format!("{what} is not {} hex digits", 2 * N));
    if s.len() != 2 * N || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = s.get(2 * i..2 * i + 2).ok_or_else(bad)?;
        *o = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

/// A small file this tool or the verifier wrote, size-bounded.
fn read_small(path: &Path) -> Result<Vec<u8>, Fail> {
    let f = File::open(path).map_err(|e| run_err(&path.display().to_string(), e))?;
    let mut out = Vec::new();
    f.take(MAX_SMALL_FILE + 1)
        .read_to_end(&mut out)
        .map_err(|e| run_err(&path.display().to_string(), e))?;
    if out.len() as u64 > MAX_SMALL_FILE {
        return Err(Fail::Run(format!("{} is too large", path.display())));
    }
    Ok(out)
}

/// A new 0600 file (`O_EXCL`: an existing path is refused, never replaced).
fn create_private(path: &Path) -> Result<File, Fail> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| run_err(&path.display().to_string(), e))
}

fn fill(mut f: &File, path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| run_err(&path.display().to_string(), e))
}

/// Writes `bytes` to a new 0600 file.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Fail> {
    let f = create_private(path)?;
    fill(&f, path, bytes)
}

/// Files this run created, removed on drop unless kept (a failed `admit` leaves none of its outputs behind).
struct Created(Vec<PathBuf>);

impl Created {
    fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for Created {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// `der` as an RFC 7468 section labelled `label`, built in one zeroizing buffer of its final size (lifted from
/// `provision-identity`'s `key_pem`, so a key's PEM leaves no copy behind a reallocation).
fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body = der.len().div_ceil(3) * 4;
    let mut out = Zeroizing::new(String::with_capacity(
        body + body / 64 + 64 + 2 * label.len(),
    ));
    // the boundary is assembled from parts, never one literal line (check-secrets' pem-private-key pattern)
    let boundary = |out: &mut String, word: &str| {
        for part in ["-----", word, " ", label, "-----\n"] {
            out.push_str(part);
        }
    };
    boundary(&mut out, "BEGIN");
    let mut col = 0;
    for chunk in der.chunks(3) {
        let x = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(x[0]) << 16) | (u32::from(x[1]) << 8) | u32::from(x[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() {
                char::from(B64[((n >> shift) & 0x3f) as usize])
            } else {
                '='
            });
        }
        col += 4;
        if col == 64 {
            out.push('\n');
            col = 0;
        }
    }
    if col != 0 {
        out.push('\n');
    }
    boundary(&mut out, "END");
    out
}

/// An ASN.1 DER ECDSA signature as fixed `r || s` (lifted from `storage_revocation_feed.rs`): `FileKeyStore::sign`
/// answers DER, and the evidence bundle's forwarder signature is fixed (SEAM-13 §3.8 row 9).
fn der_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    fn int(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, rest) = b.split_first()?;
        let (&len, rest) = rest.split_first()?;
        if tag != 0x02 || usize::from(len) > rest.len() {
            return None;
        }
        Some(rest.split_at(usize::from(len)))
    }
    let (r, rest) = int(der.get(2..)?)?;
    let (s, _) = int(rest)?;
    let mut out = [0u8; 64];
    for (v, off) in [(r, 0usize), (s, 32usize)] {
        let v = v.strip_prefix(&[0u8]).unwrap_or(v);
        if v.len() > 32 {
            return None;
        }
        out.get_mut(off + 32 - v.len()..off + 32)?
            .copy_from_slice(v);
    }
    Some(out)
}

fn role_of(s: &str) -> Result<ServiceRole, Fail> {
    match s {
        "lb" => Ok(ServiceRole::Lb),
        "storage" => Ok(ServiceRole::Storage),
        _ => Err(Fail::Usage(format!("--role {s}: lb or storage"))),
    }
}

// ---- the verifier's run file

/// What `serve` publishes in its run file (`serve.rs` `write_run_file`).
#[derive(Debug, PartialEq, Eq)]
struct Run {
    addr: SocketAddr,
    member_id: [u8; 16],
    member_public: [u8; 65],
    trust_domain: String,
    feed_cluster_id: String,
}

impl Run {
    fn parse(text: &str) -> Result<Run, Fail> {
        let get = |k: &str| {
            let mut found = text
                .lines()
                .filter_map(|l| l.strip_prefix(k)?.strip_prefix('='));
            match (found.next(), found.next()) {
                (Some(v), None) => Ok(v),
                _ => Err(Fail::Run(format!("the run file has no single {k}="))),
            }
        };
        Ok(Run {
            addr: get("listen")?
                .parse()
                .map_err(|e| run_err("the run file's listen", e))?,
            member_id: unhex(get("member_id")?, "member_id")?,
            member_public: unhex(get("member_public_key")?, "member_public_key")?,
            trust_domain: get("trust_domain")?.to_owned(),
            feed_cluster_id: get("feed_cluster_id")?.to_owned(),
        })
    }

    fn load(path: &Path) -> Result<Run, Fail> {
        let text = String::from_utf8(read_small(path)?)
            .map_err(|_| Fail::Run(format!("{} is not UTF-8", path.display())))?;
        Run::parse(&text)
    }

    fn members(&self) -> [MemberKey<'_>; 1] {
        [MemberKey {
            member_id: self.member_id,
            public_key: &self.member_public,
        }]
    }
}

/// The development root at `dir`, which must be the one the verifier serves (same trust domain).
fn load_root(dir: &Path, run: &Run) -> Result<DevRoot, Fail> {
    let root = DevRoot::load(dir).map_err(|e| run_err("development root", e))?;
    if root.trust_domain() != run.trust_domain {
        return Err(Fail::Run(format!(
            "the root's trust domain {} is not the verifier's {}",
            root.trust_domain(),
            run.trust_domain
        )));
    }
    Ok(root)
}

// ---- verifier.api, a blocking client

struct Api(StreamOwned<ClientConnection, TcpStream>);

impl Api {
    fn connect(run: &Run, root: &DevRoot, identity: Arc<CertifiedKey>) -> Result<Api, Fail> {
        let check = VerifierServerCheck::from_root(&root.certificate(), &run.trust_domain)
            .map_err(|e| run_err("verifier server check", e))?;
        let cfg = verifier_api_client_config(identity, check)
            .map_err(|e| run_err("verifier.api client", e))?;
        let tcp = TcpStream::connect_timeout(&run.addr, CALL_TIMEOUT)
            .map_err(|e| run_err("verifier.api connect", e))?;
        // TCP_NODELAY: each request is one small write after the handshake, and with Nagle on the first one waits ~41 ms
        // on loopback (main's feed client, 19 Nov 2026), which would widen the [t_send_ns, t_reply_ns] window
        tcp.set_read_timeout(Some(CALL_TIMEOUT))
            .and_then(|()| tcp.set_write_timeout(Some(CALL_TIMEOUT)))
            .and_then(|()| tcp.set_nodelay(true))
            .map_err(|e| run_err("verifier.api socket", e))?;
        let name =
            ServerName::try_from("verifier.invalid").map_err(|e| run_err("server name", e))?;
        let conn = ClientConnection::new(Arc::new(cfg), name)
            .map_err(|e| run_err("verifier.api session", e))?;
        Ok(Api(StreamOwned::new(conn, tcp)))
    }

    /// Writes `m` and returns the reply; `sent` is called just before the frame is written.
    fn call_timed(
        &mut self,
        request_id: u64,
        m: &Message,
        sent: &mut dyn FnMut() -> Result<(), Fail>,
    ) -> Result<Message, Fail> {
        let frame = encode_frame(request_id, m).map_err(|e| run_err("nvid/1 encode", e))?;
        sent()?;
        self.0
            .write_all(&frame)
            .and_then(|()| self.0.flush())
            .map_err(|e| run_err("verifier.api write", e))?;
        let mut head = [0u8; HEADER_LEN];
        self.0
            .read_exact(&mut head)
            .map_err(|e| run_err("verifier.api reply", e))?;
        let h = FrameHeader::decode(&head).map_err(|e| run_err("nvid/1 header", e))?;
        if h.request_id != request_id {
            return Err(Fail::Run(format!(
                "the verifier answered request {} for {request_id}",
                h.request_id
            )));
        }
        let len = usize::try_from(h.body_len).map_err(|e| run_err("nvid/1 body", e))?;
        let mut body = vec![0u8; len];
        self.0
            .read_exact(&mut body)
            .map_err(|e| run_err("verifier.api reply body", e))?;
        decode_body(&h, &body).map_err(|e| run_err("nvid/1 body", e))
    }

    fn call(&mut self, request_id: u64, m: &Message) -> Result<Message, Fail> {
        self.call_timed(request_id, m, &mut || Ok(()))
    }
}

fn refused(what: &str, reply: &Message) -> Fail {
    match reply {
        Message::Refusal(r) => Fail::Run(format!("the verifier refused {what}: {}", r.code)),
        other => Fail::Run(format!(
            "the verifier answered {what} with frame {:?}",
            other.frame_type()
        )),
    }
}

// ---- the card

/// A card made by `card`: its key store (the `MK`), its `MK` certificate and its node.
struct Card {
    node: NodeId,
    store: Arc<FileKeyStore>,
    mk: Arc<CertifiedKey>,
}

/// `card.json` of a card directory.
fn card_record(dir: &Path) -> Result<(NodeId, Value), Fail> {
    let path = dir.join(CARD_JSON);
    let rec: Value = serde_json::from_slice(&read_small(&path)?)
        .map_err(|e| run_err(&path.display().to_string(), e))?;
    let node = rec["node"]
        .as_str()
        .and_then(|n| NodeId::parse_text(n).ok())
        .ok_or_else(|| Fail::Run(format!("{} names no node", path.display())))?;
    Ok((node, rec))
}

impl Card {
    fn open(dir: &Path) -> Result<Card, Fail> {
        let (node, rec) = card_record(dir)?;
        let store = Arc::new(FileKeyStore::open(dir).map_err(|e| run_err("card key store", e))?);
        let mk_cert = CertificateDer::from(read_small(&dir.join(MK_CERT))?);
        let pin = MgmtPin::from_mk_certificate(&mk_cert)
            .map_err(|e| run_err("card MK certificate", e))?;
        if rec["fingerprint"].as_str() != Some(pin.fingerprint.display().as_str()) {
            return Err(Fail::Run(format!(
                "{}'s MK certificate is not the one card.json records",
                dir.display()
            )));
        }
        let key = KeyStoreTlsKey::new(Arc::clone(&store) as _, MK)
            .map_err(|e| run_err("card MK key", e))?;
        let mk = Arc::new(CertifiedKey::new(vec![mk_cert], Arc::new(key)));
        Ok(Card { node, store, mk })
    }

    /// `MK`'s ES256 signature as fixed `r || s`.
    fn sign_fixed(&self, msg: &[u8]) -> Option<[u8; 64]> {
        der_to_fixed(&self.store.sign(MK, msg).ok()?)
    }
}

fn dev_cluster_of(node: &NodeId) -> Result<nv_stx_types::id::ClusterId, Fail> {
    dev_cluster(node).map_err(|e| run_err("development cluster", e))
}

// ---- subcommands

/// `root DIR`.
fn root(dir: &Path) -> Result<Value, Fail> {
    // `DevRoot::create` destroys an earlier root in place: this tool never does (a harness root is created fresh)
    if fs::symlink_metadata(dir).is_ok() {
        return Err(Fail::Run(format!(
            "{} exists: a development root is created in a new directory",
            dir.display()
        )));
    }
    let root =
        DevRoot::create(dir, IssueTime(now_s()?)).map_err(|e| run_err("development root", e))?;
    Ok(json!({ "trust_domain": root.trust_domain(), "root_sha256": root.fingerprint_hex() }))
}

/// `card DIR NODE`.
fn card(dir: &Path, node: &str) -> Result<Value, Fail> {
    let node = NodeId::parse_text(node)
        .map_err(|e| Fail::Usage(format!("NODE {node} is not a SEAM-02 node ID: {e}")))?;
    let store = FileKeyStore::create(dir).map_err(|e| run_err("card key store", e))?;
    // SEAM-13 INV-ID-14: the MK is generated inside the store; only its certificate comes out
    store.generate(MK).map_err(|e| run_err("card MK", e))?;
    let chain = issue_mgmt_chain(&store, MK, MTK, &node, &[], IssueTime(now_s()?))
        .map_err(|e| run_err("MK certificate", e))?;
    let mk_cert = chain
        .chain
        .get(1)
        .ok_or_else(|| Fail::Run("the mgmt chain has no MK certificate".to_owned()))?;
    let pin = MgmtPin::from_mk_certificate(mk_cert).map_err(|e| run_err("MK certificate", e))?;
    write_new(&dir.join(MK_CERT), mk_cert.as_ref())?;
    let cluster = dev_cluster_of(&node)?;
    let fp = pin.fingerprint.display();
    let rec = json!({
        "node": node.to_text(),
        "fingerprint": fp,
        "key_epoch": KEY_EPOCH,
        "association": format!("{} {fp} {KEY_EPOCH}", node.to_text()),
        "cluster": cluster.to_text(),
        "cluster_hex": hex(cluster.as_bytes()),
    });
    write_new(&dir.join(CARD_JSON), format!("{rec}\n").as_bytes())?;
    Ok(rec)
}

/// The card's device decision: `OpenChallenge`, then `DevelopmentNone` evidence signed by `MK`.
fn device_decision(run: &Run, root: &DevRoot, card: &Card) -> Result<Vec<u8>, Fail> {
    let mut s = Api::connect(run, root, Arc::clone(&card.mk))?;
    let reply = s.call(
        1,
        &Message::OpenChallenge(OpenChallengeRequest {
            node_id: card.node.as_bytes().to_vec(),
            purpose: 1,
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        }),
    )?;
    let Message::Challenge(c) = reply else {
        return Err(refused("OpenChallenge", &reply));
    };
    let w = decode_challenge(&c.challenge).map_err(|e| Fail::Run(format!("challenge: {e:?}")))?;
    let m = BundleManifest {
        evidence_id: [0x5A; 16],
        challenge_id: w.challenge_id,
        node_id: *card.node.as_bytes(),
        format: EvidenceFormat::DevelopmentNone,
        format_version: 1,
        key_epoch: KEY_EPOCH,
        collection: Collection {
            elapsed_ms: 0,
            task_id: None,
            source: None,
        },
        observations: Vec::new(),
        extensions: Vec::new(),
    };
    let wire = seal_bundle(&m, Vec::new(), Vec::new(), |msg| card.sign_fixed(msg))
        .map_err(|e| Fail::Run(format!("evidence bundle: {e:?}")))?;
    match s.call(2, &Message::SubmitEvidence(wire.into()))? {
        Message::Decision(d) => Ok(d.decision),
        other => Err(refused("SubmitEvidence", &other)),
    }
}

fn never(_: &[u8; 16], _: u64) -> bool {
    false
}

/// `admit`.
fn admit(f: &Flags) -> Result<Value, Fail> {
    let role = role_of(f.get("--role"))?;
    let role_name = f.get("--role");
    let run = Run::load(&f.path("--run-file"))?;
    let root = load_root(&f.path("--root"), &run)?;
    let card_dir = f.path("--card");
    let card = Card::open(&card_dir)?;
    // the re-admission interlock (module doc)
    let record = card_dir.join(format!("admitted-{role_name}.json"));
    let earlier = match read_small(&record) {
        Ok(b) => Some(
            serde_json::from_slice::<Value>(&b)
                .map_err(|e| run_err(&record.display().to_string(), e))?,
        ),
        Err(_) if fs::symlink_metadata(&record).is_err() => None,
        Err(e) => return Err(e),
    };
    let supersedes = match (&earlier, f.on("--new-key")) {
        (Some(_), false) => {
            return Err(Fail::Run(format!(
                "{role_name} was admitted from {} ({}): a second admission with a new key revokes the live decision; \
                 pass --new-key to do that",
                card_dir.display(),
                record.display()
            )));
        }
        (None, true) => {
            return Err(Fail::Run(format!(
                "--new-key: {role_name} was never admitted from {}: nothing to supersede",
                card_dir.display()
            )));
        }
        (Some(e), true) => e["admission_id"].clone(),
        (None, false) => Value::Null,
    };
    // the three outputs exist before the verifier is asked anything, and go away on any failure
    let out = f.get("--out");
    let paths = ["key", "crt", "cose"].map(|ext| PathBuf::from(format!("{out}.{ext}")));
    let mut created = Created(Vec::new());
    let mut files = Vec::new();
    for p in &paths {
        let file = create_private(p)?;
        created.0.push(p.clone());
        files.push(file);
    }
    let [key_path, cert_path, decision_path] = &paths;
    let [key_file, cert_file, decision_file] = files.as_slice() else {
        return Err(Fail::Run("output files".to_owned()));
    };
    // SEAM-13 INV-ID-14: the service key exists only in zeroizing buffers and in its 0600 file
    let rng = SystemRandom::new();
    let pkcs8 = Zeroizing::new(
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|e| run_err("service key", e))?
            .as_ref()
            .to_vec(),
    );
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8)
        .map_err(|e| run_err("service key", e))?;
    fill(key_file, key_path, pem("PRIVATE KEY", &pkcs8).as_bytes())?;

    // the device decision, then the service admission asked by the card's agent identity
    let device = device_decision(&run, &root, &card)?;
    let cluster = *dev_cluster_of(&card.node)?.as_bytes();
    let keys = run.members();
    let device_id = verify_decision(
        &device,
        &VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: cluster,
            audience: "svc-issuer",
            expected_kind: DecisionKind::Device,
            now_ms: now_ns()? / 1_000_000,
            member_keys: &keys,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: None,
        },
    )
    .map_err(|e| run_err("the device decision", e))?
    .decision
    .common
    .admission_id;
    let agent_id = root
        .issue_agent_identity(&card.node, IssueTime(now_s()?))
        .map_err(|e| run_err("agent identity", e))?;
    let agent_key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(agent_id.private_key_pkcs8().to_vec()),
    ))
    .map_err(|e| run_err("agent key", e))?;
    let mut agent = Api::connect(
        &run,
        &root,
        Arc::new(CertifiedKey::new(
            vec![agent_id.leaf().cert_der.clone()],
            agent_key,
        )),
    )?;
    let pop = pair
        .sign(
            &rng,
            &svc_pop_message(
                &run.trust_domain,
                &card.node,
                role,
                &device_id,
                CONFIG_GENERATION,
            ),
        )
        .map_err(|e| run_err("proof of possession", e))?;
    let mut t_send_ns = 0;
    let reply = agent.call_timed(
        1,
        &Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: pair.public_key().as_ref().to_vec(),
            pop: pop.as_ref().to_vec(),
            role: u64::from(role.code()),
            qualifier: String::new(),
            device_decision: device.clone(),
            config_generation: CONFIG_GENERATION,
        }),
        &mut || {
            t_send_ns = now_ns()?;
            Ok(())
        },
    )?;
    let t_reply_ns = now_ns()?;
    let Message::ServiceDecision(sd) = reply else {
        return Err(refused("RequestServiceAdmission", &reply));
    };
    let leaf = sd
        .chain
        .first()
        .ok_or_else(|| Fail::Run("the service decision came with no leaf".to_owned()))?;
    // the decision as a peer verifies it: the verifier's member, the card's development cluster, bound to the leaf
    let v = verify_decision(
        &sd.decision,
        &VerifyContext {
            trust_domain: &run.trust_domain,
            cluster_id: cluster,
            audience: "peers",
            expected_kind: DecisionKind::Service,
            now_ms: t_reply_ns / 1_000_000,
            member_keys: &keys,
            require_production: false,
            is_revoked: &never,
            presented_spki_sha256: leaf_spki_sha256(leaf),
        },
    )
    .map_err(|e| run_err("the service decision", e))?;
    fill(cert_file, cert_path, pem("CERTIFICATE", leaf).as_bytes())?;
    fill(decision_file, decision_path, &sd.decision)?;
    let common = &v.decision.common;
    let admission_id = hex(&common.admission_id);
    // the interlock record: replaced atomically (a temporary created 0600 with O_EXCL, then renamed)
    let tmp = card_dir.join(format!(
        ".admitted-{role_name}.json.tmp-{}",
        std::process::id()
    ));
    let rec = json!({ "admission_id": admission_id, "generation": common.generation, "out": out });
    write_new(&tmp, format!("{rec}\n").as_bytes())?;
    fs::rename(&tmp, &record).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        run_err(&record.display().to_string(), e)
    })?;
    created.keep();
    Ok(json!({
        "role": role_name,
        "node": card.node.to_text(),
        "admission_id": admission_id,
        "generation": common.generation,
        "device_admission_id": hex(&device_id),
        "t_send_ns": t_send_ns,
        "t_reply_ns": t_reply_ns,
        "supersedes": supersedes,
        "key": key_path.display().to_string(),
        "cert": cert_path.display().to_string(),
        "decision": decision_path.display().to_string(),
    }))
}

/// `signers`.
fn signers(f: &Flags) -> Result<Value, Fail> {
    let run = Run::load(&f.path("--run-file"))?;
    let root = load_root(&f.path("--root"), &run)?;
    let (node, _) = card_record(&f.path("--card"))?;
    let cluster = *dev_cluster_of(&node)?.as_bytes();
    let s = AdmissionSigners::new(
        &run.trust_domain,
        cluster,
        vec![(run.member_id, run.member_public)],
    )
    .map_err(|e| run_err("admission signers", e))?;
    let bytes = encode_admission_signers(&s).map_err(|e| run_err("admission signers", e))?;
    let (out, trust) = (f.path("--out"), f.path("--trust-out"));
    let mut created = Created(Vec::new());
    write_new(&out, &bytes)?;
    created.0.push(out.clone());
    write_new(
        &trust,
        pem("CERTIFICATE", root.certificate().as_ref()).as_bytes(),
    )?;
    created.keep();
    Ok(json!({
        "signers": out.display().to_string(),
        "trust": trust.display().to_string(),
        "member_id": hex(&run.member_id),
        "cluster_hex": hex(&cluster),
    }))
}

// ---- feed

/// The feed client's clock (`FeedClientConfig::now_ms`): the bed system clock in Unix milliseconds (module doc,
/// "Time"). A clock before 1970 reads 0, so every message is future-dated and refused: nothing is applied (fail closed).
fn bed_now_ms() -> u64 {
    now_ns().map_or(0, |n| n / 1_000_000)
}

/// The node an entry's subject names (`Node` and `Service` name one; a device lineage or a serial names none).
fn subject_node(s: &Subject) -> Option<&[u8; 16]> {
    match s {
        Subject::Node { node_id, .. } | Subject::Service { node_id, .. } => Some(node_id),
        Subject::DeviceDecision { .. } | Subject::Certificate { .. } => None,
    }
}

/// One applied entry as `feed` reports it (module doc); a field the subject's kind does not carry is null.
fn entry_json(e: &RevocationEntry) -> Value {
    let node = subject_node(&e.subject);
    let (kind, role, qualifier, below_key_epoch, below_generation, admission_id, serial) =
        match &e.subject {
            Subject::Node {
                below_key_epoch, ..
            } => ("node", None, None, *below_key_epoch, None, None, None),
            Subject::Service {
                role,
                qualifier,
                below_generation,
                ..
            } => (
                "service",
                Some(*role),
                qualifier.clone(),
                None,
                Some(*below_generation),
                None,
                None,
            ),
            Subject::DeviceDecision {
                admission_id,
                below_generation,
            } => (
                "device_decision",
                None,
                None,
                None,
                Some(*below_generation),
                Some(hex(admission_id)),
                None,
            ),
            Subject::Certificate { serial } => (
                "certificate",
                None,
                None,
                None,
                None,
                None,
                Some(hex(serial)),
            ),
        };
    // the two roles this tool admits, by name; any other role code stays a number only
    let role_name = role.and_then(|r| {
        [(ServiceRole::Lb, "lb"), (ServiceRole::Storage, "storage")]
            .into_iter()
            .find(|(x, _)| u64::from(x.code()) == r)
            .map(|(_, name)| name)
    });
    json!({
        "id": hex(&e.id),
        "kind": kind,
        "node": node.and_then(|n| NodeId::from_bytes(*n).ok()).map(|n| n.to_text()),
        "node_hex": node.map(|n| hex(n.as_slice())),
        "role": role,
        "role_name": role_name,
        "qualifier": qualifier,
        "below_key_epoch": below_key_epoch,
        "below_generation": below_generation,
        "admission_id": admission_id,
        "serial": serial,
        "reason": e.reason,
        "effective_generation": e.effective_generation,
        "effective_from_ms": e.effective_from_ms,
        "issued_by": hex(&e.issued_by),
    })
}

/// `--timeout-ms`: 1..=FEED_TIMEOUT_MAX_MS, default FEED_TIMEOUT_MS.
fn feed_timeout_ms(v: Option<&str>) -> Result<u64, Fail> {
    let Some(v) = v else {
        return Ok(FEED_TIMEOUT_MS);
    };
    v.parse::<u64>()
        .ok()
        .filter(|t| (1..=FEED_TIMEOUT_MAX_MS).contains(t))
        .ok_or_else(|| {
            Fail::Usage(format!(
                "--timeout-ms {v}: whole milliseconds, 1..={FEED_TIMEOUT_MAX_MS}"
            ))
        })
}

/// `feed`.
fn feed(f: &Flags) -> Result<Value, Fail> {
    // the usage first: nothing is read or dialled for a bad argument
    let expect = f
        .opt("--expect-node")
        .map(|n| {
            NodeId::parse_text(n).map_err(|e| {
                Fail::Usage(format!("--expect-node {n} is not a SEAM-02 node ID: {e}"))
            })
        })
        .transpose()?;
    let timeout_ms = feed_timeout_ms(f.opt("--timeout-ms"))?;
    let run = Run::load(&f.path("--run-file"))?;
    let root = load_root(&f.path("--root"), &run)?;
    let card = Card::open(&f.path("--card"))?;
    // a development verifier's feed cluster is dev_cluster(its node), the node's 128 bits (serve/dev.rs `identity`):
    // the node its leaf must name
    let cluster: [u8; 16] = unhex(&run.feed_cluster_id, "feed_cluster_id")?;
    let verifier_node =
        NodeId::from_bytes(cluster).map_err(|e| run_err("the verifier's node", e))?;
    let anchors = trust_anchors(pem("CERTIFICATE", root.certificate().as_ref()).as_bytes())
        .map_err(|e| run_err("the development root as a trust anchor", e))?;
    // the card's MK session (the feed reads an associated, unrevoked node's MK may make), checking the verifier's leaf
    // under the development root and naming its node
    let tls = verifier_api_client_config(
        Arc::clone(&card.mk),
        VerifierServerCheck::for_node(anchors, &run.trust_domain, verifier_node),
    )
    .map_err(|e| run_err("verifier.api client", e))?;
    let t_start_ns = now_ns()?;
    // the crate's consumer client, unchanged: the restart read, then the watch; every message verified under the run
    // file's member key and applied by RevocationView (nothing is verified here)
    let client = FeedClient::spawn(FeedClientConfig {
        voters: vec![FeedVoter {
            member_id: run.member_id,
            node: verifier_node,
            addr: run.addr,
            public_key: run.member_public.to_vec(),
            tls: Arc::new(tls),
        }],
        trust_domain: run.trust_domain.clone(),
        cluster_id: cluster,
        bundle_generation: FEED_BUNDLE_GENERATION,
        max_staleness_ms: FEED_MAX_STALENESS_MS,
        max_skew_ms: FEED_MAX_SKEW_MS,
        now_ms: bed_now_ms,
    })
    .map_err(|e| run_err("revocation feed client", e))?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let waited_for = |read: bool, matched: usize| read && (expect.is_none() || matched > 0);
    let mut t_seen_ns = None;
    loop {
        let (read, matched) = client.with_view(|v| {
            (
                v.generation().is_some(),
                v.entries()
                    .iter()
                    .filter(|e| {
                        expect
                            .as_ref()
                            .is_some_and(|n| subject_node(&e.subject) == Some(n.as_bytes()))
                    })
                    .count(),
            )
        });
        if waited_for(read, matched) {
            t_seen_ns = Some(now_ns()?);
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(FEED_POLL);
    }
    let last_applied_seq = client.last_applied_seq();
    let line = client.with_view(|v| {
        let matched: Vec<String> = v
            .entries()
            .iter()
            .filter(|e| {
                expect
                    .as_ref()
                    .is_some_and(|n| subject_node(&e.subject) == Some(n.as_bytes()))
            })
            .map(|e| hex(&e.id))
            .collect();
        json!({
            "card": card.node.to_text(),
            "verifier_node": verifier_node.to_text(),
            "member_id": hex(&run.member_id),
            "restart_read": v.generation().is_some(),
            "feed_generation": v.generation(),
            "last_applied_seq": last_applied_seq,
            "entries": v.entries().iter().map(entry_json).collect::<Vec<_>>(),
            "expect_node": expect.as_ref().map(NodeId::to_text),
            "seen": t_seen_ns.is_some(),
            "matched": matched,
            "t_start_ns": t_start_ns,
            "t_seen_ns": t_seen_ns,
            "timeout_ms": timeout_ms,
        })
    });
    drop(client);
    if t_seen_ns.is_some() {
        Ok(line)
    } else {
        Err(Fail::Timeout(line))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn flags_take_each_value_once_and_refuse_the_unknown() {
        let req = ["--a", "--b"];
        let f = Flags::parse(&s(&["--a", "1", "--x", "--b", "2"]), &req, &["--x"]).unwrap();
        assert_eq!((f.get("--a"), f.get("--b"), f.on("--x")), ("1", "2", true));
        let f = Flags::parse(&s(&["--b", "2", "--a", "1"]), &req, &["--x"]).unwrap();
        assert!(!f.on("--x"));
        for bad in [
            &["--a", "1"][..],
            &["--a", "1", "--b", "2", "--a", "3"],
            &["--a", "1", "--b", "2", "--c", "3"],
            &["--a", "1", "--b"],
            &["--a", "1", "--b", "2", "--x", "--x"],
        ] {
            assert!(
                matches!(Flags::parse(&s(bad), &req, &["--x"]), Err(Fail::Usage(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn optional_flags_may_be_left_out_but_never_repeated() {
        let (req, opt) = (["--a"], ["--o"]);
        let f = Flags::parse_with(&s(&["--a", "1"]), &req, &opt, &[]).unwrap();
        assert_eq!((f.get("--a"), f.opt("--o")), ("1", None));
        let f = Flags::parse_with(&s(&["--o", "2", "--a", "1"]), &req, &opt, &[]).unwrap();
        assert_eq!(f.opt("--o"), Some("2"));
        for bad in [
            &["--o", "2"][..],
            &["--a", "1", "--o", "2", "--o", "3"],
            &["--a", "1", "--o"],
            &["--a", "1", "--p", "3"],
        ] {
            assert!(
                matches!(
                    Flags::parse_with(&s(bad), &req, &opt, &[]),
                    Err(Fail::Usage(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn feed_refuses_a_bad_argument_before_it_reads_or_dials_anything() {
        // every path below is absent: a usage error must come first, never a file error
        let base = [
            "feed",
            "--run-file",
            "/nonexistent/r",
            "--root",
            "/nonexistent/root",
            "--card",
            "/nonexistent/card",
        ];
        let with = |extra: &[&str]| {
            let mut v = s(&base);
            v.extend(s(extra));
            run(&v)
        };
        for extra in [
            &["--expect-node", "not-a-node"][..],
            &["--timeout-ms", "0"],
            &["--timeout-ms", "120001"],
            &["--timeout-ms", "-5"],
            &["--timeout-ms", "1.5"],
            &["--wait"],
        ] {
            assert!(matches!(with(extra), Err(Fail::Usage(_))), "{extra:?}");
        }
        assert!(matches!(
            run(&s(&["feed", "--run-file", "/x", "--root", "/y"])),
            Err(Fail::Usage(_))
        ));
        // well-formed arguments get as far as the run file
        let node = NodeId::from_bytes([0x31; 16]).unwrap().to_text();
        assert!(matches!(
            with(&["--expect-node", &node, "--timeout-ms", "120000"]),
            Err(Fail::Run(_))
        ));
        assert_eq!(feed_timeout_ms(None), Ok(FEED_TIMEOUT_MS));
        assert_eq!(feed_timeout_ms(Some("1")), Ok(1));
    }

    #[test]
    fn feed_entries_name_their_subject_and_only_node_and_service_name_a_node() {
        let x = [0x31u8; 16];
        let e = |subject| RevocationEntry {
            id: [0x0e; 16],
            subject,
            reason: 4,
            effective_generation: 1_795_400_806_000,
            effective_from_ms: 1_795_400_806_000,
            issued_by: [0x99; 16],
        };
        let node = e(Subject::Node {
            node_id: x,
            below_key_epoch: Some(2),
        });
        let j = entry_json(&node);
        assert_eq!(j["kind"], "node");
        assert_eq!(j["node"], NodeId::from_bytes(x).unwrap().to_text());
        assert_eq!(j["node_hex"], "31".repeat(16));
        assert_eq!(j["below_key_epoch"], 2);
        assert_eq!(
            (j["role"].is_null(), j["below_generation"].is_null()),
            (true, true)
        );
        assert_eq!(j["id"], "0e".repeat(16));
        assert_eq!(j["issued_by"], "99".repeat(16));
        assert_eq!(j["effective_generation"], 1_795_400_806_000u64);
        let svc = e(Subject::Service {
            node_id: x,
            role: u64::from(ServiceRole::Lb.code()),
            qualifier: None,
            below_generation: 7,
        });
        let j = entry_json(&svc);
        assert_eq!(j["kind"], "service");
        assert_eq!(j["role"], u64::from(ServiceRole::Lb.code()));
        assert_eq!(j["role_name"], "lb");
        assert_eq!(j["below_generation"], 7);
        assert_eq!(j["node_hex"], "31".repeat(16));
        assert_eq!(subject_node(&svc.subject), Some(&x));
        let dev = e(Subject::DeviceDecision {
            admission_id: x,
            below_generation: 3,
        });
        let j = entry_json(&dev);
        assert_eq!(j["kind"], "device_decision");
        assert_eq!(j["admission_id"], "31".repeat(16));
        // a lineage that happens to equal a node's bytes names no node: --expect-node never matches it
        assert!(j["node"].is_null() && subject_node(&dev.subject).is_none());
        let cert = e(Subject::Certificate { serial: vec![1, 2] });
        let j = entry_json(&cert);
        assert_eq!(
            (j["kind"].as_str(), j["serial"].as_str()),
            (Some("certificate"), Some("0102"))
        );
        assert!(subject_node(&cert.subject).is_none());
    }

    #[test]
    fn a_usage_error_is_exit_2_and_names_no_secret() {
        assert!(matches!(run(&[]), Err(Fail::Usage(_))));
        assert!(matches!(run(&s(&["mint"])), Err(Fail::Usage(_))));
        assert!(matches!(run(&s(&["root"])), Err(Fail::Usage(_))));
        assert!(matches!(run(&s(&["card", "/x"])), Err(Fail::Usage(_))));
        assert!(matches!(
            run(&s(&["card", "/nonexistent/c", "not-a-node"])),
            Err(Fail::Usage(_))
        ));
        assert!(matches!(role_of("kms"), Err(Fail::Usage(_))));
        assert_eq!(role_of("lb"), Ok(ServiceRole::Lb));
        assert_eq!(role_of("storage"), Ok(ServiceRole::Storage));
    }

    #[test]
    fn the_run_file_is_read_as_serve_writes_it() {
        let text = format!(
            "listen=127.0.0.1:27470\nmember_id={}\nmember_public_key=04{}\ntrust_domain=dev-0123456789abcdef\n\
             ready=1\nfeed_cluster_id={}\nmode=development\nceremony=none\n",
            "ab".repeat(16),
            "cd".repeat(64),
            "ef".repeat(16)
        );
        let r = Run::parse(&text).unwrap();
        assert_eq!(r.addr, "127.0.0.1:27470".parse().unwrap());
        assert_eq!(r.member_id, [0xab; 16]);
        assert_eq!(r.member_public[0], 0x04);
        assert_eq!(r.member_public[1..], [0xcd; 64]);
        assert_eq!(r.trust_domain, "dev-0123456789abcdef");
        assert_eq!(r.feed_cluster_id, "ef".repeat(16));
        // a missing, repeated or malformed key is refused, never defaulted
        for bad in [
            text.replace("listen=", "lisen="),
            format!("{text}member_id={}\n", "ab".repeat(16)),
            text.replace(&"ab".repeat(16), &"ab".repeat(15)),
            text.replace("member_public_key=04", "member_public_key=4"),
        ] {
            assert!(matches!(Run::parse(&bad), Err(Fail::Run(_))), "{bad}");
        }
    }

    #[test]
    fn pem_is_rfc_7468_base64_in_64_column_lines() {
        let der: Vec<u8> = (0u8..=99).collect();
        let p = pem("CERTIFICATE", &der);
        let lines: Vec<&str> = p.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN CERTIFICATE-----"));
        assert_eq!(lines.last(), Some(&"-----END CERTIFICATE-----"));
        let body = &lines[1..lines.len() - 1];
        assert!(body[..body.len() - 1].iter().all(|l| l.len() == 64));
        // the independent decoder rustls ships reads it back to the same bytes
        use rustls::pki_types::pem::PemObject;
        let back = CertificateDer::from_pem_slice(p.as_bytes()).unwrap();
        assert_eq!(back.as_ref(), der.as_slice());
        // a padded tail: 1 and 2 bytes over a multiple of 3
        for n in [1usize, 2, 3, 47, 48, 49] {
            let d = vec![0xA5u8; n];
            let back = CertificateDer::from_pem_slice(pem("CERTIFICATE", &d).as_bytes()).unwrap();
            assert_eq!(back.as_ref(), d.as_slice(), "{n} bytes");
        }
    }

    #[test]
    fn der_signatures_become_fixed_r_s_that_verify() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
        let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref());
        // enough signatures that some r or s has a leading zero byte or a sign pad
        for i in 0u8..64 {
            let msg = [i; 7];
            let der = pair.sign(&rng, &msg).unwrap();
            let fixed = der_to_fixed(der.as_ref()).unwrap();
            public.verify(&msg, &fixed).unwrap();
        }
        assert_eq!(der_to_fixed(&[]), None);
        assert_eq!(der_to_fixed(&[0x30, 0x02, 0x05, 0x00]), None);
    }

    #[test]
    fn created_files_are_private_exclusive_and_removed_unless_kept() {
        let dir = std::env::temp_dir().join(format!("dvp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.key");
        write_new(&p, b"x").unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // O_EXCL: an existing path is refused and left as it was
        assert!(matches!(write_new(&p, b"y"), Err(Fail::Run(_))));
        assert_eq!(fs::read(&p).unwrap(), b"x");
        let q = dir.join("b.crt");
        {
            let c = Created(vec![p.clone(), q.clone()]);
            write_new(&q, b"z").unwrap();
            drop(c);
        }
        assert!(!p.exists() && !q.exists());
        let r = dir.join("c.cose");
        write_new(&r, b"k").unwrap();
        Created(vec![r.clone()]).keep();
        assert!(r.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_and_card_refuse_an_existing_path_and_a_card_names_its_dev_cluster() {
        let dir = std::env::temp_dir().join(format!("dvp-card-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // an existing root directory is never replaced
        assert!(matches!(root(&dir), Err(Fail::Run(_))));
        let node = NodeId::from_bytes([0x21; 16]).unwrap();
        let c = dir.join("card");
        // never a silent skip: a runner in an unmapped user namespace refuses every key store (SEAM-13 INV-ID-58), and
        // that fails here like any other refusal (the runners map a non-zero uid)
        let line = card(&c, &node.to_text()).unwrap_or_else(|e| panic!("card: {e:?}"));
        assert_eq!(line["node"], node.to_text());
        assert_eq!(line["cluster_hex"], "21".repeat(16));
        assert_eq!(
            line["association"],
            format!(
                "{} {} 1",
                node.to_text(),
                line["fingerprint"].as_str().unwrap()
            )
        );
        assert!(line["fingerprint"].as_str().unwrap().starts_with("nvfp1:"));
        let (n, rec) = card_record(&c).unwrap();
        assert_eq!((n, rec), (node, line));
        let opened = Card::open(&c).unwrap();
        assert_eq!(opened.node, node);
        assert!(opened.sign_fixed(b"m").is_some());
        // a second card in the same directory is refused
        assert!(matches!(card(&c, &node.to_text()), Err(Fail::Run(_))));
        fs::remove_dir_all(&dir).unwrap();
    }
}
