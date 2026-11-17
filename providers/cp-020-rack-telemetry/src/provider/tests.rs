//! WP-D3-21 slice 1, the provider half; slice 3 adds the management socket (the agent only, the mgmt family only)
//! and the agent's refusal on `nvpv.sock`.
//!
//! - The environment parse (each refusal is exit 78 naming its variable) and real sessions on a temporary Unix socket
//!   (HELLO carries `nv-stx.telemetry.v1` and the digest; another host account is refused while the loop goes on),
//!   copied from CP-023's tests. Socket activation of the real binary is `tests/main_activation.rs`.
//! - The `nv-stx.telemetry.v1` dispatch handler, [`ProviderState::handle`], the function `nvpv::serve` calls for
//!   every `DISPATCH` (rulings R6'-R9): checkpoints in, resumes out, every other method `ERR_FEATURE_PLANNED`, and
//!   the DENY halves (expired, forged, other-epoch and foreign-scope cursors reset; malformed bodies and non-NVTC
//!   bytes get `ERR_MALFORMED_MESSAGE` with no state change).

use super::*;

use std::collections::HashMap;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use nv_stx_extension_api::provider_channel::host::{
    FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NVTC_FLAG_LAST_SUBSET, NvtbFrame, NvtcFrame,
    ProducerBlock, Section, Unit,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

fn cfg_err(pairs: &[(&str, &str)]) -> EnvError {
    ProviderConfig::from_env(env(pairs)).expect_err("must be refused")
}

#[test]
fn the_environment_gives_the_digest_and_the_host_uid() {
    let cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
        (ENV_AGENT_UID, "1002"),
    ]))
    .unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(cfg.agent_uid, 1002);
    assert_eq!(cfg.release_digest[0], 0x01);
    assert_eq!(cfg.release_digest[31], 0xef);
    let hello = cfg.hello();
    assert_eq!(hello.families, [("nv-stx.telemetry.v1".to_owned(), 1, 0)]);
    assert_eq!(hello.release_digest, cfg.release_digest);
    assert_eq!(hello.service_identity_ref, "");
    // the management socket's HELLO lists only nv-stx.mgmt-handler.v1 (SEAM-16 §3.19.5)
    let mgmt = cfg.mgmt_hello();
    assert_eq!(mgmt.families, [("nv-stx.mgmt-handler.v1".to_owned(), 1, 0)]);
    assert_eq!(mgmt.release_digest, cfg.release_digest);
    assert_eq!(mgmt.service_identity_ref, "");
}

/// WP-D3-21 slice 3: `NVSTX_PROVIDER_AGENT_UID` is required, a decimal `u32`, and never the host's uid (the agent is
/// refused on `nvpv.sock`, CT-EXT-80); each refusal is exit 78 naming the variable, never the value.
#[test]
fn a_bad_or_shared_agent_uid_is_exit_78_naming_the_variable() {
    let base = [(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, "1001")];
    for bad in ["", "-1", "+5", " 5", "abc", "4294967296", "1.0"] {
        let e = cfg_err(&[base[0], base[1], (ENV_AGENT_UID, bad)]);
        assert_eq!((e.variable, e.exit_code()), (ENV_AGENT_UID, 78), "{bad:?}");
    }
    assert_eq!(cfg_err(&base).variable, ENV_AGENT_UID);
    // DENY: one account as both the nvpv host and the agent
    let e = cfg_err(&[base[0], base[1], (ENV_AGENT_UID, "1001")]);
    assert_eq!((e.variable, e.exit_code()), (ENV_AGENT_UID, 78));
    assert!(!e.to_string().contains("1001"), "{e}");
    // ALLOW (paired): any other decimal u32
    let ok = ProviderConfig::from_env(env(&[base[0], base[1], (ENV_AGENT_UID, "4294967295")]));
    assert_eq!(ok.map(|c| (c.host_uid, c.agent_uid)), Ok((1001, u32::MAX)));
}

#[test]
fn a_bad_digest_is_exit_78_naming_the_variable() {
    let upper = DIGEST_HEX.to_uppercase();
    let zero = "0".repeat(64);
    let short = &DIGEST_HEX[..62];
    let long = format!("{DIGEST_HEX}00");
    let nonhex = format!("{}g", &DIGEST_HEX[..63]);
    for bad in [
        zero.as_str(),
        upper.as_str(),
        short,
        long.as_str(),
        nonhex.as_str(),
        "",
    ] {
        let e = cfg_err(&[(ENV_RELEASE_DIGEST, bad), (ENV_HOST_UID, "1001")]);
        assert_eq!(e.variable, ENV_RELEASE_DIGEST, "{bad:?}");
        assert_eq!(e.exit_code(), 78);
        // the refusal names the variable, never the value
        assert!(e.to_string().starts_with(ENV_RELEASE_DIGEST));
        assert!(bad.is_empty() || !e.to_string().contains(bad));
    }
    assert_eq!(
        cfg_err(&[(ENV_HOST_UID, "1001")]).variable,
        ENV_RELEASE_DIGEST
    );
    assert_eq!(
        cfg_err(&[(ENV_RELEASE_DIGEST, &zero), (ENV_HOST_UID, "1")]).reason,
        "must not be all zero"
    );
}

#[test]
fn a_bad_host_uid_is_exit_78_naming_the_variable() {
    for bad in ["", "-1", "+5", " 5", "abc", "4294967296", "1.0"] {
        let e = cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX), (ENV_HOST_UID, bad)]);
        assert_eq!((e.variable, e.exit_code()), (ENV_HOST_UID, 78), "{bad:?}");
    }
    let e = cfg_err(&[(ENV_RELEASE_DIGEST, DIGEST_HEX)]);
    assert_eq!(e.variable, ENV_HOST_UID);
    let ok = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "4294967295"),
        (ENV_AGENT_UID, "0"),
    ]));
    assert_eq!(ok.map(|c| c.host_uid), Ok(u32::MAX));
}

// ---------------------------------------------------------------------------------------------------------------
// The nv-stx.telemetry.v1 dispatch handler
// ---------------------------------------------------------------------------------------------------------------

const KEY: [u8; 32] = [0x42; 32];
const EPOCH: u64 = 0x0102_0304_0506_0708;
const COLLECTOR: [u8; 16] = [0xc1; 16];
const SECOND: Duration = Duration::from_secs(1);

fn scope_a() -> Scope {
    Scope {
        tenant: [0x01; 16],
        namespace: [0x0a; 16],
    }
}

fn scope_b() -> Scope {
    Scope {
        tenant: [0x02; 16],
        namespace: [0x0b; 16],
    }
}

fn state() -> ProviderState {
    ProviderState::with_baseline(Baseline::new(&KEY, EPOCH, BaselineConfig::default()))
}

/// The producer of the collector's block in `s`, distinct per scope.
fn producer(s: &Scope) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = s.tenant[0];
    p[1] = s.namespace[0];
    p[15] = 1;
    p
}

fn sections(k: u64, scopes: &[Scope]) -> Vec<Section> {
    scopes
        .iter()
        .map(|s| Section {
            tenant_id: s.tenant,
            namespace_id: s.namespace,
            blocks: vec![ProducerBlock {
                producer_id: producer(s),
                boot_seq: 1,
                boot_nonce: 0x5eed,
                sample_seq: k,
                interval_start_wall_ns: 0,
                interval_end_wall_ns: 1_000_000_000,
                interval_len_us: 1_000_000,
                clock_uncert_us: 0,
                coverage: Coverage::Complete,
                clock_state: ClockState::Unqualified,
                flags: 0,
                missed_ticks: 0,
                entries: vec![Entry {
                    key: CounterKey {
                        src_ix: 0,
                        dst_ix: 1,
                        class: TrafficClass::EncodedChunkFetch,
                        purpose: TransferPurpose::Foreground,
                        transport: 0,
                        basis: ByteBasis::Payload,
                        level: KeyLevel::NodeEdge,
                    },
                    kind: EntryKind::CounterPair,
                    unit: Unit::Bytes,
                    aux: 0,
                    v1: (k + 1) * 1_000,
                    v2: k * 1_000,
                }],
            }],
        })
        .collect()
}

fn checkpoint(k: u64, scopes: &[Scope]) -> Vec<u8> {
    NvtcFrame {
        flags: NVTC_FLAG_LAST_SUBSET,
        collector_id: COLLECTOR,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        checkpoint_seq: k,
        topology_revision: 1,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 1_000_000_000,
        interval_len_us: 1_000_000,
        clock_uncert_us: 0,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(k, scopes),
    }
    .encode()
    .unwrap()
}

fn nvtb(k: u64, scopes: &[Scope]) -> Vec<u8> {
    NvtbFrame {
        flags: 0,
        collector_id: COLLECTOR,
        boot_seq: 1,
        boot_nonce: 0x0c01,
        batch_seq: k,
        shard_id: [0x5d; 16],
        assignment_generation: 1,
        topology_revision: 1,
        tick_wall_ns: 1_000_000_000,
        subset_index: 0,
        subset_count: 1,
        sections: sections(k, scopes),
    }
    .encode()
    .unwrap()
}

/// Sends checkpoints `ks` for `scopes` through the handler, interval `k` arriving at `t0 + (k - 1) s`; returns the
/// instant after the last interval's deadline.
fn feed(
    s: &mut ProviderState,
    t0: Instant,
    ks: std::ops::RangeInclusive<u64>,
    scopes: &[Scope],
) -> Instant {
    let mut last = t0;
    for k in ks {
        last = t0 + SECOND * u32::try_from(k - 1).unwrap();
        assert_eq!(
            s.handle(0, METHOD_CHECKPOINT, &checkpoint(k, scopes), last),
            Ok(Vec::new()),
            "checkpoint {k}"
        );
    }
    last + Duration::from_millis(500)
}

fn text(id: &[u8; 16], tenant: bool) -> String {
    if tenant {
        TenantId::from_bytes(*id).unwrap().to_text()
    } else {
        NamespaceId::from_bytes(*id).unwrap().to_text()
    }
}

fn resume_body(scope: &Scope, cursor: Option<&str>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "tenant": text(&scope.tenant, true),
        "namespace": text(&scope.namespace, false),
        "cursor": cursor,
    }))
    .unwrap()
}

fn resume(s: &mut ProviderState, scope: &Scope, cursor: Option<&str>, now: Instant) -> Value {
    let body = s
        .handle(0, METHOD_RESUME, &resume_body(scope, cursor), now)
        .expect("a resume answers with status \"\"");
    serde_json::from_slice(&body).unwrap()
}

fn entry_seqs(v: &Value) -> Vec<String> {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_str().unwrap().to_owned())
        .collect()
}

fn reset(reason: &str) -> Value {
    json!({"outcome": "reset", "reason": reason})
}

#[test]
fn every_other_method_answers_feature_planned() {
    let mut s = state();
    let now = Instant::now();
    for method in [0, 3, 4, 0x7fff, u16::MAX] {
        assert_eq!(
            s.handle(0, method, b"{}", now),
            Err("ERR_FEATURE_PLANNED"),
            "{method}"
        );
    }
    // a family index the host never negotiated (serve never calls it; the handler still answers planned)
    assert_eq!(
        s.handle(1, METHOD_CHECKPOINT, &checkpoint(1, &[scope_a()]), now),
        Err(NO_METHOD_STATUS)
    );
    assert_eq!(s.baseline().counters().accepted, 0);
}

#[test]
fn allow_checkpoints_are_ingested_and_a_valid_cursor_resumes_with_exactly_the_entries_after_it() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=3, &[scope_a()]);
    let first = resume(&mut s, &scope_a(), None, after);
    assert_eq!(first["outcome"], "resumed");
    assert_eq!(entry_seqs(&first), ["1", "2", "3"]);
    assert_eq!(
        (first["from_seq"].as_str(), first["to_seq"].as_str()),
        (Some("1"), Some("3"))
    );
    let cursor = first["next_cursor"].as_str().unwrap().to_owned();
    assert_eq!(cursor, s.baseline().cursor(&scope_a(), 4));
    // the compact entry form: one edge, a complete 1000 B/s rate
    let edge = &first["entries"][2]["edges"][0];
    assert_eq!(
        (edge["r"].as_str(), edge["v"].as_str(), edge["q"].as_str()),
        (Some("1000"), Some("4000"), Some("complete"))
    );
    let after = feed(&mut s, t0, 4..=5, &[scope_a()]);
    let next = resume(&mut s, &scope_a(), Some(&cursor), after);
    assert_eq!(next["outcome"], "resumed");
    assert_eq!(entry_seqs(&next), ["4", "5"]);
    assert_eq!(next["to_seq"], "5");
    assert_eq!(
        next["next_cursor"].as_str(),
        Some(s.baseline().cursor(&scope_a(), 6).as_str())
    );
}

#[test]
fn deny_an_expired_cursor_resets_expired() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=1, &[scope_a()]);
    let early = resume(&mut s, &scope_a(), None, after)["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let after = feed(&mut s, t0, 2..=70, &[scope_a()]);
    assert_eq!(
        resume(&mut s, &scope_a(), Some(&early), after),
        reset("expired")
    );
}

#[test]
fn deny_forged_garbage_and_other_epoch_cursors_reset_snapshot_required() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=3, &[scope_a()]);
    let good = s.baseline().cursor(&scope_a(), 2);
    // PRESERVE: the genuine cursor resumes
    assert_eq!(
        entry_seqs(&resume(&mut s, &scope_a(), Some(&good), after)),
        ["2", "3"]
    );
    let mut forged = good.clone().into_bytes();
    let last = forged.len() - 1;
    forged[last] = if forged[last] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    let other_epoch =
        Baseline::new(&KEY, EPOCH ^ 1, BaselineConfig::default()).cursor(&scope_a(), 2);
    for c in [forged.as_str(), other_epoch.as_str(), "garbage", "c1.", ""] {
        assert_eq!(
            resume(&mut s, &scope_a(), Some(c), after),
            reset("snapshot_required"),
            "{c:?}"
        );
    }
}

#[test]
fn deny_scope_b_presenting_scope_a_cursor_resets_with_none_of_a_entries() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=3, &[scope_a(), scope_b()]);
    let a_cursor = s.baseline().cursor(&scope_a(), 1);
    // DENY: the host names scope B (its caller's authorization); A's cursor does not carry it into A
    let denied = resume(&mut s, &scope_b(), Some(&a_cursor), after);
    assert_eq!(denied, reset("snapshot_required"));
    // PRESERVE: A resumes with its entries
    let allowed = resume(&mut s, &scope_a(), Some(&a_cursor), after);
    assert_eq!(entry_seqs(&allowed), ["1", "2", "3"]);
}

#[test]
fn deny_malformed_resume_bodies_and_non_nvtc_bytes_get_the_invalid_code_with_no_state_change() {
    let t0 = Instant::now();
    let mut s = state();
    let now = feed(&mut s, t0, 1..=2, &[scope_a()]);
    // settle every interval due at `now`, so the comparisons below see only what the bad bodies could change
    s.handle(0, 0, b"", now).unwrap_err();
    let snapshot = |s: &ProviderState| {
        let b = s.baseline();
        (b.counters(), b.pending(), b.retained(&scope_a()))
    };
    let before = snapshot(&s);
    let tn = text(&[0x01; 16], true);
    let ns = text(&[0x0a; 16], false);
    let bad_resumes: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        b"".to_vec(),
        b"[]".to_vec(),
        format!(r#"{{"tenant":"{tn}","namespace":"{ns}"}}"#).into_bytes(),
        format!(r#"{{"tenant":"{tn}","namespace":"{ns}","cursor":null,"extra":1}}"#).into_bytes(),
        format!(r#"{{"tenant":"{tn}","namespace":"{ns}","cursor":7}}"#).into_bytes(),
        format!(r#"{{"tenant":"{ns}","namespace":"{ns}","cursor":null}}"#).into_bytes(),
        format!(r#"{{"tenant":"{tn}","namespace":"{}","cursor":null}}"#, ns.to_uppercase()).into_bytes(),
        format!(r#"{{"tenant":"{tn}","namespace":"{ns}","cursor":null}} trailing"#).into_bytes(),
        br#"{"tenant":"tn_00000000000000000000000000","namespace":"ns_00000000000000000000000000","cursor":null}"#
            .to_vec(),
    ];
    for body in &bad_resumes {
        assert_eq!(
            s.handle(0, METHOD_RESUME, body, now),
            Err("ERR_MALFORMED_MESSAGE"),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    let mut corrupt = checkpoint(3, &[scope_a()]);
    corrupt[5] = 0x80; // a reserved NVTC flag bit
    let fast = nvtb(3, &[scope_a()]);
    for bytes in [fast, b"NVTF garbage".to_vec(), b"x".to_vec(), corrupt] {
        let got = s.handle(0, METHOD_CHECKPOINT, &bytes, now);
        assert_eq!(got, Err(INVALID_STATUS));
    }
    let after = snapshot(&s);
    // nothing changed but the refusal counters
    assert_eq!((after.1, after.2), (before.1, before.2));
    assert_eq!(after.0.accepted, before.0.accepted);
    assert_eq!(after.0.closed_intervals, before.0.closed_intervals);
    assert_eq!(after.0.refused_not_nvtc, before.0.refused_not_nvtc + 4);
    let fast_refused = after.0.refused_fast_frames - before.0.refused_fast_frames;
    assert_eq!(fast_refused, 2);
    // PRESERVE: a well-formed resume still answers
    assert_eq!(resume(&mut s, &scope_a(), None, now)["outcome"], "resumed");
}

#[test]
fn a_restarted_provider_draws_a_fresh_epoch_so_old_cursors_reset() {
    let a = ProviderState::start(BaselineConfig::default()).unwrap();
    let mut b = ProviderState::start(BaselineConfig::default()).unwrap();
    assert_ne!(a.baseline().epoch(), b.baseline().epoch());
    let old = a.baseline().cursor(&scope_a(), 0);
    assert_eq!(
        resume(&mut b, &scope_a(), Some(&old), Instant::now()),
        reset("snapshot_required")
    );
}

/// [`checkpoint`] with `n` distinct counters in `scope`'s one block: a view of `n` edges.
fn wide_checkpoint(k: u64, scope: &Scope, n: u16) -> Vec<u8> {
    let mut f = NvtcFrame::decode(&checkpoint(k, &[*scope])).unwrap();
    let e = f.sections[0].blocks[0].entries[0];
    f.sections[0].blocks[0].entries = (0..n)
        .map(|i| Entry {
            key: CounterKey { src_ix: i, ..e.key },
            ..e
        })
        .collect();
    f.encode().unwrap()
}

#[test]
fn s1_each_resume_reply_is_one_page_within_reply_budget_and_more_walks_the_rest() {
    use crate::baseline::{REPLY_BUDGET, REPLY_ENVELOPE};
    let t0 = Instant::now();
    let mut s = state();
    let a = scope_a();
    let mut last = t0;
    for k in 1..=6u64 {
        last = t0 + SECOND * u32::try_from(k - 1).unwrap();
        assert_eq!(
            s.handle(0, METHOD_CHECKPOINT, &wide_checkpoint(k, &a, 1024), last),
            Ok(Vec::new()),
            "checkpoint {k}"
        );
    }
    let after = last + Duration::from_millis(500);
    let mut cursor: Option<String> = None;
    let mut got: Vec<String> = Vec::new();
    let mut pages = 0;
    loop {
        let body = s
            .handle(0, METHOD_RESUME, &resume_body(&a, cursor.as_deref()), after)
            .expect("a resume of a valid cursor answers with status \"\"");
        pages += 1;
        assert!(
            body.len() <= REPLY_BUDGET,
            "page {pages}: {} bytes",
            body.len()
        );
        let v: Value = serde_json::from_slice(&body).unwrap();
        let entries = serde_json::to_vec(&v["entries"]).unwrap().len();
        assert!(
            body.len() - entries <= REPLY_ENVELOPE,
            "page {pages}: envelope {}",
            body.len() - entries
        );
        got.extend(entry_seqs(&v));
        match v["more"].as_bool() {
            Some(true) => cursor = Some(v["next_cursor"].as_str().unwrap().to_owned()),
            Some(false) => break,
            None => panic!("a resumed reply carries \"more\": {v}"),
        }
        assert!(pages < 20, "paging must end");
    }
    assert!(
        pages >= 3,
        "six 1024-edge views span several pages ({pages})"
    );
    assert_eq!(got, ["1", "2", "3", "4", "5", "6"]);
}

// ---------------------------------------------------------------------------------------------------------------
// Sessions on a real socket
// ---------------------------------------------------------------------------------------------------------------

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under the system temp dir (short, so the socket path fits `sun_path`).
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "cp020-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Everything the provider sends until it goes quiet for `quiet` or closes.
fn drain(s: &mut UnixStream, quiet: Duration) -> Vec<u8> {
    s.set_read_timeout(Some(quiet)).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    out
}

/// Whether the peer closed without sending anything more.
fn closed(s: &mut UnixStream) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut b = [0u8; 1];
    matches!(s.read(&mut b), Ok(0))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

struct Running {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Running {
    fn start(tag: &str, cfg: ProviderConfig) -> Self {
        let d = tmp(tag);
        let path = d.join("nvpv.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut st = state();
            serve_listener(&listener, &cfg, &mut st, &s)
        });
        Self {
            path,
            stop,
            thread: Some(thread),
        }
    }

    /// The management loop ([`serve_mgmt_listener`]) on its own `mgmt.sock`.
    fn start_mgmt(tag: &str, cfg: ProviderConfig) -> Self {
        let d = tmp(tag);
        let path = d.join("mgmt.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::spawn(move || serve_mgmt_listener(&listener, &cfg, &s));
        Self {
            path,
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the loop (flag, then one wake-up connection) and returns its session count.
    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.thread.take().unwrap().join().unwrap()
    }
}

/// This test process's uid: the owner of a directory it just created.
fn own_uid() -> u32 {
    std::fs::metadata(tmp("uid")).unwrap().uid()
}

/// The nvpv host is `host_uid`; the agent is another account.
fn test_cfg(host_uid: u32) -> ProviderConfig {
    roles_cfg(host_uid, host_uid.wrapping_add(1))
}

/// The nvpv host is `host_uid` and the agent `agent_uid`.
fn roles_cfg(host_uid: u32, agent_uid: u32) -> ProviderConfig {
    let mut cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "0"),
        (ENV_AGENT_UID, "1"),
    ]))
    .unwrap();
    cfg.host_uid = host_uid;
    cfg.agent_uid = agent_uid;
    cfg
}

fn mgmt_expectation(cfg: &ProviderConfig, peer: u32) -> ProviderExpectation {
    ProviderExpectation {
        admitted_digest: cfg.release_digest,
        families: vec![FamilyRef {
            id: MGMT_FAMILY.0.to_owned(),
            major: MGMT_FAMILY.1,
        }],
        peer_uid: Some(peer),
    }
}

/// WP-D3-21 slice 3 (CT-EXT-80, the provider half). DENY: with this test's account as the agent and another as the
/// nvpv host, a session on `nvpv.sock` from the agent's account gets no byte. ALLOW (paired, same configuration): the
/// agent's account on `mgmt.sock` completes the exclusive management handshake (the HELLO lists only
/// `nv-stx.mgmt-handler.v1`, never the telemetry family), and every management DISPATCH is `ERR_FEATURE_PLANNED`.
#[test]
fn the_agent_is_refused_on_nvpv_and_served_only_the_mgmt_family_on_mgmt() {
    use nv_stx_extension_api::provider_channel::host::DispatchIds;
    let me = own_uid();
    let cfg = roles_cfg(me.wrapping_add(1), me);
    let nvpv = Running::start("agent-nvpv", cfg.clone());
    for _ in 0..2 {
        let mut agent = UnixStream::connect(&nvpv.path).unwrap();
        assert!(closed(&mut agent), "the agent on nvpv.sock gets no bytes");
    }
    assert_eq!(
        nvpv.finish(),
        2,
        "not vacuous: both sessions reached the loop"
    );
    let mgmt = Running::start_mgmt("agent-mgmt", cfg.clone());
    // the raw HELLO: the mgmt family and the digest, and no telemetry family
    let mut raw = UnixStream::connect(&mgmt.path).unwrap();
    let hello = drain(&mut raw, Duration::from_millis(500));
    assert!(contains(&hello, &cfg.release_digest));
    assert!(contains(&hello, b"nv-stx.mgmt-handler.v1"));
    assert!(!contains(&hello, b"nv-stx.telemetry.v1"));
    drop(raw);
    let expect = mgmt_expectation(&cfg, me);
    // SEAM-16 INV-EXT-80: an account check reads credentials only from a stream dialled with SO_PASSCRED
    let dialled = HostSession::dial(&mgmt.path).unwrap();
    let mut s =
        HostSession::handshake_exclusive_dialled(dialled, &expect, Timeouts::default()).unwrap();
    assert!(s.accepts(0));
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: 9 }, [0x3C; 32]).unwrap();
    for method in [1, 2, 0x7FFF] {
        let reply = s
            .dispatch(0, method, b"{}", Duration::from_secs(5), &ids)
            .unwrap();
        assert_eq!(reply.status, NO_METHOD_STATUS, "method {method}");
        assert!(reply.body.is_empty());
    }
    s.shutdown(Duration::from_secs(5)).unwrap();
    assert_eq!(mgmt.finish(), 2);
}

/// WP-D3-21 slice 3 (CT-EXT-80: "nv-stx-lb is refused on `mgmt.sock`"). DENY: with this test's account as the nvpv
/// host (lb) and another as the agent, a session on `mgmt.sock` gets no byte, and the loop goes on. ALLOW (paired,
/// same configuration): the host's account on `nvpv.sock` gets the telemetry HELLO.
#[test]
fn a_non_agent_account_is_refused_on_mgmt_and_the_loop_goes_on() {
    let me = own_uid();
    let cfg = roles_cfg(me, me.wrapping_add(1));
    let mgmt = Running::start_mgmt("host-mgmt", cfg.clone());
    for _ in 0..2 {
        let mut host = UnixStream::connect(&mgmt.path).unwrap();
        assert!(
            closed(&mut host),
            "a non-agent account on mgmt.sock gets no bytes"
        );
    }
    assert_eq!(mgmt.finish(), 2);
    let nvpv = Running::start("host-nvpv", cfg);
    let mut host = UnixStream::connect(&nvpv.path).unwrap();
    let hello = drain(&mut host, Duration::from_millis(500));
    assert!(contains(&hello, b"nv-stx.telemetry.v1"));
    assert!(!contains(&hello, b"nv-stx.mgmt-handler.v1"));
    drop(host);
    assert_eq!(nvpv.finish(), 1);
}

#[test]
fn hello_carries_the_telemetry_family_and_digest_and_a_host_disconnect_is_survived() {
    let cfg = test_cfg(own_uid());
    let digest = cfg.release_digest;
    let p = Running::start("hello", cfg);
    for round in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        let hello = drain(&mut host, Duration::from_millis(500));
        assert!(contains(&hello, &digest), "round {round}: digest in HELLO");
        assert!(
            contains(&hello, b"nv-stx.telemetry.v1"),
            "round {round}: family in HELLO"
        );
        drop(host);
    }
    assert_eq!(p.finish(), 2);
}

#[test]
fn another_host_account_is_refused_and_the_loop_goes_on() {
    // DENY: the expected host is another account than this test's
    let p = Running::start("wronguid", test_cfg(own_uid().wrapping_add(1)));
    for _ in 0..2 {
        let mut host = UnixStream::connect(&p.path).unwrap();
        assert!(closed(&mut host), "a refused host gets no bytes");
    }
    assert_eq!(p.finish(), 2);
    // ALLOW (paired): the same loop with this test's own uid sends HELLO
    let p = Running::start("rightuid", test_cfg(own_uid()));
    let mut host = UnixStream::connect(&p.path).unwrap();
    assert!(!drain(&mut host, Duration::from_millis(500)).is_empty());
    drop(host);
    assert_eq!(p.finish(), 1);
}

/// `supervise_loops` on a thread, its answer awaited for at most 10 s (a supervisor that ignores the ended loop
/// would otherwise block the test for ever). `blocked` is a loop that runs until the test ends.
fn supervised(
    nvpv: impl FnOnce() + Send + 'static,
    mgmt: impl FnOnce() + Send + 'static,
) -> LoopsEnded {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(supervise_loops(nvpv, mgmt));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("supervise_loops did not return after a loop ended")
}

/// A loop that runs until its sender is dropped (at the end of the test).
fn blocked() -> (std::sync::mpsc::Sender<()>, impl FnOnce() + Send + 'static) {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    (tx, move || {
        let _ = rx.recv();
    })
}

/// Review LOW4: a management loop that ends or panics while `nvpv` still serves takes the process down with
/// `EX_SOFTWARE` (`Failed`), so systemd restarts it; it is never left serving `nvpv` alone. PRESERVE: the `nvpv`
/// loop returning (its stop flag) while management runs is still a clean exit, and an `nvpv` panic is `Failed`.
#[test]
fn a_management_loop_that_ends_or_panics_fails_the_process() {
    let (_keep, nvpv) = blocked();
    assert_eq!(
        supervised(nvpv, || {}),
        LoopsEnded::Failed("the management loop ended")
    );
    let (_keep, nvpv) = blocked();
    assert_eq!(
        supervised(nvpv, || panic!("mgmt loop")),
        LoopsEnded::Failed("the management loop panicked")
    );
    let (_keep, mgmt) = blocked();
    assert_eq!(supervised(|| {}, mgmt), LoopsEnded::NvpvStopped);
    let (_keep, mgmt) = blocked();
    assert_eq!(
        supervised(|| panic!("nvpv loop"), mgmt),
        LoopsEnded::Failed("the nvpv loop panicked")
    );
}

// S4.21: the racks snapshot on the management session ([`mgmt_handle`]).

/// A routed racks snapshot request for `chain` (raw scope refs) with `body`.
fn racks_route(chain: Vec<nv_stx_mgmt_api::dispatch::ScopeRef>, body: &[u8]) -> Vec<u8> {
    prost::Message::encode_to_vec(&nv_stx_mgmt_api::dispatch::DispatchRequest {
        request_id: vec![0x16; 16],
        operation: RACKS_SNAPSHOT_OPERATION.to_owned(),
        target_chain: chain,
        body: body.to_vec(),
        deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
        ..Default::default()
    })
}

fn chain_of(s: &Scope) -> Vec<nv_stx_mgmt_api::dispatch::ScopeRef> {
    use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
    vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: s.tenant.to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: s.namespace.to_vec(),
        },
    ]
}

/// The snapshot document of one routed answer.
fn snapshot(st: &SharedState, request: &[u8], now: Instant) -> Value {
    let encoded =
        mgmt_handle(st, 0, nv_stx_mgmt_api::dispatch::METHOD_ROUTE, request, now).unwrap();
    let r = nv_stx_mgmt_api::dispatch::decode_response(&encoded).unwrap();
    assert_eq!(r.status, 200);
    assert!(r.audit_ref.is_empty() && r.etag_revision.is_none());
    serde_json::from_slice(&r.body).unwrap()
}

/// S4.21: an empty ring is a valid snapshot that says what it does not hold: no view, no retained range, and every
/// section CP-020 has no source for `unavailable` with a reason, never an empty list.
#[test]
fn s421_an_empty_ring_is_a_valid_snapshot_with_honest_absences() {
    let st: SharedState = Arc::new(Mutex::new(state()));
    let v = snapshot(&st, &racks_route(chain_of(&scope_a()), b""), Instant::now());
    assert_eq!(v["schema"], SNAPSHOT_SCHEMA);
    assert_eq!(v["scope"]["tenant_id"], text(&scope_a().tenant, true));
    assert_eq!(
        v["scope"]["namespace_id"],
        text(&scope_a().namespace, false)
    );
    assert_eq!(v["baseline_epoch"], format!("{EPOCH:016x}"));
    assert_eq!(v["retained"], Value::Null);
    assert_eq!(v["view"], Value::Null);
    assert_eq!(v["generated_at"], Value::Null);
    assert_eq!(v["clock"], json!({"state": "unavailable"}));
    for section in [
        "topology",
        "dictionary",
        "assignment",
        "placement",
        "publishers",
    ] {
        assert_eq!(v[section]["state"], "unavailable", "{section}");
        assert!(v[section]["reason"].is_string(), "{section}");
    }
    // the cursor is this scope's own and resumes with nothing missed
    let c = v["cursor"].as_str().unwrap().to_owned();
    let mut guard = st.lock().unwrap();
    let r = resume(&mut guard, &scope_a(), Some(&c), Instant::now());
    assert_eq!(r["outcome"], "resumed");
    assert!(entry_seqs(&r).is_empty());
}

/// S4.21: after closed intervals, the snapshot's view is the newest retained entry, its range the ring's, and its
/// cursor resumes after it; another scope's activity never shows (SEAM-18 INV-TEL-09).
#[test]
fn s421_a_snapshot_shows_the_newest_closed_interval_of_its_own_scope_only() {
    let mut s = state();
    let t0 = Instant::now();
    let after = feed(&mut s, t0, 1..=4, &[scope_a()]);
    let st: SharedState = Arc::new(Mutex::new(s));
    let later = after + SECOND * 5;
    let v = snapshot(&st, &racks_route(chain_of(&scope_a()), b""), later);
    let to = v["retained"]["to_seq"].as_str().unwrap().to_owned();
    assert_eq!(v["view"]["seq"].as_str().unwrap(), to);
    // the independent read: the plain resume from the start, whose last entry is the newest retained interval
    let all = resume(&mut st.lock().unwrap(), &scope_a(), None, later);
    assert_eq!(all["more"], false);
    assert_eq!(
        &v["view"],
        all["entries"].as_array().unwrap().last().unwrap()
    );
    assert_eq!(
        v["retained"]["seconds"].as_u64().unwrap(),
        to.parse::<u64>().unwrap()
            - v["retained"]["from_seq"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
            + 1
    );
    let c = v["cursor"].as_str().unwrap().to_owned();
    let r = resume(&mut st.lock().unwrap(), &scope_a(), Some(&c), later);
    assert!(
        entry_seqs(&r).is_empty(),
        "the cursor is past the newest entry: {r}"
    );
    // scope B saw nothing: no view, no range
    let b = snapshot(&st, &racks_route(chain_of(&scope_b()), b""), later);
    assert_eq!(
        (b["view"].clone(), b["retained"].clone()),
        (Value::Null, Value::Null)
    );
}

/// S4.21 DENY: the scope comes from the target chain only. A body naming another scope is ignored; a chain that is
/// not exactly `[tenant, namespace]`, a zero ID or a body that does not decode is `ERR_MALFORMED_MESSAGE`; another
/// operation or method is planned.
#[test]
fn s421_the_scope_is_the_chain_only_and_a_bad_chain_or_request_is_refused() {
    use nv_stx_mgmt_api::dispatch::{METHOD_ROUTE, ScopeKind, ScopeRef};
    let mut s = state();
    let after = feed(&mut s, Instant::now(), 1..=3, &[scope_b()]);
    let st: SharedState = Arc::new(Mutex::new(s));
    let smuggled = serde_json::to_vec(&json!({
        "tenant_id": text(&scope_b().tenant, true),
        "namespace_id": text(&scope_b().namespace, false),
    }))
    .unwrap();
    let v = snapshot(&st, &racks_route(chain_of(&scope_a()), &smuggled), after);
    assert_eq!(
        v["scope"]["namespace_id"],
        text(&scope_a().namespace, false)
    );
    assert_eq!(
        v["view"],
        Value::Null,
        "scope B's data never answers scope A's chain"
    );
    // PRESERVE: scope B's own chain sees its data
    let b = snapshot(&st, &racks_route(chain_of(&scope_b()), b""), after);
    assert!(b["view"].is_object());
    let tenant_only = vec![chain_of(&scope_a()).remove(0)];
    let swapped: Vec<ScopeRef> = chain_of(&scope_a()).into_iter().rev().collect();
    let zero = vec![
        ScopeRef {
            kind: ScopeKind::Tenant as i32,
            id: scope_a().tenant.to_vec(),
        },
        ScopeRef {
            kind: ScopeKind::Namespace as i32,
            id: vec![0; 16],
        },
    ];
    let mut three = chain_of(&scope_a());
    three.push(chain_of(&scope_b()).remove(1));
    for chain in [Vec::new(), tenant_only, swapped, zero, three] {
        assert_eq!(
            mgmt_handle(
                &st,
                0,
                METHOD_ROUTE,
                &racks_route(chain.clone(), b""),
                after
            ),
            Err(INVALID_STATUS),
            "{chain:?}"
        );
    }
    assert_eq!(
        mgmt_handle(&st, 0, METHOD_ROUTE, b"\xff\xff", after),
        Err(INVALID_STATUS)
    );
    let mut other =
        nv_stx_mgmt_api::dispatch::decode_request(&racks_route(chain_of(&scope_a()), b"")).unwrap();
    other.operation = "namespaces.security_profile.update".to_owned();
    let other = prost::Message::encode_to_vec(&other);
    assert_eq!(
        mgmt_handle(&st, 0, METHOD_ROUTE, &other, after),
        Err(NO_METHOD_STATUS)
    );
    for (family, method) in [(0, 2), (0, 0x0101), (1, METHOD_ROUTE)] {
        assert_eq!(
            mgmt_handle(
                &st,
                family,
                method,
                &racks_route(chain_of(&scope_a()), b""),
                after
            ),
            Err(NO_METHOD_STATUS)
        );
    }
}

// S4.21 stream: one page of the racks SSE per routed dispatch ([`mgmt_handle`], [`ProviderState::racks_stream_page`]).

/// A routed racks stream request for `chain` with `body`.
fn stream_route(chain: Vec<nv_stx_mgmt_api::dispatch::ScopeRef>, body: &[u8]) -> Vec<u8> {
    let mut r = nv_stx_mgmt_api::dispatch::decode_request(&racks_route(chain, body)).unwrap();
    r.operation = RACKS_STREAM_OPERATION.to_owned();
    prost::Message::encode_to_vec(&r)
}

fn cursor_body(cursor: Option<&str>) -> Vec<u8> {
    serde_json::to_vec(&json!({ "cursor": cursor })).unwrap()
}

/// The stream page of one routed answer for `scope`'s chain from `cursor`.
fn page(st: &SharedState, scope: &Scope, cursor: Option<&str>, now: Instant) -> Value {
    snapshot(
        st,
        &stream_route(chain_of(scope), &cursor_body(cursor)),
        now,
    )
}

fn page_seqs(v: &Value) -> Vec<String> {
    v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_str().unwrap().to_owned())
        .collect()
}

/// S4.21 stream ALLOW: from `null` the page is the retained ring from its start; each entry carries its view and the
/// cursor that resumes AFTER it (checked against the plain resume, the independent read), the last entry's equal to
/// `next_cursor`; resuming with an entry's cursor returns exactly the entries after it, and new intervals arrive on the
/// next page from `next_cursor`.
#[test]
fn s421_stream_page_carries_each_entrys_resume_cursor() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=3, &[scope_a()]);
    let st: SharedState = Arc::new(Mutex::new(s));
    let v = page(&st, &scope_a(), None, after);
    assert_eq!(v["outcome"], "resumed");
    assert_eq!(v["baseline_epoch"], format!("{EPOCH:016x}"));
    assert_eq!(page_seqs(&v), ["1", "2", "3"]);
    assert_eq!(
        v["retained"],
        json!({"from_seq": "1", "to_seq": "3"}),
        "{v}"
    );
    assert_eq!(v["more"], false);
    let entries = v["entries"].as_array().unwrap().clone();
    let plain = resume(&mut st.lock().unwrap(), &scope_a(), None, after);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(
            e["view"], plain["entries"][i],
            "the view is the ring's entry"
        );
        assert_eq!(e["view"]["seq"], e["seq"]);
        let rest = resume(
            &mut st.lock().unwrap(),
            &scope_a(),
            e["cursor"].as_str(),
            after,
        );
        assert_eq!(rest["outcome"], "resumed");
        let want: Vec<String> = entries[i + 1..]
            .iter()
            .map(|x| x["seq"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(entry_seqs(&rest), want, "after entry {i}");
    }
    assert_eq!(entries[2]["cursor"], v["next_cursor"]);
    // the agent's next tick: new intervals only
    let later = feed(&mut st.lock().unwrap(), t0, 4..=5, &[scope_a()]);
    let next = page(&st, &scope_a(), v["next_cursor"].as_str(), later);
    assert_eq!(page_seqs(&next), ["4", "5"]);
    // an idle tick: nothing new, the cursor moves with the baseline
    let idle = page(&st, &scope_a(), next["next_cursor"].as_str(), later);
    assert_eq!(
        (page_seqs(&idle).len(), idle["more"].clone()),
        (0, json!(false))
    );
}

/// S4.21 stream DENY: a cursor of another scope, a forged, garbled or other-epoch cursor and an expired one are a
/// typed reset with `snapshot_required: true`, carrying none of the other scope's entries. PRESERVE: the scope's own
/// cursor resumes.
#[test]
fn s421_stream_resets_a_foreign_garbled_or_expired_cursor() {
    let t0 = Instant::now();
    let mut s = state();
    let after = feed(&mut s, t0, 1..=3, &[scope_a(), scope_b()]);
    let a_cursor = s.baseline().cursor(&scope_a(), 2);
    let other_epoch =
        Baseline::new(&KEY, EPOCH ^ 1, BaselineConfig::default()).cursor(&scope_a(), 2);
    let st: SharedState = Arc::new(Mutex::new(s));
    let reset = |reason: &str| {
        json!({"outcome": "reset", "reason": reason, "baseline_epoch": format!("{EPOCH:016x}"),
               "snapshot_required": true})
    };
    // DENY: scope B's chain presenting A's cursor
    assert_eq!(
        page(&st, &scope_b(), Some(&a_cursor), after),
        reset("snapshot_required")
    );
    for c in [other_epoch.as_str(), "garbage", "c1.", ""] {
        assert_eq!(
            page(&st, &scope_a(), Some(c), after),
            reset("snapshot_required"),
            "{c:?}"
        );
    }
    // PRESERVE: A's own cursor
    assert_eq!(
        page_seqs(&page(&st, &scope_a(), Some(&a_cursor), after)),
        ["2", "3"]
    );
    // DENY: expired after the ring moved a window on
    let later = feed(&mut st.lock().unwrap(), t0, 4..=70, &[scope_a()]);
    assert_eq!(
        page(&st, &scope_a(), Some(&a_cursor), later),
        reset("expired")
    );
}

/// S4.21 stream DENY: the scope is the chain's only (a body or cursor naming scope B never reaches B's entries); the
/// body is exactly `{"cursor": string|null}`, and anything else, or a bad chain, is `ERR_MALFORMED_MESSAGE` with no
/// page. PRESERVE: B's own chain sees B's entries.
#[test]
fn s421_stream_scope_is_the_chain_and_a_bad_body_is_refused() {
    use nv_stx_mgmt_api::dispatch::METHOD_ROUTE;
    let mut s = state();
    let after = feed(&mut s, Instant::now(), 1..=3, &[scope_b()]);
    let b_cursor = s.baseline().cursor(&scope_b(), 1);
    let st: SharedState = Arc::new(Mutex::new(s));
    let a = page(&st, &scope_a(), None, after);
    assert_eq!(a["outcome"], "resumed");
    assert!(
        page_seqs(&a).is_empty(),
        "scope B's data never answers A's chain: {a}"
    );
    assert_eq!(
        page(&st, &scope_a(), Some(&b_cursor), after)["outcome"],
        "reset"
    );
    assert_eq!(
        page_seqs(&page(&st, &scope_b(), None, after)),
        ["1", "2", "3"]
    );
    let smuggled = serde_json::to_vec(&json!({
        "cursor": null,
        "tenant": text(&scope_b().tenant, true),
        "namespace": text(&scope_b().namespace, false),
    }))
    .unwrap();
    for body in [
        smuggled.as_slice(),
        b"",
        b"{}",
        b"null",
        b"[]",
        br#"{"cursor":1}"#,
        br#"{"cursor":{}}"#,
        br#"{"from":null}"#,
        b"\xff",
    ] {
        assert_eq!(
            mgmt_handle(
                &st,
                0,
                METHOD_ROUTE,
                &stream_route(chain_of(&scope_a()), body),
                after
            ),
            Err(INVALID_STATUS),
            "{:?}",
            String::from_utf8_lossy(body)
        );
    }
    let tenant_only = vec![chain_of(&scope_a()).remove(0)];
    assert_eq!(
        mgmt_handle(
            &st,
            0,
            METHOD_ROUTE,
            &stream_route(tenant_only, &cursor_body(None)),
            after
        ),
        Err(INVALID_STATUS)
    );
}
