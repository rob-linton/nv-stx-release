//! `nv-stx-cp-003-bulk-jobs`: the CP-003 bulk-jobs bucket plugin (S4.24, WP-D3-24 slice 1: a bulk delete over one
//! catalog snapshot, with page checkpoints, resume under the job's delete cursor and one outcome line per key). It
//! depends only on the public SDK (SEAM-16 INV-EXT-58).
//!
//! **What it does.** An authorised jobs request (`job.requested`, `POST N/jobs`, `nv-stxctl job reprocess`) on one
//! version of a request object runs [`bulk_delete`]: it opens one catalog snapshot of the job's own bucket (0x0010,
//! `catalog.snapshot`; the host chooses the bucket, the worker never names it), pages it in key order, and proposes
//! deleting (0x000E, `mutation.propose:delete`) every object whose key starts with the binding's `prefix`, one at a
//! time, in strictly ascending key order. Never proposed: a key outside the prefix, the request object itself, and
//! anything under the generated prefix `.nvstx-derived/` (this job's own outputs and every other derived object). A
//! proposal is only a proposal (SEAM-16 INV-EXT-26): the host deletes exactly the version this snapshot served, only
//! while it is still the key's current one, after rechecking legal hold, retention, the job's fence and its grant; a
//! key the snapshot never served, or one written since, answers absent and stays.
//!
//! **Settings.** `prefix` (required, non-empty, never under `.nvstx-derived/`) and `max_keys` (optional, 1 to 10 000,
//! default 1000), the most keys one invocation proposes. Settings the worker cannot use delete nothing.
//!
//! **Output.** The job's one derived output (0x0003-0x0005, `derived.create`, under the destination grant the host
//! names), at `.nvstx-derived/cp-003/<request key>/v<seq>.bulk-delete.jsonl`, JSON Lines (`application/x-ndjson`), each
//! line an RFC 8785 object (members in code-unit order):
//!
//! - one line per proposed key, in proposal order: `{"key":..,"outcome":"deleted"|"absent"}`, or
//!   `{"code":..,"key":..,"outcome":"refused"}` with the refusal's registered code (a code that is not a plain token is
//!   written `unrecognised`); a key that is not UTF-8 is written `"key_hex"` (lowercase hex) instead of `"key"`;
//! - one final summary line: `{"absent":n,"complete":bool,"deleted":n,"format":"cp-003.bulk-delete.v1","prefix":..,
//!   "proposed":n,"refused":n}`. `complete` is true when the snapshot was read to its end and every key under the
//!   prefix in it was proposed; false when `max_keys` or the output budget stopped the invocation first (request the
//!   job again for the rest).
//!
//! The output is bounded by min(1 MiB, 8 x the request object's length), the host's default `max_output_ratio`, and
//! the worker stops proposing before a key whose worst-case line (a refusal with the longest code) and the summary
//! would not fit: it never deletes a key whose outcome it could not record. The namespace's inline bound (16 KiB by
//! default) also bounds the output and the worker cannot read it, so size the request object at most an eighth of it
//! (2 KiB at the default); setup is in `nv-stx-plugin.toml`.
//!
//! **Checkpoints and resume.** After each page that proposed something the worker records a progress checkpoint
//! (0x0008: counts and the last key proposed, at most 4 KiB, the last key left out when it would not fit), at most
//! one per second as the host accepts them, and it heartbeats at least every 5 s. A worker cannot read its checkpoint
//! back (slice 2 reconciles retries), so a resumed invocation (the host redelivers a job whose attempt died, was fenced,
//! hit an expired snapshot or a deferred recheck) starts over on a fresh snapshot: the keys the earlier attempt deleted
//! are gone from it, and the host keeps the job's delete cursor (the highest key this job deleted, strictly ascending)
//! across attempts, so a key at or below it answers absent. A resumed job neither deletes a key twice nor skips one.
//! A resumed invocation's output lists only its own proposals: the earlier attempt's deletions are not listed (slice 2
//! reconciles them). Keys written under the prefix before the resumed invocation's snapshot opened, and above the
//! cursor, are part of that snapshot and are proposed like any other.
//!
//! **Failure delays, never deletes early** (CPD §3). Any host error (a deferred recheck `EXT_DEPENDENCY_UNAVAILABLE`, a
//! fenced lease `EXT_LEASE_FENCED`, an expired snapshot `ERR_SNAPSHOT_EXPIRED`, a refused scan or heartbeat), a key out
//! of order, or settings the worker cannot use ends the invocation with an error and no output; the host redelivers
//! the job, and the cursor makes the rerun safe. A page is checked whole before any of its keys is proposed.
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use nv_stx_plugin_sdk::digest::{Sha256, sha256};
use nv_stx_plugin_sdk::host::{CATALOG_ROWS_MAX, CHECKPOINT_MAX, HEARTBEAT_INTERVAL, OUTPUT_MAX};
use nv_stx_plugin_sdk::prelude::*;

/// The binding's settings: which keys the job deletes, and how many one invocation proposes.
#[config]
pub struct Settings {
    /// Only keys starting with this are deleted: 1 to 1024 bytes, never under `.nvstx-derived/`.
    #[config(max_len = 1024)]
    pub prefix: String,
    /// The most keys one invocation proposes (absent: 1000).
    #[config(min = 1, max = 10000)]
    pub max_keys: Option<u32>,
}

/// The most keys one invocation proposes when the settings name no `max_keys`.
const DEFAULT_MAX_KEYS: u32 = 1000;
/// The generated prefix every derived output key starts with (SEAM-16 §3.15); never proposed for deletion.
const GENERATED_PREFIX: &str = ".nvstx-derived/";
/// This package's directory under the generated prefix.
const OUTPUT_DIR: &str = "cp-003/";
/// The output key's suffix after the request's version ordinal.
const OUTPUT_SUFFIX: &str = ".bulk-delete.jsonl";
/// The output's content type.
const CONTENT_TYPE: &str = "application/x-ndjson";
/// The summary line's format, written into every output.
const OUTPUT_FORMAT: &str = "cp-003.bulk-delete.v1";
/// The checkpoint's format.
const CHECKPOINT_FORMAT: &str = "cp-003.bulk-delete.checkpoint.v1";
/// The host's default `max_output_ratio` (SEAM-16 §3.4.1, §3.30): an output is at most 8 x the request's length.
const OUTPUT_RATIO: usize = 8;
/// The bytes one `write_output` call carries, well inside the session's 64 KiB `max_control_body`.
const WRITE_CHUNK: usize = 32 * 1024;
/// The longest refusal code written as it is; a longer one, or one that is not a plain token, is [`UNRECOGNISED`].
const CODE_MAX: usize = 64;
/// What a refusal code that is not a plain token of at most [`CODE_MAX`] bytes is written as.
const UNRECOGNISED: &str = "unrecognised";
/// The longest time between heartbeats: a third of the SDK's interval, so a slow proposal still leaves margin.
const HEARTBEAT_PERIOD: Duration = Duration::from_secs(HEARTBEAT_INTERVAL.as_secs() / 3);
/// The shortest time between checkpoints: the host accepts at most one per job attempt per second.
const CHECKPOINT_PERIOD: Duration = Duration::from_secs(1);
/// The host's answer to a checkpoint sooner than [`CHECKPOINT_PERIOD`] after the last (nothing recorded).
const CHECKPOINT_TOO_SOON: &str = "EXT_DEPENDENCY_UNAVAILABLE";

/// What one invocation deletes, read once from the binding's settings and the request.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    prefix: String,
    max_keys: u32,
    /// The request object's key: never proposed (its own deletion is not this job's work).
    request_key: Vec<u8>,
    /// The output's byte budget: min(1 MiB, 8 x the request object's length).
    budget: usize,
}

impl Plan {
    /// The plan of `settings` (canonical JSON) for a request object `request_key` of `request_len` bytes. `Err` for
    /// settings that cannot be read, an empty prefix, a prefix under the generated prefix, or a request object too
    /// small to hold even the summary line: nothing is deleted.
    fn new(settings: &str, request_key: &str, request_len: u64) -> Result<Plan, Reason> {
        let s = Settings::from_config_json(settings)
            .map_err(|_| Reason::new("the binding's settings cannot be used: nothing deleted"))?;
        if s.prefix.is_empty() {
            return Err(Reason::new(
                "the binding names an empty prefix: nothing deleted",
            ));
        }
        if s.prefix.starts_with(GENERATED_PREFIX) {
            return Err(Reason::new(
                "the prefix is under the generated prefix: nothing deleted",
            ));
        }
        let by_ratio = usize::try_from(request_len)
            .unwrap_or(usize::MAX)
            .saturating_mul(OUTPUT_RATIO);
        let plan = Plan {
            max_keys: s.max_keys.unwrap_or(DEFAULT_MAX_KEYS),
            request_key: request_key.as_bytes().to_vec(),
            budget: by_ratio.min(OUTPUT_MAX),
            prefix: s.prefix,
        };
        if plan.summary_worst() > plan.budget {
            return Err(Reason::new(
                "the request object is too small to hold the outcomes: nothing deleted",
            ));
        }
        Ok(plan)
    }

    /// Whether the job proposes `key`: under the prefix, not the request object, not a derived object.
    fn candidate(&self, key: &[u8]) -> bool {
        key.starts_with(self.prefix.as_bytes())
            && key != self.request_key.as_slice()
            && !key.starts_with(GENERATED_PREFIX.as_bytes())
    }

    /// The longest summary line this plan can write.
    fn summary_worst(&self) -> usize {
        let max = Counts {
            proposed: u64::MAX,
            deleted: u64::MAX,
            absent: u64::MAX,
            refused: u64::MAX,
        };
        summary_line(&self.prefix, &max, false).len()
    }
}

/// Deletes the binding's keys from one snapshot of the job's bucket and writes each key's outcome as the job's one
/// derived output; any host error ends the invocation with no output (the host redelivers the job).
#[hook("job.requested")]
fn bulk_delete(ev: &CommittedEvent) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        return Err(Reason::new("not delivered as a job: nothing deleted"));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new(
            "the job names no destination grant: nothing deleted",
        ));
    };
    let Some((seq, _)) = ev.version() else {
        return Err(Reason::new(
            "the request names no version: no output key, nothing deleted",
        ));
    };
    let plan = Plan::new(ev.config_json(), ev.key(), ev.size())?;
    let snap = job.catalog_open().map_err(refused)?;
    let body = sweep(
        &plan,
        &mut Live {
            job,
            snap: &snap,
            start: Instant::now(),
        },
    );
    // the snapshot is closed on every path. A refused close is no reason to drop the outcomes of keys already deleted
    // (the host closes a snapshot still open when the handler returns), so its result is not checked
    let _ = snap.close();
    let body = body?.into_body();
    let key = output_key(ev.key(), seq);
    let output = job
        .begin_output(grant, &key, CONTENT_TYPE, &idempotency_key(&key, &body))
        .map_err(refused)?;
    for chunk in body.as_bytes().chunks(WRITE_CHUNK) {
        job.write_output(&output, chunk).map_err(refused)?;
    }
    job.finish_output(&output, &sha256(body.as_bytes()))
        .map_err(refused)?;
    Ok(())
}

nv_stx_plugin_sdk::plugin!("nv-stx-cp-003-bulk-jobs", config = Settings, bulk_delete);

/// A host refusal as the hook's reason: its registered code only, never object data.
fn refused(e: HostError) -> Reason {
    Reason::new(&format!("bulk delete refused: {}; no output", e.code()))
}

/// The host calls one invocation makes, over its one open snapshot, and its clock. An `Err` is the host's code.
trait Host {
    /// The snapshot's next page and whether it ends the snapshot.
    fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String>;
    /// Proposes deleting `key` as this snapshot served it.
    fn propose_delete(&mut self, key: &[u8]) -> Result<Proposal, String>;
    /// Renews the job's lease.
    fn heartbeat(&mut self) -> Result<(), String>;
    /// Records `progress` as the job's checkpoint.
    fn checkpoint(&mut self, progress: &[u8]) -> Result<(), String>;
    /// The time since the invocation began (monotonic; it paces heartbeats and checkpoints, and decides nothing).
    fn elapsed(&self) -> Duration;
}

/// The host's snapshot of the job's bucket, paged at the host's row bound.
struct Live<'a> {
    job: &'a JobHandle,
    snap: &'a CatalogSnapshot,
    start: Instant,
}

impl Host for Live<'_> {
    fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String> {
        self.snap
            .scan(CATALOG_ROWS_MAX)
            .map_err(|e| e.code().to_owned())
    }

    fn propose_delete(&mut self, key: &[u8]) -> Result<Proposal, String> {
        self.snap
            .propose_delete(key)
            .map_err(|e| e.code().to_owned())
    }

    fn heartbeat(&mut self) -> Result<(), String> {
        self.job.heartbeat().map_err(|e| e.code().to_owned())
    }

    fn checkpoint(&mut self, progress: &[u8]) -> Result<(), String> {
        self.job
            .checkpoint(progress)
            .map_err(|e| e.code().to_owned())
    }

    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
}

/// The outcomes counted so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    proposed: u64,
    deleted: u64,
    absent: u64,
    refused: u64,
}

/// One invocation's result: the outcome lines, the counts, and whether every candidate of the snapshot was proposed.
#[derive(Debug)]
struct Swept {
    prefix: String,
    lines: String,
    counts: Counts,
    complete: bool,
}

impl Swept {
    /// The output: every outcome line, then the summary line.
    fn into_body(self) -> String {
        let mut body = self.lines;
        body.push_str(&summary_line(&self.prefix, &self.counts, self.complete));
        body
    }
}

/// When the invocation last heartbeat and last checkpointed, and what it has proposed since.
struct Pace {
    last_heartbeat: Duration,
    last_checkpoint: Option<Duration>,
    /// Proposals not yet in an accepted checkpoint.
    unrecorded: bool,
}

impl Pace {
    /// Heartbeats when [`HEARTBEAT_PERIOD`] has passed since the last one.
    fn heartbeat(&mut self, host: &mut impl Host) -> Result<(), Reason> {
        let now = host.elapsed();
        if now.saturating_sub(self.last_heartbeat) >= HEARTBEAT_PERIOD {
            host.heartbeat()
                .map_err(|c| Reason::new(&format!("heartbeat refused: {c}; no output")))?;
            self.last_heartbeat = now;
        }
        Ok(())
    }

    /// Checkpoints `counts` and `last_key` when something was proposed since the last accepted checkpoint and
    /// [`CHECKPOINT_PERIOD`] has passed. A checkpoint the host refuses as too soon is skipped (it is a progress record
    /// only, retried after the next page); any other refusal ends the invocation.
    fn checkpoint(
        &mut self,
        host: &mut impl Host,
        counts: &Counts,
        last_key: Option<&[u8]>,
    ) -> Result<(), Reason> {
        let now = host.elapsed();
        if !self.unrecorded
            || self
                .last_checkpoint
                .is_some_and(|t| now.saturating_sub(t) < CHECKPOINT_PERIOD)
        {
            return Ok(());
        }
        match host.checkpoint(checkpoint_json(counts, last_key).as_bytes()) {
            Ok(()) => {
                self.last_checkpoint = Some(now);
                self.unrecorded = false;
                Ok(())
            }
            Err(c) if c == CHECKPOINT_TOO_SOON => Ok(()),
            Err(c) => Err(Reason::new(&format!("checkpoint refused: {c}; no output"))),
        }
    }
}

/// Proposes deleting every candidate of the snapshot `host` reads, in strictly ascending key order, one at a time, and
/// records each outcome. Stops before a candidate once `max_keys` were proposed or its worst-case line and the summary
/// would not fit the budget (`complete` false). Any refused page, proposal, heartbeat or checkpoint, or a key out of
/// order (a whole page is checked before any of its keys is proposed), is an `Err`.
fn sweep(plan: &Plan, host: &mut impl Host) -> Result<Swept, Reason> {
    let summary_worst = plan.summary_worst();
    let mut lines = String::new();
    let mut counts = Counts::default();
    let mut last: Option<Vec<u8>> = None;
    let mut last_proposed: Option<Vec<u8>> = None;
    let mut pace = Pace {
        last_heartbeat: host.elapsed(),
        last_checkpoint: None,
        unrecorded: false,
    };
    loop {
        let (rows, done) = host
            .next_page()
            .map_err(|c| Reason::new(&format!("snapshot read refused: {c}; no output")))?;
        let mut prev = last.as_deref();
        for e in &rows {
            if prev.is_some_and(|p| e.key.as_slice() <= p) {
                return Err(Reason::new(
                    "the snapshot answered a key out of order: no output",
                ));
            }
            prev = Some(&e.key);
        }
        if let Some(e) = rows.last() {
            last = Some(e.key.clone());
        }
        for e in rows.iter().filter(|e| plan.candidate(&e.key)) {
            let worst = item_line(&e.key, &Proposal::Refused("C".repeat(CODE_MAX))).len();
            if counts.proposed >= u64::from(plan.max_keys)
                || lines.len() + worst + summary_worst > plan.budget
            {
                pace.checkpoint(host, &counts, last_proposed.as_deref())?;
                return Ok(Swept {
                    prefix: plan.prefix.clone(),
                    lines,
                    counts,
                    complete: false,
                });
            }
            pace.heartbeat(host)?;
            let outcome = host
                .propose_delete(&e.key)
                .map_err(|c| Reason::new(&format!("delete proposal refused: {c}; no output")))?;
            match &outcome {
                Proposal::Applied => counts.deleted += 1,
                Proposal::Absent => counts.absent += 1,
                Proposal::Refused(_) => counts.refused += 1,
            }
            counts.proposed += 1;
            lines.push_str(&item_line(&e.key, &outcome));
            last_proposed = Some(e.key.clone());
            pace.unrecorded = true;
        }
        pace.checkpoint(host, &counts, last_proposed.as_deref())?;
        if done {
            return Ok(Swept {
                prefix: plan.prefix.clone(),
                lines,
                counts,
                complete: true,
            });
        }
        pace.heartbeat(host)?;
    }
}

/// One proposed key's outcome line (RFC 8785 member order: `code`, `key`/`key_hex`, `outcome`), with its newline.
fn item_line(key: &[u8], outcome: &Proposal) -> String {
    let mut o = String::with_capacity(key.len() + 48);
    o.push('{');
    if let Proposal::Refused(code) = outcome {
        o.push_str("\"code\":");
        push_string(&mut o, if plain_code(code) { code } else { UNRECOGNISED });
        o.push(',');
    }
    push_key(&mut o, "key", key);
    o.push_str(",\"outcome\":");
    push_string(
        &mut o,
        match outcome {
            Proposal::Applied => "deleted",
            Proposal::Absent => "absent",
            Proposal::Refused(_) => "refused",
        },
    );
    o.push_str("}\n");
    o
}

/// The summary line, with its newline.
fn summary_line(prefix: &str, c: &Counts, complete: bool) -> String {
    let mut o = String::with_capacity(prefix.len() + 160);
    o.push_str(&format!(
        "{{\"absent\":{},\"complete\":{complete},\"deleted\":{},\"format\":",
        c.absent, c.deleted
    ));
    push_string(&mut o, OUTPUT_FORMAT);
    o.push_str(",\"prefix\":");
    push_string(&mut o, prefix);
    o.push_str(&format!(
        ",\"proposed\":{},\"refused\":{}}}\n",
        c.proposed, c.refused
    ));
    o
}

/// The checkpoint: the counts and the last key proposed, at most [`CHECKPOINT_MAX`] bytes (the key is left out when
/// it would not fit).
fn checkpoint_json(c: &Counts, last_key: Option<&[u8]>) -> String {
    let with = |key: Option<&[u8]>| {
        let mut o = format!(
            "{{\"absent\":{},\"deleted\":{},\"format\":",
            c.absent, c.deleted
        );
        push_string(&mut o, CHECKPOINT_FORMAT);
        if let Some(k) = key {
            o.push(',');
            push_key(&mut o, "last_key", k);
        }
        o.push_str(&format!(
            ",\"proposed\":{},\"refused\":{}}}",
            c.proposed, c.refused
        ));
        o
    };
    let full = with(last_key);
    if full.len() <= CHECKPOINT_MAX {
        full
    } else {
        with(None)
    }
}

/// A refusal code written as it is: a plain token of 1 to [`CODE_MAX`] bytes.
fn plain_code(s: &str) -> bool {
    (1..=CODE_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `"<member>":"<key>"` for a UTF-8 key, else `"<member>_hex":"<lowercase hex>"`.
fn push_key(out: &mut String, member: &str, key: &[u8]) {
    out.push('"');
    out.push_str(member);
    match std::str::from_utf8(key) {
        Ok(s) => {
            out.push_str("\":");
            push_string(out, s);
        }
        Err(_) => {
            out.push_str("_hex\":\"");
            for b in key {
                out.push_str(&format!("{b:02x}"));
            }
            out.push('"');
        }
    }
}

/// The output's key for the request object `key`'s version `seq`.
fn output_key(key: &str, seq: u64) -> Vec<u8> {
    format!("{GENERATED_PREFIX}{OUTPUT_DIR}{key}/v{seq}{OUTPUT_SUFFIX}").into_bytes()
}

/// The output's idempotency key: the same outcomes at the same key are the same output.
fn idempotency_key(key: &[u8], body: &str) -> [u8; 32] {
    let mut idem = Sha256::new();
    idem.update(OUTPUT_DIR.as_bytes());
    idem.update(&[0]);
    idem.update(key);
    idem.update(&[0]);
    idem.update(body.as_bytes());
    idem.finish()
}

/// `s` as a JCS string (RFC 8785 §3.2.2.2).
fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Unit tests of this worker's own logic (SEAM-16 INV-EXT-58), never host or integration evidence (INV-EXT-68). The
/// fake host models the host's delete rules as the S4.25 sweep change states them: a proposal deletes only a key this
/// snapshot served, at the version it served, above the job's delete cursor (kept across invocations of the job).
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The job's bucket and the job's host-side state that outlives an invocation.
    #[derive(Default)]
    struct Bucket {
        /// key -> current version.
        objects: BTreeMap<Vec<u8>, u64>,
        next_version: u64,
        /// How many times each key was deleted.
        deletes: BTreeMap<Vec<u8>, u32>,
        /// The job's delete cursor: the highest key it deleted.
        cursor: Option<Vec<u8>>,
    }

    impl Bucket {
        fn with(keys: &[&str]) -> Bucket {
            let mut b = Bucket::default();
            for k in keys {
                b.put(k);
            }
            b
        }

        /// A client PUT: a new key, or a new version of an existing one.
        fn put_raw(&mut self, key: Vec<u8>) {
            self.next_version += 1;
            self.objects.insert(key, self.next_version);
        }

        fn put(&mut self, key: &str) {
            self.put_raw(key.as_bytes().to_vec());
        }

        fn has(&self, key: &str) -> bool {
            self.objects.contains_key(key.as_bytes())
        }

        fn deleted(&self, key: &str) -> u32 {
            self.deletes.get(key.as_bytes()).copied().unwrap_or(0)
        }
    }

    /// One invocation's host: a snapshot of the bucket taken at construction, paged `per_page` rows at a time, and a
    /// clock that advances `tick` per page and per proposal.
    struct Run<'a> {
        bucket: &'a mut Bucket,
        snapshot: Vec<(Vec<u8>, u64)>,
        per_page: usize,
        pos: usize,
        /// The versions this snapshot's pages served.
        served: BTreeMap<Vec<u8>, u64>,
        clock: Duration,
        tick: Duration,
        /// The proposal with this index is decided (and applied) by the host, then the worker dies before the answer.
        kill_at: Option<usize>,
        /// The proposal with this index cannot be decided now: nothing deleted, `EXT_DEPENDENCY_UNAVAILABLE`.
        defer_at: Option<usize>,
        /// Keys the host refuses (hold, retention), with the code.
        refuse: BTreeMap<Vec<u8>, &'static str>,
        /// Heartbeats are answered `EXT_LEASE_FENCED`.
        fenced: bool,
        proposed: Vec<Vec<u8>>,
        checkpoints: Vec<(Duration, Vec<u8>)>,
        checkpoint_refusals: u32,
        heartbeats: Vec<Duration>,
    }

    impl<'a> Run<'a> {
        fn open(bucket: &'a mut Bucket, per_page: usize) -> Run<'a> {
            let snapshot = bucket
                .objects
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            Run {
                bucket,
                snapshot,
                per_page,
                pos: 0,
                served: BTreeMap::new(),
                clock: Duration::ZERO,
                tick: Duration::from_millis(100),
                kill_at: None,
                defer_at: None,
                refuse: BTreeMap::new(),
                fenced: false,
                proposed: Vec::new(),
                checkpoints: Vec::new(),
                checkpoint_refusals: 0,
                heartbeats: Vec::new(),
            }
        }

        /// The host's decision for `key` (the S4.25 sweep rules), applied to the bucket.
        fn decide(&mut self, key: &[u8]) -> Proposal {
            let Some(&served) = self.served.get(key) else {
                return Proposal::Absent;
            };
            if self.bucket.cursor.as_deref().is_some_and(|c| key <= c) {
                return Proposal::Absent;
            }
            if let Some(code) = self.refuse.get(key) {
                return Proposal::Refused((*code).to_owned());
            }
            if self.bucket.objects.get(key) != Some(&served) {
                return Proposal::Absent;
            }
            self.bucket.objects.remove(key);
            *self.bucket.deletes.entry(key.to_vec()).or_default() += 1;
            self.bucket.cursor = Some(key.to_vec());
            Proposal::Applied
        }

        fn proposed_str(&self) -> Vec<String> {
            self.proposed
                .iter()
                .map(|k| String::from_utf8_lossy(k).into_owned())
                .collect()
        }
    }

    impl Host for Run<'_> {
        fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String> {
            self.clock += self.tick;
            let end = (self.pos + self.per_page).min(self.snapshot.len());
            let page: Vec<CatalogEntry> = self.snapshot[self.pos..end]
                .iter()
                .map(|(k, v)| {
                    self.served.insert(k.clone(), *v);
                    entry(k.clone())
                })
                .collect();
            self.pos = end;
            Ok((page, self.pos >= self.snapshot.len()))
        }

        fn propose_delete(&mut self, key: &[u8]) -> Result<Proposal, String> {
            self.clock += self.tick;
            let n = self.proposed.len();
            self.proposed.push(key.to_vec());
            if self.defer_at == Some(n) {
                return Err("EXT_DEPENDENCY_UNAVAILABLE".to_owned());
            }
            let p = self.decide(key);
            if self.kill_at == Some(n) {
                return Err("session_ended".to_owned());
            }
            Ok(p)
        }

        fn heartbeat(&mut self) -> Result<(), String> {
            self.heartbeats.push(self.clock);
            if self.fenced {
                return Err("EXT_LEASE_FENCED".to_owned());
            }
            Ok(())
        }

        fn checkpoint(&mut self, progress: &[u8]) -> Result<(), String> {
            if progress.len() > CHECKPOINT_MAX {
                return Err("EXT_WORKER_RESOURCE_EXCEEDED".to_owned());
            }
            if let Some((t, _)) = self.checkpoints.last()
                && self.clock.saturating_sub(*t) < CHECKPOINT_PERIOD
            {
                self.checkpoint_refusals += 1;
                return Err(CHECKPOINT_TOO_SOON.to_owned());
            }
            self.checkpoints.push((self.clock, progress.to_vec()));
            Ok(())
        }

        fn elapsed(&self) -> Duration {
            self.clock
        }
    }

    fn entry(key: Vec<u8>) -> CatalogEntry {
        CatalogEntry {
            key,
            size: 1,
            etag: b"\"00\"".to_vec(),
            last_modified_ns: 1_767_225_600_000_000_000,
            storage_class: 0,
        }
    }

    /// A plan for `prefix` with the request object `req` of 64 KiB (a 512 KiB budget).
    fn plan(prefix: &str, max_keys: Option<u32>, req: &str) -> Plan {
        let settings = match max_keys {
            Some(n) => format!("{{\"max_keys\":{n},\"prefix\":\"{prefix}\"}}"),
            None => format!("{{\"prefix\":\"{prefix}\"}}"),
        };
        Plan::new(&settings, req, 64 * 1024).unwrap()
    }

    fn deleted_line(key: &str) -> String {
        format!("{{\"key\":\"{key}\",\"outcome\":\"deleted\"}}\n")
    }

    /// S4.24 slice 1, KILL + RESUME: a bucket of 17 objects in 6 pages of 3, the 10 keys under `del/` between
    /// non-matching keys on both sides of the range and the request object inside it. The first invocation is killed
    /// mid-page on its fourth proposal (the host deleted `del/03`, the second row of page 3, and the worker never learnt
    /// it), after a checkpoint; it writes no output. The redelivered invocation opens a fresh snapshot of the mutated
    /// bucket under the same cursor and completes: every key under the prefix is deleted exactly once, none remains,
    /// every other key remains, and its output lists exactly the remaining six, all deleted, then a complete summary.
    #[test]
    fn s424_a_killed_job_resumes_without_re_deleting_or_skipping_a_key() {
        let matching: Vec<String> = (0..10).map(|i| format!("del/{i:02}")).collect();
        let others = ["a/1", "a/2", "del", "del.0", "dem/1", "z/1"];
        let mut keys: Vec<&str> = others.to_vec();
        keys.extend(matching.iter().map(String::as_str));
        keys.push("del/request");
        let mut bucket = Bucket::with(&keys);
        let p = plan("del/", None, "del/request");

        // attempt 1: killed on proposal index 3 (del/03), the second row of page 3
        let mut run = Run::open(&mut bucket, 3);
        run.kill_at = Some(3);
        let e = sweep(&p, &mut run).unwrap_err();
        assert!(e.as_str().contains("session_ended"), "{e:?}");
        assert_eq!(run.proposed_str(), ["del/00", "del/01", "del/02", "del/03"]);
        assert!(
            !run.checkpoints.is_empty(),
            "the kill came after a checkpoint"
        );
        let first = String::from_utf8(run.checkpoints[0].1.clone()).unwrap();
        assert_eq!(
            first,
            "{\"absent\":0,\"deleted\":2,\"format\":\"cp-003.bulk-delete.checkpoint.v1\",\
             \"last_key\":\"del/01\",\"proposed\":2,\"refused\":0}"
        );
        assert_eq!(bucket.cursor.as_deref(), Some(b"del/03".as_slice()));

        // attempt 2: a fresh snapshot of the mutated bucket, the job's cursor kept
        let mut run = Run::open(&mut bucket, 3);
        let swept = sweep(&p, &mut run).unwrap();
        assert_eq!(
            run.proposed_str(),
            ["del/04", "del/05", "del/06", "del/07", "del/08", "del/09"]
        );
        let mut want: String = matching[4..].iter().map(|k| deleted_line(k)).collect();
        want.push_str(
            "{\"absent\":0,\"complete\":true,\"deleted\":6,\"format\":\"cp-003.bulk-delete.v1\",\
             \"prefix\":\"del/\",\"proposed\":6,\"refused\":0}\n",
        );
        assert_eq!(swept.into_body(), want);
        for k in &matching {
            assert_eq!(bucket.deleted(k), 1, "{k} deleted exactly once");
            assert!(!bucket.has(k), "{k} remains");
        }
        for k in others.iter().chain(["del/request"].iter()) {
            assert!(bucket.has(k), "{k} was deleted");
            assert_eq!(bucket.deleted(k), 0);
        }
    }

    /// S4.24 slice 1: a redelivered invocation whose fresh snapshot still serves a key at or below the job's cursor (a
    /// client rewrote `del/01` after the first attempt deleted it) proposes it, the host answers absent under the
    /// cursor, and it stays: the rerun never deletes at or below the cursor. Keys above the cursor are deleted.
    #[test]
    fn s424_a_resumed_job_never_deletes_at_or_below_the_cursor() {
        let mut bucket = Bucket::with(&["del/00", "del/01", "del/02", "del/03", "req"]);
        let p = plan("del/", None, "req");
        let mut run = Run::open(&mut bucket, 2);
        run.kill_at = Some(1);
        assert!(sweep(&p, &mut run).is_err());
        bucket.put("del/01");
        let mut run = Run::open(&mut bucket, 2);
        let body = sweep(&p, &mut run).unwrap().into_body();
        assert!(
            body.starts_with(
                "{\"key\":\"del/01\",\"outcome\":\"absent\"}\n{\"key\":\"del/02\",\"outcome\":\"deleted\"}\n\
                 {\"key\":\"del/03\",\"outcome\":\"deleted\"}\n{\"absent\":1,\"complete\":true,\"deleted\":2,"
            ),
            "{body}"
        );
        assert!(bucket.has("del/01"));
        assert_eq!((bucket.deleted("del/00"), bucket.deleted("del/01")), (1, 1));
    }

    /// S4.24 slice 1, DENY: keys outside the prefix (`logs`, `logs-old/1`, `logsx`, `data/logs/1`) and the request
    /// object `logs/req` are never proposed and stay; a key written after the snapshot opened (`logs/new`) is not in it,
    /// is never proposed and stays, and the host answers absent if it is proposed anyway; a key rewritten after the
    /// snapshot opened (`logs/b`) is proposed at the served version, answered absent, recorded `absent`, and its new
    /// version stays. With a prefix (`.`) that also covers the generated prefix, `.nvstx-derived/` keys are never
    /// proposed.
    #[test]
    fn s424_a_key_outside_the_snapshot_or_the_prefix_is_never_deleted() {
        let mut bucket = Bucket::with(&[
            "data/logs/1",
            "logs",
            "logs-old/1",
            "logs/a",
            "logs/b",
            "logs/req",
            "logsx",
        ]);
        let p = plan("logs/", None, "logs/req");
        let mut run = Run::open(&mut bucket, 2);
        run.bucket.put("logs/new");
        run.bucket.put("logs/b");
        let body = sweep(&p, &mut run).unwrap().into_body();
        assert_eq!(run.proposed_str(), ["logs/a", "logs/b"]);
        assert!(body.starts_with(
            "{\"key\":\"logs/a\",\"outcome\":\"deleted\"}\n{\"key\":\"logs/b\",\"outcome\":\"absent\"}\n\
             {\"absent\":1,\"complete\":true,\"deleted\":1,"
        ));
        assert_eq!(run.propose_delete(b"logs/new"), Ok(Proposal::Absent));
        for k in [
            "data/logs/1",
            "logs",
            "logs-old/1",
            "logs/b",
            "logs/new",
            "logs/req",
            "logsx",
        ] {
            assert!(bucket.has(k), "{k} was deleted");
        }
        assert!(!bucket.has("logs/a"));

        let mut bucket = Bucket::with(&[".hidden", ".nvstx-derived/cp-003/r/v1.bulk-delete.jsonl"]);
        let p = plan(".", None, "r");
        let mut run = Run::open(&mut bucket, 8);
        sweep(&p, &mut run).unwrap();
        assert_eq!(run.proposed_str(), [".hidden"]);
        assert!(bucket.has(".nvstx-derived/cp-003/r/v1.bulk-delete.jsonl"));
    }

    /// S4.24 slice 1, ALLOW: a key under the prefix in the snapshot is deleted and recorded `deleted`.
    #[test]
    fn s424_a_matching_key_in_the_snapshot_is_deleted() {
        let mut bucket = Bucket::with(&["logs/a", "req"]);
        let p = plan("logs/", None, "req");
        let mut run = Run::open(&mut bucket, 256);
        let swept = sweep(&p, &mut run).unwrap();
        assert_eq!(
            swept.into_body(),
            "{\"key\":\"logs/a\",\"outcome\":\"deleted\"}\n{\"absent\":0,\"complete\":true,\"deleted\":1,\
             \"format\":\"cp-003.bulk-delete.v1\",\"prefix\":\"logs/\",\"proposed\":1,\"refused\":0}\n"
        );
        assert!(!bucket.has("logs/a") && bucket.has("req"));
        assert_eq!(bucket.deleted("logs/a"), 1);
    }

    /// Settings the worker cannot use delete nothing: no prefix, an empty one, one under `.nvstx-derived/`, `max_keys`
    /// 0 or over 10 000, an unknown member, not JSON; and a request object too small to hold the summary. ALLOW twin:
    /// `max_keys` 1 and 10 000, and the default 1000.
    #[test]
    fn s424_unusable_settings_delete_nothing() {
        for bad in [
            "{}",
            r#"{"prefix":""}"#,
            r#"{"prefix":".nvstx-derived/"}"#,
            r#"{"prefix":".nvstx-derived/cp-004/"}"#,
            r#"{"max_keys":0,"prefix":"a/"}"#,
            r#"{"max_keys":10001,"prefix":"a/"}"#,
            r#"{"max_keys":"5","prefix":"a/"}"#,
            r#"{"other":1,"prefix":"a/"}"#,
            "not json",
        ] {
            let e = Plan::new(bad, "req", 1024).unwrap_err();
            assert!(e.as_str().contains("nothing deleted"), "{bad}: {e:?}");
        }
        assert!(Plan::new(r#"{"prefix":"a/"}"#, "req", 4).is_err());
        assert_eq!(plan("a/", Some(1), "r").max_keys, 1);
        assert_eq!(plan("a/", Some(10000), "r").max_keys, 10000);
        let p = Plan::new(r#"{"prefix":".nvstx"}"#, "req", 1 << 20).unwrap();
        assert_eq!((p.max_keys, p.budget), (1000, OUTPUT_MAX));
    }

    /// The package's settings schema, as `pack` writes it for the `bucket_binding` scope.
    #[test]
    fn s424_the_settings_schema_is_a_required_prefix_and_bounded_max_keys() {
        assert_eq!(
            <Settings as nv_stx_plugin_sdk::Config>::SCHEMA,
            r#"{"additionalProperties":false,"properties":{"max_keys":{"maximum":10000,"minimum":1,"type":"integer"},"prefix":{"maxLength":1024,"type":"string"}},"required":["prefix"],"type":"object"}"#
        );
    }

    /// `max_keys` caps one invocation: exactly 3 of 10 candidates are proposed and recorded, the summary says
    /// incomplete, and the rest stay for the next request.
    #[test]
    fn s424_max_keys_caps_an_invocation_and_says_incomplete() {
        let keys: Vec<String> = (0..10).map(|i| format!("k/{i}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let mut bucket = Bucket::with(&refs);
        let p = plan("k/", Some(3), "req");
        let mut run = Run::open(&mut bucket, 4);
        let swept = sweep(&p, &mut run).unwrap();
        assert_eq!(run.proposed.len(), 3);
        assert!(!swept.complete);
        let body = swept.into_body();
        assert_eq!(body.lines().count(), 4);
        assert!(body.ends_with(
            "{\"absent\":0,\"complete\":false,\"deleted\":3,\"format\":\"cp-003.bulk-delete.v1\",\
             \"prefix\":\"k/\",\"proposed\":3,\"refused\":0}\n"
        ));
        assert_eq!(bucket.objects.len(), 7);
        // exactly max_keys candidates and no more: complete
        let mut bucket = Bucket::with(&["k/0", "k/1", "k/2", "z"]);
        let mut run = Run::open(&mut bucket, 4);
        assert!(sweep(&p, &mut run).unwrap().complete);
    }

    /// The output budget (8 x the request object's length) stops the invocation before a key whose worst-case line
    /// and the summary would not fit: every proposed key is recorded, the body is within the budget, and the rest
    /// stay (complete false). A 1 KiB request object holds the summary and a few lines only.
    #[test]
    fn s424_the_output_budget_stops_before_a_key_it_could_not_record() {
        let keys: Vec<String> = (0..200).map(|i| format!("k/{i:03}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let mut bucket = Bucket::with(&refs);
        let p = Plan::new(r#"{"prefix":"k/"}"#, "req", 128).unwrap();
        assert_eq!(p.budget, 1024);
        let mut run = Run::open(&mut bucket, 256);
        let swept = sweep(&p, &mut run).unwrap();
        assert!(!swept.complete);
        let n = run.proposed.len();
        assert!(n > 0 && n < 200, "{n}");
        assert_eq!(swept.counts.proposed, n as u64);
        let body = swept.into_body();
        assert!(body.len() <= p.budget, "{}", body.len());
        assert_eq!(body.lines().count(), n + 1);
        assert_eq!(bucket.objects.len(), 200 - n);
    }

    /// Checkpoints: one after each page that proposed something, never sooner than 1 s after the last (the host never
    /// refuses one as too soon), each at most 4 KiB and ending with the last key proposed. A last key whose escaped form
    /// would push it past 4 KiB is left out. Heartbeats come at least every 5 s of the injected clock.
    #[test]
    fn s424_checkpoints_are_rate_limited_and_bounded_and_heartbeats_are_regular() {
        let keys: Vec<String> = (0..60).map(|i| format!("k/{i:02}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let mut bucket = Bucket::with(&refs);
        let p = plan("k/", None, "req");
        let mut run = Run::open(&mut bucket, 2);
        run.tick = Duration::from_millis(300);
        sweep(&p, &mut run).unwrap();
        assert_eq!(run.checkpoint_refusals, 0);
        assert!(run.checkpoints.len() >= 10, "{}", run.checkpoints.len());
        for w in run.checkpoints.windows(2) {
            assert!(w[1].0 - w[0].0 >= CHECKPOINT_PERIOD);
        }
        // each names the last key proposed and the count so far: `k/<n-1>` after n proposals
        for (_, c) in &run.checkpoints {
            assert!(c.len() <= CHECKPOINT_MAX);
            let c = String::from_utf8(c.clone()).unwrap();
            assert!(
                (1..=60).any(|n| c.contains(&format!(
                    "\"last_key\":\"k/{:02}\",\"proposed\":{n},",
                    n - 1
                ))),
                "{c}"
            );
        }
        let mut gaps = vec![run.heartbeats[0]];
        gaps.extend(run.heartbeats.windows(2).map(|w| w[1] - w[0]));
        assert!(run.heartbeats.len() >= 3);
        assert!(
            gaps.iter()
                .all(|g| *g <= HEARTBEAT_PERIOD + Duration::from_millis(600)),
            "{gaps:?}"
        );

        let c = Counts {
            proposed: 1,
            deleted: 1,
            ..Counts::default()
        };
        let long = vec![1u8; 1000];
        let j = checkpoint_json(&c, Some(&long));
        assert!(j.len() <= CHECKPOINT_MAX && !j.contains("last_key"), "{j}");
        let j = checkpoint_json(&c, Some(&[0xff, 0x00]));
        assert!(j.contains("\"last_key_hex\":\"ff00\""), "{j}");
    }

    /// A refusal (legal hold) is recorded with its code and the object stays; a code that is not a plain token is
    /// written `unrecognised`. A key that is not UTF-8 is written as `key_hex`.
    #[test]
    fn s424_a_refusal_is_recorded_with_its_code() {
        let mut bucket = Bucket::with(&["k/a", "k/b", "k/c"]);
        bucket.put_raw(b"k/\xff".to_vec());
        let p = plan("k/", None, "req");
        let mut run = Run::open(&mut bucket, 2);
        run.refuse.insert(b"k/b".to_vec(), "LK_LEGAL_HOLD_ACTIVE");
        run.refuse.insert(b"k/c".to_vec(), "bad code\n");
        let body = sweep(&p, &mut run).unwrap().into_body();
        assert_eq!(
            body,
            "{\"key\":\"k/a\",\"outcome\":\"deleted\"}\n\
             {\"code\":\"LK_LEGAL_HOLD_ACTIVE\",\"key\":\"k/b\",\"outcome\":\"refused\"}\n\
             {\"code\":\"unrecognised\",\"key\":\"k/c\",\"outcome\":\"refused\"}\n\
             {\"key_hex\":\"6b2fff\",\"outcome\":\"deleted\"}\n\
             {\"absent\":0,\"complete\":true,\"deleted\":2,\"format\":\"cp-003.bulk-delete.v1\",\
             \"prefix\":\"k/\",\"proposed\":4,\"refused\":2}\n"
        );
        assert!(bucket.has("k/b") && bucket.has("k/c"));
    }

    /// Any host error ends the invocation with an error and no output: a deferred recheck (nothing deleted for that
    /// key, nothing proposed after it), a fenced heartbeat, and a page out of order (none of its keys proposed).
    #[test]
    fn s424_a_host_error_ends_the_invocation_with_no_output() {
        let keys: Vec<String> = (0..8).map(|i| format!("k/{i}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let mut bucket = Bucket::with(&refs);
        let p = plan("k/", None, "req");
        let mut run = Run::open(&mut bucket, 3);
        run.defer_at = Some(2);
        let e = sweep(&p, &mut run).unwrap_err();
        assert!(
            e.as_str().contains("EXT_DEPENDENCY_UNAVAILABLE") && e.as_str().contains("no output"),
            "{e:?}"
        );
        assert_eq!(run.proposed.len(), 3);
        assert!(bucket.has("k/2") && !bucket.has("k/1"));

        let mut bucket = Bucket::with(&refs);
        let mut run = Run::open(&mut bucket, 1);
        run.tick = Duration::from_secs(2);
        run.fenced = true;
        let e = sweep(&p, &mut run).unwrap_err();
        assert!(e.as_str().contains("EXT_LEASE_FENCED"), "{e:?}");

        /// A host whose second page repeats the first page's last key.
        struct Repeats(Vec<Vec<CatalogEntry>>, usize, u32);
        impl Host for Repeats {
            fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String> {
                self.1 += 1;
                Ok((self.0[self.1 - 1].clone(), self.1 == self.0.len()))
            }
            fn propose_delete(&mut self, _: &[u8]) -> Result<Proposal, String> {
                self.2 += 1;
                Ok(Proposal::Applied)
            }
            fn heartbeat(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn checkpoint(&mut self, _: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn elapsed(&self) -> Duration {
                Duration::ZERO
            }
        }
        let e = |k: &str| entry(k.as_bytes().to_vec());
        let mut h = Repeats(
            vec![vec![e("k/1"), e("k/2")], vec![e("k/3"), e("k/2"), e("k/4")]],
            0,
            0,
        );
        assert!(sweep(&p, &mut h).is_err());
        assert_eq!(h.2, 2, "no key of the out-of-order page is proposed");
    }

    /// The output's key is under the generated prefix, per request version; the same outcomes give the same
    /// idempotency key.
    #[test]
    fn s424_the_output_name_is_per_request_version() {
        let k = output_key("jobs/req", 3);
        assert_eq!(k, b".nvstx-derived/cp-003/jobs/req/v3.bulk-delete.jsonl");
        assert_eq!(idempotency_key(&k, "x"), idempotency_key(&k, "x"));
        assert_ne!(
            idempotency_key(&k, "x"),
            idempotency_key(&output_key("jobs/req", 4), "x")
        );
    }

    /// Outside a job (a context built with `::new`) the handler deletes nothing and says why.
    #[test]
    fn s424_the_bulk_delete_needs_a_job() {
        let e = CommittedEvent::new("b", "req", 1, BTreeMap::new(), "text/plain");
        assert!(
            bulk_delete(&e)
                .unwrap_err()
                .as_str()
                .contains("not delivered as a job")
        );
    }
}
