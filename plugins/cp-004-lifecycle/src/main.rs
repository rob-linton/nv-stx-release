//! `nv-stx-cp-004-lifecycle`: the CP-004 lifecycle-rules bucket plugin (S4.25, WP-D3-25 slice 1: task 1, rule
//! evaluation and candidate discovery under the current rule generation; slice 3 part 1: the candidate report job). It
//! depends only on the public SDK (SEAM-16 INV-EXT-58).
//!
//! The binding's settings are one expiry rule: an optional `rule_id`, an optional key `prefix` and `expire_after_days`.
//! On each PUT's `object.pre-publish` (a hook the product route runs) the rule is evaluated against the object's key
//! under the binding's current settings, the rule generation (their `config_digest`). A matched object is published
//! with three proposals the kernel stores behind the binding's prefix (`x-nvstx-plugin-<binding>-*`, SEAM-16 §3.10, which
//! a client cannot write itself):
//!
//! - `lifecycle-rule`: the rule's ID;
//! - `lifecycle-expire-days`: the days after the object's `Last-Modified` at which it becomes an expiry candidate;
//! - `lifecycle-generation`: the first 16 hex digits of the rule generation it was judged under.
//!
//! The user reads the verdict with an S3 HEAD or GET of the object: it is an expiry candidate from `Last-Modified` plus
//! `lifecycle-expire-days`, under that generation. An object no rule matches carries none of them.
//!
//! **The candidate report (slice 3 part 1).** An authorised jobs request (`job.requested`, `POST N/jobs`, `nv-stxctl
//! job reprocess`) on one version of a request object runs [`report`]: it opens one catalog snapshot of the job's own
//! bucket (0x0010, `catalog.snapshot`; the host chooses the bucket), evaluates the binding's current rule (the same
//! [`Rule`] and generation as the hook) against every current object, paging the snapshot to its end, and writes one
//! RFC 8785 JSON object as the job's one derived output (0x0003-0x0005, `derived.create`, under the destination grant
//! the host names), at `.nvstx-derived/cp-004/<request key>/v<seq>.lifecycle-report.json`, which the user reads with
//! an S3 GET. Its members (format `cp-004.report.v1`):
//!
//! - `generation`: the rule generation, as the hook's `lifecycle-generation`; `rule_id`, `prefix`, `expire_after_days`:
//!   the rule (all three `null` when the binding has no rule);
//! - `scanned`: the snapshot's current objects; `matched`: those the rule matches (exact: one snapshot, each object
//!   counted once, keys checked strictly ascending);
//! - `earliest_due_ns` and `earliest_due_key`: the earliest due time (`last_modified_ns` + `expire_after_days` days,
//!   Unix nanoseconds) among the matched objects, and its key (the first in key order on a tie); `null` when none;
//! - `latest_modified_ns`: the snapshot's newest `last_modified_ns` (`null` for an empty bucket).
//!
//! **Which time.** The snapshot answers no read time (its open answers a handle and a lease only), and the worker's
//! clock is the card's, which the report never trusts (SEAM-06) and which would make two reports of the same snapshot
//! differ. So the report states no "past due now" count. `latest_modified_ns` is the time evidence it has: the core
//! stamped it on the newest write the snapshot holds, so the snapshot was read at or after it; a matched object whose
//! `earliest_due_ns` is at or before it was past due when the snapshot was read. Counting every such object exactly
//! needs the snapshot's read time before the scan (or memory for every recent object), so it waits for the host to
//! answer one.
//!
//! **Complete or nothing.** A snapshot that expires (`ERR_SNAPSHOT_EXPIRED`), a refused scan or heartbeat, a key out of
//! order, settings the worker cannot use, or a refused output is an author error and writes no report: a partial count
//! under the report's name would read as a complete one. The host retries the job and then dead-letters it; a report of
//! an earlier version stays as it was. The report deletes nothing.
//!
//! **Failure delays, never deletes early** (CPD §3; SEAM-06 §9 DEV-3). The hook never vetoes a PUT: a key the rule
//! does not match, no rule, and settings it cannot read or use (a rule ID that is not a plain token) all publish with
//! no proposal, so the object is never made a candidate by a fault. Nothing here deletes: actions (task 2's rechecks
//! of eligibility, trusted time, hold, retention, writer fence and identity) need the core-validated deletion path
//! (WP-D3-02). Setup (the binding's destination grant and the request owner's rights) is in `nv-stx-plugin.toml`.
//! `plugin!` generates `main`, which speaks `nvwk/1` to the broker on fd 3.
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::digest::{Sha256, sha256};
use nv_stx_plugin_sdk::host::CATALOG_ROWS_MAX;
use nv_stx_plugin_sdk::prelude::*;

/// The binding's settings: one expiry rule. All are optional; a binding without `expire_after_days` has no rule, and
/// every PUT publishes with no proposal.
#[config]
pub struct Settings {
    /// The rule's ID, carried on every object it matches: 1 to 64 of `A-Z a-z 0-9 . _ -` (absent: `rule-1`).
    #[config(max_len = 64)]
    pub rule_id: Option<String>,
    /// Only keys starting with this match (absent: every key).
    #[config(max_len = 1024)]
    pub prefix: Option<String>,
    /// The days after an object's `Last-Modified` at which it becomes an expiry candidate (absent: no rule).
    #[config(min = 1, max = 36500)]
    pub expire_after_days: Option<u32>,
}

/// The rule ID of a rule that names none.
const DEFAULT_RULE_ID: &str = "rule-1";

/// The proposal names (author suffixes; the kernel stores them behind the binding's prefix).
const RULE: &str = "lifecycle-rule";
const EXPIRE_DAYS: &str = "lifecycle-expire-days";
const GENERATION: &str = "lifecycle-generation";

/// The generated prefix every derived output key starts with (SEAM-16 §3.15).
const GENERATED_PREFIX: &str = ".nvstx-derived/";
/// This package's directory under the generated prefix.
const OUTPUT_DIR: &str = "cp-004/";
/// The report key's suffix after the request's version ordinal.
const OUTPUT_SUFFIX: &str = ".lifecycle-report.json";
/// The report's content type.
const CONTENT_TYPE: &str = "application/json";
/// The report format, written into every report.
const REPORT_FORMAT: &str = "cp-004.report.v1";
/// Pages between heartbeats (at the host's page bound, well inside the 15 s heartbeat interval).
const PAGES_PER_HEARTBEAT: u32 = 16;
/// Nanoseconds in a day.
const NS_PER_DAY: i128 = 86_400 * 1_000_000_000;

/// What the rule says of one object: the rule that matched it, its expiry days and the rule generation.
#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    rule_id: String,
    expire_after_days: u32,
    generation: String,
}

impl Verdict {
    /// The proposals the object is published with.
    fn proposals(&self) -> [(&'static str, String); 3] {
        [
            (RULE, self.rule_id.clone()),
            (EXPIRE_DAYS, self.expire_after_days.to_string()),
            (GENERATION, self.generation.clone()),
        ]
    }
}

/// Why no rule applies to an object. Every one publishes with no proposal.
#[derive(Debug, PartialEq, Eq)]
enum NoMatch {
    /// The binding has no rule (`expire_after_days` absent).
    NoRule,
    /// The key does not start with the rule's prefix.
    Prefix,
    /// The settings could not be read or used; the object is never made a candidate by a fault.
    Unusable,
}

/// The binding's rule, read once from its settings: the hook judges one key with it, the report every object.
#[derive(Debug, PartialEq, Eq)]
struct Rule {
    rule_id: String,
    /// `""` when the settings name none (every key).
    prefix: String,
    expire_after_days: u32,
}

impl Rule {
    /// The rule of `settings` (canonical JSON): `NoRule` without `expire_after_days`, `Unusable` for settings that
    /// cannot be read or a rule ID that is not a plain token.
    fn from_settings(settings: &str) -> Result<Rule, NoMatch> {
        let s = Settings::from_config_json(settings).map_err(|_| NoMatch::Unusable)?;
        let Some(days) = s.expire_after_days else {
            return Err(NoMatch::NoRule);
        };
        let rule_id = s.rule_id.unwrap_or_else(|| DEFAULT_RULE_ID.to_owned());
        if !plain_token(&rule_id) {
            return Err(NoMatch::Unusable);
        }
        Ok(Rule {
            rule_id,
            prefix: s.prefix.unwrap_or_default(),
            expire_after_days: days,
        })
    }

    /// Whether the rule matches `key`.
    fn matches(&self, key: &[u8]) -> bool {
        key.starts_with(self.prefix.as_bytes())
    }

    /// When an object last modified at `last_modified_ns` becomes an expiry candidate, Unix nanoseconds (wide enough
    /// that no sum of an `i64` and 36500 days overflows).
    fn due_ns(&self, last_modified_ns: i64) -> i128 {
        i128::from(last_modified_ns) + i128::from(self.expire_after_days) * NS_PER_DAY
    }
}

/// A rule ID is a plain token, so a stored proposal is a valid header value.
fn plain_token(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The rule generation's short form: the first 16 hex digits of the settings' digest.
fn generation(digest: &[u8; 32]) -> String {
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Evaluates the binding's rule (`settings`, canonical JSON, whose digest is `digest`) against `key`.
fn evaluate(settings: &str, digest: &[u8; 32], key: &str) -> Result<Verdict, NoMatch> {
    let rule = Rule::from_settings(settings)?;
    if !rule.matches(key.as_bytes()) {
        return Err(NoMatch::Prefix);
    }
    Ok(Verdict {
        rule_id: rule.rule_id,
        expire_after_days: rule.expire_after_days,
        generation: generation(digest),
    })
}

/// Stamps a matched object with the rule's verdict; publishes every other object as it is. Never vetoes.
#[hook("object.pre-publish")]
fn stamp_rule(ctx: &CandidateContext) -> Result<PrePublish, Reason> {
    Ok(
        match evaluate(ctx.config_json(), &ctx.config_digest(), ctx.key()) {
            Ok(v) => PrePublish::metadata(v.proposals()),
            Err(_) => PrePublish::publish(),
        },
    )
}

/// (Slice 3 part 1) Writes the bucket's candidate report under the binding's current rule as the job's one derived
/// output, from one catalog snapshot; any refusal writes nothing.
#[hook("job.requested")]
fn report(ev: &CommittedEvent) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        return Err(Reason::new(
            "not delivered as a job: no report can be written",
        ));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new("the job names no destination grant"));
    };
    let Some((seq, _)) = ev.version() else {
        return Err(Reason::new("the request names no version: no report key"));
    };
    let rule = match Rule::from_settings(ev.config_json()) {
        Ok(r) => Some(r),
        Err(NoMatch::NoRule) => None,
        Err(_) => {
            return Err(Reason::new(
                "the binding's settings cannot be used: no report",
            ));
        }
    };
    let snap = job.catalog_open().map_err(refused)?;
    let body = report_body(
        rule.as_ref(),
        &generation(&ev.config_digest()),
        &mut Snapshot { job, snap: &snap },
    );
    // the snapshot is closed on every path; a scan's own refusal is the one reported
    let closed = snap.close();
    let body = body?;
    closed.map_err(refused)?;
    let key = output_key(ev.key(), seq);
    let output = job
        .begin_output(grant, &key, CONTENT_TYPE, &idempotency_key(&key, &body))
        .map_err(refused)?;
    job.write_output(&output, body.as_bytes())
        .map_err(refused)?;
    job.finish_output(&output, &sha256(body.as_bytes()))
        .map_err(refused)?;
    Ok(())
}

nv_stx_plugin_sdk::plugin!(
    "nv-stx-cp-004-lifecycle",
    config = Settings,
    stamp_rule,
    report
);

/// A host refusal as the hook's reason: its registered code only, never object data.
fn refused(e: HostError) -> Reason {
    Reason::new(&format!("report refused: {}; no report", e.code()))
}

/// One snapshot's pages as the report reads them, and the job's heartbeat. An `Err` is the host's code.
trait Pages {
    /// The next page and whether it ends the snapshot.
    fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String>;
    /// Renews the job's lease.
    fn heartbeat(&mut self) -> Result<(), String>;
}

/// The host's snapshot of the job's bucket, paged at the host's row bound.
struct Snapshot<'a> {
    job: &'a JobHandle,
    snap: &'a CatalogSnapshot,
}

impl Pages for Snapshot<'_> {
    fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String> {
        self.snap
            .scan(CATALOG_ROWS_MAX)
            .map_err(|e| e.code().to_owned())
    }

    fn heartbeat(&mut self) -> Result<(), String> {
        self.job.heartbeat().map_err(|e| e.code().to_owned())
    }
}

/// What one snapshot holds under the rule.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    scanned: u64,
    matched: u64,
    latest_modified_ns: Option<i64>,
    /// The earliest due time among the matched objects and its key (the first in key order on a tie).
    earliest_due: Option<(i128, Vec<u8>)>,
}

impl Tally {
    fn add(&mut self, rule: Option<&Rule>, e: &CatalogEntry) {
        self.scanned = self.scanned.saturating_add(1);
        self.latest_modified_ns = Some(
            self.latest_modified_ns
                .map_or(e.last_modified_ns, |l| l.max(e.last_modified_ns)),
        );
        let Some(rule) = rule.filter(|r| r.matches(&e.key)) else {
            return;
        };
        self.matched = self.matched.saturating_add(1);
        let due = rule.due_ns(e.last_modified_ns);
        if self.earliest_due.as_ref().is_none_or(|(d, _)| due < *d) {
            self.earliest_due = Some((due, e.key.clone()));
        }
    }
}

/// Every object of the snapshot `pages` reads, to its end, under `rule` (`None`: the binding has no rule). Each object
/// is counted once: keys must ascend strictly across the whole snapshot. Any refused page or heartbeat, or a key out of
/// order, is an `Err`: never a partial tally.
fn tally(rule: Option<&Rule>, pages: &mut impl Pages) -> Result<Tally, Reason> {
    let mut t = Tally::default();
    let mut last: Option<Vec<u8>> = None;
    let mut read = 0u32;
    loop {
        let (rows, done) = pages
            .next_page()
            .map_err(|c| Reason::new(&format!("snapshot read refused: {c}; no report")))?;
        let mut prev = last.as_deref();
        for e in &rows {
            if prev.is_some_and(|p| e.key.as_slice() <= p) {
                return Err(Reason::new(
                    "the snapshot answered a key out of order: no report",
                ));
            }
            t.add(rule, e);
            prev = Some(&e.key);
        }
        if let Some(e) = rows.last() {
            last = Some(e.key.clone());
        }
        if done {
            return Ok(t);
        }
        read = read.saturating_add(1);
        if read.is_multiple_of(PAGES_PER_HEARTBEAT) {
            pages
                .heartbeat()
                .map_err(|c| Reason::new(&format!("heartbeat refused: {c}; no report")))?;
        }
    }
}

/// The complete report of the snapshot `pages` reads, under `rule` and its `generation`; `Err` writes nothing.
fn report_body(
    rule: Option<&Rule>,
    generation: &str,
    pages: &mut impl Pages,
) -> Result<String, Reason> {
    let t = tally(rule, pages)?;
    report_json(rule, generation, &t)
}

/// The report as RFC 8785 canonical JSON (members in code-unit order). `Err` for an earliest-due key that is not UTF-8.
fn report_json(rule: Option<&Rule>, generation: &str, t: &Tally) -> Result<String, Reason> {
    let mut o = String::with_capacity(320);
    o.push_str("{\"earliest_due_key\":");
    match &t.earliest_due {
        Some((_, k)) => push_string(
            &mut o,
            std::str::from_utf8(k)
                .map_err(|_| Reason::new("an object key is not UTF-8: no report"))?,
        ),
        None => o.push_str("null"),
    }
    o.push_str(",\"earliest_due_ns\":");
    push_number(&mut o, t.earliest_due.as_ref().map(|(d, _)| *d));
    o.push_str(",\"expire_after_days\":");
    push_number(&mut o, rule.map(|r| i128::from(r.expire_after_days)));
    o.push_str(",\"format\":");
    push_string(&mut o, REPORT_FORMAT);
    o.push_str(",\"generation\":");
    push_string(&mut o, generation);
    o.push_str(",\"latest_modified_ns\":");
    push_number(&mut o, t.latest_modified_ns.map(i128::from));
    o.push_str(",\"matched\":");
    o.push_str(&t.matched.to_string());
    o.push_str(",\"prefix\":");
    match rule {
        Some(r) => push_string(&mut o, &r.prefix),
        None => o.push_str("null"),
    }
    o.push_str(",\"rule_id\":");
    match rule {
        Some(r) => push_string(&mut o, &r.rule_id),
        None => o.push_str("null"),
    }
    o.push_str(",\"scanned\":");
    o.push_str(&t.scanned.to_string());
    o.push('}');
    Ok(o)
}

/// The report's key for the request object `key`'s version `seq`.
fn output_key(key: &str, seq: u64) -> Vec<u8> {
    format!("{GENERATED_PREFIX}{OUTPUT_DIR}{key}/v{seq}{OUTPUT_SUFFIX}").into_bytes()
}

/// The output's idempotency key: the same report at the same key is the same output.
fn idempotency_key(key: &[u8], body: &str) -> [u8; 32] {
    let mut idem = Sha256::new();
    idem.update(OUTPUT_DIR.as_bytes());
    idem.update(&[0]);
    idem.update(key);
    idem.update(&[0]);
    idem.update(body.as_bytes());
    idem.finish()
}

fn push_number(out: &mut String, n: Option<i128>) {
    match n {
        Some(n) => out.push_str(&n.to_string()),
        None => out.push_str("null"),
    }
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

/// Unit tests of this worker's own logic (SEAM-16 INV-EXT-58), never host or integration evidence (INV-EXT-68).
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const D: [u8; 32] = [0xab; 32];

    fn judged(settings: &str, key: &str) -> Result<Verdict, NoMatch> {
        evaluate(settings, &D, key)
    }

    /// S4.25 task 1, ALLOW: a key under the rule's prefix is a candidate after `expire_after_days`, under the rule's
    /// ID and generation; a rule with no prefix matches every key; a rule with no ID is `rule-1`.
    #[test]
    fn s425_a_key_the_rule_matches_is_stamped_with_its_rule_days_and_generation() {
        let v = judged(
            r#"{"expire_after_days":30,"prefix":"logs/","rule_id":"logs-30d"}"#,
            "logs/2026/11/20.json",
        )
        .unwrap();
        assert_eq!(
            v,
            Verdict {
                rule_id: "logs-30d".into(),
                expire_after_days: 30,
                generation: "abababababababab".into(),
            }
        );
        assert_eq!(
            v.proposals(),
            [
                (RULE, "logs-30d".to_owned()),
                (EXPIRE_DAYS, "30".to_owned()),
                (GENERATION, "abababababababab".to_owned()),
            ]
        );
        let v = judged(r#"{"expire_after_days":1}"#, "any/key").unwrap();
        assert_eq!((v.rule_id.as_str(), v.expire_after_days), ("rule-1", 1));
    }

    /// S4.25 task 1, DENY (never a candidate): a key outside the prefix, a binding with no rule, and settings the
    /// worker cannot read or use (unknown member, out-of-range days, a rule ID that is not a plain token) stamp
    /// nothing: failure delays, never deletes early.
    #[test]
    fn s425_no_rule_another_prefix_or_unusable_settings_stamp_nothing() {
        let rule = r#"{"expire_after_days":30,"prefix":"logs/"}"#;
        assert_eq!(judged(rule, "data/logs/x"), Err(NoMatch::Prefix));
        assert_eq!(judged(rule, "logs"), Err(NoMatch::Prefix));
        assert_eq!(judged("{}", "logs/x"), Err(NoMatch::NoRule));
        assert_eq!(
            judged(r#"{"prefix":"logs/"}"#, "logs/x"),
            Err(NoMatch::NoRule)
        );
        for bad in [
            r#"{"expire_after_days":0}"#,
            r#"{"expire_after_days":36501}"#,
            r#"{"expire_after_days":"30"}"#,
            r#"{"expire_after_days":30,"noncurrent_days":1}"#,
            r#"{"expire_after_days":30,"rule_id":"a b"}"#,
            r#"{"expire_after_days":30,"rule_id":"r\r\nx-evil: 1"}"#,
            "not json",
        ] {
            assert_eq!(judged(bad, "logs/x"), Err(NoMatch::Unusable), "{bad}");
        }
    }

    /// The rule generation follows the settings: another digest is another generation.
    #[test]
    fn s425_the_generation_is_the_settings_digest() {
        let rule = r#"{"expire_after_days":7}"#;
        let a = evaluate(rule, &[0x01; 32], "k").unwrap();
        let b = evaluate(rule, &[0x02; 32], "k").unwrap();
        assert_eq!(a.generation, "0101010101010101");
        assert_ne!(a.generation, b.generation);
    }

    /// The hook never vetoes: a context with `{}` settings (no rule) publishes with no proposal.
    #[test]
    fn s425_the_hook_publishes_every_object_and_never_denies() {
        let c = CandidateContext::new("b", "logs/x", 3, BTreeMap::new(), "text/plain");
        assert_eq!(stamp_rule(&c), Ok(PrePublish::publish()));
    }

    /// The package's settings schema, as `pack` writes it for the `bucket_binding` scope.
    #[test]
    fn s425_the_settings_schema_is_three_optional_bounded_fields() {
        assert_eq!(
            <Settings as nv_stx_plugin_sdk::Config>::SCHEMA,
            r#"{"additionalProperties":false,"properties":{"expire_after_days":{"maximum":36500,"minimum":1,"type":"integer"},"prefix":{"maxLength":1024,"type":"string"},"rule_id":{"maxLength":64,"type":"string"}},"type":"object"}"#
        );
    }

    /// 2026-01-01T00:00:00Z, Unix nanoseconds.
    const T0: i64 = 1_767_225_600_000_000_000;
    const DAY: i64 = 86_400 * 1_000_000_000;

    fn entry(key: &str, last_modified_ns: i64) -> CatalogEntry {
        CatalogEntry {
            key: key.as_bytes().to_vec(),
            size: 1,
            etag: b"\"00\"".to_vec(),
            last_modified_ns,
            storage_class: 0,
        }
    }

    /// A snapshot double: its pages in order, then (with `fail_at`) a refusal of that page's read; it counts the reads
    /// and heartbeats, and refuses heartbeats after `fence_after` of them.
    #[derive(Default)]
    struct Fake {
        pages: Vec<Vec<CatalogEntry>>,
        fail_at: Option<(usize, &'static str)>,
        fence_after: Option<u32>,
        reads: usize,
        heartbeats: u32,
    }

    impl Fake {
        /// `rows` in pages of `per` rows (the last one ends the snapshot).
        fn paged(rows: Vec<CatalogEntry>, per: usize) -> Fake {
            Fake {
                pages: rows.chunks(per).map(<[CatalogEntry]>::to_vec).collect(),
                ..Fake::default()
            }
        }
    }

    impl Pages for Fake {
        fn next_page(&mut self) -> Result<(Vec<CatalogEntry>, bool), String> {
            let i = self.reads;
            self.reads += 1;
            if let Some((at, code)) = self.fail_at
                && at == i
            {
                return Err(code.to_owned());
            }
            let page = self.pages.get(i).cloned().unwrap_or_default();
            Ok((page, i + 1 >= self.pages.len()))
        }

        fn heartbeat(&mut self) -> Result<(), String> {
            self.heartbeats += 1;
            match self.fence_after {
                Some(n) if self.heartbeats > n => Err("EXT_LEASE_FENCED".to_owned()),
                _ => Ok(()),
            }
        }
    }

    fn rule(json: &str) -> Rule {
        Rule::from_settings(json).unwrap()
    }

    /// The fixture catalog: matches under `logs/` (the earliest due is not the first matched key) and non-matches
    /// outside it, one of them the newest write.
    fn fixture() -> Vec<CatalogEntry> {
        vec![
            entry("a/old", T0 - 100 * DAY),
            entry("logs/1", T0 - 10 * DAY),
            entry("logs/2", T0 - 40 * DAY),
            entry("logs/3", T0),
            entry("logsx", T0 - 50 * DAY),
            entry("z/new", T0 + DAY),
        ]
    }

    /// S4.25 slice 3, ALLOW: the report of the fixture catalog counts the scanned and the matched objects (`logs/1..3`,
    /// never `a/old`, `logsx` or `z/new`), names the earliest due among the matched (`logs/2`: Last-Modified + 30 days)
    /// and the newest Last-Modified of the whole snapshot, under the rule and its generation; an oracle written here.
    #[test]
    fn s425_report_counts_matches_and_names_the_earliest_due() {
        let r = rule(r#"{"expire_after_days":30,"prefix":"logs/","rule_id":"logs-30d"}"#);
        let mut p = Fake::paged(fixture(), 256);
        let body = report_body(Some(&r), "abababababababab", &mut p).unwrap();
        let due = i128::from(T0 - 40 * DAY) + 30 * i128::from(DAY);
        assert_eq!(
            body,
            format!(
                "{{\"earliest_due_key\":\"logs/2\",\"earliest_due_ns\":{due},\"expire_after_days\":30,\
                 \"format\":\"cp-004.report.v1\",\"generation\":\"abababababababab\",\"latest_modified_ns\":{},\
                 \"matched\":3,\"prefix\":\"logs/\",\"rule_id\":\"logs-30d\",\"scanned\":6}}",
                T0 + DAY
            )
        );
        assert_eq!(p.reads, 1);
        // a tie keeps the first in key order
        let tie = vec![entry("logs/b", T0), entry("logs/c", T0)];
        let t = tally(Some(&r), &mut Fake::paged(tie, 256)).unwrap();
        assert_eq!(t.earliest_due.map(|(_, k)| k), Some(b"logs/b".to_vec()));
    }

    /// S4.25 slice 3, DENY twin: a rule matching nothing reports zero matches and no earliest due; a binding with no
    /// rule reports its generation, the scanned count and a `null` rule; settings it cannot use are no rule at all
    /// (`Unusable`, which the job refuses before opening a snapshot).
    #[test]
    fn s425_report_of_no_match_or_no_rule_has_no_candidates() {
        let r = rule(r#"{"expire_after_days":30,"prefix":"tmp/"}"#);
        let body =
            report_body(Some(&r), "0101010101010101", &mut Fake::paged(fixture(), 4)).unwrap();
        assert_eq!(
            body,
            format!(
                "{{\"earliest_due_key\":null,\"earliest_due_ns\":null,\"expire_after_days\":30,\
                 \"format\":\"cp-004.report.v1\",\"generation\":\"0101010101010101\",\"latest_modified_ns\":{},\
                 \"matched\":0,\"prefix\":\"tmp/\",\"rule_id\":\"rule-1\",\"scanned\":6}}",
                T0 + DAY
            )
        );
        let body = report_body(None, "0202020202020202", &mut Fake::paged(Vec::new(), 4)).unwrap();
        assert_eq!(
            body,
            "{\"earliest_due_key\":null,\"earliest_due_ns\":null,\"expire_after_days\":null,\
             \"format\":\"cp-004.report.v1\",\"generation\":\"0202020202020202\",\"latest_modified_ns\":null,\
             \"matched\":0,\"prefix\":null,\"rule_id\":null,\"scanned\":0}"
        );
        assert_eq!(Rule::from_settings("{}"), Err(NoMatch::NoRule));
        assert_eq!(
            Rule::from_settings(r#"{"expire_after_days":3,"rule_id":"a b"}"#),
            Err(NoMatch::Unusable)
        );
    }

    /// S4.25 slice 3: a generation change is a new report. Other settings (another prefix and days) change the
    /// generation, the matches and the earliest due over the same catalog; the same rule under another digest changes
    /// only the generation.
    #[test]
    fn s425_report_follows_the_rule_generation() {
        let old = rule(r#"{"expire_after_days":30,"prefix":"logs/"}"#);
        let new = rule(r#"{"expire_after_days":7,"prefix":"a/"}"#);
        let a = report_body(
            Some(&old),
            &generation(&[1; 32]),
            &mut Fake::paged(fixture(), 2),
        )
        .unwrap();
        let b = report_body(
            Some(&new),
            &generation(&[2; 32]),
            &mut Fake::paged(fixture(), 2),
        )
        .unwrap();
        assert!(a.contains("\"generation\":\"0101010101010101\"") && a.contains("\"matched\":3"));
        assert!(b.contains("\"generation\":\"0202020202020202\"") && b.contains("\"matched\":1"));
        let due = i128::from(T0 - 100 * DAY) + 7 * i128::from(DAY);
        assert!(b.contains(&format!(
            "\"earliest_due_key\":\"a/old\",\"earliest_due_ns\":{due},"
        )));
        let c = report_body(
            Some(&old),
            &generation(&[3; 32]),
            &mut Fake::paged(fixture(), 2),
        )
        .unwrap();
        assert_eq!(
            c.replace("0303030303030303", "0101010101010101"),
            a,
            "only the generation differs"
        );
    }

    /// S4.25 slice 3: a snapshot of more rows than one scan returns (1000 objects in pages of the host's 256-row bound,
    /// and in short pages with an empty page before the end) counts every object exactly once, and heartbeats every 16
    /// pages. DENY: a page that repeats the previous page's last row (or any key out of order) refuses the report.
    #[test]
    fn s425_a_multi_page_scan_counts_every_object_once() {
        let mut rows: Vec<CatalogEntry> = (0..1000)
            .map(|i| {
                entry(
                    &format!("{}/{i:04}", if i % 4 == 0 { "logs" } else { "data" }),
                    T0 + i,
                )
            })
            .collect();
        // a snapshot answers in key order
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        let r = rule(r#"{"expire_after_days":1,"prefix":"logs/"}"#);
        let mut p = Fake::paged(rows.clone(), usize::try_from(CATALOG_ROWS_MAX).unwrap());
        let t = tally(Some(&r), &mut p).unwrap();
        assert_eq!(
            (t.scanned, t.matched, p.reads, p.heartbeats),
            (1000, 250, 4, 0)
        );
        assert_eq!(t.latest_modified_ns, Some(T0 + 999));
        assert_eq!(
            t.earliest_due,
            Some((i128::from(T0 + DAY), b"logs/0000".to_vec()))
        );
        let mut p = Fake::paged(rows.clone(), 25);
        p.pages.insert(7, Vec::new());
        let t2 = tally(Some(&r), &mut p).unwrap();
        assert_eq!(t2, t);
        assert_eq!((p.reads, p.heartbeats), (41, 2));
        // DENY: the host answers page 2 starting with page 1's last row again
        let mut p = Fake::paged(rows.clone(), 256);
        let again = p.pages[0][255].clone();
        p.pages[1].insert(0, again);
        assert!(
            tally(Some(&r), &mut p).is_err(),
            "a repeated row is never counted twice"
        );
        // DENY: two rows out of order inside one page
        let mut p = Fake::paged(rows, 256);
        p.pages[2].swap(3, 4);
        assert!(tally(Some(&r), &mut p).is_err());
    }

    /// S4.25 slice 3, DENY: a snapshot that expires mid-scan (`ERR_SNAPSHOT_EXPIRED` on page 3), another scan refusal,
    /// or a fenced heartbeat yields no report at all, never a partial count (the job writes nothing; the host retries
    /// it). ALLOW twin: the same snapshot read to its end yields the report.
    #[test]
    fn s425_a_snapshot_that_expires_or_fails_mid_scan_writes_no_report() {
        let rows: Vec<CatalogEntry> = (0..1000)
            .map(|i| entry(&format!("logs/{i:04}"), T0))
            .collect();
        let r = rule(r#"{"expire_after_days":1}"#);
        for code in [
            "ERR_SNAPSHOT_EXPIRED",
            "EXT_DEPENDENCY_UNAVAILABLE",
            "session_ended",
        ] {
            let mut p = Fake::paged(rows.clone(), 256);
            p.fail_at = Some((2, code));
            let e = report_body(Some(&r), "ab", &mut p).unwrap_err();
            assert!(
                e.as_str().contains(code) && e.as_str().contains("no report"),
                "{e:?}"
            );
            assert_eq!(p.reads, 3, "nothing is read after the refusal");
        }
        let mut p = Fake::paged(rows.clone(), 10);
        p.fence_after = Some(1);
        let e = report_body(Some(&r), "ab", &mut p).unwrap_err();
        assert!(e.as_str().contains("EXT_LEASE_FENCED"), "{e:?}");
        assert_eq!(p.reads, 32, "stopped at the second heartbeat");
        let body = report_body(Some(&r), "ab", &mut Fake::paged(rows, 256)).unwrap();
        assert!(body.contains("\"matched\":1000") && body.contains("\"scanned\":1000"));
    }

    /// S4.25 slice 3: the same snapshot gives the same report, at the same key, with the same idempotency key, however
    /// it is paged; the key is under the generated prefix, per request version.
    #[test]
    fn s425_the_report_name_and_content_are_deterministic() {
        let r = rule(r#"{"expire_after_days":30,"prefix":"logs/","rule_id":"r.1"}"#);
        let a = report_body(Some(&r), "abababababababab", &mut Fake::paged(fixture(), 1)).unwrap();
        let b = report_body(Some(&r), "abababababababab", &mut Fake::paged(fixture(), 5)).unwrap();
        assert_eq!(a, b);
        let k = output_key("reports/req", 3);
        assert_eq!(
            k,
            b".nvstx-derived/cp-004/reports/req/v3.lifecycle-report.json"
        );
        assert_eq!(output_key("reports/req", 3), k);
        assert_eq!(idempotency_key(&k, &a), idempotency_key(&k, &b));
        assert_ne!(
            idempotency_key(&k, &a),
            idempotency_key(&output_key("reports/req", 4), &a)
        );
    }

    /// The report's strings are JCS: a key with a quote, a backslash and a control character is escaped.
    #[test]
    fn s425_report_strings_are_escaped() {
        let r = rule(r#"{"expire_after_days":1}"#);
        let rows = vec![entry("a\"b\\c\u{1}", T0)];
        let body = report_body(Some(&r), "ab", &mut Fake::paged(rows, 1)).unwrap();
        assert!(
            body.starts_with("{\"earliest_due_key\":\"a\\\"b\\\\c\\u0001\","),
            "{body}"
        );
        let bad = CatalogEntry {
            key: vec![0xff],
            ..entry("", T0)
        };
        assert!(report_body(Some(&r), "ab", &mut Fake::paged(vec![bad], 1)).is_err());
    }

    /// Outside a job (a context built with `::new`) the report job writes nothing and says why.
    #[test]
    fn s425_the_report_needs_a_job() {
        let e = CommittedEvent::new("b", "req", 1, BTreeMap::new(), "text/plain");
        assert!(
            report(&e)
                .unwrap_err()
                .as_str()
                .contains("not delivered as a job")
        );
    }
}
