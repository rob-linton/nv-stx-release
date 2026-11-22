//! `usage metered` (S4.20 P1b-3c1): argument parsing, the request target it builds, the authority gate and the table.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;

use super::*;
use crate::profile::{self, Invocation};
use crate::remote::{Command, get_target};

const TN: &str = "tn_00000000000000000000000001";
const NS: &str = "ns_00000000000000000000000001";

fn no_env(_: &str) -> Option<OsString> {
    None
}

fn argv<'a>(cluster: bool, words: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    if cluster {
        v.extend(["--authority", "cluster"]);
    }
    v.extend_from_slice(words);
    v
}

fn base<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut w = vec![
        "usage",
        "metered",
        "--tenant",
        TN,
        "--namespace",
        NS,
        "--from",
        "1790812800000",
        "--to",
        "1790816400000",
    ];
    w.extend_from_slice(extra);
    w
}

/// ALLOW: at `--authority cluster` the verb parses to one GET of `/v1/tenants/{tenant}/billing/usage` with
/// `namespace_id`, `from` and `to`, then `meter`, `after` and `limit` when given, in that order; json output too.
#[test]
fn s420c1_usage_metered_parses_and_builds_its_request_target() {
    let Ok(Invocation::Remote(r)) = profile::parse(&argv(true, &base(&[])), &no_env) else {
        panic!(
            "{:?}",
            profile::parse(&argv(true, &base(&[])), &no_env).err()
        );
    };
    assert_eq!(
        get_target(&r.command),
        Some(format!(
            "/v1/tenants/{TN}/billing/usage?namespace_id={NS}&from=1790812800000&to=1790816400000"
        ))
    );
    let all = base(&[
        "--meter",
        "requests.read",
        "--after",
        "0a1b",
        "--limit",
        "5",
    ]);
    let Ok(Invocation::Remote(r)) = profile::parse(&argv(true, &all), &no_env) else {
        panic!("all options");
    };
    let Command::UsageMetered(m) = &r.command else {
        panic!("{:?}", r.command);
    };
    assert_eq!(
        (m.meter.as_deref(), m.after.as_deref(), m.limit.as_deref()),
        (Some("requests.read"), Some("0a1b"), Some("5"))
    );
    assert_eq!(
        get_target(&r.command),
        Some(format!(
            "/v1/tenants/{TN}/billing/usage?namespace_id={NS}&from=1790812800000&to=1790816400000\
             &meter=requests.read&after=0a1b&limit=5"
        ))
    );
    let mut json = vec!["--output", "json"];
    json.extend(base(&[]));
    assert!(matches!(
        profile::parse(&argv(true, &json), &no_env),
        Ok(Invocation::Remote(_))
    ));
}

/// DENY (usage errors, nothing sent): a missing `--namespace` (or tenant, from, to), a malformed ID, a value that would
/// reshape the target, an extra word, and the verb's options on another verb; and at node authority the verb is refused
/// as a cluster-authority route before any connection.
#[test]
fn s420c1_usage_metered_refuses_bad_arguments_and_node_authority() {
    let e = profile::parse(
        &argv(
            true,
            &[
                "usage", "metered", "--tenant", TN, "--from", "1", "--to", "2",
            ],
        ),
        &no_env,
    )
    .err()
    .unwrap();
    assert!(e.contains("--namespace"), "{e}");
    let bad: Vec<Vec<&str>> = vec![
        vec![
            "usage",
            "metered",
            "--namespace",
            NS,
            "--from",
            "1",
            "--to",
            "2",
        ],
        vec![
            "usage",
            "metered",
            "--tenant",
            TN,
            "--namespace",
            NS,
            "--to",
            "2",
        ],
        vec![
            "usage",
            "metered",
            "--tenant",
            TN,
            "--namespace",
            NS,
            "--from",
            "1",
        ],
        base(&["--meter", "requests.read&limit=1"]),
        base(&["--after", "zz"]),
        base(&["--after", "0A"]),
        base(&["--limit", "1&x=y"]),
        base(&["--limit", "1000"]),
        base(&["x"]),
        vec![
            "usage",
            "metered",
            "--tenant",
            "tn_x/../..",
            "--namespace",
            NS,
            "--from",
            "1",
            "--to",
            "2",
        ],
        vec![
            "usage",
            "metered",
            "--tenant",
            TN,
            "--namespace",
            "ns_x?y=z",
            "--from",
            "1",
            "--to",
            "2",
        ],
        vec![
            "usage",
            "metered",
            "--tenant",
            TN,
            "--namespace",
            NS,
            "--from",
            "-1",
            "--to",
            "2",
        ],
        vec!["metrics", "--namespace", NS, "--from", "1"],
        vec!["metrics", "--namespace", NS, "--limit", "1"],
    ];
    for w in bad {
        assert!(profile::parse(&argv(true, &w), &no_env).is_err(), "{w:?}");
    }
    let e = profile::parse(&argv(false, &base(&[])), &no_env)
        .err()
        .unwrap();
    assert!(e.contains("is a cluster-authority route"), "{e}");
}

/// The table: one line per usage row (a dash for no bucket, the principal kind when there is no principal ID), then
/// the gaps (`open` for an open-ended one); the next cursor is read for stderr; a body that is not a usage view
/// prints raw (no table).
#[test]
fn s420c1_usage_metered_table_lists_rows_then_gaps() {
    let body = br#"{"tenant_id":"tn_00000000000000000000000001","namespace_id":"ns_00000000000000000000000001",
        "interval_ms":3600000,"from_ms":0,"to_ms":3600000,"provisional":true,
        "usage":[{"interval_start_ms":0,"meter":"requests.read","bucket_id":"bk_00000000000000000000000001",
                  "principal_kind":"principal","principal_id":"pr_00000000000000000000000001","quantity":"16"},
                 {"interval_start_ms":0,"meter":"storage.logical_retained","bucket_id":null,
                  "principal_kind":"anonymous","principal_id":null,"quantity":"5900000"}],
        "gaps":[{"gap_id":"bg_00000000000000000000000001","reason":"producer-restart","from_ms":60000,"to_ms":null,
                 "reset_seen":false,"producer_id":"tp_00000000000000000000000001","boot_epoch":"4294971665"}],
        "gaps_truncated":false,"next":"0a1b"}"#;
    let t = table(body).unwrap();
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        [
            "INTERVAL-START",
            "METER",
            "BUCKET",
            "PRINCIPAL",
            "QUANTITY",
            "STATE",
            "PROVISIONAL",
            "LABELS"
        ]
    );
    // (P2-6) a P1 answer has no state: shown as `-`, provisional
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        [
            "0",
            "requests.read",
            "bk_00000000000000000000000001",
            "pr_00000000000000000000000001",
            "16",
            "-",
            "yes",
            "-"
        ]
    );
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        [
            "0",
            "storage.logical_retained",
            "-",
            "anonymous",
            "5900000",
            "-",
            "yes",
            "-"
        ]
    );
    assert_eq!(lines[3], "GAPS");
    assert_eq!(
        lines[5].split_whitespace().collect::<Vec<_>>(),
        [
            "bg_00000000000000000000000001",
            "producer-restart",
            "60000",
            "open",
            "tp_00000000000000000000000001"
        ]
    );
    assert_eq!(lines[6], "WATERMARK none  PROVISIONAL yes");
    assert_eq!(next_cursor(body).as_deref(), Some("0a1b"));
    assert!(table(br#"{"type":"urn:nv-stx:problem:not_found"}"#).is_none());
}

/// (S4.20 P2-6) The table shows each row's interval state, whether it is provisional and its labels (a count, `+` when
/// it is a lower bound), then the watermark and the view's provisional flag; a state this build does not know is shown
/// provisional even when the server says final (SEAM-17 Q9 condition 2).
#[test]
fn s420p26_usage_metered_table_shows_the_state_per_row_and_the_watermark() {
    let body = br#"{"tenant_id":"tn_00000000000000000000000001","namespace_id":"ns_00000000000000000000000001",
        "interval_ms":60000,"from_ms":0,"to_ms":180000,"provisional":true,"watermark_ms":120000,
        "usage":[{"interval_start_ms":0,"meter":"requests.read","bucket_id":null,"principal_kind":"anonymous",
                  "principal_id":null,"quantity":"16","interval_state":"closed_with_gaps","provisional":false,
                  "labels":[{"label":"gap","count":2,"count_complete":true},{"label":"reconciliation-not-run"}]},
                 {"interval_start_ms":60000,"meter":"requests.read","bucket_id":null,"principal_kind":"anonymous",
                  "principal_id":null,"quantity":"3","interval_state":"closed_with_gaps","provisional":true,
                  "labels":[{"label":"producer-silent","count":1,"count_complete":false},{"label":"development_clock"}]},
                 {"interval_start_ms":120000,"meter":"requests.read","bucket_id":null,"principal_kind":"anonymous",
                  "principal_id":null,"quantity":"1","interval_state":"reconciled","provisional":false,"labels":[]}],
        "gaps":[],"gaps_truncated":false}"#;
    let t = table(body).unwrap();
    let lines: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        lines[1][5..],
        ["closed_with_gaps", "no", "gap=2,reconciliation-not-run"]
    );
    assert_eq!(
        lines[2][5..],
        [
            "closed_with_gaps",
            "yes",
            "producer-silent=1+,development_clock"
        ]
    );
    assert_eq!(lines[3][5..], ["reconciled", "yes", "-"]);
    assert_eq!(t.lines().last(), Some("WATERMARK 120000  PROVISIONAL yes"));
    let fin = String::from_utf8_lossy(body).replace(
        r#""provisional":true,"watermark_ms""#,
        r#""provisional":false,"watermark_ms""#,
    );
    assert_eq!(
        table(fin.as_bytes()).unwrap().lines().last(),
        Some("WATERMARK 120000  PROVISIONAL no")
    );
}
