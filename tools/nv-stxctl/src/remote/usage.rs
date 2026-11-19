//! `usage metered` (S4.20 P1b-3c1; SEAM-25 §3.25): one namespace's metered usage, `GET
//! /v1/tenants/{tenant_id}/billing/usage?namespace_id=…&from=…&to=…[&meter=…][&after=…][&limit=…]` at cluster authority.
//! Every value is checked text before it goes into the request target (never percent-encoded, so none can reshape it);
//! the server owns every range (the window's 24 intervals, `limit`'s 1..=256), refusing and never clamping. The table
//! is one line per usage row (INTERVAL-START METER BUCKET PRINCIPAL QUANTITY STATE PROVISIONAL LABELS; S4.20 P2-6: the
//! row's interval state, `yes` unless the row is final, and its labels, `gap=N` with `+` when N is a lower bound), then
//! a GAPS section, then one `WATERMARK <ms>|none  PROVISIONAL yes|no` line; the next page's cursor goes to stderr. A row
//! without a state (a P1 server) or with a state this build does not know is shown provisional (SEAM-17 Q9 condition
//! 2). `--output json` prints the answer as it came.

use std::fmt::Write as _;

use nv_stx_types::id::{NamespaceId, TenantId};

/// The route's path under the tenant.
pub(crate) fn path(tenant: &str) -> String {
    format!("/v1/tenants/{tenant}/billing/usage")
}

/// The checked arguments of `usage metered`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Metered {
    /// The canonical `tn_…` text.
    pub(crate) tenant: String,
    /// The canonical `ns_…` text.
    pub(crate) namespace: String,
    /// The window's start, epoch milliseconds, decimal digits as given.
    pub(crate) from: String,
    /// The window's end, epoch milliseconds, decimal digits as given.
    pub(crate) to: String,
    /// A meter ID of the base catalogue.
    pub(crate) meter: Option<String>,
    /// The opaque cursor a previous page printed.
    pub(crate) after: Option<String>,
    /// Rows per page, decimal digits as given.
    pub(crate) limit: Option<String>,
}

/// Decimal digits only, at most `max` of them.
fn digits(flag: &str, v: &str, max: usize) -> Result<String, String> {
    (!v.is_empty() && v.len() <= max && v.bytes().all(|b| b.is_ascii_digit()))
        .then(|| v.to_owned())
        .ok_or_else(|| format!("{flag} {v} is not a decimal of at most {max} digits"))
}

/// `usage metered`'s arguments checked (module docs); each `None` is an option not given.
///
/// # Errors
/// A usage error naming the first missing or malformed argument.
pub(crate) fn parse(
    tenant: Option<&str>,
    namespace: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
    meter: Option<&str>,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<Metered, String> {
    let (Some(t), Some(n), Some(f), Some(e)) = (tenant, namespace, from, to) else {
        return Err("usage metered needs --tenant, --namespace, --from and --to".to_owned());
    };
    TenantId::parse_text(t).map_err(|_| format!("--tenant {t} is not a tenant ID (tn_…)"))?;
    NamespaceId::parse_text(n)
        .map_err(|_| format!("--namespace {n} is not a namespace ID (ns_…)"))?;
    let meter = meter
        .map(|m| {
            (!m.is_empty()
                && m.len() <= 64
                && m.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_'
                }))
            .then(|| m.to_owned())
            .ok_or_else(|| format!("--meter {m} is not a meter ID (e.g. requests.read)"))
        })
        .transpose()?;
    let after = after
        .map(|a| {
            (a.len() >= 2
                && a.len() <= 1024
                && a.len() % 2 == 0
                && a.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| a.to_owned())
            .ok_or_else(|| {
                "--after is not a cursor a previous page printed (lowercase hex)".to_owned()
            })
        })
        .transpose()?;
    Ok(Metered {
        tenant: t.to_owned(),
        namespace: n.to_owned(),
        from: digits("--from", f, 16)?,
        to: digits("--to", e, 16)?,
        meter,
        after,
        limit: limit.map(|l| digits("--limit", l, 3)).transpose()?,
    })
}

/// The request target: the path and the query words, in this order.
pub(crate) fn target(m: &Metered) -> String {
    let mut s = format!(
        "{}?namespace_id={}&from={}&to={}",
        path(&m.tenant),
        m.namespace,
        m.from,
        m.to
    );
    for (name, v) in [
        ("meter", &m.meter),
        ("after", &m.after),
        ("limit", &m.limit),
    ] {
        if let Some(v) = v {
            let _ = write!(s, "&{name}={v}");
        }
    }
    s
}

/// The answer's fields the table prints (`BillingUsageView`).
#[derive(serde::Deserialize)]
struct View {
    usage: Vec<Row>,
    gaps: Vec<Gap>,
    gaps_truncated: bool,
    next: Option<String>,
    /// (P2-6) Absent from a P1 server.
    #[serde(default)]
    provisional: Option<bool>,
    #[serde(default)]
    watermark_ms: Option<u64>,
}

#[derive(serde::Deserialize)]
struct Row {
    interval_start_ms: u64,
    meter: String,
    bucket_id: Option<String>,
    principal_kind: String,
    principal_id: Option<String>,
    quantity: String,
    /// (P2-6) Absent from a P1 server.
    #[serde(default)]
    interval_state: Option<String>,
    #[serde(default)]
    provisional: Option<bool>,
    #[serde(default)]
    labels: Vec<Label>,
}

#[derive(serde::Deserialize)]
struct Label {
    label: String,
    #[serde(default)]
    count: Option<u64>,
    #[serde(default)]
    count_complete: Option<bool>,
}

/// The interval states this build knows (SEAM-17 Q9 condition 2: any other is provisional).
const STATES: [&str; 4] = ["open", "closing", "closed", "closed_with_gaps"];

/// A row is final only when the server says so and its state is one this build knows.
fn row_final(r: &Row) -> bool {
    r.provisional == Some(false)
        && r.interval_state
            .as_deref()
            .is_some_and(|s| STATES.contains(&s))
}

/// `label` or `label=N` (`+` when N is a lower bound), comma-separated; `-` for none.
fn labels(ls: &[Label]) -> String {
    if ls.is_empty() {
        return "-".to_owned();
    }
    let one = |l: &Label| match l.count {
        Some(n) => {
            let partial = if l.count_complete == Some(false) {
                "+"
            } else {
                ""
            };
            format!("{}={n}{partial}", l.label)
        }
        None => l.label.clone(),
    };
    ls.iter().map(one).collect::<Vec<_>>().join(",")
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.to_owned()
}

#[derive(serde::Deserialize)]
struct Gap {
    gap_id: String,
    reason: String,
    from_ms: i64,
    to_ms: Option<i64>,
    producer_id: Option<String>,
}

/// Columns padded to their widest cell, two spaces apart.
fn columns(rows: &[Vec<String>]) -> String {
    let mut w = Vec::new();
    for r in rows {
        w.resize(w.len().max(r.len()), 0usize);
        for (wi, c) in w.iter_mut().zip(r) {
            *wi = (*wi).max(c.chars().count());
        }
    }
    let mut s = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .zip(&w)
            .map(|(c, wi)| format!("{c:<wi$}"))
            .collect();
        s.push_str(line.join("  ").trim_end());
        s.push('\n');
    }
    s
}

/// The table (module docs); `None` when the body is not a usage view, and the raw body is printed instead.
pub(crate) fn table(body: &[u8]) -> Option<String> {
    let v: View = serde_json::from_slice(body).ok()?;
    let dash = |o: Option<String>| o.unwrap_or_else(|| "-".to_owned());
    let mut rows = vec![
        [
            "INTERVAL-START",
            "METER",
            "BUCKET",
            "PRINCIPAL",
            "QUANTITY",
            "STATE",
            "PROVISIONAL",
            "LABELS",
        ]
        .map(str::to_owned)
        .to_vec(),
    ];
    for u in v.usage {
        let provisional = yes_no(!row_final(&u));
        let labels = labels(&u.labels);
        let principal = match u.principal_id {
            Some(p) => p,
            None => u.principal_kind,
        };
        rows.push(vec![
            u.interval_start_ms.to_string(),
            u.meter,
            dash(u.bucket_id),
            principal,
            u.quantity,
            dash(u.interval_state),
            provisional,
            labels,
        ]);
    }
    let mut s = columns(&rows);
    s.push_str(if v.gaps_truncated {
        "GAPS (more than listed)\n"
    } else {
        "GAPS\n"
    });
    let mut gaps = vec![
        ["GAP", "REASON", "FROM", "TO", "PRODUCER"]
            .map(str::to_owned)
            .to_vec(),
    ];
    for g in v.gaps {
        gaps.push(vec![
            g.gap_id,
            g.reason,
            g.from_ms.to_string(),
            g.to_ms.map_or_else(|| "open".to_owned(), |t| t.to_string()),
            dash(g.producer_id),
        ]);
    }
    s.push_str(&columns(&gaps));
    let _ = writeln!(
        s,
        "WATERMARK {}  PROVISIONAL {}",
        v.watermark_ms
            .map_or_else(|| "none".to_owned(), |w| w.to_string()),
        yes_no(v.provisional != Some(false))
    );
    Some(s)
}

/// The next page's cursor of a 2xx body, if any.
pub(crate) fn next_cursor(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<View>(body).ok()?.next
}

#[cfg(test)]
mod tests;
