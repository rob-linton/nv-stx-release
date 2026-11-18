//! `bed-evidence-read`: a namespace's `metering.evidence` outbox events read back (S4.20 slice 1: the checkpoints an lb
//! appended through C2 method 7 `AppendMeterCheckpoint`, which CP-019 writes on outbox partition 0). Bed tooling, built
//! only with `bed-config-source`, never packaged (SEAM-01 INV-WS-50).
//!
//! It reads one outbox partition of the namespace at one snapshot through [`bed_audit::read_t1`] (the
//! `bed-audit-read` read: owner-checked rows from order 1, gap-free, at most `bed_audit::MAX_ROWS` rows, a larger
//! partition refused `MD_BOUND_EXCEEDED`, never cut short), keeps the events of the asked class and decodes each payload
//! with `nv_stx_billing::evidence::decode` (SEAM-25 §3.9). A `CounterCheckpoint` body prints its producer (the
//! canonical `tp_` text), kind, index, boot epoch, seq, part of parts, `final`, interval and series count; any other body
//! prints its kind only. No series key, bucket, principal, object key or secret is printed (SEAM-25 INV-BIL-29).
//!
//! Usage: `bed-evidence-read --pd <host:port> --ca <pem> --cert <pem> --key <pem> --tenant <id> --namespace <id>
//! --class metering.evidence [--partition N]` (partition 0 by default), the IDs in their canonical text form (as the
//! bed seed record holds them). One JSON line per event of the class, then a summary line. Exit 0: every event decoded;
//! 1: an event's payload did not decode; 3: the read was refused; 2: usage, or a class other than `metering.evidence`
//! (the only class this reader decodes so far).
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use nv_stx_billing::evidence::{self, Body, CounterCheckpoint, EvidenceError};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::bed_audit;
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaTls, install_crypto_provider};
use nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore;
use nv_stx_metadata::authority::OUTBOX_PARTITIONS;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::event_type;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, ProducerId, TenantId};
use serde_json::json;

const USAGE: &str = "usage: bed-evidence-read --pd <host:port> --ca <pem> --cert <pem> --key <pem> --tenant <id> \
                     --namespace <id> --class metering.evidence [--partition N]";

struct Args {
    pd: String,
    tls: MetaTls,
    ns: NamespaceScope,
    class: EventClass,
    partition: u16,
}

fn args() -> Result<Args, String> {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        let i = v.iter().position(|a| a == flag)?;
        v.get(i + 1).cloned()
    };
    let need = |flag: &str| get(flag).ok_or_else(|| format!("{flag} is required"));
    let class = need("--class")?;
    let class = match EventClass::parse(&class) {
        Some(EventClass::MeteringEvidence) => EventClass::MeteringEvidence,
        Some(_) => {
            return Err(format!(
                "--class {class}: only metering.evidence is decoded so far"
            ));
        }
        None => {
            return Err(format!(
                "--class {class} is not a registered outbox event class"
            ));
        }
    };
    let tenant = TenantId::parse_text(&need("--tenant")?)
        .map_err(|_| "--tenant must be a TenantId in its canonical text form")?;
    let namespace = NamespaceId::parse_text(&need("--namespace")?)
        .map_err(|_| "--namespace must be a NamespaceId in its canonical text form")?;
    let partition = match get("--partition") {
        None => 0,
        Some(s) => s
            .parse::<u16>()
            .ok()
            .filter(|p| *p < OUTBOX_PARTITIONS)
            .ok_or("--partition must be below OUTBOX_PARTITIONS (256)")?,
    };
    Ok(Args {
        pd: need("--pd")?,
        tls: MetaTls {
            ca: MetaCaBundle::from_meta_plane_pem(PathBuf::from(need("--ca")?)),
            cert: PathBuf::from(need("--cert")?),
            key: PathBuf::from(need("--key")?),
        },
        ns: NamespaceScope { tenant, namespace },
        class,
        partition,
    })
}

/// The canonical `tp_` text of a checkpoint's `producer_id`, or `None` when it is not 16 non-zero bytes.
fn producer_text(raw: &[u8]) -> Option<String> {
    let b: [u8; 16] = raw.try_into().ok()?;
    ProducerId::from_bytes(b).ok().map(|p| p.to_text())
}

fn counter(c: &CounterCheckpoint) -> serde_json::Value {
    json!({"body": "counter", "producer_id": producer_text(&c.producer_id), "producer_kind": c.producer_kind,
           "producer_index": c.producer_index, "boot_epoch": c.boot_epoch, "seq": c.seq, "part": c.part,
           "parts": c.parts, "final": c.r#final, "interval_start_ms": c.interval_start_ms,
           "interval_end_ms": c.interval_end_ms, "series": c.series.len()})
}

/// One event's line (its order, class and decoded payload) and whether its payload decoded.
fn line(
    partition: u16,
    commit_order: u64,
    class: EventClass,
    data: &[u8],
) -> (serde_json::Value, bool) {
    let mut out =
        json!({"partition": partition, "commit_order": commit_order, "class": class.as_str()});
    match evidence::decode(data) {
        Err(e) => {
            let (EvidenceError::Unsupported(why) | EvidenceError::Rejected(why)) = e;
            out["decode"] = json!(e.code());
            out["reason"] = json!(why);
            (out, false)
        }
        Ok(ev) => {
            let body = match &ev.body {
                Some(Body::Counter(c)) => counter(c),
                Some(Body::Lifecycle(_)) => json!({"body": "lifecycle"}),
                Some(Body::Transfer(_)) => json!({"body": "transfer"}),
                Some(Body::Boundary(_)) => json!({"body": "boundary"}),
                Some(Body::Reconcile(_)) => json!({"body": "reconcile"}),
                None => json!({"body": null}),
            };
            out["schema_version"] = json!(ev.schema_version);
            if let (Some(o), Some(b)) = (out.as_object_mut(), body.as_object()) {
                o.extend(b.clone());
            }
            (out, true)
        }
    }
}

async fn run(a: &Args) -> Result<(Vec<serde_json::Value>, usize, bool), String> {
    let link = nv_stx_cp_019_tikv_metadata::client::MetaLink::Mtls(a.tls.clone());
    let auth = TikvAuthority::connect(vec![a.pd.clone()], &link, Duration::from_secs(10), 1)
        .await
        .map_err(|e| format!("cannot reach the store through PD: {}", e.code()))?;
    let mut snap = auth
        .snapshot()
        .await
        .map_err(|e| format!("snapshot: {}", e.code()))?;
    let s = bed_audit::read_t1(&mut snap, &a.ns, a.partition)
        .await
        .map_err(|e| format!("partition {}: {}", a.partition, e.code()))?;
    let want = event_type(a.class);
    let (mut lines, mut all_ok) = (Vec::new(), true);
    for (k, e) in s.events.iter().filter(|(_, e)| e.r#type == want) {
        let (l, ok) = line(a.partition, k.commit_order, a.class, &e.data);
        all_ok &= ok;
        lines.push(l);
    }
    Ok((lines, s.events.len(), all_ok))
}

fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "bed-evidence-read: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut out = std::io::stdout();
    let refused = |why: String| {
        let _ = writeln!(
            std::io::stdout(),
            "{}",
            json!({"evidence": "refused", "why": why})
        );
        ExitCode::from(3)
    };
    if install_crypto_provider().is_err() {
        return refused("the aws-lc-rs crypto provider cannot be installed".into());
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return refused(format!("runtime: {e}")),
    };
    match rt.block_on(run(&a)) {
        Err(why) => refused(why),
        Ok((lines, outbox_events, ok)) => {
            for l in &lines {
                let _ = writeln!(out, "{l}");
            }
            let counters = lines.iter().filter(|l| l["body"] == "counter").count();
            let _ = writeln!(
                out,
                "{}",
                json!({"evidence": if ok { "decoded" } else { "not-decoded" }, "class": a.class.as_str(),
                       "partition": a.partition, "outbox_events": outbox_events, "events": lines.len(),
                       "counter_events": counters})
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}
