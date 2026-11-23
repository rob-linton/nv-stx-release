//! `bed-audit-read`: a namespace's sealed T1 audit stream read back and verified (WP-D0-11 (e) slice 2c-2; the user's
//! read is `tools/bed/bed-remote.py audit`, which runs this on the bed). Bed tooling, built only with
//! `bed-config-source`, never packaged (SEAM-01 INV-WS-50).
//!
//! For each outbox partition of the namespace, at one snapshot ([`bed_audit::read_t1`], owner-checked rows):
//! - `verify_chain` over the batches from the genesis, with the partition's `audit.required` outbox events as the
//!   source (digests, `prev_batch_digest` continuity, `batch_seq` and `audit_seq` contiguity, outbox completeness);
//! - each signature (SEAM-18 §3.8, SEAM-13 §3.19.2 `audit-seal`): the leaf whose SHA-256 is `sealer_cert_sha256`
//!   (archived in this or an earlier batch), `identity_key_id` = its SPKI SHA-256, role `storage`, and ECDSA P-256
//!   over `seal_input`. The chain to a `svc`-issuing CA, the SAN node and the leaf's validity at `sealed_unix_ns` are
//!   not checked here (`"signer_chain": "not_checked"`).
//!
//! An unsigned batch is reported `unsigned` and never passes (SEAM-18 OD-TEL-22). Audit events after the last batch
//! are `pending` (not sealed yet), not a failure.
//!
//! Usage: `bed-audit-read --pd <host:port> --ca <pem> --cert <pem> --key <pem> --tenant <id> --namespace <id>
//! [--partition N]`, the IDs in their canonical text form (as the bed seed record holds them). One JSON line per partition with rows, then a summary line. Exit 0: every batch verified and
//! signed; 1: a verification failure or an unsigned batch; 3: the read was refused; 2: usage.
//!
//! S6.23 M6b-1: `bed-audit-read --pd .. --ca .. --cert .. --key .. --infrastructure [--kind NAME]` lists the
//! infrastructure T2 stream (partition 0; [`bed_audit::read_infra`], every event from seq 1 to the head at one
//! snapshot), each event decoded by SEAM-18's `audit::decode`: one JSON line per event (`seq`, `kind`, and for
//! `top.membership.changed` `member`, `released_by`, `cluster_epoch`, `status`, `pending_buckets`, `late_published`,
//! `dropped`, `release_tso`), only kind NAME with `--kind`, then `{"audit": "infrastructure", "events": n}`. The stream
//! has no sealer yet (OD-TEL-24): nothing is verified. Exit 0: every event decoded; 1: an event did not decode; 3: the
//! read was refused.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
use nv_stx_cp_019_tikv_metadata::bed_audit::{self, T1Stream};
use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaTls, install_crypto_provider};
use nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore;
use nv_stx_metadata::authority::OUTBOX_PARTITIONS;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::event_type;
use nv_stx_telemetry::audit::batch::{
    AuditBatch, ChainStart, ROLE_STORAGE, SourceEvent, VerifyFailure, decode_batch, seal_input,
    source_range, verify_chain,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, NodeId, TenantId};
use serde_json::json;

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// What to read: a namespace's sealed T1 stream, or (S6.23 M6b-1) the infrastructure T2 stream.
enum Mode {
    T1 {
        ns: NamespaceScope,
        partition: Option<u16>,
    },
    Infrastructure {
        kind: Option<String>,
    },
}

struct Args {
    pd: String,
    tls: MetaTls,
    mode: Mode,
}

fn args() -> Result<Args, String> {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        let i = v.iter().position(|a| a == flag)?;
        v.get(i + 1).cloned()
    };
    let need = |flag: &str| get(flag).ok_or_else(|| format!("{flag} is required"));
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(PathBuf::from(need("--ca")?)),
        cert: PathBuf::from(need("--cert")?),
        key: PathBuf::from(need("--key")?),
    };
    if v.iter().any(|a| a == "--infrastructure") {
        if ["--tenant", "--namespace", "--partition"]
            .iter()
            .any(|f| v.iter().any(|a| a == f))
        {
            return Err("--infrastructure takes no --tenant, --namespace or --partition".into());
        }
        let kind = get("--kind");
        if kind
            .as_deref()
            .is_some_and(|k| k.is_empty() || k.starts_with("--"))
        {
            return Err("--kind names an audit kind, such as top.membership.changed".into());
        }
        return Ok(Args {
            pd: need("--pd")?,
            tls,
            mode: Mode::Infrastructure { kind },
        });
    }
    if v.iter().any(|a| a == "--kind") {
        return Err("--kind is for --infrastructure".into());
    }
    let tenant = TenantId::parse_text(&need("--tenant")?)
        .map_err(|_| "--tenant must be a TenantId in its canonical text form")?;
    let namespace = NamespaceId::parse_text(&need("--namespace")?)
        .map_err(|_| "--namespace must be a NamespaceId in its canonical text form")?;
    let partition = match get("--partition") {
        None => None,
        Some(s) => Some(
            s.parse::<u16>()
                .ok()
                .filter(|p| *p < OUTBOX_PARTITIONS)
                .ok_or("--partition must be below OUTBOX_PARTITIONS (256)")?,
        ),
    };
    Ok(Args {
        pd: need("--pd")?,
        tls,
        mode: Mode::T1 {
            ns: NamespaceScope { tenant, namespace },
            partition,
        },
    })
}

/// A 16-byte node ID in its canonical text form (hex when it is not a valid `NodeId`).
fn node_text(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b)
        .ok()
        .and_then(|a| NodeId::from_bytes(a).ok())
        .map_or_else(|| hex(b), |n| n.to_text())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One infrastructure event's line (S6.23 M6b-1), or `None` when `--kind` filters it out; `Err` when it does not decode.
fn infra_line(
    seq: u64,
    bytes: &[u8],
    kind: Option<&str>,
) -> Result<Option<serde_json::Value>, String> {
    use nv_stx_telemetry::audit::proto::{TopMembershipStatus, audit_details::Details};
    let d = nv_stx_telemetry::audit::decode(bytes).map_err(|e| e.reason().to_owned())?;
    let ev = d.event();
    let name = nv_stx_telemetry::audit::kinds::lookup(ev.kind_code).map_or_else(
        || format!("unknown({})", ev.kind_code),
        |k| k.name.to_owned(),
    );
    if kind.is_some_and(|k| k != name) {
        return Ok(None);
    }
    let mut out = json!({"seq": seq, "kind": name});
    if let Some(Details::TopMembershipChanged(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    {
        let status = match TopMembershipStatus::try_from(m.status) {
            Ok(TopMembershipStatus::Provisional) => "PROVISIONAL",
            Ok(TopMembershipStatus::Final) => "FINAL",
            Ok(TopMembershipStatus::ListExpired) => "LIST_EXPIRED",
            _ => "unknown",
        };
        // q163 = B: the one record of an expired pending bucket list names its buckets (hex) or every bucket
        if m.status == TopMembershipStatus::ListExpired as i32 {
            out["expired_buckets"] =
                json!(m.expired_buckets.chunks(16).map(hex).collect::<Vec<_>>());
            out["expired_all"] = json!(m.expired_all);
            out["key_range"] = json!("whole bucket");
        }
        // S6.23 S2b (q135): a release (and its FINAL) names its lost buckets (hex), flagged when truncated
        if !m.released_buckets.is_empty() || m.released_buckets_truncated {
            out["released_buckets"] =
                json!(m.released_buckets.chunks(16).map(hex).collect::<Vec<_>>());
            out["released_buckets_truncated"] = json!(m.released_buckets_truncated);
        }
        out["member"] = json!(node_text(&m.member));
        out["released_by"] = json!(node_text(&m.released_by));
        out["cluster_epoch"] = json!(m.cluster_epoch);
        out["status"] = json!(status);
        out["pending_buckets"] = json!(m.pending_buckets);
        out["late_published"] = json!(m.late_published);
        out["dropped"] = json!(m.dropped);
        out["release_tso"] = json!(m.release_tso);
    }
    Ok(Some(out))
}

/// S6.23 M6b-1: the infrastructure stream's lines and whether every event decoded.
async fn run_infra(
    auth: &TikvAuthority,
    kind: Option<&str>,
) -> Result<(Vec<serde_json::Value>, bool), String> {
    let mut snap = auth
        .snapshot()
        .await
        .map_err(|e| format!("snapshot: {}", e.code()))?;
    let rows = bed_audit::read_infra(&mut snap, 0)
        .await
        .map_err(|e| format!("infrastructure stream: {}", e.code()))?;
    let (mut lines, mut ok, mut n) = (Vec::new(), true, 0u64);
    for (seq, bytes) in &rows {
        match infra_line(*seq, bytes, kind) {
            Ok(Some(l)) => {
                n += 1;
                lines.push(l);
            }
            Ok(None) => {}
            Err(why) => {
                ok = false;
                lines.push(
                    json!({"seq": seq, "verdict": "fail", "reason": format!("decode {why}")}),
                );
            }
        }
    }
    lines.push(json!({"audit": "infrastructure", "events": n}));
    Ok((lines, ok))
}

/// The signature check of one batch (module doc): `Ok(true)` verified, `Ok(false)` unsigned, `Err` the reason.
fn check_signature(
    b: &AuditBatch,
    leaves: &mut HashMap<[u8; 32], Vec<u8>>,
) -> Result<bool, &'static str> {
    for c in &b.sealer_cert_chain {
        leaves.insert(sha(c), c.clone());
    }
    if b.signature.is_empty() {
        return Ok(false);
    }
    let by = b.sealed_by.as_ref().ok_or("no sealed_by")?;
    if by.role != ROLE_STORAGE {
        return Err("signer role is not storage (T1's registered sealer)");
    }
    let cert: [u8; 32] = by
        .sealer_cert_sha256
        .as_slice()
        .try_into()
        .map_err(|_| "sealer_cert_sha256 is not 32 bytes")?;
    let leaf = leaves
        .get(&cert)
        .ok_or("the signing leaf is not archived in the stream")?;
    let spki = nv_stx_identity::peer_binding::leaf_spki(leaf).ok_or("the leaf does not parse")?;
    if by.identity_key_id != sha(&spki) {
        return Err("identity_key_id is not the leaf's SPKI SHA-256");
    }
    // a P-256 SubjectPublicKeyInfo ends in the 65-byte uncompressed point
    let point = spki
        .len()
        .checked_sub(65)
        .and_then(|i| spki.get(i..))
        .ok_or("the leaf key is not P-256")?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(&seal_input(b), &b.signature)
        .map_err(|_| "the signature does not verify over seal_input")?;
    Ok(true)
}

fn failure_at(e: &VerifyFailure) -> u64 {
    match e {
        VerifyFailure::BatchSeq { expected, .. } => *expected,
        VerifyFailure::Structure { batch_seq, .. }
        | VerifyFailure::Stream { batch_seq }
        | VerifyFailure::Chain { batch_seq }
        | VerifyFailure::AuditSeq { batch_seq }
        | VerifyFailure::EventsDigest { batch_seq }
        | VerifyFailure::BatchDigest { batch_seq }
        | VerifyFailure::SourceRange { batch_seq }
        | VerifyFailure::Completeness { batch_seq } => *batch_seq,
    }
}

/// One partition's report and whether it passed.
fn report(p: u16, s: &T1Stream) -> (serde_json::Value, bool) {
    let audit = event_type(EventClass::AuditRequired);
    let src: Vec<SourceEvent<'_>> = s
        .events
        .iter()
        .filter(|(_, e)| e.r#type == audit)
        .map(|(k, e)| SourceEvent {
            commit_order: k.commit_order,
            data: &e.data,
        })
        .collect();
    let mut batches = Vec::with_capacity(s.batches.len());
    for (k, body) in &s.batches {
        match decode_batch(body.as_bytes()) {
            Ok(b) if b.batch_seq == k.batch_seq => batches.push(b),
            Ok(_) => {
                return (
                    json!({"partition": p, "verdict": "fail", "reason": "key and body batch_seq differ",
                           "batch_seq": k.batch_seq}),
                    false,
                );
            }
            Err(e) => {
                return (
                    json!({"partition": p, "verdict": "fail", "reason": format!("decode {}", e.reason()),
                           "batch_seq": k.batch_seq}),
                    false,
                );
            }
        }
    }
    let sealed_to = batches
        .last()
        .and_then(|b| b.source_range.as_ref().and_then(|r| r.range.as_ref()))
        .and_then(|r| match r {
            source_range::Range::Outbox(o) => Some(o.last_order),
            // a T2 head range or a J1 journal range never decodes in a T1 batch (`decode_batch` holds a member to its
            // stream kind), so neither belongs to a T1 partition's chain
            source_range::Range::Head(_) | source_range::Range::Journal(_) => None,
        })
        .unwrap_or(0);
    let pending = src.iter().filter(|e| e.commit_order > sealed_to).count();
    let mut out = json!({"partition": p, "batches": batches.len(), "outbox_events": s.events.len(),
                         "audit_events": src.len(), "sealed_to_order": sealed_to, "pending_audit_events": pending,
                         "signer_chain": "not_checked"});
    match verify_chain(&batches, ChainStart::GENESIS, Some(&src), sha) {
        Err(e) => {
            out["verdict"] = json!("fail");
            out["reason"] = json!(e.reason());
            out["batch_seq"] = json!(failure_at(&e));
            (out, false)
        }
        Ok(v) => {
            let mut leaves = HashMap::new();
            let (mut signed, mut unsigned) = (0u64, 0u64);
            for b in &batches {
                match check_signature(b, &mut leaves) {
                    Ok(true) => signed += 1,
                    Ok(false) => unsigned += 1,
                    Err(why) => {
                        out["verdict"] = json!("fail");
                        out["reason"] = json!(format!("Signature: {why}"));
                        out["batch_seq"] = json!(b.batch_seq);
                        return (out, false);
                    }
                }
            }
            out["events_sealed"] = json!(v.events);
            out["completeness_checked"] = json!(v.completeness_checked);
            out["signed_verified"] = json!(signed);
            out["unsigned"] = json!(unsigned);
            let ok = unsigned == 0 && v.completeness_checked;
            out["verdict"] = json!(if ok { "verified" } else { "unsigned" });
            (out, ok)
        }
    }
}

async fn run(a: &Args) -> Result<(Vec<serde_json::Value>, bool), String> {
    let link = nv_stx_cp_019_tikv_metadata::client::MetaLink::Mtls(a.tls.clone());
    let auth = TikvAuthority::connect(vec![a.pd.clone()], &link, Duration::from_secs(10), 1)
        .await
        .map_err(|e| format!("cannot reach the store through PD: {}", e.code()))?;
    let (ns, partition) = match &a.mode {
        Mode::Infrastructure { kind } => return run_infra(&auth, kind.as_deref()).await,
        Mode::T1 { ns, partition } => (ns, *partition),
    };
    // one snapshot for every partition: the whole report is at one timestamp
    let mut snap = auth
        .snapshot()
        .await
        .map_err(|e| format!("snapshot: {}", e.code()))?;
    let parts: Vec<u16> = partition.map_or_else(|| (0..OUTBOX_PARTITIONS).collect(), |p| vec![p]);
    let (mut lines, mut all_ok) = (Vec::new(), true);
    for p in parts {
        let s = bed_audit::read_t1(&mut snap, ns, p)
            .await
            .map_err(|e| format!("partition {p}: {}", e.code()))?;
        if s.batches.is_empty() && s.events.is_empty() {
            continue;
        }
        let (line, ok) = report(p, &s);
        all_ok &= ok;
        lines.push(line);
    }
    Ok((lines, all_ok))
}

fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "bed-audit-read: {e}\nusage: bed-audit-read --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
                 (--tenant <id> --namespace <id> [--partition N] | --infrastructure [--kind NAME])"
            );
            return ExitCode::from(2);
        }
    };
    let mut out = std::io::stdout();
    let refused = |why: String| {
        let _ = writeln!(
            std::io::stdout(),
            "{}",
            json!({"audit": "refused", "why": why})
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
        Ok((lines, ok)) => {
            for l in &lines {
                let _ = writeln!(out, "{l}");
            }
            // the infrastructure listing ends with its own summary line (it verifies nothing: no sealer yet)
            if matches!(a.mode, Mode::T1 { .. }) {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({"audit": if ok { "verified" } else { "not-verified" }, "partitions": lines.len()})
                );
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
    }
}
