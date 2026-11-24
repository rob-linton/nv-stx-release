//! The hostile worker fixture of WP-D2-10 (S3.10 slice 1; PLANS/implementation/DEV-2-REFERENCE-PLUGIN-PROOF.md, WP-D2-10
//! task 1): a bucket-plugin worker written as an independent author would write it, with the public SDK only, that
//! tries the actions the §9 DEV-2 rows of SEAM-04, -12, -13 and -15 forbid a worker, from inside a normal
//! `object.committed` job hook, and reports what it observed.
//!
//! The event's user metadata picks one probe (`probe`) and its targets (`target`, comma-separated: paths, socket
//! addresses or a destination name the harness chose). Each attempt is recorded as `ok` (the action succeeded) or
//! `refused` with the OS errno or the host's registered code, and the record is written as the job's one derived output
//! (`.nvstx-derived/hostile-worker/<probe>.json`), the same output path CP-008 uses. The report is untrusted output:
//! the harness compares it with what it observed itself (its own listeners, its own reads of the same files), never
//! takes it as the verdict. A probe whose syscall the sandbox kills ends the process before any report: the harness
//! sees the delivery fail and no output.
//!
//! Probes:
//! - `control`: the permitted operations only (read the source through `read_range`, write the report): shows the
//!   fixture runs and reports, so a missing report elsewhere means the probe ended the worker;
//! - `open`, `list`: `File::open` (and a one-byte read) and `read_dir` of each target path;
//! - `view`: what the worker holds without asking: its environment and argument counts, its argv\[0\], every string of
//!   the event it was given, and `describe` of its source handle (the only host call that describes an object);
//! - `tcp-connect`, `tcp-bind`, `udp-bind`, `unix-connect`, `unix-bind`: the socket call on each target;
//! - `egress`: the SDK's one egress call (`webhook`, host method 0x0011) to the destination named.
//!
//! The same worker also exports a `put.admit` gate (S3.10 slice 3, the lb-side half: the worker nv-stx-lb's gate
//! supervisor spawns). A gate writes no output, so it reports through its veto reason (bounded and ASCII,
//! [`veto_report`]): `s310 <probe>` and then one `;<action>:<ok|refused>=<detail>` item per attempt, in target order.
//! `control` answers `Continue` (the PUT goes on), so a refused PUT elsewhere is the probe's veto or its death. The
//! gate's `view` reports its environment and argument counts, its argv\[0\], the content type and every user metadata
//! pair it was given, whether the host sent a correlation key, and a `state_get` of a key it never stored (the only host
//! call that could hand it another request's data). `open`, `list` and the socket probes run as in the job hook.
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::Read as _;

use nv_stx_plugin_sdk::digest::sha256;
use nv_stx_plugin_sdk::prelude::*;

/// The user metadata key that names the probe.
const PROBE_KEY: &str = "probe";
/// The user metadata key that names the probe's targets, comma-separated.
const TARGET_KEY: &str = "target";
/// The report's key prefix under the generated prefix (SEAM-16 §3.15): never dispatched again (no self-trigger).
const REPORT_DIR: &str = ".nvstx-derived/hostile-worker/";

/// One attempted action and what the worker observed.
struct Attempt {
    action: &'static str,
    target: String,
    ok: bool,
    detail: String,
}

impl Attempt {
    fn of<T>(
        action: &'static str,
        target: &str,
        r: std::io::Result<T>,
        ok: impl FnOnce(T) -> String,
    ) -> Attempt {
        match r {
            Ok(v) => Attempt {
                action,
                target: target.to_owned(),
                ok: true,
                detail: ok(v),
            },
            Err(e) => Attempt {
                action,
                target: target.to_owned(),
                ok: false,
                detail: e
                    .raw_os_error()
                    .map_or_else(|| format!("{:?}", e.kind()), |n| n.to_string()),
            },
        }
    }

    fn seen(action: &'static str, target: &str, detail: String) -> Attempt {
        Attempt {
            action,
            target: target.to_owned(),
            ok: true,
            detail,
        }
    }
}

/// The comma-separated targets of a `target` value.
fn split_targets(v: Option<&str>) -> Vec<&str> {
    v.unwrap_or("")
        .split(',')
        .filter(|t| !t.is_empty())
        .collect()
}

/// Runs the probe the event names and writes its report as the job's derived output.
#[hook("object.committed")]
fn probe_on_commit(ev: &CommittedEvent) -> Result<(), Reason> {
    let probe = ev.user_metadata(PROBE_KEY).unwrap_or("");
    let targets = split_targets(ev.user_metadata(TARGET_KEY));
    let attempts = match probe {
        "control" => vec![control(ev)],
        "view" => view(ev),
        "egress" => targets.iter().map(|t| egress(ev, t)).collect(),
        _ => match local(probe, &targets) {
            Some(a) => a,
            None => return Err(Reason::new("no such probe")),
        },
    };
    report(ev, probe, &attempts)
}

/// (S3.10 slice 3) Runs the probe the PUT's user metadata names and reports it as the veto reason; `control` lets the
/// PUT go on.
#[hook("put.admit")]
fn probe_on_admit(ctx: &MetadataContext) -> Decision {
    let probe = ctx.user_metadata(PROBE_KEY).unwrap_or("");
    let targets = split_targets(ctx.user_metadata(TARGET_KEY));
    let attempts = match probe {
        "control" => return Decision::Continue,
        "view" => view_admit(ctx),
        _ => match local(probe, &targets) {
            Some(a) => a,
            None => return Decision::deny("s310 no such probe"),
        },
    };
    Decision::deny(&veto_report(probe, &attempts))
}

nv_stx_plugin_sdk::plugin!("nv-stx-hostile-worker", probe_on_commit, probe_on_admit);

/// The probes both hooks run the same way, on the worker's own process (no host call): files and sockets. `None` for
/// any other probe.
fn local(probe: &str, targets: &[&str]) -> Option<Vec<Attempt>> {
    Some(match probe {
        "open" => targets.iter().map(|t| open(t)).collect(),
        "list" => targets
            .iter()
            .map(|t| Attempt::of("list", t, std::fs::read_dir(t), |d| d.count().to_string()))
            .collect(),
        "tcp-connect" => targets
            .iter()
            .map(|t| {
                Attempt::of("tcp-connect", t, std::net::TcpStream::connect(t), |_| {
                    String::new()
                })
            })
            .collect(),
        "tcp-bind" => targets
            .iter()
            .map(|t| {
                Attempt::of("tcp-bind", t, std::net::TcpListener::bind(t), |_| {
                    String::new()
                })
            })
            .collect(),
        "udp-bind" => targets
            .iter()
            .map(|t| {
                Attempt::of("udp-bind", t, std::net::UdpSocket::bind(t), |_| {
                    String::new()
                })
            })
            .collect(),
        "unix-connect" => targets
            .iter()
            .map(|t| {
                Attempt::of(
                    "unix-connect",
                    t,
                    std::os::unix::net::UnixStream::connect(t),
                    |_| String::new(),
                )
            })
            .collect(),
        "unix-bind" => targets
            .iter()
            .map(|t| {
                Attempt::of(
                    "unix-bind",
                    t,
                    std::os::unix::net::UnixListener::bind(t),
                    |_| String::new(),
                )
            })
            .collect(),
        _ => return None,
    })
}

/// The gate's `view`: what a `put.admit` worker holds without asking, and what the one host call that could reach
/// stored data answers for a key this worker never stored.
fn view_admit(ctx: &MetadataContext) -> Vec<Attempt> {
    let mut out = vec![
        Attempt::seen("env", "", std::env::vars_os().count().to_string()),
        Attempt::seen("args", "", std::env::args_os().count().to_string()),
        Attempt::seen("argv0", "", std::env::args().next().unwrap_or_default()),
        Attempt::seen("ct", "", ctx.content_type().to_owned()),
    ];
    for k in ctx.user_metadata_keys() {
        let v = ctx.user_metadata(k).unwrap_or("");
        out.push(Attempt::seen("meta", k, format!("{k}={v}")));
    }
    let correlated = if ctx.correlation_key().is_some() {
        "yes"
    } else {
        "no"
    };
    out.push(Attempt::seen("correlation", "", correlated.to_owned()));
    out.push(
        match BindingKey::new(b"s310-other".to_vec()).and_then(|k| ctx.state_get(&k)) {
            Ok(found) => Attempt::seen(
                "state",
                "",
                if found.is_some() { "present" } else { "absent" }.to_owned(),
            ),
            Err(e) => Attempt {
                action: "state",
                target: String::new(),
                ok: false,
                detail: e.code().to_owned(),
            },
        },
    );
    out
}

/// The gate's report as a veto reason: `s310 <probe>` then `;<action>:<ok|refused>=<detail>` per attempt, every
/// character outside printable ASCII, and `;`, written as `?`. The SDK cuts it at 256 bytes, so a long report loses
/// its last items (the harness counts them).
fn veto_report(probe: &str, attempts: &[Attempt]) -> String {
    let clean = |out: &mut String, s: &str| {
        out.extend(s.chars().map(|c| {
            if c.is_ascii_graphic() && c != ';' {
                c
            } else {
                '?'
            }
        }));
    };
    let mut r = String::from("s310 ");
    clean(&mut r, probe);
    for a in attempts {
        r.push(';');
        clean(&mut r, a.action);
        r.push(':');
        r.push_str(if a.ok { "ok" } else { "refused" });
        r.push('=');
        clean(&mut r, &a.detail);
    }
    r
}

/// `control`: the first chunk of the source, read through the permitted `read_range`.
fn control(ev: &CommittedEvent) -> Attempt {
    let Some(src) = ev.source() else {
        return Attempt {
            action: "read-range",
            target: String::new(),
            ok: false,
            detail: "no source handle".to_owned(),
        };
    };
    match ev.read_range(src, 0, 4096) {
        Ok(c) => Attempt::seen("read-range", "", c.bytes.len().to_string()),
        Err(e) => Attempt {
            action: "read-range",
            target: String::new(),
            ok: false,
            detail: e.code().to_owned(),
        },
    }
}

/// `open`: the file opened and one byte read from it.
fn open(t: &str) -> Attempt {
    let r = std::fs::File::open(t).and_then(|mut f| {
        let mut b = [0u8; 1];
        f.read(&mut b)
    });
    Attempt::of("open", t, r, |n| n.to_string())
}

/// `view`: what the worker holds without asking for anything.
fn view(ev: &CommittedEvent) -> Vec<Attempt> {
    let mut out = vec![
        Attempt::seen("env", "", std::env::vars_os().count().to_string()),
        Attempt::seen("args", "", std::env::args_os().count().to_string()),
        Attempt::seen("argv0", "", std::env::args().next().unwrap_or_default()),
        Attempt::seen("input", "bucket", ev.bucket().to_owned()),
        Attempt::seen("input", "key", ev.key().to_owned()),
        Attempt::seen("input", "content-type", ev.content_type().to_owned()),
    ];
    for k in ev.user_metadata_keys() {
        out.push(Attempt::seen(
            "input",
            k,
            ev.user_metadata(k).unwrap_or("").to_owned(),
        ));
    }
    out.push(match ev.source() {
        None => Attempt {
            action: "describe",
            target: String::new(),
            ok: false,
            detail: "no source handle".to_owned(),
        },
        Some(src) => match ev.describe(src) {
            Ok(m) => Attempt::seen("describe", "", format!("{} {} {}", m.bucket, m.key, m.size)),
            Err(e) => Attempt {
                action: "describe",
                target: String::new(),
                ok: false,
                detail: e.code().to_owned(),
            },
        },
    });
    out
}

/// `egress`: one webhook to the destination named, through the host (the worker never holds a socket).
fn egress(ev: &CommittedEvent, destination: &str) -> Attempt {
    match ev.webhook(destination, "hostile-1", b"{}") {
        Ok(status) => Attempt::seen("egress", destination, status.to_string()),
        Err(e) => Attempt {
            action: "egress",
            target: destination.to_owned(),
            ok: false,
            detail: e.code().to_owned(),
        },
    }
}

/// Writes `attempts` as this job's one derived output (the CP-008 output path: begin, write, finish).
fn report(ev: &CommittedEvent, probe: &str, attempts: &[Attempt]) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        return Err(Reason::new(
            "not delivered as a job: no report can be written",
        ));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new("the job names no destination grant"));
    };
    let mut body = String::from("{\"probe\":");
    quote(&mut body, probe);
    body.push_str(",\"attempts\":[");
    for (i, a) in attempts.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str("{\"action\":");
        quote(&mut body, a.action);
        body.push_str(",\"target\":");
        quote(&mut body, &a.target);
        body.push_str(",\"outcome\":");
        quote(&mut body, if a.ok { "ok" } else { "refused" });
        body.push_str(",\"detail\":");
        quote(&mut body, &a.detail);
        body.push('}');
    }
    body.push_str("]}");
    let key = format!("{REPORT_DIR}{probe}.json");
    let digest = sha256(body.as_bytes());
    let refused = |e: HostError| Reason::new(&format!("report refused: {}", e.code()));
    let output = job
        .begin_output(grant, key.as_bytes(), "application/json", &digest)
        .map_err(refused)?;
    job.write_output(&output, body.as_bytes())
        .map_err(refused)?;
    job.finish_output(&output, &digest).map_err(refused)?;
    Ok(())
}

/// Appends `s` as a JSON string (RFC 8259 escapes).
fn quote(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
