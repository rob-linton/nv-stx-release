//! `nv-stxctl development enable|disable|status` (S1.8 task 2; SEAM-17 §3.18.2, §3.24.2; SEAM-19 §3.21, OD-DEP-13).
//!
//! ```text
//! sudo nv-stxctl development enable --data-area <ref> --reason <text> [--socket <path>]
//! sudo nv-stxctl development disable --reason <text> [--socket <path>]
//! sudo nv-stxctl development status [--socket <path>]
//! sudo nv-stxctl development grant create --target-build sha256:<hex> --pid <n> --cap attach [--cap <name>]...
//!      --ttl <seconds> [--target-kind provider|plugin] [--socket <path>]
//! ```
//!
//! - `grant create` (WP-D1-05 task 5) issues one `0x0051 DevelopmentGrant` for one running provider or plugin
//!   process (SEAM-17 §3.18.4): `--cap` is repeatable (`attach`, `breakpoints`, `step`, `memory_read`,
//!   `memory_write`, `profile`, `dump`, `pause`), `--ttl` is in seconds (1..=3600), the kind defaults to `provider`.
//!   It answers 201 with the grant.
//! - `enable`, `disable` and `grant create` go only to `agent.admin.local` (`/run/nv-stx/agent/admin.sock`, root-only 0600);
//!   `status` goes to `agent.mgmt.local` (`/run/nv-stx/agent/mgmt.sock`). There is no remote form (SEAM-17 INV-MGT-23).
//! - The agent decides from the socket's peer uid; the CLI asserts nothing about itself and carries no secret.
//! - One `Idempotency-Key` per invocation (SEAM-20 §3.16).
//! - The answer's body (the development-mode view, or the problem document) is printed on stdout.
//! - Exit codes (SEAM-20 §3.26): 0 for 202 (enable, disable), 201 (grant create) and 200 (status); a problem exits by its kind and
//!   effect; no connection is 13; usage is 2.

use std::io::Write;
use std::path::PathBuf;

use nv_stx_config::dev_grant_record::{DebugCapability, TargetKind};
use nv_stx_types::artifact::ArtifactDigest;

use crate::local::{EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::remote::{EXIT_USAGE, problem_exit};

/// The usage lines.
pub(crate) const USAGE: &str =
    "usage: nv-stxctl development enable --data-area <ref> --reason <text> [--socket <path>]
       nv-stxctl development disable --reason <text> [--socket <path>]
       nv-stxctl development status [--socket <path>]
       nv-stxctl development grant create --target-build sha256:<hex> --pid <n> --cap <name> [--cap <name>]...
                 --ttl <seconds> [--target-kind provider|plugin] [--socket <path>]";
/// `agent.admin.local` (SEAM-12 0x0006, SEAM-19 §3.9).
pub(crate) const ADMIN_SOCKET: &str = "/run/nv-stx/agent/admin.sock";
/// `agent.mgmt.local` (SEAM-12 0x0002).
pub(crate) const MGMT_SOCKET: &str = "/run/nv-stx/agent/mgmt.sock";
const ENABLE_PATH: &str = "/local/v1/development/enable";
const DISABLE_PATH: &str = "/local/v1/development/disable";
const STATUS_PATH: &str = "/local/v1/development";
const GRANTS_PATH: &str = "/local/v1/development/grants";

/// A `development` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Development {
    /// `enable`.
    Enable {
        data_area: String,
        reason: String,
        socket: PathBuf,
    },
    /// `disable`.
    Disable { reason: String, socket: PathBuf },
    /// `status`.
    Status { socket: PathBuf },
    /// `grant create`.
    GrantCreate {
        target_build: String,
        pid: u32,
        caps: Vec<String>,
        ttl_s: u32,
        target_kind: String,
        socket: PathBuf,
    },
}

/// Whether `argv` is a `development` command.
pub(crate) fn is_development(argv: &[&str]) -> bool {
    matches!(argv, ["development", ..])
}

/// The `--flag value` pairs of `rest`, each flag at most once and only from `allowed`.
fn flags<'a>(rest: &[&'a str], allowed: &[&str]) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if !allowed.contains(flag) {
            return Err(format!("unexpected argument {flag:?}"));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if out.iter().any(|(f, _)| f == flag) {
            return Err(format!("{flag} given twice"));
        }
        out.push((flag, value));
    }
    Ok(out)
}

fn take(f: &[(&str, &str)], name: &str) -> Option<String> {
    f.iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| (*v).to_owned())
}

/// Parses `development ...`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Development, String> {
    match argv {
        ["development", "enable", rest @ ..] => {
            let f = flags(rest, &["--data-area", "--reason", "--socket"])?;
            Ok(Development::Enable {
                data_area: take(&f, "--data-area")
                    .ok_or_else(|| "--data-area <ref> is required".to_owned())?,
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "disable", rest @ ..] => {
            let f = flags(rest, &["--reason", "--socket"])?;
            Ok(Development::Disable {
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "status", rest @ ..] => {
            let f = flags(rest, &["--socket"])?;
            Ok(Development::Status {
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| MGMT_SOCKET.into())),
            })
        }
        ["development", "grant", "create", rest @ ..] => grant_create(rest),
        _ => Err("expected `development enable|disable|status|grant create`".to_owned()),
    }
}

/// Parses `development grant create`'s flags: each at most once, but `--cap` repeatable (at least one).
fn grant_create(rest: &[&str]) -> Result<Development, String> {
    let mut caps: Vec<String> = Vec::new();
    let mut others: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if *flag == "--cap" {
            if DebugCapability::from_name(value).is_none() {
                return Err(format!("--cap {value:?} is not a capability"));
            }
            if caps.iter().any(|c| c == value) {
                return Err(format!("--cap {value} given twice"));
            }
            caps.push((*value).to_owned());
        } else {
            others.push(flag);
            others.push(value);
        }
    }
    let f = flags(
        &others,
        &[
            "--target-build",
            "--pid",
            "--ttl",
            "--target-kind",
            "--socket",
        ],
    )?;
    let target_build = take(&f, "--target-build")
        .ok_or_else(|| "--target-build sha256:<hex> is required".to_owned())?;
    if target_build.parse::<ArtifactDigest>().is_err() {
        return Err("--target-build is not sha256:<64 lowercase hex>".to_owned());
    }
    let pid = take(&f, "--pid")
        .ok_or_else(|| "--pid <n> is required".to_owned())?
        .parse::<u32>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| "--pid is not a process id".to_owned())?;
    let ttl_s = take(&f, "--ttl")
        .ok_or_else(|| "--ttl <seconds> is required".to_owned())?
        .parse::<u32>()
        .ok()
        .filter(|t| (1..=3600).contains(t))
        .ok_or_else(|| "--ttl is not 1..=3600 seconds".to_owned())?;
    let target_kind = take(&f, "--target-kind").unwrap_or_else(|| "provider".into());
    if TargetKind::from_name(&target_kind).is_none() {
        return Err("--target-kind is provider or plugin".to_owned());
    }
    if caps.is_empty() {
        return Err("--cap <name> is required (at least once)".to_owned());
    }
    Ok(Development::GrantCreate {
        target_build,
        pid,
        caps,
        ttl_s,
        target_kind,
        socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
    })
}

/// The request bytes of `d` (a POST carries `key`).
pub(crate) fn request(d: &Development, key: &str) -> Result<Vec<u8>, String> {
    let (path, body) = match d {
        Development::Enable {
            data_area, reason, ..
        } => (
            ENABLE_PATH,
            serde_json::json!({ "disposable_data_area": data_area, "reason": reason }),
        ),
        Development::Disable { reason, .. } => {
            (DISABLE_PATH, serde_json::json!({ "reason": reason }))
        }
        Development::GrantCreate {
            target_build,
            pid,
            caps,
            ttl_s,
            target_kind,
            ..
        } => (
            GRANTS_PATH,
            serde_json::json!({ "target_build": target_build, "pid": pid, "capabilities": caps,
                "ttl_s": ttl_s, "target_kind": target_kind }),
        ),
        Development::Status { .. } => {
            return Ok(format!(
                "GET {STATUS_PATH} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
            )
            .into_bytes());
        }
    };
    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let mut out = format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Runs `d`.
pub(crate) fn run(d: &Development, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let key = match idempotency_key() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let Ok(req) = request(d, &key) else {
        return EXIT_INTERNAL;
    };
    let (socket, ok) = match d {
        Development::Enable { socket, .. } | Development::Disable { socket, .. } => (socket, 202),
        Development::GrantCreate { socket, .. } => (socket, 201),
        Development::Status { socket } => (socket, 200),
    };
    match exchange(socket, &req) {
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            if status == ok {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&body)
            }
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            EXIT_TRANSPORT
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn development_parses_each_verb_with_its_socket() {
        assert_eq!(
            parse_argv(&[
                "development",
                "enable",
                "--data-area",
                "kingston1tb/dev",
                "--reason",
                "plugin work"
            ])
            .unwrap(),
            Development::Enable {
                data_area: "kingston1tb/dev".into(),
                reason: "plugin work".into(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        assert_eq!(
            parse_argv(&[
                "development",
                "disable",
                "--reason",
                "done",
                "--socket",
                "/tmp/a"
            ])
            .unwrap(),
            Development::Disable {
                reason: "done".into(),
                socket: PathBuf::from("/tmp/a"),
            }
        );
        assert_eq!(
            parse_argv(&["development", "status"]).unwrap(),
            Development::Status {
                socket: PathBuf::from(MGMT_SOCKET),
            }
        );
        assert!(is_development(&["development"]) && !is_development(&["node", "claim"]));
    }

    #[test]
    fn development_refuses_missing_duplicate_and_unknown_arguments() {
        for bad in [
            &["development"][..],
            &["development", "enable", "--reason", "r"],
            &["development", "enable", "--data-area", "a"],
            &[
                "development",
                "enable",
                "--data-area",
                "a",
                "--reason",
                "r",
                "--reason",
                "s",
            ],
            &["development", "disable"],
            &[
                "development",
                "disable",
                "--reason",
                "r",
                "--data-area",
                "a",
            ],
            &["development", "status", "--reason", "r"],
            &["development", "disable", "--reason", ""],
            &["development", "remote", "--endpoint", "https://x"],
        ] {
            assert!(parse_argv(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_requests_carry_the_route_the_key_and_the_body() {
        let e = Development::Enable {
            data_area: "a".into(),
            reason: "r".into(),
            socket: PathBuf::from(ADMIN_SOCKET),
        };
        let r = String::from_utf8(request(&e, "ik_X").unwrap()).unwrap();
        assert!(
            r.starts_with("POST /local/v1/development/enable HTTP/1.1\r\n"),
            "{r}"
        );
        assert!(r.contains("idempotency-key: ik_X\r\n"));
        let (_, body) = r.split_once("\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"disposable_data_area": "a", "reason": "r"})
        );
        let s = String::from_utf8(
            request(
                &Development::Status {
                    socket: PathBuf::from(MGMT_SOCKET),
                },
                "ik_X",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(s.starts_with("GET /local/v1/development HTTP/1.1\r\n"));
        assert!(!s.contains("content-length") && !s.contains("idempotency-key"));
    }

    const BUILD: &str = "sha256:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

    #[test]
    fn grant_create_parses_repeated_caps_the_default_kind_and_the_admin_socket() {
        assert_eq!(
            parse_argv(&[
                "development",
                "grant",
                "create",
                "--target-build",
                BUILD,
                "--pid",
                "4242",
                "--cap",
                "attach",
                "--cap",
                "step",
                "--ttl",
                "600"
            ])
            .unwrap(),
            Development::GrantCreate {
                target_build: BUILD.into(),
                pid: 4242,
                caps: vec!["attach".into(), "step".into()],
                ttl_s: 600,
                target_kind: "provider".into(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        assert_eq!(
            parse_argv(&[
                "development",
                "grant",
                "create",
                "--cap",
                "attach",
                "--target-kind",
                "plugin",
                "--ttl",
                "1",
                "--pid",
                "1",
                "--target-build",
                BUILD,
                "--socket",
                "/tmp/a"
            ])
            .unwrap(),
            Development::GrantCreate {
                target_build: BUILD.into(),
                pid: 1,
                caps: vec!["attach".into()],
                ttl_s: 1,
                target_kind: "plugin".into(),
                socket: PathBuf::from("/tmp/a"),
            }
        );
    }

    #[test]
    fn grant_create_refuses_missing_bad_and_repeated_arguments() {
        let base = [
            "development",
            "grant",
            "create",
            "--target-build",
            BUILD,
            "--pid",
            "4242",
            "--cap",
            "attach",
            "--ttl",
            "600",
        ];
        // PRESERVE: the base itself parses
        assert!(parse_argv(&base).is_ok());
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            base.iter().copied().chain(extra.iter().copied()).collect()
        };
        let without = |flag: &str| -> Vec<&'static str> {
            let i = base.iter().position(|a| *a == flag).unwrap();
            base.iter()
                .enumerate()
                .filter(|(j, _)| *j != i && *j != i + 1)
                .map(|(_, a)| *a)
                .collect()
        };
        for bad in [
            without("--target-build"),
            without("--pid"),
            without("--cap"),
            without("--ttl"),
            with(&["--cap", "attach"]),
            with(&["--cap", "Attach"]),
            with(&["--cap", "core"]),
            with(&["--pid", "1"]),
            with(&["--target-kind", "core"]),
            with(&["--reason", "r"]),
            with(&["--socket"]),
            vec!["development", "grant"],
            vec!["development", "grant", "revoke"],
        ] {
            assert!(parse_argv(&bad).is_err(), "{bad:?}");
        }
        let mut b = base.to_vec();
        for (i, v) in [
            (4, "sha256:5E5e"),
            (4, "5e5e"),
            (6, "0"),
            (6, "-1"),
            (6, "4294967296"),
            (10, "0"),
            (10, "3601"),
        ] {
            let keep = b[i];
            b[i] = v;
            assert!(parse_argv(&b).is_err(), "{b:?}");
            b[i] = keep;
        }
    }

    #[test]
    fn the_grant_request_carries_the_route_the_key_and_the_body() {
        let g = parse_argv(&[
            "development",
            "grant",
            "create",
            "--target-build",
            BUILD,
            "--pid",
            "4242",
            "--cap",
            "step",
            "--cap",
            "attach",
            "--ttl",
            "600",
        ])
        .unwrap();
        let r = String::from_utf8(request(&g, "ik_X").unwrap()).unwrap();
        assert!(
            r.starts_with("POST /local/v1/development/grants HTTP/1.1\r\n"),
            "{r}"
        );
        assert!(r.contains("idempotency-key: ik_X\r\n"));
        assert!(r.contains("content-type: application/json\r\n"));
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("content-length: {}\r\n", body.len())));
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"target_build": BUILD, "pid": 4242, "capabilities": ["step", "attach"],
                "ttl_s": 600, "target_kind": "provider"})
        );
    }
}
