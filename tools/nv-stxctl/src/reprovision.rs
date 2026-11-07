//! `nv-stxctl trust reprovision` (S1.6 S6-R27; rulings R27-a, R27-b; SEAM-17 `agent.admin.local`).
//!
//! ```text
//! sudo nv-stxctl trust reprovision --file <policy.json> [--over-unreadable <n>] [--socket <path>]
//! ```
//!
//! - It goes only to `agent.admin.local` (`/run/nv-stx/agent/admin.sock`, root-only 0600), as `development enable`
//!   does. The agent decides from the socket's peer uid (uid 0 in the initial pid namespace); the CLI asserts nothing
//!   about itself and carries no secret.
//! - `POST /local/v1/trust/reprovision[?over_unreadable=N]` with the policy file's bytes unchanged (R27-a). The file
//!   is read with a size check of at most `nv_stx_config::trust_record::MAX_POLICY_JSON` (61,440 bytes, R27-b) before
//!   anything is sent.
//! - One `Idempotency-Key` per invocation (SEAM-20 §3.16).
//! - The answer's body (the `TrustView`, or the problem document) is printed on stdout.
//! - Exit codes (SEAM-20 §3.26): 0 for 200; a problem exits by its kind and effect; no connection is 13; usage, and a
//!   policy file that cannot be read or is too large, is 2.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::development::ADMIN_SOCKET;
use crate::local::{EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::remote::{EXIT_USAGE, problem_exit};

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl trust reprovision --file <policy.json> [--over-unreadable <n>] [--socket <path>]";
/// The route (`agent.admin.local` only; outside the route registry, R27-d).
const REPROVISION_PATH: &str = "/local/v1/trust/reprovision";
/// The body cap: the `0x8011` record's key 1 bound (R27-b), the route's own cap.
const MAX_POLICY_JSON: usize = nv_stx_config::trust_record::MAX_POLICY_JSON;

/// A `trust reprovision` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reprovision {
    /// The trust-policy JSON file, sent byte for byte.
    pub(crate) file: PathBuf,
    /// The count of `0x8011` records whose generation cannot be read, when the operator accepts skipping them.
    pub(crate) over_unreadable: Option<u64>,
    /// `agent.admin.local`.
    pub(crate) socket: PathBuf,
}

/// Whether `argv` is a `trust reprovision` command.
pub(crate) fn is_reprovision(argv: &[&str]) -> bool {
    matches!(argv, ["trust", "reprovision", ..])
}

/// Parses `trust reprovision ...`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Reprovision, String> {
    let ["trust", "reprovision", rest @ ..] = argv else {
        return Err("expected `trust reprovision`".to_owned());
    };
    let (mut file, mut over, mut socket) = (None, None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match *flag {
            "--file" => &mut file,
            "--over-unreadable" => &mut over,
            "--socket" => &mut socket,
            other => return Err(format!("unexpected argument {other:?}")),
        };
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if slot.replace(*value).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    let over_unreadable = match over {
        // decimal digits only, as the route's query (R27-a): no sign, no space, no other base
        Some(v) if v.bytes().all(|b| b.is_ascii_digit()) => Some(
            v.parse::<u64>()
                .map_err(|_| format!("--over-unreadable {v:?} is not a u64"))?,
        ),
        Some(v) => return Err(format!("--over-unreadable {v:?} is not a decimal count")),
        None => None,
    };
    Ok(Reprovision {
        file: PathBuf::from(file.ok_or_else(|| "--file <policy.json> is required".to_owned())?),
        over_unreadable,
        socket: PathBuf::from(socket.unwrap_or(ADMIN_SOCKET)),
    })
}

/// The policy file's bytes, refused before anything is sent when it is longer than [`MAX_POLICY_JSON`] (R27-b).
///
/// # Errors
/// A message naming the file.
pub(crate) fn read_policy(path: &Path) -> Result<Vec<u8>, String> {
    let f = File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut body = Vec::new();
    f.take(
        u64::try_from(MAX_POLICY_JSON)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    )
    .read_to_end(&mut body)
    .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if body.len() > MAX_POLICY_JSON {
        return Err(format!(
            "{} is larger than the trust policy bound of {MAX_POLICY_JSON} bytes",
            path.display()
        ));
    }
    Ok(body)
}

/// The request bytes: the route, the query when `over_unreadable` is given, `key` and `body` unchanged.
pub(crate) fn request(r: &Reprovision, key: &str, body: &[u8]) -> Vec<u8> {
    let query = r
        .over_unreadable
        .map_or_else(String::new, |n| format!("?over_unreadable={n}"));
    let mut out = format!(
        "POST {REPROVISION_PATH}{query} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Runs `r`.
pub(crate) fn run(r: &Reprovision, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let body = match read_policy(&r.file) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let key = match idempotency_key() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    match exchange(&r.socket, &request(r, &key, &body)) {
        Ok((status, answer)) => {
            let _ = out.write_all(&answer);
            let _ = writeln!(out);
            if status == 200 {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&answer)
            }
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", r.socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// `trust reprovision` from `argv`: a usage error exits 2 before anything is read or sent.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    match parse_argv(argv) {
        Ok(r) => run(&r, out, err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}\n{USAGE}");
            EXIT_USAGE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn trust_reprovision_parses_its_options() {
        assert_eq!(
            parse_argv(&["trust", "reprovision", "--file", "/p.json"]).unwrap(),
            Reprovision {
                file: PathBuf::from("/p.json"),
                over_unreadable: None,
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        assert_eq!(
            parse_argv(&[
                "trust",
                "reprovision",
                "--over-unreadable",
                "2",
                "--file",
                "/p.json",
                "--socket",
                "/tmp/a"
            ])
            .unwrap(),
            Reprovision {
                file: PathBuf::from("/p.json"),
                over_unreadable: Some(2),
                socket: PathBuf::from("/tmp/a"),
            }
        );
        assert!(is_reprovision(&["trust", "reprovision"]) && !is_reprovision(&["trust", "update"]));
        assert!(USAGE.contains("trust reprovision --file <policy.json> [--over-unreadable <n>]"));
        assert!(
            crate::remote::USAGE
                .contains("trust reprovision --file <policy.json> [--over-unreadable <n>]")
        );
        assert_eq!(MAX_POLICY_JSON, 61_440);
    }

    /// Bad arguments exit 2 before any file is read or any socket is dialled (the socket does not exist).
    #[test]
    fn bad_arguments_exit_2() {
        let s = ["--socket", "/nonexistent/nv-stxctl-test/admin.sock"];
        for bad in [
            &["trust", "reprovision"][..],
            &["trust", "reprovision", s[0], s[1]],
            &["trust", "reprovision", "--over-unreadable", "1", s[0], s[1]],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--over-unreadable",
                "x",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--over-unreadable",
                "+1",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--over-unreadable",
                "-1",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--over-unreadable",
                "",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--over-unreadable",
                "18446744073709551616",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--file",
                "/q",
                s[0],
                s[1],
            ],
            &[
                "trust",
                "reprovision",
                "--file",
                "/p",
                "--if-match",
                "7",
                s[0],
                s[1],
            ],
            &["trust", "reprovision", "--file"],
        ] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(cli(bad, &mut out, &mut err), EXIT_USAGE, "{bad:?}");
            let err = String::from_utf8(err).unwrap();
            assert!(
                err.contains(USAGE) && !err.contains("admin.sock:"),
                "{bad:?}: {err}"
            );
            assert!(out.is_empty(), "{bad:?}");
        }
    }

    /// The request carries the route, the query only when given, the key, and the file's exact bytes; a file over
    /// the bound is refused before anything is sent (exit 2), and one at the bound is read whole.
    #[test]
    fn the_request_carries_the_query_and_the_exact_bytes() {
        let d = std::env::temp_dir().join(format!("nv-stxctl-reprovision-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // insignificant whitespace and a non-ASCII byte: sent as they are, never re-serialised
        let policy = b"{ \"generation\" : 7 ,\n\t\"note\": \"\xc3\xa9\" }\n".to_vec();
        let p = d.join("policy.json");
        std::fs::write(&p, &policy).unwrap();
        let r = parse_argv(&[
            "trust",
            "reprovision",
            "--file",
            p.to_str().unwrap(),
            "--over-unreadable",
            "3",
        ])
        .unwrap();
        let body = read_policy(&r.file).unwrap();
        assert_eq!(body, policy);
        let req = request(&r, "ik_X", &body);
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let (head, sent) = req.split_at(at);
        let head = String::from_utf8(head.to_vec()).unwrap();
        assert!(
            head.starts_with("POST /local/v1/trust/reprovision?over_unreadable=3 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("idempotency-key: ik_X\r\n"), "{head}");
        assert!(
            head.contains(&format!("content-length: {}\r\n", policy.len())),
            "{head}"
        );
        assert_eq!(sent.strip_prefix(b"\r\n\r\n"), Some(policy.as_slice()));
        let plain = Reprovision {
            over_unreadable: None,
            ..r.clone()
        };
        let req = String::from_utf8_lossy(&request(&plain, "ik_X", &body)).into_owned();
        assert!(
            req.starts_with("POST /local/v1/trust/reprovision HTTP/1.1\r\n"),
            "{req}"
        );
        // the bound: 61,440 bytes is read whole, 61,441 is refused, and run() exits 2 before dialling
        let at_cap = d.join("cap.json");
        std::fs::write(&at_cap, vec![b' '; MAX_POLICY_JSON]).unwrap();
        assert_eq!(read_policy(&at_cap).unwrap().len(), MAX_POLICY_JSON);
        let over = d.join("over.json");
        std::fs::write(&over, vec![b' '; MAX_POLICY_JSON + 1]).unwrap();
        assert!(read_policy(&over).is_err());
        let r = Reprovision {
            file: over,
            over_unreadable: None,
            socket: PathBuf::from("/nonexistent/nv-stxctl-test/admin.sock"),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&r, &mut out, &mut err), EXIT_USAGE);
        let err = String::from_utf8(err).unwrap();
        assert!(
            err.contains("61440 bytes") && !err.contains("admin.sock"),
            "{err}"
        );
        assert!(out.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
