//! `nv-stxctl core update` (WP-D1-03; SEAM-17 `agent.admin.local`).
//!
//! ```text
//! sudo nv-stxctl core update --artifact sha256:<64 hex> [--socket <path>]
//! ```
//!
//! - It goes only to `agent.admin.local` (`/run/nv-stx/agent/admin.sock`, root-only 0600), as `development enable`
//!   does; the agent decides from the socket's peer uid.
//! - `POST /local/v1/core/update` with `{"artifact": "<digest>"}`: the agent plans the upgrade to that staged core,
//!   journals the plan and queues the core updater only when every plan check passes (202 with `upgrade_id`,
//!   `journal_seq`, `state` and `request`). A failing plan answers its first failing check's problem.
//! - One `Idempotency-Key` per invocation (SEAM-20 §3.16). The answer's body is printed on stdout.
//! - Exit codes (SEAM-20 §3.26): 0 for 202; a problem exits by its kind and effect; no connection is 13; usage is 2.

use std::io::Write;
use std::path::PathBuf;

use crate::development::ADMIN_SOCKET;
use crate::local::{EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::remote::{EXIT_USAGE, problem_exit};

/// The usage line.
pub(crate) const USAGE: &str =
    "usage: nv-stxctl core update --artifact sha256:<digest> [--socket <path>]";
/// The route (`agent.admin.local` only).
const CORE_UPDATE_PATH: &str = "/local/v1/core/update";

/// A `core update` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CoreUpdate {
    /// The staged core's artifact digest, `sha256:<64 lowercase hex>`.
    pub(crate) artifact: String,
    /// `agent.admin.local`.
    pub(crate) socket: PathBuf,
}

/// Whether `argv` is a `core update` command.
pub(crate) fn is_core_update(argv: &[&str]) -> bool {
    matches!(argv, ["core", "update", ..])
}

fn is_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Parses `core update ...`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<CoreUpdate, String> {
    let ["core", "update", rest @ ..] = argv else {
        return Err("expected `core update`".to_owned());
    };
    let (mut artifact, mut socket) = (None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let slot = match *flag {
            "--artifact" => &mut artifact,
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
    let artifact = artifact.ok_or_else(|| "--artifact sha256:<digest> is required".to_owned())?;
    if !is_digest(artifact) {
        return Err(format!(
            "--artifact {artifact:?} is not sha256:<64 lowercase hex>"
        ));
    }
    Ok(CoreUpdate {
        artifact: artifact.to_owned(),
        socket: PathBuf::from(socket.unwrap_or(ADMIN_SOCKET)),
    })
}

/// The request bytes.
pub(crate) fn request(c: &CoreUpdate, key: &str) -> Vec<u8> {
    let body = serde_json::json!({ "artifact": c.artifact }).to_string();
    format!(
        "POST {CORE_UPDATE_PATH} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Runs `c`.
pub(crate) fn run(c: &CoreUpdate, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let key = match idempotency_key() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    match exchange(&c.socket, &request(c, &key)) {
        Ok((status, answer)) => {
            let _ = out.write_all(&answer);
            let _ = writeln!(out);
            if status == 202 {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&answer)
            }
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", c.socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// `core update` from `argv`: a usage error exits 2 before anything is sent.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    match parse_argv(argv) {
        Ok(c) => run(&c, out, err),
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
    fn core_update_parses_its_options_and_refuses_a_bad_digest() {
        let dg = format!("sha256:{}", "ab".repeat(32));
        assert_eq!(
            parse_argv(&["core", "update", "--artifact", &dg]).unwrap(),
            CoreUpdate {
                artifact: dg.clone(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        for bad in [
            vec!["core", "update"],
            vec!["core", "update", "--artifact", "sha256:AB"],
            vec!["core", "update", "--artifact", &dg, "--artifact", &dg],
            vec!["core", "update", "--force"],
        ] {
            assert!(parse_argv(&bad).is_err(), "{bad:?}");
        }
        let req = String::from_utf8(request(
            &parse_argv(&["core", "update", "--artifact", &dg]).unwrap(),
            "ik_x",
        ))
        .unwrap();
        assert!(req.starts_with("POST /local/v1/core/update HTTP/1.1\r\n"));
        assert!(req.ends_with(&format!(r#"{{"artifact":"{dg}"}}"#)));
    }
}
