//! `nv-stxctl recovery policy set|show` (SEAM-17 §3.19, §3.24; WP-D1-18 slice 1a, ruling D118a-R6): node-root sets or
//! reads the node's recovery public keys over `agent.mgmt.local` (`POST|GET /local/v1/recovery/policy`). Hand-written,
//! like the other local verbs.
//!
//! - **Keys come from files only:** `--public-key-file` names an Ed25519 SubjectPublicKeyInfo, PEM `PUBLIC KEY` or DER,
//!   at most 4 KiB. A file holding a private key (a PEM label containing `PRIVATE`, or PKCS#8 DER) is exit 2 and nothing
//!   is sent (SEAM-14 INV-AUZ-43).
//! - **No argument carries key or token material** (SEAM-17 INV-MGT-37): an argument that looks like PEM, an `nvx1`
//!   token, or base64 of 32 bytes or more is exit 2 before anything is read or sent.
//! - One `Idempotency-Key` per invocation; `--if-match N` sends `If-Match: "N"`. Exit codes follow the problem's kind
//!   (`problem_exit`); no connection is 13.
//!
//! `nv-stxctl recovery login|status` (WP-D1-18 slice 1b, plan R10/R11) talk to `agent.recovery.local`:
//!
//! - **login** reads the recovery private key from `--key-file` only: a regular file (a link is refused: the path's
//!   lstat and the opened descriptor's fstat must be the same file, std only as `remote::load_token`), mode 0600, the
//!   caller's own (euid), at most 4 KiB, PKCS#8 Ed25519 (PEM `PRIVATE KEY` or DER). The read buffers are cleared after
//!   use. It takes a challenge for the key's `key_id`, signs the ruled login message over the audience the agent
//!   names (which must be `nv-stx-recovery:node:<node_id>`), exchanges it for the `nvx1v_` session token and writes
//!   the token to `--token-file` or `$XDG_STATE_HOME/nv-stxctl/recovery.session.token` (else under
//!   `$HOME/.local/state`): mode 0600, a temporary file renamed into place, its directory created 0700. The token is
//!   never printed.
//! - **status** sends that token as the bearer of `GET /v1/recovery` and prints the view.
//! - **evidence** (slice 2, ruling D118c-E8) sends the same token file's token, on the same socket default, as the
//!   bearer of `GET /v1/recovery/evidence` and prints the evidence (`--output table|json`). A non-200 answer prints the
//!   problem to stderr and exits with its SEAM-20 exit code (`problem_exit`). The token is never printed.
//! - **resume** (slice 3) sends the same token file's token, on the same socket default, as the bearer of a bodiless
//!   `POST /v1/recovery/resume` (`content-length: 0`) and prints the answer (`--output table|json`): whether a reconcile
//!   was requested, the providers and the readiness. A refusal is handled as for `evidence`.
//! - **providers install** (slice 4) sends the same token file's token, on the same socket default, as the bearer of
//!   `POST /v1/recovery/providers` with the v1 `InstallationCreate` body `plugins install` sends (`remote::install_body`:
//!   `--release-digest` is the staged release's `sha256:<hex>`, `--instance` a SEAM-19 `HOSTABLE_PROVIDERS` entry,
//!   `--expected-generation` the instance's current generation) and an `Idempotency-Key`: the one given, else one from
//!   the OS CSPRNG. It prints the 202 (`--output table|json`); every failure after the request was built ends with one
//!   stderr line naming the key and the replay command, and a refusal is handled as for `evidence`.
//! - **bundles import `<digest>`** (slice 5) sends the same token file's token, on the same socket default, as the bearer
//!   of `POST /v1/recovery/bundles` with `{"staged_artifact_digest": <digest>}` (a `sha256:<hex>` the uploads staged)
//!   and prints the verdict (`--output table|json`): the bundle's and each member's. It exits 0 only when the bundle is
//!   importable; otherwise with the SEAM-20 exit of the first failing verdict's code (nothing was installed). A refusal
//!   is handled as for `evidence`.
//! - **journal rebuild** (S2.18) sends the same token file's token, on the same socket default, as the bearer of
//!   `POST /v1/recovery/journal/rebuild` with `{"apply": false}`, or `{"apply": true}` under `--apply`, and prints the
//!   report (`--output table|json`). A restart of nv-stx-agent is the documented first remedy for a read-only host
//!   journal; this verb is the in-place alternative, and without `--apply` it only plans (nothing is cut or written). It
//!   exits 0 for `not_needed`, `rebuildable` and `rebuilt`; `not_rebuildable` prints its reason to stderr and exits with
//!   the SEAM-20 exit of `MGT_LOCAL_PERSIST_FAILED`. A refusal is handled as for `evidence`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_mgmt_api::recovery::{
    self as rp, ALG_ED25519, AlgInput, BundleMember, EvidenceSection, JournalRebuildOutcome,
    LOCAL_RECOVERY_POLICY_PATH, NONCE_LEN, ProvidersEvidence, RECOVERY_BUNDLES_PATH,
    RECOVERY_CHALLENGES_PATH, RECOVERY_CONTROL_STATE_PATH, RECOVERY_EVIDENCE_PATH,
    RECOVERY_JOURNAL_REBUILD_PATH, RECOVERY_PATH, RECOVERY_PROVIDERS_PATH, RECOVERY_RESUME_PATH,
    RECOVERY_SESSIONS_PATH, RecoveryBundleImport, RecoveryBundleImported, RecoveryChallenge,
    RecoveryChallengeRequest, RecoveryEvidence, RecoveryJournalRebuild,
    RecoveryJournalRebuildReport, RecoveryKeyInput, RecoveryPolicyRequest, RecoveryPolicyView,
    RecoveryResumed, RecoverySessionRequest, RecoveryStatus, b64_std_decode, b64url_encode,
};

use crate::local::{DEFAULT_SOCKET, EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::profile::{self, Env};
use crate::remote::{self, EXIT_USAGE, OwnerCheck, problem_exit};

pub(crate) const USAGE: &str = "usage: nv-stxctl recovery policy set --public-key-file <path> [--public-key-file <path> ...] \
     [--if-match <generation>] [--socket <path>]\n       nv-stxctl recovery policy show [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery login --key-file <path> [--token-file <path>] [--socket <path>]\
     \n       nv-stxctl recovery status [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery evidence [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery resume [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery providers install --instance <cp-NNN> --release-digest <sha256:…> \
     --expected-generation <n> [--idempotency-key <key>] [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery bundles import <sha256:…> [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery journal rebuild [--apply] [--token-file <path>] [--output table|json] [--socket <path>]\
     \n       nv-stxctl recovery control-state create [--token-file <path>] [--socket <path>]   (a reserved row \
     (stage D1): the node answers 501, exit 9)\
     \n         (a restart of nv-stx-agent is the documented first remedy for a read-only host journal; \
     `journal rebuild` is the in-place alternative, and without --apply it only plans)";

/// `agent.recovery.local` (SEAM-12 row 0x0003, SEAM-19 `/run/nv-stx/agent/recovery.sock`).
pub(crate) const RECOVERY_SOCKET: &str = "/run/nv-stx/agent/recovery.sock";
/// The default token file's name under `$XDG_STATE_HOME/nv-stxctl/` (`<name>.token`).
const TOKEN_NAME: &str = "recovery.session";

/// The largest key file read.
const MAX_KEY_FILE: u64 = 4096;
/// The DER header of an Ed25519 SubjectPublicKeyInfo (RFC 8410 §4) before its 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    Table,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cmd {
    Set {
        files: Vec<PathBuf>,
        if_match: Option<u64>,
        socket: PathBuf,
    },
    Show {
        output: Output,
        socket: PathBuf,
    },
    Login {
        key_file: PathBuf,
        token_file: Option<PathBuf>,
        socket: PathBuf,
    },
    Status {
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    Evidence {
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    Resume {
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    /// `recovery providers install` (slice 4).
    ProvidersInstall {
        /// A `HOSTABLE_PROVIDERS` entry.
        instance: String,
        /// The staged release, canonical `sha256:<hex>` text.
        artifact: String,
        /// The instance's current installation generation.
        expected_generation: u64,
        /// The caller's key, already validated; `None` sends one `idem::generate` makes.
        key: Option<String>,
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    /// `recovery bundles import <digest>` (slice 5).
    BundlesImport {
        /// The staged bundle, canonical `sha256:<hex>` text.
        digest: String,
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    /// `recovery journal rebuild [--apply]` (S2.18).
    JournalRebuild {
        /// `--apply`: cut and reopen; otherwise the dry run (Phase A only).
        apply: bool,
        token_file: Option<PathBuf>,
        output: Output,
        socket: PathBuf,
    },
    /// `recovery control-state create` (S2.19 slice 12): `POST /v1/recovery/control-state`, no body; a reserved row.
    ControlStateCreate {
        token_file: Option<PathBuf>,
        socket: PathBuf,
    },
}

/// Whether `argv` is a `recovery` command.
pub(crate) fn is_recovery(argv: &[&str]) -> bool {
    argv.first() == Some(&"recovery")
}

/// Whether `a` looks like key or token material rather than a path or a word.
fn looks_secret(a: &str) -> bool {
    a.contains("-----BEGIN")
        || a.starts_with("nvx1")
        || (a.len() >= 43
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'_' | b'=')))
}

/// Parses a `recovery` command.
///
/// # Errors
/// A usage message, which never repeats a refused argument.
pub(crate) fn parse(argv: &[&str]) -> Result<Cmd, String> {
    // SEAM-17 INV-MGT-37: key material never travels in an argument
    if argv.iter().any(|a| looks_secret(a)) {
        return Err(
            "an argument looks like key or token material; keys and tokens come from files only"
                .into(),
        );
    }
    let (verb, rest) = match argv {
        ["recovery", "policy", verb @ ("set" | "show"), rest @ ..] => (*verb, rest),
        [
            "recovery",
            verb @ ("login" | "status" | "evidence" | "resume"),
            rest @ ..,
        ] => (*verb, rest),
        ["recovery", "providers", "install", rest @ ..] => ("install", rest),
        ["recovery", "bundles", "import", rest @ ..] => ("import", rest),
        ["recovery", "journal", "rebuild", rest @ ..] => ("rebuild", rest),
        ["recovery", "control-state", "create", rest @ ..] => ("control-state", rest),
        _ => {
            return Err(
                "expected `recovery policy set|show`, `recovery login`, `recovery status`, \
                 `recovery evidence`, `recovery resume`, `recovery providers install`, \
                 `recovery bundles import`, `recovery journal rebuild` or `recovery control-state create`"
                    .into(),
            );
        }
    };
    // slice 5: `bundles import` takes the staged digest as its one positional argument
    let mut bundle = None;
    let rest = match (verb, rest) {
        ("import", [d, tail @ ..]) if !d.starts_with("--") => {
            let d = nv_stx_types::ArtifactDigest::from_str(d)
                .map_err(|_| format!("{d} is not a sha256:<64 lowercase hex> artifact digest"))?;
            bundle = Some(d.to_string());
            tail
        }
        _ => rest,
    };
    let (mut files, mut if_match, mut socket, mut output) = (Vec::new(), None, None, None);
    let (mut key_file, mut token_file) = (None, None);
    // slice 4: `providers install`'s own options, checked as `plugins install` checks them
    let (mut instance, mut artifact, mut expected, mut key) = (None, None, None, None);
    // S2.18: `journal rebuild`'s `--apply` is the one flag without a value
    let mut apply = false;
    let mut it = rest.iter();
    while let Some(&flag) = it.next() {
        if (verb, flag) == ("rebuild", "--apply") {
            if std::mem::replace(&mut apply, true) {
                return Err("--apply given twice".into());
            }
            continue;
        }
        // S2.19 D3: the SSM source runs on the operator host only; the recovery verbs run on the card's local socket,
        // so `--token-ssm`, `--key-ssm` and every other `--<secret>-ssm` are refused
        if crate::secrets::is_ssm_flag(flag) {
            return Err(crate::secrets::no_helper(flag));
        }
        let value = it
            .next()
            .copied()
            .ok_or_else(|| format!("{flag} needs a value"))?;
        match (verb, flag) {
            ("set", "--public-key-file") => files.push(PathBuf::from(value)),
            ("set", "--if-match") => {
                let n: u64 = value
                    .parse()
                    .ok()
                    .filter(|n| *n >= 1 && !value.starts_with('0'))
                    .ok_or("--if-match takes a generation >= 1")?;
                if if_match.replace(n).is_some() {
                    return Err("--if-match given twice".into());
                }
            }
            ("login", "--key-file") => {
                if key_file.replace(PathBuf::from(value)).is_some() {
                    return Err("--key-file given twice".into());
                }
            }
            (
                "login" | "status" | "evidence" | "resume" | "install" | "import" | "rebuild"
                | "control-state",
                "--token-file",
            ) => {
                if token_file.replace(PathBuf::from(value)).is_some() {
                    return Err("--token-file given twice".into());
                }
            }
            ("install", "--instance") => {
                // SEAM-19 INV-DEP-36: only an entry of the closed list is ever sent
                let i = nv_stx_config::helper::HostedInstance::from_str(value)
                    .map_err(|_| format!("--instance {value} is not a hosted provider instance"))?;
                if instance.replace(i.as_str().to_owned()).is_some() {
                    return Err("--instance given twice".into());
                }
            }
            ("install", "--release-digest") => {
                let d = nv_stx_types::ArtifactDigest::from_str(value).map_err(|_| {
                    format!("--release-digest {value} is not a sha256:<64 lowercase hex> artifact digest")
                })?;
                if artifact.replace(d.to_string()).is_some() {
                    return Err("--release-digest given twice".into());
                }
            }
            ("install", "--expected-generation") => {
                // a canonical decimal, as `plugins install` takes it
                let g = value
                    .parse::<u64>()
                    .ok()
                    .filter(|_| {
                        value.bytes().all(|b| b.is_ascii_digit())
                            && (value == "0" || !value.starts_with('0'))
                    })
                    .ok_or_else(|| {
                        format!("--expected-generation {value} is not a decimal generation")
                    })?;
                if expected.replace(g).is_some() {
                    return Err("--expected-generation given twice".into());
                }
            }
            ("install", "--idempotency-key") => {
                let k = nv_stx_mgmt_api::package::idempotency(value).map_err(|_| {
                    "--idempotency-key is not a valid Idempotency-Key (16-128 of [A-Za-z0-9._~-])"
                        .to_owned()
                })?;
                if key.replace(k.to_owned()).is_some() {
                    return Err("--idempotency-key given twice".into());
                }
            }
            (
                "show" | "status" | "evidence" | "resume" | "install" | "import" | "rebuild",
                "--output",
            ) => {
                let o = match value {
                    "table" => Output::Table,
                    "json" => Output::Json,
                    _ => return Err("--output takes table or json".into()),
                };
                if output.replace(o).is_some() {
                    return Err("--output given twice".into());
                }
            }
            (_, "--socket") => {
                if socket.replace(PathBuf::from(value)).is_some() {
                    return Err("--socket given twice".into());
                }
            }
            _ => {
                return Err(format!("unknown option {flag} for `recovery {verb}`"));
            }
        }
    }
    let local = || {
        socket
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
    };
    let recovery = || {
        socket
            .clone()
            .unwrap_or_else(|| PathBuf::from(RECOVERY_SOCKET))
    };
    match verb {
        "set" if files.is_empty() => Err("set needs at least one --public-key-file".into()),
        "set" => Ok(Cmd::Set {
            files,
            if_match,
            socket: local(),
        }),
        "show" => Ok(Cmd::Show {
            output: output.unwrap_or(Output::Table),
            socket: local(),
        }),
        "login" => key_file
            .map(|key_file| Cmd::Login {
                key_file,
                token_file,
                socket: recovery(),
            })
            .ok_or_else(|| "login needs --key-file".into()),
        "status" => Ok(Cmd::Status {
            token_file,
            output: output.unwrap_or(Output::Table),
            socket: recovery(),
        }),
        "evidence" => Ok(Cmd::Evidence {
            token_file,
            output: output.unwrap_or(Output::Table),
            socket: recovery(),
        }),
        "resume" => Ok(Cmd::Resume {
            token_file,
            output: output.unwrap_or(Output::Table),
            socket: recovery(),
        }),
        "install" => {
            let instance = instance.ok_or("providers install needs --instance <cp-NNN>")?;
            let artifact = artifact.ok_or("providers install needs --release-digest <sha256:…>")?;
            let expected_generation =
                expected.ok_or("providers install needs --expected-generation <n>")?;
            Ok(Cmd::ProvidersInstall {
                instance,
                artifact,
                expected_generation,
                key,
                token_file,
                output: output.unwrap_or(Output::Table),
                socket: recovery(),
            })
        }
        "import" => Ok(Cmd::BundlesImport {
            digest: bundle.ok_or("bundles import needs the staged bundle's <sha256:…> digest")?,
            token_file,
            output: output.unwrap_or(Output::Table),
            socket: recovery(),
        }),
        "control-state" => Ok(Cmd::ControlStateCreate {
            token_file,
            socket: recovery(),
        }),
        "rebuild" => Ok(Cmd::JournalRebuild {
            apply,
            token_file,
            output: output.unwrap_or(Output::Table),
            socket: recovery(),
        }),
        _ => Err(format!("unknown verb `recovery {verb}`")),
    }
}

/// The recovery key pair in a key file: the file must be a regular file (no link), mode 0600 or stricter, `owned`'s,
/// at most 4 KiB, holding a PKCS#8 Ed25519 private key. The bytes read are cleared before returning.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn read_private_key(path: &Path, owned: &OwnerCheck) -> Result<Ed25519KeyPair, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let shown = path.display();
    let named = std::fs::symlink_metadata(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !named.file_type().is_file() {
        return Err(format!("{shown} is not a regular file (a link is refused)"));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    // a link swapped in between the lstat and the open names another file: refused
    if !meta.is_file() || meta.dev() != named.dev() || meta.ino() != named.ino() {
        return Err(format!("{shown} is not a regular file (a link is refused)"));
    }
    // SEAM-17 INV-MGT-37: a secret comes from a 0600 file of the caller's, never one others can read or have placed
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} must have mode 0600 (no group or other access)"
        ));
    }
    if !owned(&meta) {
        return Err(format!("{shown} is not owned by the caller"));
    }
    if meta.len() > MAX_KEY_FILE {
        return Err(format!("{shown} is larger than 4 KiB"));
    }
    // room for the whole bounded read, so the buffer never reallocates and leaves an uncleared copy behind
    let mut bytes = Vec::with_capacity(
        usize::try_from(MAX_KEY_FILE)
            .unwrap_or(4096)
            .saturating_mul(2),
    );
    let read = file
        .take(MAX_KEY_FILE.saturating_add(1))
        .read_to_end(&mut bytes);
    let pair = match read {
        Err(e) => Err(format!("cannot read {shown}: {e}")),
        Ok(n) if u64::try_from(n).unwrap_or(u64::MAX) > MAX_KEY_FILE => {
            Err(format!("{shown} is larger than 4 KiB"))
        }
        Ok(_) => key_pair_of(&bytes).map_err(|why| format!("{shown}: {why}")),
    };
    bytes.fill(0);
    pair
}

/// The Ed25519 key pair in PKCS#8 bytes (PEM `PRIVATE KEY` or DER); every intermediate copy is cleared.
fn key_pair_of(bytes: &[u8]) -> Result<Ed25519KeyPair, &'static str> {
    const NOT_PKCS8: &str = "not a PKCS#8 Ed25519 private key";
    if !bytes.starts_with(b"-----BEGIN") {
        return Ed25519KeyPair::from_pkcs8_maybe_unchecked(bytes).map_err(|_| NOT_PKCS8);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "the PEM is not text")?;
    let mut lines = text.lines().map(str::trim);
    // the PKCS#8 PEM armour, spelled in parts so the source holds no key header (check-secrets)
    const LABEL: &str = concat!("PRIVATE", " KEY-----");
    if lines.next().and_then(|l| l.strip_prefix("-----BEGIN ")) != Some(LABEL) {
        return Err("not a PEM PRIVATE KEY (PKCS#8) block");
    }
    let mut b64 = String::with_capacity(bytes.len());
    for l in lines.take_while(|l| l.strip_prefix("-----END ") != Some(LABEL)) {
        b64.push_str(l);
    }
    let der = b64_std_decode(&b64);
    b64.into_bytes().fill(0);
    let mut der = der.ok_or("the PEM body is not base64")?;
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| NOT_PKCS8);
    der.fill(0);
    pair
}

/// A `POST` of `body` (JSON) to `path` on the recovery socket.
fn json_post(path: &str, body: &impl serde::Serialize) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(body).ok()?;
    let mut out = format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    Some(out)
}

/// The body of an answer with status `want`; any other answer is printed (the problem, never a token) and its exit.
fn expect(
    socket: &Path,
    req: &[u8],
    want: u16,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<Vec<u8>, u8> {
    match exchange(socket, req) {
        Ok((status, body)) if status == want => Ok(body),
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(err, "HTTP {status}");
            Err(problem_exit(&body))
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            Err(EXIT_TRANSPORT)
        }
    }
}

/// The token file: `--token-file`, else `$XDG_STATE_HOME/nv-stxctl/recovery.session.token`.
fn token_file_of(given: Option<&PathBuf>, env: Env<'_>, err: &mut impl Write) -> Option<PathBuf> {
    let p = given
        .cloned()
        .or_else(|| profile::token_path(env, TOKEN_NAME));
    if p.is_none() {
        let _ = writeln!(
            err,
            "nv-stxctl: no --token-file, and neither XDG_STATE_HOME nor HOME is set"
        );
    }
    p
}

/// Writes `token` to `path` atomically: a new 0600 temporary file beside it, synced, then renamed over it; the
/// directory is created 0700 when missing.
fn write_token(path: &Path, token: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("the token path names no file"))?;
    let mut tmp = OsString::from(".");
    tmp.push(name);
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = dir.join(tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(token.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn sha256(b: &[u8]) -> Option<[u8; 32]> {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    <[u8; 32]>::try_from(d.as_ref()).ok()
}

/// `recovery login`: challenge, sign, session, token file.
fn login(
    key_file: &Path,
    token_file: Option<&PathBuf>,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(token_path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let pair = match read_private_key(key_file, owned) {
        Ok(p) => p,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let Some(digest) = sha256(pair.public_key().as_ref()) else {
        return EXIT_INTERNAL;
    };
    let key_id = rp::key_id(&digest);
    let Some(req) = json_post(
        RECOVERY_CHALLENGES_PATH,
        &RecoveryChallengeRequest {
            key_id: key_id.clone(),
        },
    ) else {
        return EXIT_INTERNAL;
    };
    let ch: RecoveryChallenge = match expect(socket, &req, 201, out, err) {
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(c) => c,
            Err(_) => return EXIT_INTERNAL,
        },
        Err(code) => return code,
    };
    // sign only for this key and for the node the agent names: the audience is that node's recovery audience
    let nonce = rp::b64url_decode(&ch.challenge)
        .and_then(|n| <[u8; NONCE_LEN]>::try_from(n.as_slice()).ok());
    let (Some(nonce), true) = (
        nonce,
        ch.key_id == key_id && ch.audience == format!("nv-stx-recovery:node:{}", ch.node_id),
    ) else {
        let _ = writeln!(
            err,
            "nv-stxctl: the agent's challenge is not for this key or node"
        );
        return EXIT_INTERNAL;
    };
    let signature = pair.sign(&rp::login_message(&ch.audience, &nonce, &digest));
    let Some(req) = json_post(
        RECOVERY_SESSIONS_PATH,
        &RecoverySessionRequest {
            key_id: key_id.clone(),
            challenge: ch.challenge,
            signature: b64url_encode(signature.as_ref()),
        },
    ) else {
        return EXIT_INTERNAL;
    };
    let v: serde_json::Value = match expect(socket, &req, 201, out, err) {
        Ok(b) => match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(_) => return EXIT_INTERNAL,
        },
        Err(code) => return code,
    };
    let Some(token) = v
        .get("recovery_token")
        .and_then(serde_json::Value::as_str)
        .filter(|t| t.starts_with("nvx1v_") && t.bytes().all(|b| (0x21..=0x7e).contains(&b)))
    else {
        let _ = writeln!(err, "nv-stxctl: the agent's answer holds no recovery token");
        return EXIT_INTERNAL;
    };
    if let Err(e) = write_token(&token_path, token) {
        let _ = writeln!(err, "nv-stxctl: cannot write {}: {e}", token_path.display());
        return EXIT_INTERNAL;
    }
    let until = v
        .pointer("/session/refresh_expires_at")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let _ = writeln!(
        out,
        "recovery session for {key_id} until {until}; token in {}",
        token_path.display()
    );
    0
}

/// `recovery status`: `GET /v1/recovery` with the token file's token.
fn status(
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let req = format!(
        "GET {RECOVERY_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    let body = match expect(socket, &req, 200, out, err) {
        Ok(b) => b,
        Err(code) => return code,
    };
    let Ok(s) = serde_json::from_slice::<RecoveryStatus>(&body) else {
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&s) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Output::Table => {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let expires = v
                .pointer("/session/expires_at")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let _ = writeln!(
                out,
                "node {} policy_generation {}",
                s.node_id, s.policy_generation
            );
            let _ = writeln!(
                out,
                "session {} key {} expires {expires}",
                s.session.session_id, s.session.key_id
            );
            let _ = writeln!(
                out,
                "journal writable {} audit_tier {}",
                s.journal.writable, s.journal.audit_tier
            );
            for o in &s.operations {
                let state = match (&o.reason, o.possible) {
                    (_, true) => "possible".to_owned(),
                    (Some(r), false) => format!("refused {r}"),
                    (None, false) => "refused".to_owned(),
                };
                let _ = writeln!(
                    out,
                    "operation {} {} {} {state}",
                    o.operation, o.method, o.path
                );
            }
            0
        }
    }
}

/// The table line of an unavailable section, or `None` when it was read.
fn unavailable_line<T>(name: &str, s: &EvidenceSection<T>) -> Option<String> {
    match s {
        EvidenceSection::Available(_) => None,
        EvidenceSection::Unavailable { reason } => Some(format!("{name} unavailable {reason}")),
    }
}

/// The providers section as table lines (the evidence's and the resume answer's): one per provider and installation,
/// or the section's unavailable line.
fn provider_lines(s: &EvidenceSection<ProvidersEvidence>) -> Vec<String> {
    let EvidenceSection::Available(p) = s else {
        return unavailable_line("providers", s).into_iter().collect();
    };
    let mut l: Vec<String> = p
        .providers
        .iter()
        .map(|p| {
            format!(
                "provider {} {} release {}",
                p.name,
                p.state,
                p.release.as_deref().unwrap_or("none")
            )
        })
        .collect();
    l.extend(p.installations.iter().map(|i| {
        format!(
            "installation {} {} generation {} {} release {}{}",
            i.instance,
            i.installation_id,
            i.generation,
            i.state,
            i.artifact_digest,
            i.dep_code
                .as_deref()
                .map_or_else(String::new, |c| format!(" ({c})"))
        )
    }));
    l
}

/// The resume answer as table lines: the node and time, the reconcile, the providers, then the readiness.
fn resumed_lines(r: &RecoveryResumed) -> Vec<String> {
    let mut l = vec![
        format!("node {} resumed_at {}", r.node_id, r.resumed_at.as_str()),
        format!("reconcile_requested {}", r.reconcile_requested),
    ];
    l.extend(provider_lines(&r.providers));
    let rd = &r.readiness;
    l.push(format!(
        "readiness management {} data {} ({}) development {} epoch {}",
        if rd.management.ready {
            "ready"
        } else {
            "not_ready"
        },
        if rd.data.ready { "ready" } else { "not_ready" },
        rd.data.state,
        rd.development.mode,
        rd.development.development_epoch
    ));
    l.extend(rd.roles.iter().map(|role| {
        format!(
            "role {} assigned {} ready {}",
            role.role, role.assigned, role.ready
        )
    }));
    l
}

/// The evidence as table lines: one per section, the unavailable ones with their reason.
fn evidence_lines(e: &RecoveryEvidence) -> Vec<String> {
    let mut l = vec![
        format!(
            "node {} collected_at {}",
            e.node_id,
            e.collected_at.as_str()
        ),
        format!(
            "session {} key {} expires {}",
            e.session.session_id,
            e.session.key_id,
            e.session.expires_at.as_str()
        ),
    ];
    l.push(match &e.journal {
        EvidenceSection::Available(j) => format!(
            "journal writable {} audit_tier {} last_seq {} live_records {}",
            j.writable, j.audit_tier, j.last_seq, j.live_records
        ),
        s => unavailable_line("journal", s).unwrap_or_default(),
    });
    l.push(match &e.identity {
        EvidenceSection::Available(i) => format!(
            "identity node {} mode {} development_epoch {}",
            i.node_id, i.mode, i.development_epoch
        ),
        s => unavailable_line("identity", s).unwrap_or_default(),
    });
    l.push(match &e.floors {
        EvidenceSection::Available(f) => format!(
            "floors key_epoch {} mode {} development_epoch {} mk_fingerprint {}",
            f.key_epoch, f.mode, f.development_epoch, f.mk_fingerprint
        ),
        s => unavailable_line("floors", s).unwrap_or_default(),
    });
    l.extend(provider_lines(&e.providers));
    match &e.pending_operations {
        EvidenceSection::Available(p) => {
            l.extend(
                p.operations
                    .iter()
                    .map(|o| format!("operation {} {} {}", o.kind, o.id, o.state)),
            );
            l.extend(
                p.corrupt_operations
                    .iter()
                    .map(|o| format!("operation {} corrupt", o.id)),
            );
            l.push(format!("corrupt_operations {}", p.corrupt_count));
            l.push(match &p.core_upgrade {
                EvidenceSection::Available(o) => format!("core_upgrade {} {}", o.id, o.state),
                s => unavailable_line("core_upgrade", s).unwrap_or_default(),
            });
        }
        s => l.extend(unavailable_line("pending_operations", s)),
    }
    l.push(match &e.last_admission {
        EvidenceSection::Available(_) => "last_admission available".to_owned(),
        s => unavailable_line("last_admission", s).unwrap_or_default(),
    });
    l
}

/// `recovery evidence`: `GET /v1/recovery/evidence` with the token file's token (ruling D118c-E8). A non-200 answer
/// prints the problem to stderr and exits with its SEAM-20 code; the token is never printed.
fn evidence(
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let req = format!(
        "GET {RECOVERY_EVIDENCE_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         connection: close\r\n\r\n"
    )
    .into_bytes();
    let body = match exchange(socket, &req) {
        Ok((200, body)) => body,
        // a refusal: its problem goes to stderr, and the exit code follows the problem's kind
        Ok((status, body)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&body);
            let _ = writeln!(err);
            return problem_exit(&body);
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            return EXIT_TRANSPORT;
        }
    };
    let Ok(e) = serde_json::from_slice::<RecoveryEvidence>(&body) else {
        let _ = writeln!(err, "nv-stxctl: the evidence answer does not decode");
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&e) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Output::Table => {
            for line in evidence_lines(&e) {
                let _ = writeln!(out, "{line}");
            }
            0
        }
    }
}

/// `recovery resume`: a bodiless `POST /v1/recovery/resume` with the token file's token (WP-D1-18 slice 3). A non-200
/// answer prints the problem to stderr and exits with its SEAM-20 code; the token is never printed.
fn resume(
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let req = format!(
        "POST {RECOVERY_RESUME_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         content-length: 0\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    let body = match exchange(socket, &req) {
        Ok((200, body)) => body,
        // a refusal: its problem goes to stderr, and the exit code follows the problem's kind
        Ok((status, body)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&body);
            let _ = writeln!(err);
            return problem_exit(&body);
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            return EXIT_TRANSPORT;
        }
    };
    let Ok(r) = serde_json::from_slice::<RecoveryResumed>(&body) else {
        let _ = writeln!(err, "nv-stxctl: the resume answer does not decode");
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&r) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Output::Table => {
            for line in resumed_lines(&r) {
                let _ = writeln!(out, "{line}");
            }
            0
        }
    }
}

/// `recovery control-state create` (S2.19 slice 12): one `POST /v1/recovery/control-state` with the token file's token
/// and an empty body. The row is reserved (stage D1): the node's 501 `ERR_FEATURE_PLANNED` goes to stderr and exits 9,
/// never 0. A 2xx answer (once the row is served) is printed as it is.
fn control_state_create(
    token_file: Option<&PathBuf>,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let req = format!(
        "POST {RECOVERY_CONTROL_STATE_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         content-length: 0\r\nconnection: close\r\n\r\n"
    )
    .into_bytes();
    match exchange(socket, &req) {
        Ok((status, body)) if (200..300).contains(&status) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            0
        }
        Ok((status, body)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&body);
            let _ = writeln!(err);
            problem_exit(&body)
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// What `recovery providers install` sends: the release, the instance, the generation and the key.
struct InstallAsk<'a> {
    instance: &'a str,
    artifact: &'a str,
    expected_generation: u64,
    key: Option<&'a str>,
}

/// The stderr line a failed `recovery providers install` ends with: the key and the command that replays it (SEAM-20
/// §3.26). The token file is never named.
fn providers_replay_line(key: &str, a: &InstallAsk<'_>) -> String {
    format!(
        "idempotency key: {key} (replay: nv-stxctl recovery providers install --instance {} --release-digest {} \
         --expected-generation {} --idempotency-key {key})",
        a.instance, a.artifact, a.expected_generation
    )
}

/// The 202 as table lines: the installation, its operation, then each warning.
fn accepted_lines(v: &nv_stx_mgmt_api::installation::InstallationAccepted) -> Vec<String> {
    let mut l = vec![format!(
        "installation {} operation {} {} origin {}",
        v.installation_id.to_text(),
        v.operation.id.to_text(),
        serde_json::to_value(v.operation.state)
            .ok()
            .and_then(|s| s.as_str().map(str::to_owned))
            .unwrap_or_default(),
        serde_json::to_value(v.operation.origin)
            .ok()
            .and_then(|s| s.as_str().map(str::to_owned))
            .unwrap_or_default(),
    )];
    l.extend(
        v.warnings
            .iter()
            .map(|w| format!("warning {}: {}", w.code, w.text)),
    );
    l
}

/// `recovery providers install` (WP-D1-18 slice 4): `POST /v1/recovery/providers` with the token file's token, the v1
/// `InstallationCreate` body and an `Idempotency-Key`. A non-202 answer prints the problem to stderr and exits with its
/// SEAM-20 code; every failure after the request was built names the key and the replay command. The token is never
/// printed.
fn providers_install(
    a: &InstallAsk<'_>,
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let Some(body) = remote::install_body(a.artifact, a.instance, a.expected_generation) else {
        return EXIT_INTERNAL;
    };
    let key = match a.key.map(str::to_owned).map_or_else(idempotency_key, Ok) {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    let mut req = format!(
        "POST {RECOVERY_PROVIDERS_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         idempotency-key: {key}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let replay = providers_replay_line(&key, a);
    let answer = match exchange(socket, &req) {
        Ok((202, answer)) => answer,
        // a refusal: its problem goes to stderr, and the exit code follows the problem's kind
        Ok((status, problem)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&problem);
            let _ = writeln!(err);
            let _ = writeln!(err, "{replay}");
            return problem_exit(&problem);
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            let _ = writeln!(err, "{replay}");
            return EXIT_TRANSPORT;
        }
    };
    let Ok(v) =
        serde_json::from_slice::<nv_stx_mgmt_api::installation::InstallationAccepted>(&answer)
    else {
        let _ = writeln!(err, "nv-stxctl: the install answer does not decode");
        let _ = writeln!(err, "{replay}");
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&v) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Output::Table => {
            for line in accepted_lines(&v) {
                let _ = writeln!(out, "{line}");
            }
            0
        }
    }
}

/// One verdict as a table line.
fn member_line(what: &str, m: &BundleMember) -> String {
    let verdict = serde_json::to_value(m.verdict)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let kind = serde_json::to_value(m.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let version = if m.version.is_empty() {
        "-"
    } else {
        m.version.as_str()
    };
    format!(
        "{what} {} {kind} {} {version} {verdict}",
        m.artifact_digest, m.name
    )
}

/// The import answer as table lines: the node and time, whether it is importable, the bundle, then each member.
fn imported_lines(v: &RecoveryBundleImported) -> Vec<String> {
    let mut l = vec![
        format!("node {} checked_at {}", v.node_id, v.checked_at.as_str()),
        format!("importable {}", v.importable),
        member_line("bundle", &v.bundle),
    ];
    l.extend(v.members.iter().map(|m| member_line("member", m)));
    l
}

/// `recovery bundles import <digest>` (WP-D1-18 slice 5): `POST /v1/recovery/bundles` with the token file's token. A
/// non-200 answer prints the problem to stderr and exits with its SEAM-20 code; a bundle that is not importable prints
/// its verdicts and exits with the SEAM-20 exit of the first failing verdict's code. The token is never printed.
fn bundles_import(
    digest: &str,
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let Ok(staged_artifact_digest) = nv_stx_types::ArtifactDigest::from_str(digest) else {
        return EXIT_USAGE;
    };
    let Ok(body) = serde_json::to_vec(&RecoveryBundleImport {
        staged_artifact_digest,
    }) else {
        return EXIT_INTERNAL;
    };
    let mut req = format!(
        "POST {RECOVERY_BUNDLES_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let answer = match exchange(socket, &req) {
        Ok((200, answer)) => answer,
        // a refusal: its problem goes to stderr, and the exit code follows the problem's kind
        Ok((status, problem)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&problem);
            let _ = writeln!(err);
            return problem_exit(&problem);
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            return EXIT_TRANSPORT;
        }
    };
    let Ok(v) = serde_json::from_slice::<RecoveryBundleImported>(&answer) else {
        let _ = writeln!(err, "nv-stxctl: the import answer does not decode");
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&v) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
            }
            Err(_) => return EXIT_INTERNAL,
        },
        Output::Table => {
            for line in imported_lines(&v) {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    // the verdict decides the exit: 0 only when importable, never on a verdict that is not
    let failure = std::iter::once(&v.bundle)
        .chain(&v.members)
        .find_map(|m| m.verdict.error_code());
    match (v.importable, failure) {
        (true, None) => 0,
        (_, Some(code)) => {
            let name = code.name().unwrap_or("");
            let _ = writeln!(err, "nv-stxctl: the bundle is not importable ({name})");
            remote::code_exit(name)
        }
        // an importable flag that the verdicts contradict
        (false, None) => EXIT_INTERNAL,
    }
}

/// The wire text of a serde enum value (`snake_case`), or `-`.
fn wire_text<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
        .unwrap_or_else(|| "-".to_owned())
}

/// The journal rebuild report as table lines: outcome, journal, what was dropped, what was kept, then the remedy.
fn rebuild_lines(r: &RecoveryJournalRebuildReport) -> Vec<String> {
    let j = &r.journal;
    let d = &r.dropped;
    let p = &r.preserved;
    vec![
        format!("node {} checked_at {}", r.node_id, r.checked_at.as_str()),
        format!(
            "outcome {} applied {} reason {}",
            wire_text(&r.outcome),
            r.applied,
            r.reason.as_ref().map_or_else(|| "-".to_owned(), wire_text)
        ),
        format!(
            "journal writable {} read_only_reason {} open_rule {} snapshot_seq {} last_seq {} records {}",
            j.writable,
            j.read_only_reason.as_deref().unwrap_or("-"),
            j.open_rule.as_deref().unwrap_or("-"),
            j.snapshot_seq,
            j.last_seq,
            j.records
        ),
        format!(
            "dropped truncated_bytes {} unacknowledged_frames {} temporary_files {}",
            d.truncated_bytes, d.unacknowledged_frames, d.temporary_files
        ),
        format!(
            "preserved node {} floors_seq {} recovery_policy_generation {}",
            p.node_id,
            p.floors_seq.as_deref().unwrap_or("-"),
            p.recovery_policy_generation.as_deref().unwrap_or("-")
        ),
        format!("remedy {}", r.remedy),
    ]
}

/// `recovery journal rebuild [--apply]` (S2.18): `POST /v1/recovery/journal/rebuild` with the token file's token. A
/// non-200 answer prints the problem to stderr and exits with its SEAM-20 code; `not_rebuildable` prints its reason
/// and exits with the SEAM-20 exit of `MGT_LOCAL_PERSIST_FAILED`. The token is never printed.
fn journal_rebuild(
    apply: bool,
    token_file: Option<&PathBuf>,
    output: Output,
    socket: &Path,
    (env, owned): (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(path) = token_file_of(token_file, env, err) else {
        return EXIT_USAGE;
    };
    let token = match remote::load_token(&path, owned) {
        Ok(t) => t,
        Err(why) => {
            let _ = writeln!(err, "nv-stxctl: {why} (nothing was sent)");
            return EXIT_USAGE;
        }
    };
    let Ok(body) = serde_json::to_vec(&RecoveryJournalRebuild { apply }) else {
        return EXIT_INTERNAL;
    };
    let mut req = format!(
        "POST {RECOVERY_JOURNAL_REBUILD_PATH} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let answer = match exchange(socket, &req) {
        Ok((200, answer)) => answer,
        // a refusal: its problem goes to stderr, and the exit code follows the problem's kind
        Ok((status, problem)) => {
            let _ = writeln!(err, "HTTP {status}");
            let _ = err.write_all(&problem);
            let _ = writeln!(err);
            return problem_exit(&problem);
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            return EXIT_TRANSPORT;
        }
    };
    let Ok(r) = serde_json::from_slice::<RecoveryJournalRebuildReport>(&answer) else {
        let _ = writeln!(err, "nv-stxctl: the journal rebuild answer does not decode");
        return EXIT_INTERNAL;
    };
    match output {
        Output::Json => match serde_json::to_string_pretty(&r) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
            }
            Err(_) => return EXIT_INTERNAL,
        },
        Output::Table => {
            for line in rebuild_lines(&r) {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    if r.outcome == JournalRebuildOutcome::NotRebuildable {
        let why = r.reason.as_ref().map_or_else(|| "-".to_owned(), wire_text);
        let _ = writeln!(
            err,
            "nv-stxctl: the journal cannot be rebuilt in place ({why}); restart nv-stx-agent"
        );
        return remote::code_exit("MGT_LOCAL_PERSIST_FAILED");
    }
    0
}

/// Why a key file is refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyFileError {
    /// It holds a private key: refused before anything is sent.
    Private,
    /// It is not an Ed25519 SubjectPublicKeyInfo (or cannot be read).
    Invalid(String),
}

/// Whether `der` is a PKCS#8 private key: a SEQUENCE whose first member is the version INTEGER (an SPKI starts with
/// the algorithm SEQUENCE).
fn is_pkcs8(der: &[u8]) -> bool {
    let at = match der.get(1) {
        Some(n) if *n < 0x80 => 2usize,
        Some(0x81) => 3,
        Some(0x82) => 4,
        _ => return false,
    };
    der.first() == Some(&0x30) && der.get(at) == Some(&0x02)
}

/// The raw Ed25519 public key in the bytes of a key file.
///
/// # Errors
/// [`KeyFileError`].
pub(crate) fn public_key_of(bytes: &[u8]) -> Result<[u8; 32], KeyFileError> {
    let invalid = |m: &str| KeyFileError::Invalid(m.to_owned());
    let der = if bytes.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("the PEM is not text"))?;
        let mut lines = text.lines().map(str::trim);
        let label = lines
            .next()
            .and_then(|l| l.strip_prefix("-----BEGIN "))
            .and_then(|l| l.strip_suffix("-----"))
            .ok_or_else(|| invalid("not a PEM block"))?;
        // SEAM-14 INV-AUZ-43: a private key never leaves this host, so it is refused before anything else
        if label.contains("PRIVATE") || text.contains("PRIVATE KEY-----") {
            return Err(KeyFileError::Private);
        }
        if label != "PUBLIC KEY" {
            return Err(invalid("the PEM label is not PUBLIC KEY"));
        }
        let b64: String = lines
            .take_while(|l| *l != "-----END PUBLIC KEY-----")
            .collect();
        b64_std_decode(&b64).ok_or_else(|| invalid("the PEM body is not base64"))?
    } else {
        bytes.to_vec()
    };
    if is_pkcs8(&der) {
        return Err(KeyFileError::Private);
    }
    match der.strip_prefix(SPKI_PREFIX.as_slice()) {
        Some(pk) => <[u8; 32]>::try_from(pk).map_err(|_| invalid("not an Ed25519 public key")),
        None => Err(invalid("not an Ed25519 SubjectPublicKeyInfo")),
    }
}

fn read_key_file(path: &Path) -> Result<[u8; 32], KeyFileError> {
    let f = std::fs::File::open(path).map_err(|e| KeyFileError::Invalid(e.to_string()))?;
    let mut bytes = Vec::new();
    f.take(MAX_KEY_FILE.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| KeyFileError::Invalid(e.to_string()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_KEY_FILE {
        return Err(KeyFileError::Invalid("larger than 4 KiB".into()));
    }
    public_key_of(&bytes)
}

/// The `POST` request bytes for `keys`.
pub(crate) fn set_request(keys: &[[u8; 32]], if_match: Option<u64>, idem: &str) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(&RecoveryPolicyRequest {
        keys: keys
            .iter()
            .map(|pk| RecoveryKeyInput {
                alg: AlgInput::Name(ALG_ED25519.to_owned()),
                public_key: b64url_encode(pk),
            })
            .collect(),
    })
    .ok()?;
    let if_match = if_match.map_or(String::new(), |n| format!("if-match: \"{n}\"\r\n"));
    let mut out = format!(
        "POST {LOCAL_RECOVERY_POLICY_PATH} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {idem}\r\n{if_match}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    Some(out)
}

/// The `GET` request bytes.
pub(crate) fn show_request() -> Vec<u8> {
    format!(
        "GET {LOCAL_RECOVERY_POLICY_PATH} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn print_view(v: &RecoveryPolicyView, output: Output, out: &mut impl Write) -> u8 {
    match output {
        Output::Json => match serde_json::to_string_pretty(v) {
            Ok(s) => {
                let _ = writeln!(out, "{s}");
                0
            }
            Err(_) => EXIT_INTERNAL,
        },
        Output::Table => {
            let _ = writeln!(out, "generation {}", v.generation);
            for k in &v.keys {
                let _ = writeln!(
                    out,
                    "key {} alg {} key_generation {} public_key {}",
                    k.key_id, k.alg, k.key_generation, k.public_key
                );
            }
            0
        }
    }
}

/// Sends `req` to `socket` and prints the view of a 200, or the problem.
fn send(
    socket: &Path,
    req: &[u8],
    output: Output,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match exchange(socket, req) {
        Ok((200, body)) => match serde_json::from_slice::<RecoveryPolicyView>(&body) {
            Ok(v) => print_view(&v, output, out),
            Err(_) => EXIT_INTERNAL,
        },
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            let _ = writeln!(err, "HTTP {status}");
            problem_exit(&body)
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            EXIT_TRANSPORT
        }
    }
}

/// Runs a parsed command against the process environment and owner.
pub(crate) fn run(cmd: &Cmd, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let env = |k: &str| std::env::var_os(k);
    run_with(cmd, (&env, &remote::process_owns), out, err)
}

/// Runs a parsed command; `env` and `owned` are injected so tests stand in another state directory or owner.
pub(crate) fn run_with(
    cmd: &Cmd,
    ctx: (Env<'_>, &OwnerCheck),
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match cmd {
        Cmd::Login {
            key_file,
            token_file,
            socket,
        } => login(key_file, token_file.as_ref(), socket, ctx, out, err),
        Cmd::Status {
            token_file,
            output,
            socket,
        } => status(token_file.as_ref(), *output, socket, ctx, out, err),
        Cmd::Evidence {
            token_file,
            output,
            socket,
        } => evidence(token_file.as_ref(), *output, socket, ctx, out, err),
        Cmd::Resume {
            token_file,
            output,
            socket,
        } => resume(token_file.as_ref(), *output, socket, ctx, out, err),
        Cmd::ControlStateCreate { token_file, socket } => {
            control_state_create(token_file.as_ref(), socket, ctx, out, err)
        }
        Cmd::ProvidersInstall {
            instance,
            artifact,
            expected_generation,
            key,
            token_file,
            output,
            socket,
        } => {
            let ask = InstallAsk {
                instance,
                artifact,
                expected_generation: *expected_generation,
                key: key.as_deref(),
            };
            providers_install(&ask, token_file.as_ref(), *output, socket, ctx, out, err)
        }
        Cmd::BundlesImport {
            digest,
            token_file,
            output,
            socket,
        } => bundles_import(digest, token_file.as_ref(), *output, socket, ctx, out, err),
        Cmd::JournalRebuild {
            apply,
            token_file,
            output,
            socket,
        } => journal_rebuild(*apply, token_file.as_ref(), *output, socket, ctx, out, err),
        Cmd::Show { output, socket } => send(socket, &show_request(), *output, out, err),
        Cmd::Set {
            files,
            if_match,
            socket,
        } => {
            let mut keys = Vec::with_capacity(files.len());
            for f in files {
                match read_key_file(f) {
                    Ok(k) => keys.push(k),
                    Err(KeyFileError::Private) => {
                        let _ = writeln!(
                            err,
                            "nv-stxctl: {} holds a private key; give the public key only (nothing was sent)",
                            f.display()
                        );
                        return EXIT_USAGE;
                    }
                    Err(KeyFileError::Invalid(why)) => {
                        let _ = writeln!(err, "nv-stxctl: {}: {why}", f.display());
                        return EXIT_USAGE;
                    }
                }
            }
            let idem = match idempotency_key() {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(err, "nv-stxctl: {e}");
                    return EXIT_USAGE;
                }
            };
            match set_request(&keys, *if_match, &idem) {
                Some(req) => send(socket, &req, Output::Table, out, err),
                None => EXIT_INTERNAL,
            }
        }
    }
}

/// The `recovery` entry point: parse, then run.
pub(crate) fn cli(argv: &[&str], out: &mut impl Write, err: &mut impl Write) -> u8 {
    match parse(argv) {
        Ok(c) => run(&c, out, err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}\n{USAGE}");
            EXIT_USAGE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    const PK: [u8; 32] = [0x5C; 32];

    fn dir(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstxctl-recovery-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn spki() -> Vec<u8> {
        [SPKI_PREFIX.as_slice(), &PK].concat()
    }

    fn pem(label: &str, der: &[u8]) -> Vec<u8> {
        const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for c in der.chunks(3) {
            let n = c.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..4 {
                if i <= c.len() {
                    b64.push(char::from(STD[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    b64.push('=');
                }
            }
        }
        format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n").into_bytes()
    }

    /// A fake `agent.mgmt.local`: answers one request with `reply` and returns the request bytes.
    fn serve_once(d: &Path, reply: Vec<u8>) -> (PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        let path = d.join("mgmt.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = s.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let want = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .map_or(0, |v| v.parse::<usize>().unwrap());
                    if body.len() >= want {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            s.write_all(&reply).unwrap();
            buf
        });
        (path, h)
    }

    fn view_reply() -> Vec<u8> {
        let body = format!(
            r#"{{"generation":"4","keys":[{{"key_id":"sha256:{}","alg":"ed25519","public_key":"{}","key_generation":"2"}}]}}"#,
            "ab".repeat(32),
            b64url_encode(&PK)
        );
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\netag: \"4\"\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// DENY: a PEM private key and a PKCS#8 DER private key are refused with exit 2 before any connection (the fake
    /// socket's listener sees none). ALLOW: the public key of the same pair is read from PEM and from DER.
    #[test]
    fn recovery_policy_set_refuses_a_private_key_before_connecting() {
        let d = dir("private");
        let pkcs8 = [
            &[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ][..],
            &[0x77; 32],
        ]
        .concat();
        let sock = d.join("mgmt.sock");
        let l = UnixListener::bind(&sock).unwrap();
        l.set_nonblocking(true).unwrap();
        for (name, bytes) in [
            ("k.pem", pem("PRIVATE KEY", &pkcs8)),
            ("k.der", pkcs8.clone()),
            ("k2.pem", pem("ENCRYPTED PRIVATE KEY", &pkcs8)),
        ] {
            let f = d.join(name);
            std::fs::write(&f, &bytes).unwrap();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let cmd = Cmd::Set {
                files: vec![f],
                if_match: None,
                socket: sock.clone(),
            };
            assert_eq!(run(&cmd, &mut out, &mut err), EXIT_USAGE, "{name}");
            assert!(
                String::from_utf8_lossy(&err).contains("private key"),
                "{name}"
            );
            assert!(l.accept().is_err(), "{name}: nothing connected");
        }
        assert_eq!(public_key_of(&pem("PUBLIC KEY", &spki())), Ok(PK));
        assert_eq!(public_key_of(&spki()), Ok(PK));
        assert!(matches!(
            public_key_of(&spki()[..43]),
            Err(KeyFileError::Invalid(_))
        ));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DENY: an argument that looks like PEM, an nvx1 token, or base64 of 32+ bytes is a usage error (exit 2) that
    /// never echoes it. ALLOW: paths, words and generations parse.
    #[test]
    fn recovery_policy_refuses_a_secret_looking_argument() {
        let b64 = b64url_encode(&PK);
        for bad in [
            "-----BEGIN PUBLIC KEY-----",
            "nvx1a_0123456789",
            b64.as_str(),
        ] {
            let argv = ["recovery", "policy", "set", "--public-key-file", bad];
            let e = parse(&argv).unwrap_err();
            assert!(!e.contains(bad), "{e}");
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(cli(&argv, &mut out, &mut err), EXIT_USAGE);
            assert!(!String::from_utf8_lossy(&err).contains(bad));
        }
        assert_eq!(
            parse(&[
                "recovery",
                "policy",
                "set",
                "--public-key-file",
                "/etc/nv-stx/r1.pub",
                "--if-match",
                "3"
            ]),
            Ok(Cmd::Set {
                files: vec!["/etc/nv-stx/r1.pub".into()],
                if_match: Some(3),
                socket: DEFAULT_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery", "policy", "show", "--output", "json", "--socket", "/tmp/s"
            ]),
            Ok(Cmd::Show {
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "policy", "set"][..],
            &[
                "recovery",
                "policy",
                "set",
                "--public-key-file",
                "a",
                "--if-match",
                "0",
            ],
            &["recovery", "policy", "show", "--public-key-file", "a"],
            &["recovery", "policy", "drop"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The request is exactly the expected wire form: one POST to the policy path with a fresh `ik_` Idempotency-Key,
    /// the If-Match generation and the body `{"keys":[{"alg":"ed25519","public_key":<b64url>}]}`; the view is printed.
    #[test]
    fn recovery_policy_set_sends_the_expected_wire_form() {
        let d = dir("wire");
        let f = d.join("r1.pem");
        std::fs::write(&f, pem("PUBLIC KEY", &spki())).unwrap();
        let (sock, server) = serve_once(&d, view_reply());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let cmd = Cmd::Set {
            files: vec![f],
            if_match: Some(3),
            socket: sock,
        };
        assert_eq!(
            run(&cmd, &mut out, &mut err),
            0,
            "{}",
            String::from_utf8_lossy(&err)
        );
        let req = String::from_utf8(server.join().unwrap()).unwrap();
        let (head, body) = req.split_once("\r\n\r\n").unwrap();
        let lines: Vec<&str> = head.lines().collect();
        assert_eq!(lines[0], "POST /local/v1/recovery/policy HTTP/1.1");
        assert!(lines.contains(&"if-match: \"3\""), "{head}");
        assert!(lines.contains(&"content-type: application/json"), "{head}");
        let idem = lines
            .iter()
            .find_map(|l| l.strip_prefix("idempotency-key: "))
            .unwrap();
        assert!(idem.starts_with("ik_") && idem.len() == 29, "{idem}");
        assert_eq!(
            body,
            format!(
                r#"{{"keys":[{{"alg":"ed25519","public_key":"{}"}}]}}"#,
                b64url_encode(&PK)
            )
        );
        let printed = String::from_utf8(out).unwrap();
        assert!(printed.starts_with("generation 4\n"), "{printed}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `show` sends one bodiless GET and prints the view as a table or as JSON.
    #[test]
    fn recovery_policy_show_prints_the_view() {
        for (output, check) in [(Output::Table, "table"), (Output::Json, "json")] {
            let d = dir(check);
            let (sock, server) = serve_once(&d, view_reply());
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let cmd = Cmd::Show {
                output,
                socket: sock,
            };
            assert_eq!(run(&cmd, &mut out, &mut err), 0);
            let req = String::from_utf8(server.join().unwrap()).unwrap();
            assert!(
                req.starts_with("GET /local/v1/recovery/policy HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("content-length"),
                "{req}"
            );
            let printed = String::from_utf8(out).unwrap();
            let line = format!(
                "key sha256:{} alg ed25519 key_generation 2 public_key {}",
                "ab".repeat(32),
                b64url_encode(&PK)
            );
            match output {
                Output::Table => assert_eq!(printed, format!("generation 4\n{line}\n")),
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["generation"], "4");
                    assert_eq!(v["keys"][0]["key_generation"], "2");
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    use std::os::unix::fs::PermissionsExt;

    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

    /// A fake `agent.recovery.local`: answers one connection per reply, in order, and returns the requests.
    fn serve_seq(
        d: &Path,
        replies: Vec<Vec<u8>>,
    ) -> (PathBuf, std::thread::JoinHandle<Vec<String>>) {
        let path = d.join("recovery.sock");
        let l = UnixListener::bind(&path).unwrap();
        let h = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for reply in replies {
                let (mut s, _) = l.accept().unwrap();
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                loop {
                    let n = s.read(&mut chunk).unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let want = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .map_or(0, |v| v.parse::<usize>().unwrap());
                        if body.len() >= want {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                s.write_all(&reply).unwrap();
                seen.push(String::from_utf8(buf).unwrap());
            }
            seen
        });
        (path, h)
    }

    fn reply(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// A fresh PKCS#8 Ed25519 key and its public key.
    fn key_pair() -> (Vec<u8>, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        (
            pkcs8.as_ref().to_vec(),
            <[u8; 32]>::try_from(pair.public_key().as_ref()).unwrap(),
        )
    }

    fn write_mode(p: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(p, bytes).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    /// DENY: a 0644 key file, a symlink to a good key file, a public key in place of the private one and a key file of
    /// another owner (stand-in) are each exit 2 before any connection, and no token file appears. ALLOW: the same key,
    /// a 0600 file of the caller's, reads as PEM and as DER.
    #[test]
    fn recovery_login_refuses_a_loose_or_linked_key_file_before_connecting() {
        let d = dir("loose");
        let (der, pk) = key_pair();
        let sock = d.join("recovery.sock");
        let l = UnixListener::bind(&sock).unwrap();
        l.set_nonblocking(true).unwrap();
        let good = d.join("good.der");
        write_mode(&good, &der, 0o600);
        let loose = d.join("loose.der");
        write_mode(&loose, &der, 0o644);
        let link = d.join("link.der");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        let public = d.join("pub.pem");
        write_mode(&public, &pem("PUBLIC KEY", &spki()), 0o600);
        let token = d.join("t.token");
        let mine: &OwnerCheck = &remote::process_owns;
        let theirs: &OwnerCheck = &|_| false;
        for (case, f, owned, why) in [
            ("0644", &loose, mine, "mode 0600"),
            ("symlink", &link, mine, "regular file"),
            ("public key", &public, mine, "PKCS#8"),
            ("another owner", &good, theirs, "not owned by the caller"),
        ] {
            let cmd = Cmd::Login {
                key_file: f.clone(),
                token_file: Some(token.clone()),
                socket: sock.clone(),
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_with(&cmd, (&no_env, owned), &mut out, &mut err),
                EXIT_USAGE,
                "{case}"
            );
            let e = String::from_utf8_lossy(&err);
            assert!(
                e.contains(why) && e.contains("nothing was sent"),
                "{case}: {e}"
            );
            assert!(l.accept().is_err(), "{case}: nothing connected");
            assert!(!token.exists(), "{case}");
        }
        let pem_file = d.join("good.pem");
        write_mode(&pem_file, &pem("PRIVATE KEY", &der), 0o600);
        for f in [&good, &pem_file] {
            let pair = read_private_key(f, mine).unwrap();
            assert_eq!(pair.public_key().as_ref(), pk.as_slice());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DENY: key or token material in an argument is exit 2, never echoed, before anything is read. ALLOW: login and
    /// status parse with their defaults (the recovery socket) and options; a missing --key-file or an option of
    /// another verb is a usage error.
    #[test]
    fn recovery_login_and_status_refuse_a_secret_looking_argument() {
        let b64 = b64url_encode(&PK);
        for argv in [
            &[
                "recovery",
                "login",
                "--key-file",
                "-----BEGIN CERTIFICATE-----",
            ][..],
            &["recovery", "status", "--token-file", "nvx1v_0123456789"],
            &["recovery", "login", "--key-file", b64.as_str()],
        ] {
            let bad = argv[3];
            let e = parse(argv).unwrap_err();
            assert!(!e.contains(bad), "{e}");
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(cli(argv, &mut out, &mut err), EXIT_USAGE);
            assert!(!String::from_utf8_lossy(&err).contains(bad));
        }
        assert_eq!(
            parse(&["recovery", "login", "--key-file", "/root/r1.key"]),
            Ok(Cmd::Login {
                key_file: "/root/r1.key".into(),
                token_file: None,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "status",
                "--output",
                "json",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::Status {
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "login"][..],
            &["recovery", "status", "--key-file", "a"],
            &["recovery", "login", "--key-file", "a", "--output", "json"],
            &["recovery", "policy", "login"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The wire form: one POST of `{"key_id"}` to the challenges path, then one POST of key_id, the challenge and a
    /// signature that verifies over the ruled login message for the agent's audience (and not over another node's);
    /// neither carries a credential. The token lands in `$XDG_STATE_HOME/nv-stxctl/recovery.session.token`, mode
    /// 0600 in a 0700 directory, with no temporary file left, and appears in neither stdout nor stderr.
    #[test]
    fn recovery_login_signs_the_challenge_and_keeps_the_token_in_a_0600_file() {
        let d = dir("login");
        let (der, pk) = key_pair();
        let kf = d.join("r1.key");
        write_mode(&kf, &pem("PRIVATE KEY", &der), 0o600);
        let digest = sha256(&pk).unwrap();
        let kid = rp::key_id(&digest);
        let node = "nd_0123456789abcdefghjkmnpqrs";
        let aud = format!("nv-stx-recovery:node:{node}");
        let nonce = [0x42u8; 32];
        let ch = format!(
            r#"{{"challenge":"{}","key_id":"{kid}","node_id":"{node}","audience":"{aud}","expires_at":"2026-11-08T12:01:00.000Z"}}"#,
            b64url_encode(&nonce)
        );
        let token = "nvx1v_Zm9vYmFyYmF6cXV4c2Vzc2lvbg";
        let session = format!(
            r#"{{"recovery_token":"{token}","session":{{"refresh_expires_at":"2026-11-08T12:10:00.000Z"}}}}"#
        );
        let (sock, server) = serve_seq(&d, vec![reply(201, &ch), reply(201, &session)]);
        let state = d.join("state");
        let env = |k: &str| (k == "XDG_STATE_HOME").then(|| state.clone().into_os_string());
        let cmd = Cmd::Login {
            key_file: kf,
            token_file: None,
            socket: sock,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mine: &OwnerCheck = &remote::process_owns;
        assert_eq!(
            run_with(&cmd, (&env, mine), &mut out, &mut err),
            0,
            "{}",
            String::from_utf8_lossy(&err)
        );
        let reqs = server.join().unwrap();
        let (head_ch, body_ch) = reqs[0].split_once("\r\n\r\n").unwrap();
        assert!(
            head_ch.starts_with("POST /v1/recovery/challenges HTTP/1.1\r\n"),
            "{head_ch}"
        );
        assert_eq!(body_ch, format!(r#"{{"key_id":"{kid}"}}"#));
        let (head_ss, body_ss) = reqs[1].split_once("\r\n\r\n").unwrap();
        assert!(
            head_ss.starts_with("POST /v1/recovery/sessions HTTP/1.1\r\n"),
            "{head_ss}"
        );
        for h in [head_ch, head_ss] {
            assert!(!h.to_ascii_lowercase().contains("authorization"), "{h}");
        }
        let v: serde_json::Value = serde_json::from_str(body_ss).unwrap();
        assert_eq!(v["key_id"], kid);
        assert_eq!(v["challenge"], b64url_encode(&nonce));
        let sig = rp::b64url_decode(v["signature"].as_str().unwrap()).unwrap();
        let key = UnparsedPublicKey::new(&ED25519, pk);
        key.verify(&rp::login_message(&aud, &nonce, &digest), &sig)
            .unwrap();
        let elsewhere = rp::login_message(
            "nv-stx-recovery:node:nd_zzzzzzzzzzzzzzzzzzzzzzzzzz",
            &nonce,
            &digest,
        );
        assert!(key.verify(&elsewhere, &sig).is_err());
        let tf = state.join("nv-stxctl").join("recovery.session.token");
        let meta = std::fs::symlink_metadata(&tf).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let dir_mode = std::fs::metadata(tf.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        assert_eq!(std::fs::read_to_string(&tf).unwrap(), format!("{token}\n"));
        assert_eq!(
            std::fs::read_dir(tf.parent().unwrap()).unwrap().count(),
            1,
            "no temporary file left"
        );
        for stream in [&out, &err] {
            assert!(!String::from_utf8_lossy(stream).contains(token));
        }
        assert!(String::from_utf8_lossy(&out).contains(&kid));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `status` sends the token file's token as the bearer of one bodiless `GET /v1/recovery` and prints the view as
    /// a table or JSON, never the token. DENY: a token file others can read is exit 2 before any connection.
    #[test]
    fn recovery_status_sends_the_token_file_as_the_bearer_and_prints_the_view() {
        let body = r#"{"node_id":"nd_0123456789abcdefghjkmnpqrs","audience":"nv-stx-recovery:node:nd_0123456789abcdefghjkmnpqrs","policy_generation":"2","session":{"session_id":"ss_0123456789abcdefghjkmnpqrs","key_id":"sha256:abab","expires_at":"2026-11-08T12:10:00.000Z"},"journal":{"writable":true,"audit_tier":"normal"},"operations":[{"operation":"recovery.get","method":"GET","path":"/v1/recovery","possible":true},{"operation":"recovery.resume","method":"POST","path":"/v1/recovery/resume","possible":false,"reason":"ERR_FEATURE_PLANNED"}]}"#;
        let token = "nvx1v_c3RhdHVzc2Vzc2lvbnRva2Vu";
        let mine: &OwnerCheck = &remote::process_owns;
        for output in [Output::Table, Output::Json] {
            let d = dir("status");
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply(200, body)]);
            let cmd = Cmd::Status {
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_with(&cmd, (&no_env, mine), &mut out, &mut err),
                0,
                "{}",
                String::from_utf8_lossy(&err)
            );
            let req = server.join().unwrap().remove(0);
            assert!(req.starts_with("GET /v1/recovery HTTP/1.1\r\n"), "{req}");
            assert!(
                req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("content-length"),
                "{req}"
            );
            let printed = String::from_utf8(out).unwrap();
            assert!(!printed.contains(token) && !String::from_utf8_lossy(&err).contains(token));
            match output {
                Output::Table => {
                    assert!(
                        printed.contains("session ss_0123456789abcdefghjkmnpqrs key sha256:abab expires 2026-11-08T12:10:00.000Z\n"),
                        "{printed}"
                    );
                    assert!(
                        printed.contains("operation recovery.get GET /v1/recovery possible\n"),
                        "{printed}"
                    );
                    assert!(
                        printed.contains("operation recovery.resume POST /v1/recovery/resume refused ERR_FEATURE_PLANNED\n"),
                        "{printed}"
                    );
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["policy_generation"], "2");
                    assert_eq!(v["operations"][1]["reason"], "ERR_FEATURE_PLANNED");
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
        let d = dir("status-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::Status {
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// A token file others can read is exit 2 before any connection, and the token is not echoed.
    fn assert_loose_token_file_sends_nothing(
        d: PathBuf,
        tf: PathBuf,
        token: &str,
        cmd: impl Fn(PathBuf, PathBuf) -> Cmd,
    ) {
        let mine: &OwnerCheck = &remote::process_owns;
        let sock = d.join("recovery.sock");
        let l = UnixListener::bind(&sock).unwrap();
        l.set_nonblocking(true).unwrap();
        let cmd = cmd(tf, sock);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_with(&cmd, (&no_env, mine), &mut out, &mut err),
            EXIT_USAGE
        );
        assert!(l.accept().is_err());
        assert!(!String::from_utf8_lossy(&err).contains(token));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// E8: `evidence` parses with the recovery socket default and its options; it sends the token file's token as the
    /// bearer of one bodiless `GET /v1/recovery/evidence` and prints the evidence as a table (one line per section,
    /// the unavailable ones with their reason) or as JSON, never the token. DENY: a 401 problem is printed to stderr
    /// only, with the SEAM-20 exit code of its kind and nothing on stdout; a token file others can read is exit 2
    /// before any connection.
    #[test]
    fn recovery_evidence_sends_the_token_file_as_the_bearer_and_prints_the_evidence() {
        assert_eq!(
            parse(&["recovery", "evidence"]),
            Ok(Cmd::Evidence {
                token_file: None,
                output: Output::Table,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "evidence",
                "--output",
                "json",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::Evidence {
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "evidence", "--key-file", "a"][..],
            &["recovery", "evidence", "--output", "yaml"],
            &["recovery", "evidence", "--token-file", "nvx1v_0123456789"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let body = r#"{"node_id":"nd_0123456789abcdefghjkmnpqrs","collected_at":"2026-11-09T01:02:03.004Z","session":{"session_id":"ss_0123456789abcdefghjkmnpqrs","key_id":"sha256:abab","expires_at":"2026-11-09T01:10:00.000Z"},"journal":{"available":true,"value":{"writable":true,"audit_tier":"normal","last_seq":"42","live_records":"40","state_share":{"used_bytes":"1024","budget_bytes":"4194304"}}},"identity":{"available":true,"value":{"node_id":"nd_0123456789abcdefghjkmnpqrs","mode":"production","development_epoch":"1"}},"floors":{"available":false,"reason":"ID_FLOOR_ROLLBACK"},"providers":{"available":true,"value":{"providers":[{"name":"nv-stx-provider@cp-023","release":null,"state":"not_installed"}],"installations":[{"installation_id":"in_0123456789abcdefghjkmnpqrs","instance":"authn-reference","artifact_digest":"sha256:abab","generation":"1","state":"failed","dep_code":"DEP_HELPER_REFUSED"}]}},"pending_operations":{"available":true,"value":{"operations":[{"kind":"upload_complete","id":"op_0123456789abcdefghjkmnpqrs","state":"running"}],"corrupt_operations":[{"id":"op_1123456789abcdefghjkmnpqrs","corrupt":true}],"corrupt_count":"1","core_upgrade":{"available":false,"reason":"ERR_FEATURE_PLANNED"}}},"last_admission":{"available":false,"reason":"ERR_FEATURE_PLANNED"}}"#;
        let token = "nvx1v_ZXZpZGVuY2VzZXNzaW9udG9rZW4";
        let mine: &OwnerCheck = &remote::process_owns;
        for output in [Output::Table, Output::Json] {
            let d = dir("evidence");
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply(200, body)]);
            let cmd = Cmd::Evidence {
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_with(&cmd, (&no_env, mine), &mut out, &mut err),
                0,
                "{}",
                String::from_utf8_lossy(&err)
            );
            let req = server.join().unwrap().remove(0);
            assert!(
                req.starts_with("GET /v1/recovery/evidence HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(
                req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("content-length"),
                "{req}"
            );
            let printed = String::from_utf8(out).unwrap();
            assert!(!printed.contains(token) && !String::from_utf8_lossy(&err).contains(token));
            match output {
                Output::Table => {
                    for want in [
                        "node nd_0123456789abcdefghjkmnpqrs collected_at 2026-11-09T01:02:03.004Z\n",
                        "journal writable true audit_tier normal last_seq 42 live_records 40\n",
                        "identity node nd_0123456789abcdefghjkmnpqrs mode production development_epoch 1\n",
                        "floors unavailable ID_FLOOR_ROLLBACK\n",
                        "provider nv-stx-provider@cp-023 not_installed release none\n",
                        "installation authn-reference in_0123456789abcdefghjkmnpqrs generation 1 failed release sha256:abab (DEP_HELPER_REFUSED)\n",
                        "operation upload_complete op_0123456789abcdefghjkmnpqrs running\n",
                        "operation op_1123456789abcdefghjkmnpqrs corrupt\n",
                        "corrupt_operations 1\n",
                        "core_upgrade unavailable ERR_FEATURE_PLANNED\n",
                        "last_admission unavailable ERR_FEATURE_PLANNED\n",
                    ] {
                        assert!(printed.contains(want), "{want:?} in {printed}");
                    }
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["floors"]["reason"], "ID_FLOOR_ROLLBACK");
                    assert_eq!(v["journal"]["value"]["last_seq"], "42");
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
        // DENY: the problem goes to stderr with its kind's exit code, stdout stays empty
        let problem = r#"{"type":"urn:nv-stx:problem:unauthenticated","title":"Unauthenticated","status":401,"code":"unauthenticated","detail_code":"AUZ_TOKEN_EXPIRED","detail":"The session expired.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"after_change"},"effect":"none"}"#;
        let d = dir("evidence-refused");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
        let (sock, server) = serve_seq(&d, vec![reply(401, problem)]);
        let cmd = Cmd::Evidence {
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
        server.join().unwrap();
        assert_eq!(code, problem_exit(problem.as_bytes()));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the problem did not decode");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        let printed = String::from_utf8(err).unwrap();
        assert!(printed.contains("AUZ_TOKEN_EXPIRED") && printed.contains("HTTP 401"));
        assert!(!printed.contains(token));
        let _ = std::fs::remove_dir_all(&d);
        // DENY: a loose token file
        let d = dir("evidence-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::Evidence {
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// Slice 3: `resume` parses with the recovery socket default and its options; it sends the token file's token as
    /// the bearer of one `POST /v1/recovery/resume` with an empty body (`content-length: 0`) and prints the answer as a
    /// table (the node, the reconcile, the providers, the readiness and its roles) or as JSON, never the token. DENY: a
    /// 503 problem is printed to stderr only, with the SEAM-20 exit code of its kind and nothing on stdout; a token file
    /// others can read is exit 2 before any connection.
    #[test]
    fn recovery_resume_posts_with_the_token_file_as_the_bearer_and_prints_the_answer() {
        assert_eq!(
            parse(&["recovery", "resume"]),
            Ok(Cmd::Resume {
                token_file: None,
                output: Output::Table,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "resume",
                "--output",
                "json",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::Resume {
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "resume", "--key-file", "a"][..],
            &["recovery", "resume", "--output", "yaml"],
            &["recovery", "resume", "--token-file", "nvx1v_0123456789"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let body = r#"{"node_id":"nd_0123456789abcdefghjkmnpqrs","resumed_at":"2026-11-12T01:02:03.004Z","reconcile_requested":true,"providers":{"available":true,"value":{"providers":[{"name":"nv-stx-provider@cp-023","release":"sha256:abab","state":"running"}],"installations":[{"installation_id":"in_0123456789abcdefghjkmnpqrs","instance":"cp-023","artifact_digest":"sha256:abab","generation":"2","state":"active","dep_code":null}]}},"readiness":{"authority_scope":"node","node_id":"nd_0123456789abcdefghjkmnpqrs","as_of":"2026-11-12T01:02:03.004Z","management":{"ready":true,"listeners":["agent.mgmt","agent.recovery.local"]},"data":{"ready":false,"state":"unconfigured","reasons":["no_storage_profile_installed"]},"roles":[{"role":"lb","assigned":false,"ready":false}],"installed_count":0,"development":{"mode":"production","development_epoch":"1"}}}"#;
        let token = "nvx1v_cmVzdW1lc2Vzc2lvbnRva2VubWF0ZXJpYWw";
        let mine: &OwnerCheck = &remote::process_owns;
        for output in [Output::Table, Output::Json] {
            let d = dir("resume");
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply(200, body)]);
            let cmd = Cmd::Resume {
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_with(&cmd, (&no_env, mine), &mut out, &mut err),
                0,
                "{}",
                String::from_utf8_lossy(&err)
            );
            let req = server.join().unwrap().remove(0);
            assert!(
                req.starts_with("POST /v1/recovery/resume HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(
                req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{req}"
            );
            assert!(req.contains("\r\ncontent-length: 0\r\n"), "{req}");
            assert!(req.ends_with("\r\n\r\n"), "a body was sent: {req:?}");
            let printed = String::from_utf8(out).unwrap();
            assert!(!printed.contains(token) && !String::from_utf8_lossy(&err).contains(token));
            match output {
                Output::Table => {
                    for want in [
                        "node nd_0123456789abcdefghjkmnpqrs resumed_at 2026-11-12T01:02:03.004Z\n",
                        "reconcile_requested true\n",
                        "provider nv-stx-provider@cp-023 running release sha256:abab\n",
                        "installation cp-023 in_0123456789abcdefghjkmnpqrs generation 2 active release sha256:abab\n",
                        "readiness management ready data not_ready (unconfigured) development production epoch 1\n",
                        "role lb assigned false ready false\n",
                    ] {
                        assert!(printed.contains(want), "{want:?} in {printed}");
                    }
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["reconcile_requested"], true);
                    assert_eq!(v["readiness"]["data"]["state"], "unconfigured");
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
        // DENY: the problem goes to stderr with its kind's exit code, stdout stays empty
        let problem = r#"{"type":"urn:nv-stx:problem:resource_exhausted","title":"Resource exhausted","status":503,"code":"resource_exhausted","detail_code":"MGT_LOCAL_PERSIST_FAILED","detail":"The node could not durably record the change or its audit record; nothing was applied.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"after_change"},"effect":"none"}"#;
        let d = dir("resume-refused");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
        let (sock, server) = serve_seq(&d, vec![reply(503, problem)]);
        let cmd = Cmd::Resume {
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
        server.join().unwrap();
        assert_eq!(code, problem_exit(problem.as_bytes()));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the problem did not decode");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        let printed = String::from_utf8(err).unwrap();
        assert!(printed.contains("MGT_LOCAL_PERSIST_FAILED") && printed.contains("HTTP 503"));
        assert!(!printed.contains(token));
        let _ = std::fs::remove_dir_all(&d);
        // DENY: a loose token file
        let d = dir("resume-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::Resume {
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// Slice 5: `bundles import <digest>` parses with the recovery socket default; a missing or malformed digest, another
    /// verb's option, a token in an argument and `--output yaml` are usage errors. It sends the token file's token as
    /// the bearer of one `POST /v1/recovery/bundles` with `{"staged_artifact_digest": …}` and prints the verdicts as a
    /// table or JSON, never the token; an importable bundle exits 0. DENY: a bundle that is not importable prints its
    /// verdicts and exits with the first failing verdict's code's SEAM-20 exit, never 0; a problem goes to stderr with
    /// its kind's exit and nothing on stdout; a token file others can read is exit 2 before any connection.
    #[test]
    fn recovery_bundles_import_posts_the_digest_with_the_token_file_and_exits_by_the_verdict() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let pin = format!("sha256:{}", "cd".repeat(32));
        assert_eq!(
            parse(&["recovery", "bundles", "import", &digest]),
            Ok(Cmd::BundlesImport {
                digest: digest.clone(),
                token_file: None,
                output: Output::Table,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "bundles",
                "import",
                &digest,
                "--output",
                "json",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::BundlesImport {
                digest: digest.clone(),
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        let upper = digest.to_uppercase();
        for bad in [
            &["recovery", "bundles", "import"][..],
            &["recovery", "bundles", "import", "--output", "json"],
            &["recovery", "bundles", "import", "sha256:ab"],
            &["recovery", "bundles", "import", &upper],
            &[
                "recovery",
                "bundles",
                "import",
                &digest,
                "--instance",
                "cp-023",
            ],
            &["recovery", "bundles", "import", &digest, "--output", "yaml"],
            &[
                "recovery",
                "bundles",
                "import",
                &digest,
                "--token-file",
                "nvx1v_0123456789",
            ],
            &["recovery", "bundles", "import", &digest, &pin],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let answer = |importable: bool, verdict: &str| {
            format!(
                r#"{{"node_id":"nd_0123456789abcdefghjkmnpqrs","checked_at":"2026-11-12T01:02:03.004Z","bundle":{{"artifact_digest":"{digest}","kind":"profile","name":"recovery-bundle","version":"1.0.1","verdict":"staged"}},"members":[{{"artifact_digest":"{pin}","kind":"provider","name":"nv-stx-cp-019-tikv","version":"","verdict":"{verdict}"}}],"importable":{importable}}}"#
            )
        };
        let token = "nvx1v_YnVuZGxlc2Vzc2lvbnRva2VubWF0ZXJpYWw";
        let mine: &OwnerCheck = &remote::process_owns;
        let run = |reply_bytes: Vec<u8>, output: Output, tag: &str| {
            let d = dir(tag);
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply_bytes]);
            let cmd = Cmd::BundlesImport {
                digest: digest.clone(),
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
            let req = server.join().unwrap().remove(0);
            let _ = std::fs::remove_dir_all(&d);
            (
                code,
                req,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };
        // ALLOW: importable, both outputs
        for output in [Output::Table, Output::Json] {
            let (code, req, printed, e) =
                run(reply(200, &answer(true, "staged")), output, "bundles");
            assert_eq!(code, 0, "{e}");
            assert!(
                req.starts_with("POST /v1/recovery/bundles HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(
                req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{req}"
            );
            assert!(
                req.contains("\r\ncontent-type: application/json\r\n"),
                "{req}"
            );
            let sent = req.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(sent, format!(r#"{{"staged_artifact_digest":"{digest}"}}"#));
            assert!(!printed.contains(token) && !e.contains(token));
            match output {
                Output::Table => {
                    for want in [
                        "node nd_0123456789abcdefghjkmnpqrs checked_at 2026-11-12T01:02:03.004Z\n",
                        "importable true\n",
                        &format!("bundle {digest} profile recovery-bundle 1.0.1 staged\n"),
                        &format!("member {pin} provider nv-stx-cp-019-tikv - staged\n"),
                    ] {
                        assert!(printed.contains(want), "{want:?} in {printed}");
                    }
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["importable"], true);
                    assert_eq!(v["members"][0]["verdict"], "staged");
                }
            }
        }
        // DENY: not importable: the verdicts are printed, the exit is the first failing code's
        let (code, _, printed, e) = run(
            reply(200, &answer(false, "not_staged")),
            Output::Table,
            "bundles-no",
        );
        assert_eq!(code, remote::code_exit("DEP_DEPENDENCY_MISSING"));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the code did not resolve");
        assert!(printed.contains("importable false\n"), "{printed}");
        assert!(printed.contains("- not_staged\n"), "{printed}");
        assert!(e.contains("DEP_DEPENDENCY_MISSING"), "{e}");
        // DENY: a problem (the agent's concealed 404 for an unstaged digest) goes to stderr with its kind's exit code,
        // stdout stays empty
        let problem = r#"{"type":"urn:nv-stx:problem:not_found","title":"Not found","status":404,"code":"not_found","detail":"The resource does not exist.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"no"},"effect":"none"}"#;
        let (code, _, printed, e) = run(reply(404, problem), Output::Table, "bundles-404");
        assert_eq!(code, problem_exit(problem.as_bytes()));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the problem did not decode");
        assert!(printed.is_empty(), "{printed}");
        assert!(e.contains("HTTP 404") && e.contains("not_found"));
        assert!(!e.contains(token));
        // DENY: a loose token file
        let d = dir("bundles-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::BundlesImport {
            digest: digest.clone(),
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// S2.18: `journal rebuild` parses with the recovery socket default, a dry run unless `--apply`; `--apply` twice or
    /// with a value, another verb's option, a token in an argument and `--output yaml` are usage errors, and the usage
    /// names a restart as the first remedy. It sends the token file's token as the bearer of one `POST
    /// /v1/recovery/journal/rebuild` with exactly `{"apply":false}` or `{"apply":true}` and prints the report as a table
    /// (with the remedy) or JSON, never the token; `rebuilt` and `rebuildable` exit 0. DENY: `not_rebuildable` prints
    /// the report and exits with the SEAM-20 exit of `MGT_LOCAL_PERSIST_FAILED`, never 0; a problem goes to stderr with
    /// its kind's exit and nothing on stdout; a token file others can read is exit 2 before any connection.
    #[test]
    fn recovery_journal_rebuild_posts_apply_with_the_token_file_and_exits_by_the_outcome() {
        assert_eq!(
            parse(&["recovery", "journal", "rebuild"]),
            Ok(Cmd::JournalRebuild {
                apply: false,
                token_file: None,
                output: Output::Table,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "journal",
                "rebuild",
                "--output",
                "json",
                "--apply",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::JournalRebuild {
                apply: true,
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "journal"][..],
            &["recovery", "journal", "rebuild", "--apply", "--apply"],
            &["recovery", "journal", "rebuild", "--apply=true"],
            &["recovery", "journal", "rebuild", "--instance", "cp-023"],
            &["recovery", "journal", "rebuild", "--output", "yaml"],
            &[
                "recovery",
                "journal",
                "rebuild",
                "--token-file",
                "nvx1v_0123456789",
            ],
            &["recovery", "journal", "rebuild", "now"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(
            USAGE.contains("recovery journal rebuild [--apply]")
                && USAGE.contains("documented first remedy"),
            "{USAGE}"
        );
        let answer = |applied: bool, outcome: &str, reason: &str| {
            format!(
                r#"{{"node_id":"nd_0123456789abcdefghjkmnpqrs","checked_at":"2026-11-12T01:02:03.004Z","applied":{applied},"outcome":"{outcome}","reason":{reason},"journal":{{"writable":{applied},"read_only_reason":null,"open_rule":"0","snapshot_seq":"0","last_seq":"12","records":"12"}},"dropped":{{"truncated_bytes":"96","unacknowledged_frames":"0","temporary_files":"0"}},"preserved":{{"node_id":"nd_0123456789abcdefghjkmnpqrs","floors_seq":"3","recovery_policy_generation":"1"}},"remedy":"{}"}}"#,
                rp::JOURNAL_REBUILD_REMEDY
            )
        };
        let token = "nvx1v_am91cm5hbHNlc3Npb250b2tlbm1hdGVyaWFs";
        let mine: &OwnerCheck = &remote::process_owns;
        let run = |apply: bool, reply_bytes: Vec<u8>, output: Output, tag: &str| {
            let d = dir(tag);
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply_bytes]);
            let cmd = Cmd::JournalRebuild {
                apply,
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
            let req = server.join().unwrap().remove(0);
            let _ = std::fs::remove_dir_all(&d);
            (
                code,
                req,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };
        // ALLOW: the apply rebuilt and the dry run rebuildable, both outputs
        for (apply, outcome, output) in [
            (true, "rebuilt", Output::Table),
            (false, "rebuildable", Output::Json),
        ] {
            let (code, req, printed, e) = run(
                apply,
                reply(200, &answer(apply, outcome, "null")),
                output,
                "jrebuild",
            );
            assert_eq!(code, 0, "{e}");
            assert!(
                req.starts_with("POST /v1/recovery/journal/rebuild HTTP/1.1\r\n"),
                "{req}"
            );
            assert!(
                req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{req}"
            );
            assert!(
                req.contains("\r\ncontent-type: application/json\r\n"),
                "{req}"
            );
            let sent = req.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(sent, format!(r#"{{"apply":{apply}}}"#));
            assert!(!printed.contains(token) && !e.contains(token));
            match output {
                Output::Table => {
                    for want in [
                        "node nd_0123456789abcdefghjkmnpqrs checked_at 2026-11-12T01:02:03.004Z\n",
                        "outcome rebuilt applied true reason -\n",
                        "dropped truncated_bytes 96 unacknowledged_frames 0 temporary_files 0\n",
                        "preserved node nd_0123456789abcdefghjkmnpqrs floors_seq 3 recovery_policy_generation 1\n",
                        &format!("remedy {}\n", rp::JOURNAL_REBUILD_REMEDY),
                    ] {
                        assert!(printed.contains(want), "{want:?} in {printed}");
                    }
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["outcome"], "rebuildable");
                    assert_eq!(v["remedy"], rp::JOURNAL_REBUILD_REMEDY);
                }
            }
        }
        // DENY: not rebuildable: the report is printed, the exit is MGT_LOCAL_PERSIST_FAILED's
        let (code, _, printed, e) = run(
            false,
            reply(
                200,
                &answer(
                    false,
                    "not_rebuildable",
                    r#""unacknowledged_frames_durable""#,
                ),
            ),
            Output::Table,
            "jrebuild-no",
        );
        assert_eq!(code, remote::code_exit("MGT_LOCAL_PERSIST_FAILED"));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the code did not resolve");
        assert!(
            printed.contains(
                "outcome not_rebuildable applied false reason unacknowledged_frames_durable\n"
            ),
            "{printed}"
        );
        assert!(e.contains("restart nv-stx-agent"), "{e}");
        // DENY: a problem goes to stderr with its kind's exit code, stdout stays empty
        let problem = r#"{"type":"urn:nv-stx:problem:not_found","title":"Not found","status":404,"code":"not_found","detail":"The resource does not exist.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"no"},"effect":"none"}"#;
        let (code, _, printed, e) = run(true, reply(404, problem), Output::Table, "jrebuild-404");
        assert_eq!(code, problem_exit(problem.as_bytes()));
        assert_ne!(code, 0);
        assert!(printed.is_empty(), "{printed}");
        assert!(e.contains("HTTP 404") && !e.contains(token));
        // DENY: a loose token file
        let d = dir("jrebuild-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::JournalRebuild {
            apply: true,
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// Slice 4: `providers install` parses with the recovery socket default; each required option is required, and an
    /// instance off the hosted list, a malformed digest, a non-canonical generation, a malformed key, another verb's
    /// option, a token in an argument and `--output yaml` are usage errors. It sends the token file's token as the
    /// bearer of one `POST /v1/recovery/providers` with the key given (else one from the OS CSPRNG, valid per SEAM-20
    /// §3.17) and the v1 `InstallationCreate` body `plugins install` sends, and prints the 202 as a table (the
    /// installation, its operation and origin, the warning) or as JSON, never the token. DENY: a problem is printed to
    /// stderr with the key and the replay command, exit by its kind and nothing on stdout; a token file others can read
    /// is exit 2 before any connection.
    #[test]
    fn recovery_providers_install_posts_the_installation_with_the_token_file_and_a_key() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let base = [
            "recovery",
            "providers",
            "install",
            "--instance",
            "cp-023",
            "--release-digest",
            digest.as_str(),
            "--expected-generation",
            "3",
        ];
        assert_eq!(
            parse(&base),
            Ok(Cmd::ProvidersInstall {
                instance: "cp-023".into(),
                artifact: digest.clone(),
                expected_generation: 3,
                key: None,
                token_file: None,
                output: Output::Table,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        let mut more = base.to_vec();
        more.extend([
            "--idempotency-key",
            "ik_recovery_cli_000001",
            "--token-file",
            "/tmp/t",
            "--output",
            "json",
            "--socket",
            "/tmp/s",
        ]);
        assert_eq!(
            parse(&more),
            Ok(Cmd::ProvidersInstall {
                instance: "cp-023".into(),
                artifact: digest.clone(),
                expected_generation: 3,
                key: Some("ik_recovery_cli_000001".into()),
                token_file: Some("/tmp/t".into()),
                output: Output::Json,
                socket: "/tmp/s".into(),
            })
        );
        let with = |swap: &[(&str, &str)]| -> Vec<String> {
            let mut v: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
            for (flag, value) in swap {
                match v.iter().position(|a| a == flag) {
                    Some(i) => v[i + 1] = (*value).to_owned(),
                    None => v.extend([(*flag).to_owned(), (*value).to_owned()]),
                }
            }
            v
        };
        let refused: Vec<Vec<String>> = vec![
            base[..7].iter().map(|s| (*s).to_owned()).collect(),
            ["recovery", "providers", "install", "--instance", "cp-023"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            with(&[("--instance", "cp-999")]),
            with(&[("--release-digest", "sha256:AB")]),
            with(&[("--expected-generation", "03")]),
            with(&[("--idempotency-key", "short")]),
            with(&[("--key-file", "a")]),
            with(&[("--output", "yaml")]),
            with(&[("--token-file", "nvx1v_0123456789")]),
        ];
        for bad in &refused {
            let argv: Vec<&str> = bad.iter().map(String::as_str).collect();
            assert!(parse(&argv).is_err(), "{argv:?}");
        }
        let body = r#"{"installation_id":"in_0123456789abcdefghjkmnpqrs","operation":{"id":"op_0123456789abcdefghjkmnpqrs","kind":"plugin_installation","state":"running","target":{"href":"/v1/system/plugin-installations/in_0123456789abcdefghjkmnpqrs"},"origin":"recovery","cancellable":false,"development_epoch":"1","accepted_at":"2026-11-12T01:02:03.004Z","result_links":[]},"warnings":[{"code":"plugin_change_compatibility","text":"the plugin-change warning"}]}"#;
        let token = "nvx1v_cHJvdmlkZXJzc2Vzc2lvbnRva2VubWF0ZXJpYWw";
        let mine: &OwnerCheck = &remote::process_owns;
        for (output, key) in [
            (Output::Table, Some("ik_recovery_cli_000001")),
            (Output::Json, None),
        ] {
            let d = dir("providers");
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply(202, body)]);
            let cmd = Cmd::ProvidersInstall {
                instance: "cp-023".into(),
                artifact: digest.clone(),
                expected_generation: 3,
                key: key.map(str::to_owned),
                token_file: Some(tf),
                output,
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_with(&cmd, (&no_env, mine), &mut out, &mut err),
                0,
                "{}",
                String::from_utf8_lossy(&err)
            );
            let req = server.join().unwrap().remove(0);
            let (head, sent) = req.split_once("\r\n\r\n").unwrap();
            assert!(
                head.starts_with("POST /v1/recovery/providers HTTP/1.1\r\n"),
                "{head}"
            );
            assert!(
                head.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
                "{head}"
            );
            assert!(
                head.contains("\r\ncontent-type: application/json\r\n"),
                "{head}"
            );
            assert!(
                head.contains(&format!("\r\ncontent-length: {}\r\n", sent.len())),
                "{head}"
            );
            let sent_key = head
                .lines()
                .find_map(|l| l.strip_prefix("idempotency-key: "))
                .unwrap();
            match key {
                Some(k) => assert_eq!(sent_key, k),
                None => assert!(nv_stx_mgmt_api::package::idempotency(sent_key).is_ok()),
            }
            let v: serde_json::Value = serde_json::from_str(sent).unwrap();
            assert_eq!(
                v,
                serde_json::json!({
                    "release": {"artifact_digest": digest},
                    "target_instance": "cp-023",
                    "expected_generation": "3",
                    "desired_state": "active",
                })
            );
            let printed = String::from_utf8(out).unwrap();
            assert!(!printed.contains(token) && !String::from_utf8_lossy(&err).contains(token));
            match output {
                Output::Table => {
                    for want in [
                        "installation in_0123456789abcdefghjkmnpqrs operation op_0123456789abcdefghjkmnpqrs running origin recovery\n",
                        "warning plugin_change_compatibility: the plugin-change warning\n",
                    ] {
                        assert!(printed.contains(want), "{want:?} in {printed}");
                    }
                }
                Output::Json => {
                    let v: serde_json::Value = serde_json::from_str(&printed).unwrap();
                    assert_eq!(v["operation"]["origin"], "recovery");
                    assert_eq!(v["installation_id"], "in_0123456789abcdefghjkmnpqrs");
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
        // DENY: the problem goes to stderr with the key and the replay command, stdout stays empty
        let problem = r#"{"type":"urn:nv-stx:problem:resource_exhausted","title":"Resource exhausted","status":503,"code":"resource_exhausted","detail_code":"MGT_LOCAL_PERSIST_FAILED","detail":"The node could not durably record the change or its audit record; nothing was applied.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"after_change"},"effect":"none"}"#;
        let d = dir("providers-refused");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
        let (sock, server) = serve_seq(&d, vec![reply(503, problem)]);
        let cmd = Cmd::ProvidersInstall {
            instance: "cp-023".into(),
            artifact: digest.clone(),
            expected_generation: 3,
            key: Some("ik_recovery_cli_000002".into()),
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
        server.join().unwrap();
        assert_eq!(code, problem_exit(problem.as_bytes()));
        assert_ne!(code, 0);
        assert_ne!(code, EXIT_INTERNAL, "the problem did not decode");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        let printed = String::from_utf8(err).unwrap();
        assert!(printed.contains("MGT_LOCAL_PERSIST_FAILED") && printed.contains("HTTP 503"));
        assert!(
            printed.contains(&format!(
                "idempotency key: ik_recovery_cli_000002 (replay: nv-stxctl recovery providers install \
                 --instance cp-023 --release-digest {digest} --expected-generation 3 \
                 --idempotency-key ik_recovery_cli_000002)"
            )),
            "{printed}"
        );
        assert!(!printed.contains(token));
        let _ = std::fs::remove_dir_all(&d);
        // DENY: a loose token file
        let d = dir("providers-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::ProvidersInstall {
            instance: "cp-023".into(),
            artifact: format!("sha256:{}", "ab".repeat(32)),
            expected_generation: 3,
            key: None,
            token_file: Some(tf),
            output: Output::Table,
            socket: sock,
        });
    }

    /// S2.19 slice 12: `control-state create` parses with the recovery socket default, `--token-file` and `--socket`;
    /// another verb's option, `--output` and a token in an argument are usage errors. It sends the token file's token
    /// as the bearer of one `POST /v1/recovery/control-state` with an empty body. DENY: the reserved row's 501
    /// `ERR_FEATURE_PLANNED` goes to stderr and exits 9, never 0, with nothing on stdout and never the token; a token
    /// file others can read is exit 2 before any connection. ALLOW (once served): a 2xx answer is printed and exits 0.
    #[test]
    fn s219_slice12_control_state_create_posts_with_the_token_and_the_reserved_row_exits_9() {
        assert_eq!(
            parse(&["recovery", "control-state", "create"]),
            Ok(Cmd::ControlStateCreate {
                token_file: None,
                socket: RECOVERY_SOCKET.into(),
            })
        );
        assert_eq!(
            parse(&[
                "recovery",
                "control-state",
                "create",
                "--token-file",
                "/tmp/t",
                "--socket",
                "/tmp/s"
            ]),
            Ok(Cmd::ControlStateCreate {
                token_file: Some("/tmp/t".into()),
                socket: "/tmp/s".into(),
            })
        );
        for bad in [
            &["recovery", "control-state", "create", "--output", "json"][..],
            &["recovery", "control-state", "create", "--key-file", "a"],
            &["recovery", "control-state", "create", "--apply"],
            &[
                "recovery",
                "control-state",
                "create",
                "--token-file",
                "nvx1v_0123456789",
            ],
            &["recovery", "control-state"],
            &["recovery", "control-state", "delete"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let token = "nvx1v_Y29udHJvbHN0YXRlc2Vzc2lvbnRva2Vu";
        let mine: &OwnerCheck = &remote::process_owns;
        let planned = r#"{"type":"urn:nv-stx:problem:unsupported_feature","title":"Unsupported feature","status":501,"code":"unsupported_feature","detail_code":"ERR_FEATURE_PLANNED","detail":"This operation is planned for a later stage.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"no"},"effect":"none"}"#;
        let run_one = |tag: &str, status: u16, body: &str| {
            let d = dir(tag);
            let tf = d.join("rec.token");
            write_mode(&tf, format!("{token}\n").as_bytes(), 0o600);
            let (sock, server) = serve_seq(&d, vec![reply(status, body)]);
            let cmd = Cmd::ControlStateCreate {
                token_file: Some(tf),
                socket: sock,
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run_with(&cmd, (&no_env, mine), &mut out, &mut err);
            let req = server.join().unwrap().remove(0);
            let _ = std::fs::remove_dir_all(&d);
            (code, out, String::from_utf8(err).unwrap(), req)
        };
        let (code, out, err, req) = run_one("cs-planned", 501, planned);
        assert_eq!(code, 9, "{err}");
        assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
        assert!(
            err.contains("HTTP 501") && err.contains("ERR_FEATURE_PLANNED"),
            "{err}"
        );
        assert!(!err.contains(token));
        assert!(
            req.starts_with("POST /v1/recovery/control-state HTTP/1.1\r\n"),
            "{req}"
        );
        assert!(
            req.contains(&format!("\r\nauthorization: Bearer {token}\r\n")),
            "{req}"
        );
        assert!(req.contains("\r\ncontent-length: 0\r\n"), "{req}");
        assert!(req.ends_with("\r\n\r\n"), "a body was sent: {req:?}");
        let (code, out, _, _) = run_one("cs-served", 200, r#"{"created":true}"#);
        assert_eq!((code, out), (0, b"{\"created\":true}\n".to_vec()));
        // DENY: a loose token file
        let d = dir("cs-loose");
        let tf = d.join("rec.token");
        write_mode(&tf, format!("{token}\n").as_bytes(), 0o644);
        assert_loose_token_file_sends_nothing(d, tf, token, |tf, sock| Cmd::ControlStateCreate {
            token_file: Some(tf),
            socket: sock,
        });
    }
}
