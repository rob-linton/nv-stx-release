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

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use nv_stx_mgmt_api::recovery::{
    ALG_ED25519, AlgInput, LOCAL_RECOVERY_POLICY_PATH, RecoveryKeyInput, RecoveryPolicyRequest,
    RecoveryPolicyView, b64_std_decode, b64url_encode,
};

use crate::local::{DEFAULT_SOCKET, EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::remote::{EXIT_USAGE, problem_exit};

pub(crate) const USAGE: &str = "usage: nv-stxctl recovery policy set --public-key-file <path> [--public-key-file <path> ...] \
     [--if-match <generation>] [--socket <path>]\n       nv-stxctl recovery policy show [--output table|json] [--socket <path>]";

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
            "an argument looks like key or token material; pass public keys with --public-key-file"
                .into(),
        );
    }
    let (verb, rest) = match argv {
        ["recovery", "policy", verb, rest @ ..] => (*verb, rest),
        _ => return Err("expected `recovery policy set` or `recovery policy show`".into()),
    };
    let (mut files, mut if_match, mut socket, mut output) = (Vec::new(), None, None, None);
    let mut it = rest.iter();
    while let Some(&flag) = it.next() {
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
            ("show", "--output") => {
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
                return Err(format!(
                    "unknown option {flag} for `recovery policy {verb}`"
                ));
            }
        }
    }
    let socket = socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
    match verb {
        "set" if files.is_empty() => Err("set needs at least one --public-key-file".into()),
        "set" => Ok(Cmd::Set {
            files,
            if_match,
            socket,
        }),
        "show" => Ok(Cmd::Show {
            output: output.unwrap_or(Output::Table),
            socket,
        }),
        _ => Err(format!("unknown verb `recovery policy {verb}`")),
    }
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

/// Runs a parsed command.
pub(crate) fn run(cmd: &Cmd, out: &mut impl Write, err: &mut impl Write) -> u8 {
    match cmd {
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
}
