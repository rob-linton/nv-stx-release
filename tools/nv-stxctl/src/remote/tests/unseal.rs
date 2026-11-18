//! `keys unseal-share submit --share-fd N` (WP-D3-14 task 5; SEAM-22 §3.14 U2, INV-KMS-13; SEAM-17 INV-MGT-37) against
//! the rustls card double of the parent module. Oracles: the request bytes the double received (the share compared
//! byte for byte, the head by the operation the registry resolves), and every byte the run printed searched for the
//! share in raw, hex and partial-hex form.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::fd::AsRawFd;

use super::super::unseal::{read_share_fd, refusal_exit, share_fd};
use super::*;

/// A recognisable 33-byte officer share (`x = 3`).
fn share() -> Vec<u8> {
    let mut s = vec![0x03];
    s.extend((0..32u8).map(|i| 0x5a ^ i.wrapping_mul(7)));
    s
}

/// Whether `text` holds `share` raw, in lowercase hex, or a hex run of its `y` half.
fn leaks(text: &[u8], share: &[u8]) -> bool {
    let hex: String = share.iter().map(|b| format!("{b:02x}")).collect();
    let y = share.get(1..).unwrap();
    let shown = String::from_utf8_lossy(text);
    text.windows(y.len()).any(|w| w == y) || shown.contains(&hex) || shown.contains(&hex[2..18])
}

/// A file under `d` holding `bytes`, opened for reading: the descriptor a caller would pass (kept open by the caller).
fn share_file(d: &Path, bytes: &[u8]) -> std::fs::File {
    use std::os::unix::fs::PermissionsExt;
    let p = d.join(format!("share-{}", N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::open(&p).unwrap()
}

fn fd_of(f: &std::fs::File) -> u32 {
    u32::try_from(f.as_raw_fd()).unwrap()
}

/// ALLOW: `keys unseal-share submit --share-fd N` parses to the verb with descriptor N. DENY: a share on argv
/// (`--share <x>`, `--share=<x>`, `--share-file <p>`) is refused without echoing the value; the verb without
/// `--share-fd`, a non-numeric or reserved descriptor (0, 1, 2), the flag twice or on another verb are usage errors.
#[test]
fn the_unseal_share_verb_takes_a_descriptor_and_refuses_a_share_on_argv() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let verb = ["keys", "unseal-share", "submit"];
    assert_eq!(
        parse(&[&verb[..], &["--share-fd", "3"]].concat()),
        Ok(Command::UnsealShareSubmit { share_fd: 3 })
    );
    assert_eq!(
        parse(&[&verb[..], &["--share-fd", "17"]].concat()),
        Ok(Command::UnsealShareSubmit { share_fd: 17 })
    );
    let secret = "A9F3secretshare";
    for argv in [
        vec!["--share", secret],
        vec!["--share-file", "/tmp/share.bin"],
        vec!["--share-fd", "3", "--share", secret],
    ] {
        let e = parse(&[&verb[..], &argv[..]].concat()).unwrap_err();
        assert!(e.contains("--share-fd N"), "{e}");
        assert!(!e.contains(secret) && !e.contains("/tmp/share.bin"), "{e}");
    }
    let attached = format!("--share={secret}");
    let e = parse(&[&verb[..], &[attached.as_str()]].concat()).unwrap_err();
    assert!(!e.contains(secret), "{e}");
    for argv in [
        vec![],
        vec!["--share-fd", "x"],
        vec!["--share-fd", "-1"],
        vec!["--share-fd", "0"],
        vec!["--share-fd", "1"],
        vec!["--share-fd", "2"],
        vec!["--share-fd", "3", "--share-fd", "4"],
    ] {
        assert!(parse(&[&verb[..], &argv[..]].concat()).is_err(), "{argv:?}");
    }
    assert!(parse(&["accounts", "list", "--share-fd", "3"]).is_err());
    assert_eq!(share_fd("3"), Ok(3));
    assert!(share_fd("+3").is_err());
}

/// ALLOW: a descriptor holding exactly 33 bytes yields them. DENY: 32 bytes, 34 bytes (a trailing newline), an empty
/// source and a descriptor that is not open are refused, and no message names a byte of what was read.
#[test]
fn the_share_is_exactly_33_bytes_from_its_descriptor() {
    let d = tmp("unseal-read");
    std::fs::create_dir_all(&d).unwrap();
    let f = share_file(&d, &share());
    assert_eq!(read_share_fd(fd_of(&f)).unwrap().as_slice(), &share()[..]);
    let mut long = share();
    long.push(b'\n');
    for bytes in [share()[..32].to_vec(), long, Vec::new()] {
        let f = share_file(&d, &bytes);
        let e = read_share_fd(fd_of(&f)).unwrap_err();
        assert!(e.contains("exactly 33"), "{e}");
        assert!(!leaks(e.as_bytes(), &share()), "{e}");
    }
    assert!(read_share_fd(999_999).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// ALLOW: the run sends `POST /v1/system/kms/unseal-shares` (the registry's `system.kms.unseal_shares.create`) with the
/// session token, `application/octet-stream` and `Content-Length: 33`, whose body is exactly the share from the
/// descriptor; the 200 progress is printed and exits 0; nothing printed holds the share.
#[test]
fn the_unseal_share_run_sends_the_share_as_the_body_and_prints_only_the_progress() {
    let d = tmp("unseal-run");
    std::fs::create_dir_all(&d).unwrap();
    let f = share_file(&d, &share());
    let progress = r#"{"state":"sealed","held":1,"threshold":3,"refusal":"none"}"#;
    let (code, out, err, req) = run_once(
        "unseal-run-double",
        Command::UnsealShareSubmit {
            share_fd: fd_of(&f),
        },
        (200, progress.to_owned()),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(body_of(&req), &share()[..]);
    let head = String::from_utf8_lossy(&req[..req.len() - share().len()]).to_ascii_lowercase();
    assert_eq!(
        operation_of(&String::from_utf8_lossy(&req)),
        "system.kms.unseal_shares.create"
    );
    assert!(
        head.contains("content-type: application/octet-stream"),
        "{head}"
    );
    assert!(head.contains("content-length: 33"), "{head}");
    assert!(
        head.contains("authorization: bearer nvx1a_secretvalue"),
        "{head}"
    );
    assert_eq!(out, progress);
    assert!(!leaks(out.as_bytes(), &share()) && !leaks(err.as_bytes(), &share()));
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a share the KMS refused exits with its SEAM-20 exit (already submitted: 6) and names the refusal, not the
/// share; a share of the wrong length opens no connection at all (exit 2). ALLOW: the refusal table maps a held share
/// to no exit.
#[test]
fn a_refused_or_misshapen_share_does_not_exit_zero() {
    let d = tmp("unseal-refused");
    std::fs::create_dir_all(&d).unwrap();
    let f = share_file(&d, &share());
    let (code, out, err, req) = run_once(
        "unseal-refused-double",
        Command::UnsealShareSubmit {
            share_fd: fd_of(&f),
        },
        (
            200,
            r#"{"state":"sealed","held":1,"threshold":3,"refusal":"already_submitted"}"#.to_owned(),
        ),
    );
    assert_eq!(code, 6, "{err}");
    assert!(err.contains("already_submitted"), "{err}");
    assert_eq!(body_of(&req), &share()[..]);
    assert!(!leaks(out.as_bytes(), &share()) && !leaks(err.as_bytes(), &share()));
    // the wrong length: a listener that must never see a connection
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let (_cfg, ca) = card(&d);
    let mut r = remote(l.local_addr().unwrap().port(), ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    let short = share_file(&d, &share()[..20]);
    r.command = Command::UnsealShareSubmit {
        share_fd: fd_of(&short),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&r, &mut out, &mut err), EXIT_USAGE);
    assert!(out.is_empty());
    assert!(l.accept().is_err(), "a connection was opened");
    assert!(!leaks(&err, &share()));
    use nv_stx_mgmt_api::kms::UnsealRefusalView as V;
    assert_eq!(refusal_exit(V::None), None);
    assert_eq!(refusal_exit(V::NotAnOfficer), Some(2));
    assert_eq!(refusal_exit(V::CommitmentMismatch), Some(14));
    let _ = std::fs::remove_dir_all(&d);
}

/// ALLOW: `keys unseal-share status` parses to the status verb, whose target the registry resolves to
/// `system.kms.status.get`. DENY: it takes no `--share-fd` and no extra word.
#[test]
fn the_unseal_share_status_verb_parses_to_a_get_of_the_status_row() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["keys", "unseal-share", "status"]),
        Ok(Command::UnsealStatus)
    );
    let target = get_target(&Command::UnsealStatus).unwrap();
    assert_eq!(target, "/v1/system/kms/status");
    assert_eq!(
        nv_stx_mgmt_api::route::resolve("GET", &target)
            .unwrap()
            .0
            .operation
            .0,
        "system.kms.status.get"
    );
    assert!(parse(&["keys", "unseal-share", "status", "--share-fd", "3"]).is_err());
    assert!(parse(&["keys", "unseal-share", "status", "extra"]).is_err());
}

/// ALLOW: the run sends `GET /v1/system/kms/status` (the registry's `system.kms.status.get`) with the session token
/// and no body, prints the 200 status and exits 0; the table form is STATE, HELD and THRESHOLD. DENY: a 403 problem
/// exits non-zero (its kind's exit), and a body that is not exactly the status view has no table.
#[test]
fn the_unseal_share_status_run_gets_the_status_and_prints_the_counts() {
    let status = r#"{"state":"sealed","held":2,"threshold":3}"#;
    let (code, out, err, req) = run_once(
        "unseal-status-double",
        Command::UnsealStatus,
        (200, status.to_owned()),
    );
    assert_eq!(code, 0, "{err}");
    let text = String::from_utf8_lossy(&req);
    assert_eq!(operation_of(&text), "system.kms.status.get");
    assert!(text.starts_with("GET /v1/system/kms/status "), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("authorization: bearer nvx1a_secretvalue"),
        "{text}"
    );
    assert!(body_of(&req).is_empty(), "a status read has no body");
    assert_eq!(out, status);
    assert_eq!(
        super::super::unseal::status_table(status.as_bytes()).as_deref(),
        Some("STATE      sealed\nHELD       2\nTHRESHOLD  3\n")
    );
    assert_eq!(
        super::super::unseal::status_table(
            br#"{"state":"sealed","held":2,"threshold":3,"refusal":"none"}"#
        ),
        None
    );
    // DENY
    let problem = r#"{"type":"about:blank","title":"Forbidden","status":403,"code":"permission_denied","detail_code":"AUZ_DENIED"}"#;
    let (code, _, _, _) = run_once(
        "unseal-status-denied",
        Command::UnsealStatus,
        (403, problem.to_owned()),
    );
    assert_ne!(code, 0);
}
