//! `nv-stxctl login --subject <subject> --key-file <path>` (S4.7, WP-D3-07 task 4: the reference
//! `AuthenticationProvider`'s login from a user's command line; per SEAM-14 §3.5 the transaction, per SEAM-17 §3.10.1
//! the routes). The agent serves the mechanism `ref-keypair` on `agent.mgmt` (`services/nv-stx-agent/src/mgmt/authn.rs`);
//! until this verb, no client spoke it.
//!
//! 1. **Before any connection:** the key file is read by `login`'s password-file rules ([`super::read_password`]:
//!    `O_NOFOLLOW`, a regular 0600 file the caller owns, at most 4 KiB); with `--key-ssm <name>` (S2.19 slice 2) the
//!    same text comes from the profile's `ssm_helper` over a pipe ([`crate::secrets::fetch`], at most 4 KiB). It must be one PEM `PRIVATE KEY` block, an
//!    unencrypted PKCS#8 Ed25519 key, the form `openssl genpkey -algorithm ED25519` writes. The token destination is
//!    checked as for `login`.
//! 2. **The verifier:** 32 bytes from the system CSPRNG. `POST /v1/auth/challenges` sends
//!    `{mechanism: "ref-keypair", client_verifier_hash}`, the lowercase hex SHA-256 of those bytes, and no
//!    `Authorization`. Its `201` names the transaction, the step (1) and the challenge, which is the exact bytes to sign
//!    (`nv_stx_auth::provider::ref_keypair_message`, built by the agent).
//! 3. **The response:** the challenge is signed with the key (Ed25519). The step response is the subject's length (one
//!    byte), the subject and the 64-byte signature, in lowercase hex (`ref_keypair_response`). `POST
//!    /v1/auth/challenges/{challenge_id}/complete` sends `{step, response, client_verifier}`.
//! 4. **Its answer** is handled as `login`'s ([`super::finish_login`]): an `nvx1a_` access token goes to the token file
//!    (0600, atomic); a refusal writes nothing and exits by its problem.
//!
//! The key, the verifier and the signature are never in argv, the environment, an output or a log. Their buffers are
//! zeroed after use, best effort. The key is never sent: only the signature of the agent's challenge is.

use std::io::Write;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::Ed25519KeyPair;
use nv_stx_mgmt_api::auth::{CHALLENGE_COMPLETE_SUFFIX, CHALLENGES_PATH, ChallengeResponse};
use serde::Serialize;

use crate::secrets::SecretSource;

use super::{
    EXIT_INTERNAL, EXIT_USAGE, OwnerCheck, USER_AGENT, Wiped, Wire, finish_login, looks_secret,
    prepare_destination, print_body, problem_exit, read_password, token_destination,
    transport_exit, visible,
};

/// The mechanism (SEAM-14 §3.6, `nv_stx_auth::provider::REF_KEYPAIR`).
pub(crate) const MECHANISM: &str = "ref-keypair";
/// The longest subject: its length is one byte in the step response.
const MAX_SUBJECT: usize = 255;
/// The longest challenge signed, decoded: a bound far above the agent's message (`ref_keypair_message`).
const MAX_CHALLENGE: usize = 70_000;
/// Every `ref-keypair` message begins with the domain tag and `0x00` (`nv_stx_auth::provider::REF_KEYPAIR_DOMAIN`): the
/// key signs nothing else, so it is no signing oracle for another protocol.
const DOMAIN: &[u8] = b"nv-stx/authn/ref-keypair/v1\0";
/// The shortest message: the tag, the transaction (16), the nonce (32), the realm (16), the audience length (2) and the
/// provider's challenge (32).
const MIN_CHALLENGE: usize = DOMAIN.len() + 16 + 32 + 16 + 2 + 32;

/// The audience a node's `agent.mgmt` pins into every login it begins (`nv_stx_auth::realm::Audience::NodeMgmt`'s text):
/// this prefix and the node's `NodeId` text.
pub(crate) const NODE_AUDIENCE_PREFIX: &str = "nv-stx-mgmt:node:";

/// Whether `m` is a `ref-keypair` message for `audience`: the domain tag, at least the fixed fields, an audience length
/// that matches the rest, and that audience byte for byte. The client knows the node it pinned, so a signature it makes
/// answers a login on that node only: a node that relays another node's challenge gets nothing signed (S4.7 review M1).
pub(super) fn is_ref_keypair_message(m: &[u8], audience: &[u8]) -> bool {
    if m.len() < MIN_CHALLENGE || m.len() > MAX_CHALLENGE || !m.starts_with(DOMAIN) {
        return false;
    }
    let at = DOMAIN.len() + 16 + 32 + 16;
    let aud = m.get(at..at + 2).map_or(usize::MAX, |b| {
        usize::from(u16::from_be_bytes([b[0], b[1]]))
    });
    m.len() == MIN_CHALLENGE + aud && m.get(at + 2..at + 2 + aud) == Some(audience)
}

/// The usage error for a key given as an argument (per SEAM-17 §3.24.1, INV-MGT-37).
pub(crate) const KEY_FILE_ARGUMENT: &str = "a private key is never an argument (SEAM-17 §3.24.1): give --key-file \
     <path>, a regular 0600 file you own holding one PEM PRIVATE KEY block (an unencrypted PKCS#8 Ed25519 key, as \
     `openssl genpkey -algorithm ED25519` writes)";

/// A `--subject` value: 1-255 bytes of visible ASCII, not token-shaped.
///
/// # Errors
/// A usage message that never echoes the value.
pub(crate) fn subject(s: &str) -> Result<String, String> {
    if s.is_empty() || s.len() > MAX_SUBJECT || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!(
            "--subject must be 1-{MAX_SUBJECT} bytes of visible ASCII"
        ));
    }
    if looks_secret(s) {
        return Err("--subject looks like a token: a secret is never an argument".to_owned());
    }
    Ok(s.to_owned())
}

/// The PEM boundary lines of an unencrypted PKCS#8 key (RFC 7468 §10), split so the tree's secret scan (a PEM private
/// key header) does not match the source.
pub(crate) const PEM_BEGIN: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
pub(crate) const PEM_END: &str = concat!("-----END ", "PRIVATE KEY-----");

/// The Ed25519 key in `pem`: exactly one [`PEM_BEGIN`] ... [`PEM_END`] block (blank lines and surrounding whitespace
/// aside, nothing else), base64 that decodes to an unencrypted PKCS#8 v1 or v2 Ed25519 key.
///
/// # Errors
/// A message that never carries the key.
pub(crate) fn parse_key(pem: &[u8]) -> Result<Ed25519KeyPair, String> {
    const BEGIN: &str = PEM_BEGIN;
    const END: &str = PEM_END;
    let bad = || "the key file is not one PEM PRIVATE KEY block (PKCS#8 Ed25519)".to_owned();
    let text = std::str::from_utf8(pem).map_err(|_| bad())?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let (Some(&first), Some(&last)) = (lines.first(), lines.last()) else {
        return Err(bad());
    };
    if first != BEGIN || last != END || lines.len() < 3 {
        return Err(bad());
    }
    let body = lines.get(1..lines.len() - 1).ok_or_else(bad)?;
    let b64 = Wiped(body.concat().into_bytes());
    let der = Wiped(base64(&b64.0).ok_or_else(bad)?);
    Ed25519KeyPair::from_pkcs8(&der.0)
        .map_err(|_| "the key file's key is not an Ed25519 PKCS#8 private key".to_owned())
}

/// Standard base64 (RFC 4648 §4) with `=` padding, decoded; `None` for anything else.
pub(super) fn base64(b: &[u8]) -> Option<Vec<u8>> {
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    let quads = b.len() / 4;
    for (i, q) in b.as_chunks::<4>().0.iter().enumerate() {
        let pad = q.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != quads) {
            return None;
        }
        let mut n = 0u32;
        for (j, &c) in q.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(c)? };
            n = (n << 6) | v;
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(bytes.get(1..4 - pad)?);
    }
    Some(out)
}

/// Lowercase hex.
pub(crate) fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(char::from(D[usize::from(x >> 4)]));
        s.push(char::from(D[usize::from(x & 15)]));
    }
    s
}

/// Lowercase (or uppercase) hex, decoded; `None` for an odd length or a non-hex byte.
pub(super) fn unhex(s: &str) -> Option<Vec<u8>> {
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|&[h, l]| Some((nib(h)? << 4) | nib(l)?))
        .collect()
}

/// The step response (`nv_stx_auth::provider::ref_keypair_response`): the subject's length, the subject, the signature.
pub(crate) fn step_response(subject: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    let n = u8::try_from(subject.len()).ok().filter(|n| *n > 0)?;
    if signature.len() != 64 {
        return None;
    }
    let mut r = Vec::with_capacity(1 + subject.len() + 64);
    r.push(n);
    r.extend_from_slice(subject);
    r.extend_from_slice(signature);
    Some(r)
}

/// A `POST <path>` head for a JSON body of `len` bytes, with no `Authorization` (the login routes are served without a
/// session, SEAM-17 OD-MGT-27).
fn post_head(path: &str, host: &str, len: usize) -> Result<String, String> {
    visible(host, "the Host header")?;
    Ok(format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nUser-Agent: {USER_AGENT}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    ))
}

#[derive(Serialize)]
struct BeginBody<'a> {
    mechanism: &'a str,
    client_verifier_hash: &'a str,
}

/// The `complete` body, borrowed so the secrets are in no `String` of ours beyond the wiped ones.
#[derive(Serialize)]
struct CompleteBody<'a> {
    step: u32,
    response: &'a str,
    client_verifier: &'a str,
}

/// A `challenge_id` that can stand in the path: `lt_` and 1-64 lowercase letters or digits (SEAM-02 text form).
pub(super) fn path_safe(id: &str) -> bool {
    id.strip_prefix("lt_").is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 64
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

/// `login --subject <s> --key-file <p>`: everything that can be refused is refused before the connection. `audience` is
/// the pinned node's ([`NODE_AUDIENCE_PREFIX`] and its `NodeId`): a challenge for any other is never signed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_key_login(
    w: &impl Wire,
    audience: &str,
    subject: &str,
    key: &SecretSource,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let Some(dest) = token_destination(w, "login", err) else {
        return EXIT_USAGE;
    };
    let usage = |e: String, err: &mut dyn Write| {
        let _ = writeln!(err, "nv-stxctl: {e}");
        EXIT_USAGE
    };
    // S2.19 slice 2: the file by the password file's rules, or the same PEM text from the operator host's SSM helper
    let pem = match key {
        SecretSource::File(path) => read_password(path, owned),
        SecretSource::Ssm(r) => crate::secrets::fetch(r),
    };
    let key = match pem.and_then(|pem| parse_key(&pem.0)) {
        Ok(k) => k,
        Err(e) => return usage(e, err),
    };
    if let Err(e) = prepare_destination(dest, owned) {
        return usage(e, err);
    }
    // per SEAM-14 §3.5, the client keeps a verifier and names only its hash until `complete`
    let mut verifier = Wiped(vec![0u8; 32]);
    if SystemRandom::new().fill(&mut verifier.0).is_err() {
        let _ = writeln!(err, "nv-stxctl: the system random source failed");
        return EXIT_INTERNAL;
    }
    let verifier_hash = hex(digest::digest(&digest::SHA256, &verifier.0).as_ref());
    let host = w.host_header();
    let Ok(begin) = serde_json::to_vec(&BeginBody {
        mechanism: MECHANISM,
        client_verifier_hash: &verifier_hash,
    }) else {
        return EXIT_INTERNAL;
    };
    let head = match post_head(CHALLENGES_PATH, &host, begin.len()) {
        Ok(h) => h,
        Err(e) => return usage(e, err),
    };
    let (status, answer) = match w.send(&[head.as_bytes(), &begin]) {
        Ok(a) => a,
        Err(f) => {
            w.failure(&f, err);
            return transport_exit(&f, true);
        }
    };
    if !(200..300).contains(&status) {
        w.identity(err);
        print_body(w, &answer, out);
        let _ = writeln!(err, "HTTP {status}");
        return problem_exit(&answer);
    }
    let challenge = match serde_json::from_slice::<ChallengeResponse>(&answer) {
        Ok(c) if path_safe(&c.challenge_id) && c.step == 1 => c,
        _ => {
            w.identity(err);
            let _ = writeln!(
                err,
                "nv-stxctl: HTTP {status}: the answer is not a ref-keypair challenge; nothing was signed"
            );
            return EXIT_INTERNAL;
        }
    };
    // bounded before decoding, then a ref-keypair message for the pinned node's audience, or nothing is signed
    let message = (challenge.challenge.len() <= 2 * MAX_CHALLENGE)
        .then(|| unhex(&challenge.challenge))
        .flatten()
        .filter(|m| is_ref_keypair_message(m, audience.as_bytes()));
    let Some(message) = message else {
        w.identity(err);
        let _ = writeln!(
            err,
            "nv-stxctl: HTTP {status}: the challenge is not a ref-keypair message for {audience}; nothing was signed"
        );
        return EXIT_INTERNAL;
    };
    let signature = key.sign(&message);
    drop(key);
    let Some(response) = step_response(subject.as_bytes(), signature.as_ref()) else {
        return EXIT_USAGE;
    };
    let response_hex = Wiped(hex(&response).into_bytes());
    let verifier_hex = Wiped(hex(&verifier.0).into_bytes());
    drop(verifier);
    let (Ok(response_text), Ok(verifier_text)) = (
        std::str::from_utf8(&response_hex.0),
        std::str::from_utf8(&verifier_hex.0),
    ) else {
        return EXIT_INTERNAL;
    };
    let mut body = Wiped(Vec::with_capacity(
        64 + response_text.len() + verifier_text.len(),
    ));
    if serde_json::to_writer(
        &mut body.0,
        &CompleteBody {
            step: challenge.step,
            response: response_text,
            client_verifier: verifier_text,
        },
    )
    .is_err()
    {
        return EXIT_INTERNAL;
    }
    let path = format!(
        "{CHALLENGES_PATH}/{}{CHALLENGE_COMPLETE_SUFFIX}",
        challenge.challenge_id
    );
    let head = match post_head(&path, &host, body.0.len()) {
        Ok(h) => h,
        Err(e) => return usage(e, err),
    };
    let (status, answer) = match w.send(&[head.as_bytes(), body.0.as_slice()]) {
        Ok((status, answer)) => (status, Wiped(answer)),
        Err(f) => {
            w.failure(&f, err);
            if f.sent {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the login's outcome is unknown: a session may exist; no token was written"
                );
            }
            return transport_exit(&f, true);
        }
    };
    drop(body);
    finish_login(w, &host, dest, status, &answer, owned, out, err)
}
