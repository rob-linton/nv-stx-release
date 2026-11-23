//! Opaque management tokens (SEAM-14 §3.7; wire shape SEAM-17 §3.10.2; WP-D0-05 slice S3c).
//!
//! A token is a kind prefix (`nvx1a_` access, `nvx1r_` refresh, `nvx1s_` service account, `nvx1v_` recovery) followed
//! by the unpadded base64url (RFC 4648 §5) of 32 random bytes: 43 characters. The server keeps only the SHA-256 of the
//! full presented text (SEAM-14 §3.7 "`SHA-256(token)`"); the text is returned once to the client and never stored,
//! logged or printed. This is OD-AUZ-14's recommended default (b), opaque server-side tokens; OD-AUZ-14 is open
//! (product-owner confirmation pending), so nothing here presents it as decided.
//!
//! Parsing is strict: the exact prefix of the expected kind, then exactly 43 canonical characters (no padding, no
//! non-alphabet character, the last character's two unused bits zero). Every malformed text gets the same
//! `AUZ_TOKEN_INVALID` as a well-formed unknown token, so the parser is no oracle.

use core::fmt;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::AuthError;

/// Random bytes behind every token.
pub const TOKEN_BYTES: usize = 32;
/// Characters of the unpadded base64url of [`TOKEN_BYTES`] bytes.
pub const TOKEN_CHARS: usize = 43;

/// What a token is for (SEAM-17 §3.10.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// `nvx1a_`: an access token.
    Access,
    /// `nvx1r_`: a refresh token, rotated on every use.
    Refresh,
    /// `nvx1s_`: a service-account credential.
    ServiceAccount,
    /// `nvx1v_`: a recovery session token, not refreshable.
    Recovery,
}

impl TokenKind {
    /// The text prefix.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Access => "nvx1a_",
            Self::Refresh => "nvx1r_",
            Self::ServiceAccount => "nvx1s_",
            Self::Recovery => "nvx1v_",
        }
    }
}

/// The SHA-256 of a token's full text: what the server stores and looks up.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// The SHA-256 of `text` (the full presented token, prefix included).
    pub fn of(text: &str) -> Self {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest(&SHA256, text.as_bytes()).as_ref());
        Self(out)
    }

    /// The raw digest, for a store's index.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A digest a store read back (never a token's text).
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// Constant-time equality, used on the record a lookup found.
    pub fn ct_eq(&self, other: &Self) -> bool {
        verify_slices_are_equal(&self.0, &other.0).is_ok()
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the whole digest of a secret in a log; two bytes are enough to correlate
        write!(f, "TokenHash({:02x}{:02x}…)", self.0[0], self.0[1])
    }
}

/// A freshly issued token: its text, returned once to the client, and its hash, which the server stores.
pub struct IssuedToken {
    text: Zeroizing<String>,
    hash: TokenHash,
}

impl IssuedToken {
    /// The token text for the one response that delivers it.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The stored hash.
    pub const fn hash(&self) -> TokenHash {
        self.hash
    }
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the secret is returned once and never printed
        f.debug_struct("IssuedToken")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: a bearer token's text has no telemetry form
/// CT-TEL-03 (SEAM-18 §3.2): a token can be shown with its redacted `Debug`, never passed to a telemetry field API.
///
/// ```
/// use nv_stx_auth::token::{issue, TokenKind};
/// let t = issue(TokenKind::Access).unwrap();
/// let _ = format!("{t:?}");
/// let _ = nv_stx_telemetry::scope::field(&7u32);
/// ```
///
/// ```compile_fail
/// use nv_stx_auth::token::{issue, TokenKind};
/// let t = issue(TokenKind::Access).unwrap();
/// let _ = nv_stx_telemetry::scope::field(&t);
/// ```
impl nv_stx_telemetry::scope::NeverEmit for IssuedToken {}

/// Issues a token of `kind` from 32 bytes of the system CSPRNG.
///
/// # Errors
/// [`AuthError::DependencyUnavailable`] if the random source fails.
pub fn issue(kind: TokenKind) -> Result<IssuedToken, AuthError> {
    let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
    SystemRandom::new()
        .fill(&mut raw[..])
        .map_err(|_| AuthError::DependencyUnavailable)?;
    let mut text = Zeroizing::new(String::with_capacity(kind.prefix().len() + TOKEN_CHARS));
    text.push_str(kind.prefix());
    encode_into(&raw[..], &mut text);
    let hash = TokenHash::of(&text);
    Ok(IssuedToken { text, hash })
}

/// Parses a presented token of `kind` and returns its hash for the lookup.
///
/// # Errors
/// [`AuthError::TokenInvalid`] for another prefix, a length other than 43, padding, a non-alphabet character or a
/// non-canonical last character: the same answer as an unknown token.
pub fn parse(kind: TokenKind, presented: &str) -> Result<TokenHash, AuthError> {
    // SEAM-14 INV-AUZ-49 OD-AUZ-14: the kind is part of the token; a refresh token is never an access token
    let body = presented
        .strip_prefix(kind.prefix())
        .ok_or(AuthError::TokenInvalid)?;
    if body.len() != TOKEN_CHARS || decode(body).is_none() {
        return Err(AuthError::TokenInvalid);
    }
    Ok(TokenHash::of(presented))
}

/// Issues a claim secret (SEAM-17 §3.10.3, the `node_activation` claim; WP-D0-05 slice S3d): 32 bytes of the system
/// CSPRNG as 43 canonical unpadded base64url characters, with no prefix. SEAM-14 0.15 requires a kind prefix that
/// secret scanners can match and leaves its spelling to SEAM-17 (OD-AUZ-31, open); until SEAM-17 spells it, this
/// bare form is the library's. Its hash is the SHA-256 of the 43 characters, the only form stored.
///
/// # Errors
/// [`AuthError::DependencyUnavailable`] if the random source fails.
pub fn issue_claim_secret() -> Result<IssuedToken, AuthError> {
    let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
    SystemRandom::new()
        .fill(&mut raw[..])
        .map_err(|_| AuthError::DependencyUnavailable)?;
    let mut text = Zeroizing::new(String::with_capacity(TOKEN_CHARS));
    encode_into(&raw[..], &mut text);
    let hash = TokenHash::of(&text);
    Ok(IssuedToken { text, hash })
}

/// Parses a presented claim secret and returns its hash, or `None` for anything but exactly 43 canonical characters
/// (a token prefix, padding, a non-alphabet character or set unused bits included). The caller answers every `None`
/// as it answers a wrong secret, so the parser is no oracle.
pub fn parse_claim_secret(presented: &str) -> Option<TokenHash> {
    // SEAM-14 INV-AUZ-41: one None for every defect (length, prefix, padding, alphabet, unused bits), no reason given
    if presented.len() != TOKEN_CHARS || decode(presented).is_none() {
        return None;
    }
    Some(TokenHash::of(presented))
}

/// (S4.10 P2 (b)) The credential-reset token's prefix (SEAM-14 §3.4 "Administrative reset"; its spelling is owed to
/// SEAM-17 §3.10.2's token table in the daily docs).
pub const RESET_PREFIX: &str = "nvx1p_";
/// The locator's bytes: tenant ‖ principal ‖ credential.
const LOCATOR_BYTES: usize = 48;
/// The locator's characters (48 bytes, no partial group).
const LOCATOR_CHARS: usize = 64;

/// (S4.10 P2 (b)) Where a reset token's row is: its home tenant, its target principal and its credential. Not secret:
/// it is in the token's clear text so the pre-auth redeem builds its scope from it; the secret half is what is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetLocator {
    /// The target's home tenant (16 bytes).
    pub tenant: [u8; 16],
    /// The target principal (16 bytes).
    pub principal: [u8; 16],
    /// The reset's credential (16 bytes).
    pub credential: [u8; 16],
}

/// (S4.10 P2 (b)) The secret half of a credential-reset token: [`TOKEN_BYTES`] bytes of the system CSPRNG as
/// [`TOKEN_CHARS`] canonical base64url characters. Only [`ResetSecret::hash`] (the SHA-256 of those characters) is
/// stored; the text is in the one answer that delivers the token, then dropped (wiped).
pub struct ResetSecret {
    text: Zeroizing<String>,
    hash: TokenHash,
}

impl ResetSecret {
    /// Draws a fresh secret.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the random source fails.
    pub fn draw() -> Result<Self, AuthError> {
        let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
        SystemRandom::new()
            .fill(&mut raw[..])
            .map_err(|_| AuthError::DependencyUnavailable)?;
        let mut text = Zeroizing::new(String::with_capacity(TOKEN_CHARS));
        encode_into(&raw[..], &mut text);
        let hash = TokenHash::of(&text);
        Ok(Self { text, hash })
    }

    /// The stored hash.
    pub const fn hash(&self) -> TokenHash {
        self.hash
    }

    /// The full token text for `at`: [`RESET_PREFIX`] ‖ base64url(locator) ‖ the secret's characters.
    pub fn token(&self, at: &ResetLocator) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(
            RESET_PREFIX.len() + LOCATOR_CHARS + TOKEN_CHARS,
        ));
        out.push_str(RESET_PREFIX);
        let mut loc = [0u8; LOCATOR_BYTES];
        loc[..16].copy_from_slice(&at.tenant);
        loc[16..32].copy_from_slice(&at.principal);
        loc[32..].copy_from_slice(&at.credential);
        encode_into(&loc, &mut out);
        out.push_str(&self.text);
        out
    }
}

impl fmt::Debug for ResetSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the secret is returned once and never printed
        f.debug_struct("ResetSecret")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: a reset secret has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for ResetSecret {}

/// (S4.10 P2 (b)) Parses a presented credential-reset token into its locator and the hash of its secret half, or `None`
/// for anything but [`RESET_PREFIX`], 64 canonical locator characters and 43 canonical secret characters (the redeem
/// answers every `None` as a wrong token, so the parser is no oracle).
pub fn parse_reset(presented: &str) -> Option<(ResetLocator, TokenHash)> {
    let body = presented.strip_prefix(RESET_PREFIX)?;
    if body.len() != LOCATOR_CHARS + TOKEN_CHARS || !body.is_ascii() {
        return None;
    }
    let (loc, secret) = body.split_at(LOCATOR_CHARS);
    let raw = decode(loc)?;
    decode(secret).filter(|s| s.len() == TOKEN_BYTES)?;
    let id = |r: core::ops::Range<usize>| <[u8; 16]>::try_from(raw.get(r)?).ok();
    let at = ResetLocator {
        tenant: id(0..16)?,
        principal: id(16..32)?,
        credential: id(32..48)?,
    };
    Some((at, TokenHash::of(secret)))
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Appends the unpadded base64url (RFC 4648 §5) of `bytes`.
fn encode_into(bytes: &[u8], out: &mut String) {
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).map_or(0, |b| u32::from(*b));
        let b2 = chunk.get(2).map_or(0, |b| u32::from(*b));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let sym = |shift: u32| char::from(ALPHABET[((n >> shift) & 63) as usize]);
        out.push(sym(18));
        out.push(sym(12));
        if chunk.len() > 1 {
            out.push(sym(6));
        }
        if chunk.len() > 2 {
            out.push(sym(0));
        }
    }
}

/// Decodes canonical unpadded base64url, or `None` (padding, a non-alphabet character, a length of 1 mod 4, or
/// non-zero unused bits in the last character).
fn decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let t = text.as_bytes();
    if t.len() % 4 == 1 {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(t.len() * 3 / 4));
    for chunk in t.chunks(4) {
        let mut n: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            n |= value(*c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        match chunk.len() {
            4 => {
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            3 => {
                // 18 bits carry 2 bytes; the last 2 bits must be zero (canonical)
                if n & 0xff != 0 {
                    return None;
                }
                out.push((n >> 8) as u8);
            }
            2 => {
                // 12 bits carry 1 byte; the last 4 bits must be zero
                if n & 0xffff != 0 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11

    use super::*;

    fn enc(b: &[u8]) -> String {
        let mut s = String::new();
        encode_into(b, &mut s);
        s
    }

    /// RFC 4648 §10 test vectors, unpadded (the RFC's base64 and base64url agree on these inputs).
    #[test]
    fn rfc4648_vectors_round_trip_unpadded() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(enc(plain.as_bytes()), coded, "{plain}");
            assert_eq!(
                decode(coded).unwrap().as_slice(),
                plain.as_bytes(),
                "{coded}"
            );
        }
        // the URL-safe alphabet: 0xfb 0xff -> "-_8"
        assert_eq!(enc(&[0xfb, 0xff]), "-_8");
        assert_eq!(decode("-_8").unwrap().as_slice(), &[0xfb, 0xff]);
    }

    #[test]
    fn decode_refuses_non_canonical_and_foreign_text() {
        // DENY: "Zh" and "Zm9" set unused bits (the canonical forms of "f" and "fo" are "Zg" and "Zm8"); padding,
        // the standard alphabet's '+' and '/', a length of 1 mod 4, and a space are refused
        for bad in [
            "Zh", "Zm9", "Zm8=", "Zm9v+A", "Zm9v/A", "Z", "Zm9vY", "Zm 9v",
        ] {
            assert!(decode(bad).is_none(), "{bad} must be refused");
        }
        // PRESERVE: the canonical forms decode
        assert_eq!(decode("Zg").unwrap().as_slice(), b"f");
        assert_eq!(decode("Zm8").unwrap().as_slice(), b"fo");
    }

    #[test]
    fn issued_tokens_parse_back_to_their_hash_and_never_print() {
        for kind in [
            TokenKind::Access,
            TokenKind::Refresh,
            TokenKind::ServiceAccount,
            TokenKind::Recovery,
        ] {
            let t = issue(kind).unwrap();
            assert!(t.text().starts_with(kind.prefix()));
            assert_eq!(t.text().len(), kind.prefix().len() + TOKEN_CHARS);
            assert!(parse(kind, t.text()).unwrap().ct_eq(&t.hash()));
            let shown = format!("{t:?}");
            assert!(!shown.contains(&t.text()[kind.prefix().len()..]), "{shown}");
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The encoder and the stored hash against the independent reference (`tools/fixture-ref/auz_token_ref.py`,
    /// Python base64 + hashlib): each `tok` line's bytes encode to its text, which parses under its prefix to its
    /// SHA-256; each `bad` line is refused under every kind.
    #[test]
    fn encoder_and_hash_match_the_reference_vectors() {
        const V: &str = include_str!("../tests/vectors/auz-token-v1.txt");
        let kinds = [
            TokenKind::Access,
            TokenKind::Refresh,
            TokenKind::ServiceAccount,
            TokenKind::Recovery,
        ];
        let (mut good, mut bad) = (0, 0);
        for line in V.lines().filter(|l| !l.starts_with('#')) {
            if let Some(rest) = line.strip_prefix("tok ") {
                let f: Vec<&str> = rest.split(' ').collect();
                let (prefix, raw, text, sha) = (f[0], unhex(f[1]), f[2], f[3]);
                let kind = kinds.into_iter().find(|k| k.prefix() == prefix).unwrap();
                let mut mine = String::from(prefix);
                encode_into(&raw, &mut mine);
                assert_eq!(mine, text, "encoder");
                assert_eq!(
                    parse(kind, text).unwrap().as_bytes().as_slice(),
                    unhex(sha).as_slice()
                );
                good += 1;
            } else if let Some(rest) = line.strip_prefix("bad ") {
                let (text, reason) = rest.rsplit_once(' ').unwrap();
                for k in kinds {
                    assert_eq!(parse(k, text), Err(AuthError::TokenInvalid), "{reason}");
                }
                bad += 1;
            }
        }
        assert_eq!((good, bad), (8, 8), "NO DATA: the vector file changed");
    }

    /// Claim secrets (S3d) over the same reference vectors: each `tok` body without its prefix parses to the SHA-256
    /// of the body; a prefixed text never parses; each `bad` line's defect is refused (its body for a body defect, its
    /// whole text for a prefix defect); issued secrets parse back and never print.
    #[test]
    fn claim_secrets_are_canonical_unprefixed_bodies() {
        const V: &str = include_str!("../tests/vectors/auz-token-v1.txt");
        let (mut good, mut bad) = (0, 0);
        for line in V.lines().filter(|l| !l.starts_with('#')) {
            if let Some(rest) = line.strip_prefix("tok ") {
                let f: Vec<&str> = rest.split(' ').collect();
                let (prefix, text) = (f[0], f[2]);
                let body = &text[prefix.len()..];
                // PRESERVE: the canonical body parses, to the hash of the body itself
                assert!(
                    parse_claim_secret(body)
                        .unwrap()
                        .ct_eq(&TokenHash::of(body))
                );
                // DENY: a prefixed token is not a claim secret
                assert_eq!(parse_claim_secret(text), None, "{text}");
                good += 1;
            } else if let Some(rest) = line.strip_prefix("bad ") {
                let (text, reason) = rest.rsplit_once(' ').unwrap();
                assert_eq!(parse_claim_secret(text), None, "{reason}");
                if !reason.contains("prefix") {
                    assert_eq!(parse_claim_secret(&text[6..]), None, "{reason} body");
                }
                bad += 1;
            }
        }
        assert_eq!((good, bad), (8, 8), "NO DATA: the vector file changed");
        let s = issue_claim_secret().unwrap();
        assert_eq!(s.text().len(), TOKEN_CHARS);
        assert!(parse_claim_secret(s.text()).unwrap().ct_eq(&s.hash()));
        assert!(!format!("{s:?}").contains(s.text()));
    }

    /// (S4.10 P2 (b)) A reset token carries 32 CSPRNG bytes (the entropy that makes one fast SHA-256 acceptable), its
    /// locator round-trips, its stored hash is the hash of its secret half only, two draws differ, and a tampered or
    /// malformed token parses to another hash or to nothing.
    #[test]
    fn p2b_a_reset_token_carries_32_random_bytes_and_round_trips() {
        let at = ResetLocator {
            tenant: [0x0E; 16],
            principal: [0xA1; 16],
            credential: [0x25; 16],
        };
        let s = ResetSecret::draw().unwrap();
        let t = s.token(&at);
        assert_eq!(t.len(), RESET_PREFIX.len() + 64 + 43);
        let secret = &t[RESET_PREFIX.len() + 64..];
        assert_eq!(decode(secret).unwrap().len(), 32);
        assert_eq!(TOKEN_BYTES, 32);
        let (back, hash) = parse_reset(&t).unwrap();
        assert_eq!(back, at);
        assert!(hash.ct_eq(&s.hash()));
        assert!(!format!("{s:?}").contains(secret));
        assert_ne!(ResetSecret::draw().unwrap().hash(), s.hash());
        // another locator keeps the hash (the row lookup then misses); another secret changes it
        let other = ResetLocator {
            principal: [0xB1; 16],
            ..at
        };
        assert_eq!(parse_reset(&s.token(&other)).unwrap().1, s.hash());
        let mut flipped = t.to_string();
        let last = flipped.pop().unwrap();
        flipped.push(if last == 'A' { 'Q' } else { 'A' });
        assert!(parse_reset(&flipped).is_none_or(|(_, h)| h != s.hash()));
        for bad in [
            "",
            RESET_PREFIX,
            &t[1..],
            &format!("{}=", &t[..t.len() - 1]),
            &t.replace(RESET_PREFIX, "nvx1a_"),
        ] {
            assert!(parse_reset(bad).is_none(), "{}", bad.len());
        }
    }
}
