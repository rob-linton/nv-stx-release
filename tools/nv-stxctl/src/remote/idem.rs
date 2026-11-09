//! The `Idempotency-Key` the CLI generates (WP-D1-14).
//!
//! Per SEAM-17 §3.24.1, a create or action command sends the caller's `--idempotency-key`, else one the CLI generates:
//! `ik_` and 26 lowercase Crockford base32 digits of 16 bytes from the OS CSPRNG (SEAM-20 §3.16). The 128 bits are
//! read as a 130-bit big-endian value whose top 2 bits are zero, the spelling SEAM-02's `TypedId` text uses, so the
//! first digit is `0`-`7`. The result is 29 bytes of `[0-9a-z_]`, inside the §3.14 validator's 16-128 bytes of
//! `[A-Za-z0-9._~-]`.
//!
//! `trust update --retry` replays under that one key: the `cli.mutation` profile ([`CLI_MUTATION`]), the pause
//! ([`retry_delay`]) and which outcomes are retried ([`retry_reason`]), per SEAM-20 §3.10-§3.12.

use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_errors::map::problem::Problem;
use nv_stx_errors::{Effect, RetryClass};

use super::Failure;

/// The key's prefix.
pub(crate) const PREFIX: &str = "ik_";
/// Lowercase Crockford base32 (no `i`, `l`, `o`, `u`), the alphabet of SEAM-02's ID text.
pub(crate) const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Base32 digits of the 130-bit value.
pub(crate) const DIGITS: u32 = 26;

/// `ik_` and the 26 digits of `bytes`: the first digit holds the top 3 bits, the next 25 five bits each.
pub(crate) fn encode(bytes: [u8; 16]) -> String {
    let v = u128::from_be_bytes(bytes);
    let mut key = String::with_capacity(PREFIX.len().saturating_add(DIGITS as usize));
    key.push_str(PREFIX);
    for i in 0..DIGITS {
        let shift = 125u32.saturating_sub(i.saturating_mul(5));
        let mask = if i == 0 { 0x07 } else { 0x1f };
        key.push(char::from(ALPHABET[((v >> shift) & mask) as usize]));
    }
    key
}

/// A key from the 16 bytes `fill` writes; `fill` failing is an error, and no key is made.
///
/// # Errors
/// A message naming the failed source.
pub(crate) fn generate_with(
    fill: impl FnOnce(&mut [u8; 16]) -> Result<(), ()>,
) -> Result<String, String> {
    let mut b = [0u8; 16];
    fill(&mut b)
        .map_err(|()| "the OS random source failed; no Idempotency-Key, nothing sent".to_owned())?;
    Ok(encode(b))
}

/// A key from the OS CSPRNG (`aws_lc_rs::rand::SystemRandom`).
///
/// # Errors
/// The random source failed (exit 1, nothing sent).
pub(crate) fn generate() -> Result<String, String> {
    generate_with(|b| SystemRandom::new().fill(b).map_err(|_| ()))
}

/// A backoff profile with full jitter (SEAM-20 §3.12). Local to the CLI until nv-stx-errors carries a `BackoffPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Backoff {
    /// The first pause's ceiling.
    pub(crate) initial: Duration,
    /// The largest ceiling.
    pub(crate) cap: Duration,
    /// Attempts in total, the first included.
    pub(crate) max_attempts: u32,
}

/// Per SEAM-20 §3.12, profile `cli.mutation`: initial 200 ms, cap 5 s, 3 attempts including the first, 0 alternates,
/// the same idempotency key, full jitter.
pub(crate) const CLI_MUTATION: Backoff = Backoff {
    initial: Duration::from_millis(200),
    cap: Duration::from_secs(5),
    max_attempts: 3,
};

/// The longest pause a server hint may set: per SEAM-20 §3.12, a management 429/503 hint from ADM is 1..30 s.
pub(crate) const HINT_CAP: Duration = Duration::from_secs(30);

impl Backoff {
    /// The ceiling after `attempts` attempts (1 after the first): c = min(cap, initial × 2^(attempts−1)).
    pub(crate) fn ceiling(&self, attempts: u32) -> Duration {
        let doubling = 2u32.saturating_pow(attempts.saturating_sub(1));
        self.initial.saturating_mul(doubling).min(self.cap)
    }

    /// Full jitter: `draw` taken as whole milliseconds uniform in [0, c] (the modulo bias is below 2^-50).
    pub(crate) fn delay(&self, attempts: u32, draw: u64) -> Duration {
        let c = u64::try_from(self.ceiling(attempts).as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(draw.checked_rem(c.saturating_add(1)).unwrap_or(0))
    }
}

/// 64 random bits for the jitter from the OS CSPRNG; `None` when the source failed.
pub(crate) fn draw() -> Option<u64> {
    let mut b = [0u8; 8];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(u64::from_be_bytes(b))
}

/// The pause before the attempt after `attempts`: full jitter from `draw` (the ceiling itself when the random source
/// failed), raised to the server's `hint_ms`, capped at [`HINT_CAP`].
pub(crate) fn retry_delay(
    profile: &Backoff,
    attempts: u32,
    hint_ms: Option<u64>,
    draw: Option<u64>,
) -> Duration {
    let jitter = draw.map_or_else(|| profile.ceiling(attempts), |d| profile.delay(attempts, d));
    jitter
        .max(hint_ms.map_or(Duration::ZERO, Duration::from_millis))
        .min(HINT_CAP)
}

/// Why an attempt is retried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Again {
    /// For the stderr line: `no response`, `no verified connection`, `HTTP <status> <code>` or `HTTP <status>`.
    pub(crate) why: String,
    /// The problem's `retry.after_ms`.
    pub(crate) hint_ms: Option<u64>,
}

/// Whether a keyed `trust update` attempt is retried under its same key (WP-D1-14), `None` when its outcome is final.
///
/// Per SEAM-20 §3.11, in rule order, for a request that carries an idempotency key:
/// - a transport failure is retried: unsent, nothing was done; sent, it is §3.10's lost response, which the replay
///   under the same key resolves through the node's idempotency record;
/// - a 2xx is final;
/// - a problem with `effect` `committed` (rule 1) or `partial` (rule 3) is final;
/// - a problem with `effect` `unknown` or `retry.class` `reconcile` is retried (rule 2: the key is its identity);
/// - a problem with `retry.class` `backoff` is retried (rule 9); `no`, `after_change`, `refresh`, `reselect` and
///   `client_restart` are final (rules 7, 8 and 10: the CLI has no alternate and does not re-derive the request);
/// - an answer without a readable problem is retried only for 429 and 503.
pub(crate) fn retry_reason(outcome: &Result<(u16, Vec<u8>), Failure>) -> Option<Again> {
    let (status, body) = match outcome {
        Err(f) => {
            let why = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            return Some(Again {
                why: why.to_owned(),
                hint_ms: None,
            });
        }
        Ok((status, _)) if (200..300).contains(status) => return None,
        Ok((status, body)) => (*status, body),
    };
    let Ok(p) = serde_json::from_slice::<Problem>(body) else {
        return matches!(status, 429 | 503).then(|| Again {
            why: format!("HTTP {status}"),
            hint_ms: None,
        });
    };
    let again = match (p.effect, p.retry.class) {
        (Effect::Committed | Effect::Partial, _) => false,
        (Effect::Unknown, _) | (_, RetryClass::Reconcile | RetryClass::Backoff) => true,
        (
            _,
            RetryClass::No
            | RetryClass::AfterChange
            | RetryClass::Refresh
            | RetryClass::Reselect
            | RetryClass::ClientRestart,
        ) => false,
    };
    again.then(|| Again {
        why: format!(
            "HTTP {status} {}",
            p.detail_code.as_deref().unwrap_or(&p.code)
        ),
        hint_ms: p.retry.after_ms,
    })
}
