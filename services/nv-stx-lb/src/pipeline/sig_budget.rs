//! SEAM-07 §3.3 "Signature failures per source": 20 per 60 s, then a 30 s penalty, answered `503 SlowDown`, not `403`,
//! so as not to confirm key validity (S1.16 residual, the pre-authentication budgets; the S3 listener's values, SEAM-21
//! owning the budget model). A source in its penalty is refused before its request's credential lookup and SigV4
//! verification, so it costs the lb no lookup, no key derivation and no HMAC. The refusal is SEAM-21's
//! `ADM_PREAUTH_BUDGET` (kind `overloaded`), which renders `503 SlowDown` with `Retry-After` (SEAM-20 §3.20).
//!
//! What counts as a failure: a request whose signature did not verify (`S3_SIGNATURE_MISMATCH`), or whose access key
//! is unknown or revoked (`AUZ_CREDENTIAL_UNKNOWN`, `AUZ_CREDENTIAL_REVOKED`, which render alike). A transient failure
//! (metadata unreachable, no trusted time) and a refusal after the signature verified never count, so no budget here
//! refuses a client that signs correctly (INV-S3-09).
//!
//! The key is the TCP peer's [`SourceKey`] (IPv4 /32, IPv6 /64; never a tenant header, INV-S3-07). The table is bounded
//! ([`MAX_SOURCES`]): when it is full, the entries with no live window or penalty are dropped first; a new source that
//! still finds no room is not tracked (its failures are not counted) rather than refused, so a flood of distinct
//! sources can never lock out a source the table does not know. The connection caps of `serve::gate` bound what such
//! a flood can do per connection.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

use nv_stx_errors::{ErrorCode, auz, s3 as s3_codes};
use nv_stx_s3::op::SourceAddr;

use crate::serve::gate::SourceKey;

/// Failures a source may have in one window before its penalty starts.
pub(crate) const FAILURES: u32 = 20;
/// The window, from a source's first failure in it.
pub(crate) const WINDOW_MS: u64 = 60_000;
/// The penalty: every request of the source is refused for this long, whatever it carries.
pub(crate) const PENALTY_MS: u64 = 30_000;
/// The most sources the table tracks at once.
pub(crate) const MAX_SOURCES: usize = 65_536;

/// One source's window.
#[derive(Clone, Copy, Debug)]
struct Entry {
    /// The window's start (its first failure), in the budget's milliseconds.
    since: u64,
    /// Failures in the window.
    failures: u32,
    /// Refused until this instant (0: no penalty).
    until: u64,
}

/// The per-source signature-failure budget of one `lb.s3` listener.
#[derive(Debug)]
pub(crate) struct SigFailBudget {
    failures: u32,
    window_ms: u64,
    penalty_ms: u64,
    max_sources: usize,
    origin: Instant,
    table: Mutex<HashMap<SourceKey, Entry>>,
}

impl SigFailBudget {
    /// A budget of `failures` per `window_ms`, then `penalty_ms`, over at most `max_sources` sources.
    pub(crate) fn new(failures: u32, window_ms: u64, penalty_ms: u64, max_sources: usize) -> Self {
        Self {
            failures: failures.max(1),
            window_ms,
            penalty_ms,
            max_sources: max_sources.max(1),
            origin: Instant::now(),
            table: Mutex::new(HashMap::new()),
        }
    }

    /// SEAM-07 §3.3's values.
    pub(crate) fn s3() -> Self {
        Self::new(FAILURES, WINDOW_MS, PENALTY_MS, MAX_SOURCES)
    }

    /// The budget's clock: milliseconds since it was made (monotonic).
    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Whether `source` is in its penalty at `now_ms`. A poisoned table refuses nothing (a budget never blocks a
    /// correct client on the lb's own fault).
    pub(crate) fn refused(&self, source: SourceKey, now_ms: u64) -> bool {
        self.penalty_left(source, now_ms).is_some()
    }

    /// The milliseconds left of `source`'s penalty at `now_ms` (`None`: not in a penalty), the refusal's `Retry-After`.
    pub(crate) fn penalty_left(&self, source: SourceKey, now_ms: u64) -> Option<u32> {
        let t = self.table.lock().ok()?;
        let until = t.get(&source)?.until;
        (now_ms < until).then(|| u32::try_from(until - now_ms).unwrap_or(u32::MAX))
    }

    /// Counts one failure of `source` at `now_ms`; true when it starts the source's penalty.
    pub(crate) fn failed(&self, source: SourceKey, now_ms: u64) -> bool {
        let Ok(mut t) = self.table.lock() else {
            return false;
        };
        if !t.contains_key(&source) && t.len() >= self.max_sources {
            let window = self.window_ms;
            t.retain(|_, e| now_ms < e.until || now_ms.saturating_sub(e.since) < window);
            if t.len() >= self.max_sources {
                return false;
            }
        }
        let e = t.entry(source).or_insert(Entry {
            since: now_ms,
            failures: 0,
            until: 0,
        });
        if now_ms < e.until {
            return false;
        }
        if now_ms.saturating_sub(e.since) >= self.window_ms {
            *e = Entry {
                since: now_ms,
                failures: 0,
                until: 0,
            };
        }
        e.failures = e.failures.saturating_add(1);
        if e.failures >= self.failures {
            *e = Entry {
                since: now_ms,
                failures: 0,
                until: now_ms.saturating_add(self.penalty_ms),
            };
            return true;
        }
        false
    }
}

/// The key of a request's TCP peer.
pub(crate) fn source_key(source: &SourceAddr) -> SourceKey {
    match *source {
        SourceAddr::V4(a, _) => SourceKey::of(IpAddr::from(a)),
        SourceAddr::V6(a, _) => SourceKey::of(IpAddr::from(a)),
    }
}

/// Whether an authentication refusal with `code` counts against the source's budget.
pub(crate) fn counts(code: ErrorCode) -> bool {
    code == s3_codes::S3_SIGNATURE_MISMATCH
        || code == auz::AUZ_CREDENTIAL_UNKNOWN
        || code == auz::AUZ_CREDENTIAL_REVOKED
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const A: SourceKey = SourceKey::V4([192, 0, 2, 1]);
    const B: SourceKey = SourceKey::V4([192, 0, 2, 2]);

    /// DENY: the 20th failure in the window starts a 30 s penalty, refused throughout; ALLOW: another source is never
    /// refused, and the penalised source is admitted again once the penalty ends, with a fresh window.
    #[test]
    fn the_twentieth_failure_starts_a_penalty_for_that_source_only() {
        let b = SigFailBudget::s3();
        for i in 0..19 {
            assert!(!b.failed(A, 1_000 + i), "failure {i} is under the budget");
            assert!(!b.refused(A, 1_000 + i));
        }
        assert!(b.failed(A, 2_000), "the 20th starts the penalty");
        assert!(b.refused(A, 2_000) && b.refused(A, 2_000 + PENALTY_MS - 1));
        assert_eq!(
            b.penalty_left(A, 2_000 + 1_000),
            Some(29_000),
            "its Retry-After"
        );
        assert!(!b.refused(B, 2_000), "another source is not refused");
        assert!(!b.refused(A, 2_000 + PENALTY_MS), "the penalty ends");
        assert!(!b.failed(A, 2_000 + PENALTY_MS), "a fresh window after it");
    }

    /// ALLOW: failures spread wider than the window never add up to a penalty.
    #[test]
    fn failures_in_separate_windows_do_not_add_up() {
        let b = SigFailBudget::s3();
        for w in 0..5u64 {
            for i in 0..19 {
                assert!(!b.failed(A, w * WINDOW_MS + i));
            }
        }
        assert!(!b.refused(A, 5 * WINDOW_MS));
    }

    /// The table is bounded: a full table drops spent entries first, and a new source finding no room is not tracked
    /// (never refused), while a tracked source keeps its count.
    #[test]
    fn a_full_table_tracks_no_new_source_and_refuses_none() {
        let b = SigFailBudget::new(2, 1_000, 1_000, 2);
        assert!(!b.failed(A, 0));
        assert!(!b.failed(B, 0));
        let c = SourceKey::V6Prefix64([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]);
        assert!(!b.failed(c, 10) && !b.failed(c, 11), "c finds no room");
        assert!(!b.refused(c, 12), "an untracked source is never refused");
        assert!(b.failed(A, 20), "a tracked source keeps its count");
        assert!(
            !b.failed(c, 2_000),
            "spent entries are dropped: c gets B's room"
        );
        assert!(b.failed(c, 2_001));
        assert!(b.refused(c, 2_002));
    }

    /// Only a failed signature or an unknown/revoked key counts; a transient or post-verification refusal does not.
    #[test]
    fn only_signature_and_credential_failures_count() {
        assert!(counts(s3_codes::S3_SIGNATURE_MISMATCH));
        assert!(counts(auz::AUZ_CREDENTIAL_UNKNOWN));
        assert!(counts(auz::AUZ_CREDENTIAL_REVOKED));
        assert!(!counts(auz::AUZ_TIME_UNTRUSTED));
        assert!(!counts(auz::AUZ_PRINCIPAL_INACTIVE));
        assert!(!counts(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE));
    }

    #[test]
    fn an_ipv6_source_is_keyed_by_its_64_prefix() {
        let mut a = [0u8; 16];
        a[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1]);
        let mut b = a;
        b[15] = 9;
        assert_eq!(
            source_key(&SourceAddr::V6(a, 1)),
            source_key(&SourceAddr::V6(b, 2))
        );
        assert_eq!(
            source_key(&SourceAddr::V4([192, 0, 2, 1], 9)),
            SourceKey::V4([192, 0, 2, 1])
        );
    }
}
