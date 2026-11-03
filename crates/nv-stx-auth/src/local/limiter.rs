//! The login-attempt throttle `AttemptLimiter` (SEAM-14 §3.5.1, WP-D0-05 S3b; CT-AUZ-59 unit part).
//!
//! Two windows, exponential backoff, no hard lockout:
//! - per (account, source): the n-th counted failure, from the 5th on, sets a backoff of 2^(n − 5) s (1 s, 2 s,
//!   4 s, ...), capped at 900 s; a success from that pair resets it;
//! - per account, over remote sources only: from the 20th counted failure on, 2^(n − 20) s, capped at 900 s; a
//!   success never resets it, so the owner's login does not clear a distributed guesser's count.
//!
//! Both reset after 3,600 s with no counted failure. While a backoff is active an attempt is refused before any
//! credential check or hash permit with `AUZ_RATE_LIMITED` and the whole seconds until the later backoff ends; a
//! refused attempt is neither counted nor extends the backoff.
//!
//! The account key is computed the same way whether or not the account exists, so the throttle is no existence oracle
//! (INV-AUZ-41). It is held only as HMAC-SHA-256 under a random per-instance key; no login name or source is stored.
//! State lives in memory on the monotonic clock: it needs no trusted time, is never persisted, and a restart clears it.
//! An attempt over `agent.mgmt.local` is checked only against its own (account, uid) window, so a remote flood never
//! blocks a node-local or break-glass login. A recovery login is throttled only per (recovery key, source).
//!
//! The limiter returns [`ThrottleEvent`]s for the broker to emit as `mgt.session.login_throttled` (§3.21).

use core::fmt;
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_types::id::RealmId;
use nv_stx_types::principal::AuthorityScope;
use zeroize::Zeroizing;

use crate::AuthError;

/// Counted failures per (account, source) before the first backoff: the 5th sets 1 s (§3.5.1).
pub const PAIR_FREE: u32 = 5;
/// Counted failures per account over remote sources before the first backoff: the 20th sets 1 s (§3.5.1).
pub const ACCOUNT_FREE: u32 = 20;
/// The backoff cap in seconds (§3.5.1).
pub const BACKOFF_CAP_S: u32 = 900;
/// Seconds with no counted failure after which a window resets (§3.5.1).
pub const IDLE_RESET_S: u64 = 3_600;
/// Entries per window per limiter (§3.5.1 "Table bound").
pub const TABLE_BOUND: usize = 16_384;
/// The longest accepted encoded source key, in bytes. An encoded SEAM-21 `SourceKey` is far smaller; the bound keeps
/// every returned event small.
pub const MAX_SOURCE_LEN: usize = 64;
/// The mechanism name of local password login (`POST /v1/auth/sessions`, `mechanism: "local"`; §3.5).
pub const MECHANISM_LOCAL: &str = "local";

const DOMAIN: &[u8] = b"nv-stx/login-throttle/v1";
const TAG_ACCOUNT: u8 = 1;
const TAG_RECOVERY: u8 = 2;
const TAG_PAIR: u8 = 3;

/// The connection an attempt arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginChannel {
    /// Management TLS, the console channel or any other remote path.
    Remote,
    /// `agent.mgmt.local` (SEAM-12 0x0002); the source is the caller's `SourceKey::UnixUid` from `SO_PEERCRED`.
    LocalSocket,
}

/// The account an attempt names, exactly as submitted (§3.5.1 "Account key").
#[derive(Clone, Copy)]
pub struct AccountKey<'a> {
    /// The authority the login is for.
    pub authority: AuthorityScope,
    /// The pinned realm.
    pub realm: RealmId,
    /// The selected mechanism ([`MECHANISM_LOCAL`] for a local password).
    pub mechanism: &'a str,
    /// The normalized login identifier as submitted; never looked up here.
    pub login: &'a str,
}

impl fmt::Debug for AccountKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKey")
            .field("authority", &self.authority.wire_value())
            .field("mechanism", &self.mechanism)
            .finish_non_exhaustive()
    }
}

/// What an attempt is throttled by.
#[derive(Clone, Copy, Debug)]
pub enum Subject<'a> {
    /// A password or provider login of an account.
    Account(AccountKey<'a>),
    /// A recovery challenge-response login (§3.19, OD-AUZ-23), keyed by its recovery key.
    Recovery {
        /// The recovery key's identifier.
        key_id: &'a [u8],
    },
}

/// One login attempt, as the throttle sees it.
#[derive(Clone, Copy, Debug)]
pub struct Attempt<'a> {
    subject: Subject<'a>,
    source: &'a [u8],
    channel: LoginChannel,
}

impl<'a> Attempt<'a> {
    /// An account login from `source` (the encoded SEAM-21 `SourceKey` of the connection) over `channel`.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] if `source` is empty or longer than [`MAX_SOURCE_LEN`].
    pub fn account(
        key: AccountKey<'a>,
        source: &'a [u8],
        channel: LoginChannel,
    ) -> Result<Self, AuthError> {
        Self::new(Subject::Account(key), source, channel)
    }

    /// A recovery login from `source`.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] if `source` is empty or longer than [`MAX_SOURCE_LEN`].
    pub fn recovery(
        key_id: &'a [u8],
        source: &'a [u8],
        channel: LoginChannel,
    ) -> Result<Self, AuthError> {
        Self::new(Subject::Recovery { key_id }, source, channel)
    }

    fn new(
        subject: Subject<'a>,
        source: &'a [u8],
        channel: LoginChannel,
    ) -> Result<Self, AuthError> {
        if source.is_empty() || source.len() > MAX_SOURCE_LEN {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self {
            subject,
            source,
            channel,
        })
    }

    /// The subject.
    pub const fn subject(&self) -> &Subject<'a> {
        &self.subject
    }

    /// The channel.
    pub const fn channel(&self) -> LoginChannel {
        self.channel
    }
}

/// A backoff is active: answer `AUZ_RATE_LIMITED` with `Retry-After: retry_after_s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Throttled {
    /// Whole seconds until the later active backoff ends (at least 1).
    pub retry_after_s: u32,
}

impl From<Throttled> for AuthError {
    fn from(t: Throttled) -> Self {
        Self::RateLimited {
            retry_after_s: t.retry_after_s,
        }
    }
}

/// Which window entered backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyClass {
    /// The per-account window (remote sources).
    Account,
    /// The per-(account, source) window.
    AccountSource,
    /// The per-(recovery key, source) window.
    RecoverySource,
}

/// A key entered a backoff period: the details of `mgt.session.login_throttled` (§3.5.1 "Audit"). It never carries
/// the login name, the secret or whether the account exists.
#[derive(Clone, PartialEq, Eq)]
pub struct ThrottleEvent {
    /// The authority's wire value; `None` for a recovery login.
    pub authority: Option<u16>,
    /// The realm; `None` for a recovery login.
    pub realm: Option<RealmId>,
    /// The mechanism; `None` for a recovery login.
    pub mechanism: Option<String>,
    /// The window.
    pub class: KeyClass,
    /// The per-instance keyed digest of the account key (or of the recovery key).
    pub key_digest: [u8; 32],
    /// Counted failures in the window.
    pub failures: u32,
    /// The backoff just set, in seconds.
    pub backoff_s: u32,
    /// The encoded `SourceKey` of the failure that set it.
    pub source: Vec<u8>,
    /// Attempts refused during the previous backoff period of this key.
    pub rejected_previous_period: u32,
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

impl fmt::Debug for ThrottleEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThrottleEvent")
            .field("authority", &self.authority)
            .field("mechanism", &self.mechanism)
            .field("class", &self.class)
            .field("key_digest", &hex(&self.key_digest))
            .field("failures", &self.failures)
            .field("backoff_s", &self.backoff_s)
            .field("source", &hex(&self.source))
            .field("rejected_previous_period", &self.rejected_previous_period)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
struct Entry {
    failures: u32,
    last_failure: Instant,
    backoff_until: Option<Instant>,
    rejected: u32,
}

struct Table {
    map: HashMap<[u8; 32], Entry>,
    bound: usize,
}

impl Table {
    fn new(bound: usize) -> Self {
        Self {
            map: HashMap::new(),
            bound,
        }
    }

    /// The live entry for `key`; an entry idle for [`IDLE_RESET_S`] or more is dropped (the window reset).
    fn live(&mut self, key: &[u8; 32], now: Instant) -> Option<&mut Entry> {
        let idle = self.map.get(key).is_some_and(|e| {
            now.saturating_duration_since(e.last_failure) >= Duration::from_secs(IDLE_RESET_S)
        });
        if idle {
            self.map.remove(key);
        }
        self.map.get_mut(key)
    }

    /// Counts a failure for `key` and returns its entry. A new key in a full table evicts the entry with the oldest
    /// last counted failure (§3.5.1 "Table bound").
    fn fail(&mut self, key: [u8; 32], now: Instant) -> &mut Entry {
        let fresh = Entry {
            failures: 0,
            last_failure: now,
            backoff_until: None,
            rejected: 0,
        };
        let present = self.live(&key, now).is_some();
        if !present && self.map.len() >= self.bound {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_failure)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.map.remove(&k);
            }
        }
        let e = self.map.entry(key).or_insert(fresh);
        e.failures = e.failures.saturating_add(1);
        e.last_failure = now;
        e
    }
}

/// The backoff after `failures` counted failures in a window with `free` free failures, if any: 2^(n − free) s from
/// the `free`-th failure on, capped at [`BACKOFF_CAP_S`].
const fn backoff_s(failures: u32, free: u32) -> Option<u32> {
    if failures < free {
        return None;
    }
    let e = failures - free;
    // 2^10 = 1,024 > 900: every larger exponent is the cap, so no shift can overflow
    if e >= 10 {
        Some(BACKOFF_CAP_S)
    } else {
        let s = 1u32 << e;
        Some(if s > BACKOFF_CAP_S { BACKOFF_CAP_S } else { s })
    }
}

/// Whole seconds from `now` until `until`, rounded up, at least 1.
fn ceil_secs(until: Instant, now: Instant) -> u32 {
    let d = until.saturating_duration_since(now);
    let s = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    u32::try_from(s.max(1)).unwrap_or(u32::MAX)
}

struct State {
    pair: Table,
    account: Table,
}

/// The broker's login-attempt throttle (SEAM-14 §3.5.1). One per broker instance; instances share no state.
pub struct AttemptLimiter {
    key: hmac::Key,
    state: Mutex<State>,
}

impl fmt::Debug for AttemptLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttemptLimiter").finish_non_exhaustive()
    }
}

/// The windows an attempt is checked against and counted in: `(class, table is pair, key, free failures)`.
type Windows = ([Option<(KeyClass, bool, [u8; 32], u32)>; 2], [u8; 32]);

impl AttemptLimiter {
    /// A limiter with a fresh random digest key and the §3.5.1 table bound.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the system random source fails.
    pub fn new() -> Result<Self, AuthError> {
        Self::with_bound(TABLE_BOUND)
    }

    fn with_bound(bound: usize) -> Result<Self, AuthError> {
        let mut k = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut k[..])
            .map_err(|_| AuthError::DependencyUnavailable)?;
        Ok(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &k[..]),
            state: Mutex::new(State {
                pair: Table::new(bound),
                account: Table::new(bound),
            }),
        })
    }

    fn digest(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(DOMAIN);
        for p in parts {
            // length-prefixed, so no two different inputs share an encoding
            let len = u32::try_from(p.len()).unwrap_or(u32::MAX);
            ctx.update(&len.to_be_bytes());
            ctx.update(p);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }

    fn subject_digest(&self, s: &Subject<'_>) -> [u8; 32] {
        match s {
            Subject::Account(k) => {
                let authority_id: &[u8; 16] = match &k.authority {
                    AuthorityScope::Node(id) => id.as_bytes(),
                    AuthorityScope::Cluster(id) => id.as_bytes(),
                    AuthorityScope::Console(id) => id.as_bytes(),
                };
                self.digest(&[
                    &[TAG_ACCOUNT],
                    &k.authority.wire_value().to_be_bytes(),
                    authority_id,
                    k.realm.as_bytes(),
                    k.mechanism.as_bytes(),
                    k.login.as_bytes(),
                ])
            }
            Subject::Recovery { key_id } => self.digest(&[&[TAG_RECOVERY], key_id]),
        }
    }

    /// The windows that apply to `a`, and its subject digest.
    fn windows(&self, a: &Attempt<'_>) -> Windows {
        let subject = self.subject_digest(&a.subject);
        let pair = self.digest(&[&[TAG_PAIR], &subject, a.source]);
        match (a.subject, a.channel) {
            // SEAM-14 INV-AUZ-41: bounded rate limits; a remote attempt fills both windows (§3.5.1)
            (Subject::Account(_), LoginChannel::Remote) => (
                [
                    Some((KeyClass::AccountSource, true, pair, PAIR_FREE)),
                    Some((KeyClass::Account, false, subject, ACCOUNT_FREE)),
                ],
                subject,
            ),
            // SEAM-14 INV-AUZ-02: `agent.mgmt.local` sees only its own (account, uid) window, so node-local and
            // break-glass login stay usable during a remote flood (§3.5.1)
            (Subject::Account(_), LoginChannel::LocalSocket) => (
                [Some((KeyClass::AccountSource, true, pair, PAIR_FREE)), None],
                subject,
            ),
            // SEAM-14 INV-AUZ-02: recovery is throttled only per (recovery key, source), never per account (§3.5.1)
            (Subject::Recovery { .. }, _) => (
                [
                    Some((KeyClass::RecoverySource, true, pair, PAIR_FREE)),
                    None,
                ],
                subject,
            ),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // every update is a few plain assignments, so a poisoned table is still consistent; recovering it keeps a
        // panic elsewhere from refusing every login (no hard lockout)
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks `a` before any credential check or hash permit. It never creates an entry.
    ///
    /// # Errors
    /// [`Throttled`] with the whole seconds until the later active backoff ends; the refusal is counted only for the
    /// next audit event, never as a failure.
    pub fn check(&self, a: &Attempt<'_>, now: Instant) -> Result<(), Throttled> {
        let (windows, _) = self.windows(a);
        let mut st = self.lock();
        let mut until: Option<Instant> = None;
        for (_, is_pair, key, _) in windows.into_iter().flatten() {
            let table = if is_pair {
                &mut st.pair
            } else {
                &mut st.account
            };
            if let Some(e) = table.live(&key, now)
                && let Some(b) = e.backoff_until
                && b > now
            {
                e.rejected = e.rejected.saturating_add(1);
                until = Some(until.map_or(b, |u| u.max(b)));
            }
        }
        match until {
            Some(b) => Err(Throttled {
                retry_after_s: ceil_secs(b, now),
            }),
            None => Ok(()),
        }
    }

    /// Counts a failed credential-bearing step (§3.5.1 "What is counted") in every window that applies, and returns
    /// one event per window that entered a new backoff period.
    pub fn record_failure(&self, a: &Attempt<'_>, now: Instant) -> Vec<ThrottleEvent> {
        let (windows, subject) = self.windows(a);
        let mut st = self.lock();
        let mut events = Vec::new();
        for (class, is_pair, key, free) in windows.into_iter().flatten() {
            let table = if is_pair {
                &mut st.pair
            } else {
                &mut st.account
            };
            let e = table.fail(key, now);
            if let Some(s) = backoff_s(e.failures, free) {
                e.backoff_until = Some(now + Duration::from_secs(u64::from(s)));
                let rejected = core::mem::take(&mut e.rejected);
                let (authority, realm, mechanism) = match a.subject {
                    Subject::Account(k) => (
                        Some(k.authority.wire_value()),
                        Some(k.realm),
                        Some(k.mechanism.to_owned()),
                    ),
                    Subject::Recovery { .. } => (None, None, None),
                };
                events.push(ThrottleEvent {
                    authority,
                    realm,
                    mechanism,
                    class,
                    key_digest: subject,
                    failures: e.failures,
                    backoff_s: s,
                    source: a.source.to_vec(),
                    rejected_previous_period: rejected,
                });
            }
        }
        events
    }

    /// A successful login from `a`'s source: resets its (account, source) window only. The per-account window is
    /// never reset by a success (§3.5.1).
    pub fn record_success(&self, a: &Attempt<'_>, now: Instant) {
        let _ = now;
        let (windows, _) = self.windows(a);
        let mut st = self.lock();
        for (_, is_pair, key, _) in windows.into_iter().flatten() {
            if is_pair {
                st.pair.map.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11

    use super::*;

    fn key(login: &str) -> AccountKey<'_> {
        AccountKey {
            authority: AuthorityScope::Node(nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap()),
            realm: RealmId::from_bytes([1; 16]).unwrap(),
            mechanism: MECHANISM_LOCAL,
            login,
        }
    }

    #[test]
    fn backoff_follows_the_section_3_5_1_sequence() {
        // the numbers are typed from SEAM-14 §3.5.1, not read from the constants above
        assert_eq!(backoff_s(4, 5), None);
        assert_eq!(backoff_s(5, 5), Some(1));
        assert_eq!(backoff_s(6, 5), Some(2));
        assert_eq!(backoff_s(14, 5), Some(512));
        assert_eq!(backoff_s(15, 5), Some(900));
        assert_eq!(backoff_s(u32::MAX, 5), Some(900));
        assert_eq!(backoff_s(19, 20), None);
        assert_eq!(backoff_s(20, 20), Some(1));
    }

    #[test]
    fn a_full_table_evicts_the_oldest_last_failure() {
        let lim = AttemptLimiter::with_bound(3).unwrap();
        let t0 = Instant::now();
        let names = ["a1", "a2", "a3", "a4"];
        let attempt =
            |n: &'static str| Attempt::account(key(n), b"src", LoginChannel::LocalSocket).unwrap();
        // a1 is the oldest; a2 and a3 newer; a1 failed 5 times, so it is in backoff
        for _ in 0..5 {
            let _ = lim.record_failure(&attempt(names[0]), t0);
        }
        let _ = lim.record_failure(&attempt(names[1]), t0 + Duration::from_millis(10));
        let _ = lim.record_failure(&attempt(names[2]), t0 + Duration::from_millis(20));
        assert!(
            lim.check(&attempt(names[0]), t0 + Duration::from_millis(30))
                .is_err()
        );
        // a4 fills the table: a1 (oldest last failure) is evicted, a2 and a3 stay
        let _ = lim.record_failure(&attempt(names[3]), t0 + Duration::from_millis(40));
        assert_eq!(lim.lock().pair.map.len(), 3);
        assert!(
            lim.check(&attempt(names[0]), t0 + Duration::from_millis(50))
                .is_ok()
        );
        // a2 is still counted: four more failures put it in backoff (its first failure was kept)
        for _ in 0..4 {
            let _ = lim.record_failure(&attempt(names[1]), t0 + Duration::from_millis(60));
        }
        assert!(
            lim.check(&attempt(names[1]), t0 + Duration::from_millis(70))
                .is_err()
        );
    }
}
