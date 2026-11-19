//! The worker's credit grants (SEAM-08 §3.9 `ReserveCredits`, §3.12; D36 D9-1 plan §2.4, §10, §10b): the
//! bookkeeping SEAM-08 owns, not SEAM-21 policy. One [`WorkerCredits`] per worker, shared by every session.
//!
//! - A grant is worker-issued and single use, with `grant_ttl_ms` 2 000 (SEAM-08 L840). It is keyed by
//!   (session, `request_id`, `route_attempt`), so "same request + attempt returns same grant" (SEAM-08 L664) never
//!   hands one session another session's grant.
//! - It is redeemable only on the session that reserved it, for its namespace, class, request and attempt
//!   (fail closed; for nv-stx8 to confirm, plan §10). A foreign grant answers exactly like an unknown one.
//! - At most [`MAX_LIVE_GRANTS`] grants live at this worker across all sessions (SEAM-08 L839: a credit is a slot "at
//!   that worker"). A full table declines and never evicts. An expired unused grant is reclaimed; a session's grants
//!   are released at its teardown ([`WorkerCredits::release_session`]).
//! - A redeemed grant is a [`GrantSlot`], "one admitted concurrent operation slot of its class at that worker"
//!   (SEAM-08 L860). It keeps its place in the bound while its admission is held and frees it when that drops: a GET,
//!   DELETE, upload, Complete or bucket operation holds it to its end; a PUT or UploadPart frees it once `PutExec`
//!   accepts it, before the body (review MED-1, open). Before, a consumed grant kept its place until its TTL ran out,
//!   so the bound counted requests started in the last 2 s, not operations running: 32 sessions of 8 MiB GETs (about
//!   110 a second) filled the 128 places and storage declined the rest (T1 dry run 5: 480 × 503 at c32).
//! - Only `Read` and `Write` are served. `Meta` (the §3.12 reserved share) and the peer classes are declined as
//!   ineligible, so no reserved share is ever spent here (INV-RPC-36, SEAM-21 INV-ADM-24).
//!
//! **D9-4 entry condition (plan §10b):** the bound is shared, so one session can hold every slot and decline the rest
//! until SEAM-21 §3.14 fair queues land. `ReserveCredits` is not served in D9-1, so nothing is exposed yet; D9-4 must
//! not wire it without a per-session sub-cap or the SEAM-21 policy.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_types::scope::NamespaceScope;

/// SEAM-08 `credits.grant_ttl_ms` default (L840).
pub(crate) const GRANT_TTL: Duration = Duration::from_millis(2_000);
/// The worker-wide bound on live grants until SEAM-21 §3.14 credit policy replaces it (plan §10). D9-4c PILOT: 128, for
/// the lb's exec pool of up to 32 sessions.
pub(crate) const MAX_LIVE_GRANTS: usize = 128;

/// One session's handle into the shared table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SessionId(u64);

/// The credit classes this worker serves (SEAM-08 §3.28 `op_class`: 1 `READ`, 2 `WRITE`, 3 `META`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreditClass {
    /// `op_class` 1.
    Read,
    /// `op_class` 2.
    Write,
}

impl CreditClass {
    /// The class of an `op_class` code; `None` for `META` and every other code, which are declined as ineligible.
    pub(crate) fn from_op_class(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            // SEAM-08 INV-RPC-36: the Meta share stays reserved; it is never spent through this table
            _ => None,
        }
    }
}

/// Why a reservation was declined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decline {
    /// `DECLINED_OVERLOAD`: the worker-wide table is full, or the (request, attempt) already holds another grant.
    Overload,
    /// `DECLINED_INELIGIBLE`: a class this worker does not serve.
    Ineligible,
}

/// Why the table refused a reservation or a redemption, with its occupancy at that moment. Diagnostic only: the caller
/// logs it (operator log, never the wire), and it decides nothing; every refusal answers exactly as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CreditMiss {
    /// The rule that refused: `unknown_grant`, `other_session`, `consumed`, `expired`, `terms.class`, `terms.scope`,
    /// `terms.request` (a redemption); `key_other_terms`, `key_consumed`, `table_full`, `ttl_overflow`,
    /// `grant_ids_spent` (a reservation); `table_poisoned`, `no_session` (either).
    pub(crate) why: &'static str,
    /// The refused grant's own class, when a grant was found for the id or key.
    pub(crate) grant_class: Option<CreditClass>,
    /// Redeemed grants whose operations still run (each holds a slot until it ends).
    pub(crate) running: usize,
    /// Unused grants still within their TTL.
    pub(crate) unused: usize,
    /// The table's bound on live grants ([`MAX_LIVE_GRANTS`] in a product).
    pub(crate) capacity: usize,
}

/// A declined reservation: the answer ([`Decline`]) and the diagnostic ([`CreditMiss`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Declined {
    /// What the caller answers.
    pub(crate) decline: Decline,
    /// Why, for the log.
    pub(crate) miss: CreditMiss,
}

/// The term a found grant differs in (class first, then scope, then request and attempt).
fn terms_miss(have: &GrantFor, want: &GrantFor) -> &'static str {
    if have.class != want.class {
        "terms.class"
    } else if have.scope != want.scope {
        "terms.scope"
    } else {
        "terms.request"
    }
}

/// A grant as `CreditGrant` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    /// Never 0.
    pub(crate) grant_id: u64,
    /// The lifetime it was issued with.
    pub(crate) ttl_ms: u32,
}

/// What a grant is for: the reservation's request and the redemption must name the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GrantFor {
    /// The envelope's tenant and namespace.
    pub(crate) scope: NamespaceScope,
    /// The class.
    pub(crate) class: CreditClass,
    /// `RequestIds.request_id`.
    pub(crate) request_id: [u8; 16],
    /// `RequestIds.route_attempt`.
    pub(crate) route_attempt: u32,
}

#[derive(Debug)]
struct Entry {
    session: SessionId,
    what: GrantFor,
    issued: Grant,
    expires: Instant,
    consumed: bool,
}

#[derive(Debug)]
struct State {
    next_grant: u64,
    next_session: u64,
    grants: HashMap<u64, Entry>,
}

/// The worker's grant table (see the module documentation).
#[derive(Debug)]
pub(crate) struct WorkerCredits {
    capacity: usize,
    ttl: Duration,
    state: Mutex<State>,
}

impl WorkerCredits {
    /// A table for at most `capacity` live grants, each living `ttl` (at most `u32::MAX` ms).
    pub(crate) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            state: Mutex::new(State {
                next_grant: 1,
                next_session: 1,
                grants: HashMap::new(),
            }),
        }
    }

    /// The default table: [`MAX_LIVE_GRANTS`] grants of [`GRANT_TTL`].
    pub(crate) fn standard() -> Self {
        Self::new(MAX_LIVE_GRANTS, GRANT_TTL)
    }

    // A poisoned lock means a panic mid-update: the table may be inconsistent, so every caller fails closed.
    fn lock(&self) -> Option<std::sync::MutexGuard<'_, State>> {
        self.state.lock().ok()
    }

    /// A new session's handle; `None` (no session) if the table is unusable or the counter is spent.
    pub(crate) fn open_session(&self) -> Option<SessionId> {
        let mut st = self.lock()?;
        let id = st.next_session;
        st.next_session = id.checked_add(1)?;
        Some(SessionId(id))
    }

    /// The table's occupancy at `now` with the rule `why` that refused (diagnostic only).
    fn miss(
        &self,
        st: &State,
        now: Instant,
        why: &'static str,
        grant_class: Option<CreditClass>,
    ) -> CreditMiss {
        let running = st.grants.values().filter(|e| e.consumed).count();
        let unused = st
            .grants
            .values()
            .filter(|e| !e.consumed && e.expires > now)
            .count();
        CreditMiss {
            why,
            grant_class,
            running,
            unused,
            capacity: self.capacity,
        }
    }

    /// A refusal with no table to read (a poisoned lock): no occupancy is known.
    fn poisoned(&self) -> CreditMiss {
        CreditMiss {
            why: "table_poisoned",
            grant_class: None,
            running: 0,
            unused: 0,
            capacity: self.capacity,
        }
    }

    /// A `DECLINED_OVERLOAD` reservation refused by rule `why`.
    fn over(
        &self,
        st: &State,
        now: Instant,
        why: &'static str,
        grant_class: Option<CreditClass>,
    ) -> Declined {
        Declined {
            decline: Decline::Overload,
            miss: self.miss(st, now, why, grant_class),
        }
    }

    /// The occupancy now, for a refusal decided outside the table (`why`, such as `no_session`). Diagnostic only.
    pub(crate) fn miss_now(&self, why: &'static str, now: Instant) -> CreditMiss {
        match self.lock() {
            Some(st) => self.miss(&st, now, why, None),
            None => CreditMiss {
                why,
                ..self.poisoned()
            },
        }
    }

    /// `ReserveCredits` (SEAM-08 §3.9): the same (session, request, attempt) gets the same grant back while it lives.
    /// Every decline is `Decline::Overload`, with the rule that refused in its [`CreditMiss`].
    pub(crate) fn reserve(
        &self,
        session: SessionId,
        what: GrantFor,
        now: Instant,
    ) -> Result<Grant, Declined> {
        let Some(mut st) = self.lock() else {
            return Err(Declined {
                decline: Decline::Overload,
                miss: self.poisoned(),
            });
        };
        // an unused grant expires and is reclaimed (SEAM-08 §3.12); a redeemed one is its operation's slot until the
        // operation ends ([`GrantSlot`])
        st.grants.retain(|_, e| e.consumed || e.expires > now);
        if let Some(e) = st.grants.values().find(|e| {
            e.session == session
                && e.what.request_id == what.request_id
                && e.what.route_attempt == what.route_attempt
        }) {
            // idempotent on (request, attempt), SEAM-08 §3.9; the same key with other terms is never a second grant
            return if e.what == what {
                Ok(e.issued)
            } else {
                Err(self.over(&st, now, "key_other_terms", Some(e.what.class)))
            };
        }
        // SEAM-08 INV-RPC-16: bounded; a full table declines and never evicts a live grant
        if st.grants.len() >= self.capacity {
            return Err(self.over(&st, now, "table_full", None));
        }
        let Ok(ttl_ms) = u32::try_from(self.ttl.as_millis()) else {
            return Err(self.over(&st, now, "ttl_overflow", None));
        };
        let Some(expires) = now.checked_add(self.ttl) else {
            return Err(self.over(&st, now, "ttl_overflow", None));
        };
        let grant_id = st.next_grant;
        let Some(next) = grant_id.checked_add(1) else {
            return Err(self.over(&st, now, "grant_ids_spent", None));
        };
        st.next_grant = next;
        let issued = Grant { grant_id, ttl_ms };
        st.grants.insert(
            grant_id,
            Entry {
                session,
                what,
                issued,
                expires,
                consumed: false,
            },
        );
        Ok(issued)
    }

    /// Consumes `grant_id` for a `Dispatch` (plan §3 check e): live, unconsumed, on this session, and for exactly
    /// these terms. Every failure answers the same on the wire, so a foreign grant reads like an unknown one; the
    /// [`CreditMiss`] names the rule for the operator log only.
    // SEAM-08 INV-RPC-09: credits are reserved at this worker before dispatch; a grant is single use
    pub(crate) fn redeem(
        &self,
        session: SessionId,
        grant_id: u64,
        what: GrantFor,
        now: Instant,
    ) -> Result<(), CreditMiss> {
        let Some(mut st) = self.lock() else {
            return Err(self.poisoned());
        };
        let refused = match st.grants.get_mut(&grant_id) {
            None => ("unknown_grant", None),
            Some(e) if e.session != session => ("other_session", None),
            Some(e) if e.consumed => ("consumed", Some(e.what.class)),
            Some(e) if e.expires <= now => ("expired", Some(e.what.class)),
            Some(e) if e.what != what => (terms_miss(&e.what, &what), Some(e.what.class)),
            Some(e) => {
                e.consumed = true;
                return Ok(());
            }
        };
        Err(self.miss(&st, now, refused.0, refused.1))
    }

    /// (OD-RPC-15 (b), feature bit 12) A `Dispatch` with `ReserveInline`: [`Self::reserve`] and [`Self::redeem`] in
    /// one step under the table's lock, so the entry is born consumed and no other caller can take it. The same bound
    /// as `reserve`. A repeated `Dispatch` of a live execution is the dedupe table's `Duplicate` (admission row 2)
    /// before this check; here a key (session, request, attempt) that already holds an unused grant with these terms
    /// adopts it (§3.9: reserve and dispatch are idempotent on the key), and any other entry on the key declines as
    /// `redeem` would, so one attempt never holds two slots.
    // SEAM-08 INV-RPC-09: the reservation is held before any execution; a decline starts none
    pub(crate) fn reserve_redeemed(
        &self,
        session: SessionId,
        what: GrantFor,
        now: Instant,
    ) -> Result<u64, Declined> {
        let Some(mut st) = self.lock() else {
            return Err(Declined {
                decline: Decline::Overload,
                miss: self.poisoned(),
            });
        };
        st.grants.retain(|_, e| e.consumed || e.expires > now);
        if let Some((&id, e)) = st.grants.iter_mut().find(|(_, e)| {
            e.session == session
                && e.what.request_id == what.request_id
                && e.what.route_attempt == what.route_attempt
        }) {
            if !e.consumed && e.what == what {
                e.consumed = true;
                return Ok(id);
            }
            let why = if e.consumed {
                "key_consumed"
            } else {
                "key_other_terms"
            };
            let class = e.what.class;
            return Err(self.over(&st, now, why, Some(class)));
        }
        // SEAM-08 INV-RPC-16: bounded; a full table declines and never evicts a live grant
        if st.grants.len() >= self.capacity {
            return Err(self.over(&st, now, "table_full", None));
        }
        let Ok(ttl_ms) = u32::try_from(self.ttl.as_millis()) else {
            return Err(self.over(&st, now, "ttl_overflow", None));
        };
        let Some(expires) = now.checked_add(self.ttl) else {
            return Err(self.over(&st, now, "ttl_overflow", None));
        };
        let grant_id = st.next_grant;
        let Some(next) = grant_id.checked_add(1) else {
            return Err(self.over(&st, now, "grant_ids_spent", None));
        };
        st.next_grant = next;
        st.grants.insert(
            grant_id,
            Entry {
                session,
                what,
                issued: Grant { grant_id, ttl_ms },
                expires,
                consumed: true,
            },
        );
        Ok(grant_id)
    }

    /// `ReleaseCredits`: returns this session's unused grant to the table; another session's grant is untouched.
    pub(crate) fn release(&self, session: SessionId, grant_id: u64) -> bool {
        let Some(mut st) = self.lock() else {
            return false;
        };
        if st
            .grants
            .get(&grant_id)
            .is_some_and(|e| e.session == session && !e.consumed)
        {
            st.grants.remove(&grant_id);
            return true;
        }
        false
    }

    /// Session teardown: every grant the session holds goes back to the shared bound (plan §10b).
    pub(crate) fn release_session(&self, session: SessionId) {
        if let Some(mut st) = self.lock() {
            st.grants.retain(|_, e| e.session != session);
        }
    }

    /// The end of a redeemed grant's operation: its slot goes back to the bound. Only this session's consumed grant
    /// is removed; an unused or another session's grant is untouched.
    fn retire(&self, session: SessionId, grant_id: u64) {
        if let Some(mut st) = self.lock()
            && st
                .grants
                .get(&grant_id)
                .is_some_and(|e| e.session == session && e.consumed)
        {
            st.grants.remove(&grant_id);
        }
    }

    /// Grants counted against the bound at `now`: unused ones until they expire, redeemed ones until their operation
    /// ends.
    pub(crate) fn live(&self, now: Instant) -> usize {
        self.lock().map_or(0, |st| {
            st.grants
                .values()
                .filter(|e| e.consumed || e.expires > now)
                .count()
        })
    }
}

/// A redeemed grant, held by its admission (SEAM-08 L860: one admitted concurrent operation slot). Dropping it frees
/// the slot (see the module documentation for when each kind drops it).
#[derive(Debug)]
pub(crate) struct GrantSlot {
    credits: Arc<WorkerCredits>,
    session: SessionId,
    grant_id: u64,
}

impl GrantSlot {
    /// Redeems `grant_id` ([`WorkerCredits::redeem`]); the rule that refused on every refusal.
    pub(crate) fn redeem(
        credits: &Arc<WorkerCredits>,
        session: SessionId,
        grant_id: u64,
        what: GrantFor,
        now: Instant,
    ) -> Result<Self, CreditMiss> {
        credits.redeem(session, grant_id, what, now)?;
        Ok(Self {
            credits: Arc::clone(credits),
            session,
            grant_id,
        })
    }

    /// Reserves and redeems in one step ([`WorkerCredits::reserve_redeemed`], OD-RPC-15 (b)); the rule that refused
    /// on a decline.
    pub(crate) fn reserve_inline(
        credits: &Arc<WorkerCredits>,
        session: SessionId,
        what: GrantFor,
        now: Instant,
    ) -> Result<Self, CreditMiss> {
        let grant_id = credits
            .reserve_redeemed(session, what, now)
            .map_err(|d| d.miss)?;
        Ok(Self {
            credits: Arc::clone(credits),
            session,
            grant_id,
        })
    }

    /// The grant's ID.
    pub(crate) fn id(&self) -> u64 {
        self.grant_id
    }
}

impl Drop for GrantSlot {
    fn drop(&mut self) {
        // SEAM-08 INV-RPC-16: the bound counts running operations, so a finished one returns its slot
        self.credits.retire(self.session, self.grant_id);
    }
}
