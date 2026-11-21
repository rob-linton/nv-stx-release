//! S4.32 slice S6r, the lost-rows census (SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P1-P8; the
//! XO's rulings of the same day): one node, the census owner, counts per namespace the RecordDirectory `0x22` rows that
//! no live node can serve, publishes the count as the gauge `nvstx_storage_lost_rows`, logs ONE ERROR per namespace
//! transition (raised, cleared) and sets the payload-free readiness advisory `protection_rows_lost` while any namespace
//! it counted has a lost row.
//!
//! - **What counts.** Only Protected and UnderProtected rows. A row has a live holder when any of its placements names a
//!   live node: it is safe. A plain row with none is LOST. An erasure-coded member row (every data and parity member is
//!   its own row with one placement) with none is remembered per stripe; after the scan each such stripe's descriptor
//!   is point-read once, in the same snapshot: more dead members than `m` makes each dead data member (index below
//!   `k`) LOST and each dead parity member counted in none of the three; at most `m` dead makes them safe
//!   (rebuildable). A descriptor that is absent, does not decode, names another stripe, or whose read fails makes that
//!   stripe's dead rows UNKNOWN, never lost and never safe.
//! - **Complete or nothing (P6).** One read snapshot under the kernel-minted `ProtectionCensus` scope, both
//!   RecordDirectory ranges to their end within [`CENSUS_MAX_ROWS`]. An open, page, cursor or deadline failure, a row
//!   whose state does not decode, or the bound reached with rows unread is [`Census::NoData`]: the namespace's last count
//!   stands, and 0 is never reported in place of a read.
//! - **Who counts.** Liveness is this node's own judgement of the members' MemberLease rows ([`LeaseWatch`]: a row is
//!   live only when seen to change within its TTL on this node's clock). Members are the ClusterMembership record's
//!   entries except Removed, Drained and Declared-api. Only a node that sees a strict majority of the members live
//!   (itself included) counts, and of those only the lowest live NodeId (the owner): a minority node never counts and
//!   never raises an ERROR, and a node that is not the owner clears what it published. An unreadable record or lease
//!   row is no census this tick, never "all dead".
//! - **When.** Not every tick ([`Trigger`]): once when a member has been absent for `membership.release_after_ms`, then
//!   hourly while one stays absent, and once more when none is absent but a namespace still counts lost rows.
//!
//! LOST is a monitoring signal only. Read only: the census holds snapshots, no transaction, and logs counts and IDs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, ErrorCode, err, md};
use nv_stx_metadata::authority::{
    CensusPart, MAX_SCAN_READ, MetadataScope, ReadSnapshot, StripeDescriptorKey,
};
use nv_stx_metadata::records::cluster_membership::{ClusterMembership, MemberState};
use nv_stx_metadata::records::record_directory::{
    ProtectionState, RecordDirectoryEntry, StripeDescriptorBody,
};
use nv_stx_object_io::pipeline::get::SnapshotSource;
use nv_stx_types::context::ProtectionCensusGrant;
use nv_stx_types::id::{EcGroupId, NodeId};
use nv_stx_types::scope::NamespaceScope;

use super::member_clock::WindowClock;
use super::membership::{LeaseWatch, MembershipPort};
use super::outbox_scan::GrantLive;

/// The most raw RecordDirectory rows one namespace's census reads, both ranges together.
pub(crate) const CENSUS_MAX_ROWS: u64 = 1_000_000;
/// How often the census thread judges liveness and its trigger.
pub(crate) const TICK: Duration = Duration::from_secs(60);
/// How often the census runs again while a member stays absent.
pub(crate) const REPEAT_EVERY: Duration = Duration::from_secs(3600);
/// The deadline each namespace's grant is minted with (the kernel caps it at its own bound).
const GRANT_DEADLINE: Duration = Duration::from_secs(120);

// CT-TEL-20: the gauge field the census logs is a registered metric; removing or renaming its row fails this build
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::STORAGE_LOST_ROWS.name,
    "nvstx_storage_lost_rows"
));

/// One namespace's complete census.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Count {
    /// Rows no live node can serve and no stripe can rebuild.
    pub(crate) lost: u64,
    /// Dead member rows of a stripe whose descriptor could not be read: neither lost nor safe.
    pub(crate) unknown: u64,
    /// Rows with a live holder, and dead member rows their stripe can rebuild.
    pub(crate) safe: u64,
    /// Raw rows read.
    pub(crate) scanned: u64,
    /// The census snapshot's read timestamp.
    pub(crate) snapshot_ts: u64,
}

/// What one namespace's census answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Census {
    /// Every row was read.
    Count(Count),
    /// No complete census (P6): the code of the failure; the last count stands.
    NoData(ErrorCode),
}

/// The census of `grant`'s namespace against `live` (module docs), reading at most `max_rows` raw rows.
pub(crate) async fn census_namespace<S: SnapshotSource>(
    snaps: &S,
    grant: ProtectionCensusGrant,
    live: &BTreeSet<[u8; 16]>,
    max_rows: u64,
) -> Census {
    // SEAM-03 INV-MD-02: the census reads only under the kernel's ProtectionCensus grant (P3, P4)
    let scope = MetadataScope::for_protection_census(grant);
    let mut snap = match snaps.open_snapshot(&scope).await {
        Ok(s) => s,
        Err(e) => return Census::NoData(e.code()),
    };
    let mut count = Count {
        snapshot_ts: snap.read_ts().store_version(),
        ..Count::default()
    };
    // each stripe with a dead member: the member index of each of its dead rows
    let mut stripes: BTreeMap<[u8; 16], Vec<u32>> = BTreeMap::new();
    for part in [CensusPart::Plain, CensusPart::Grouped] {
        let mut after = None;
        loop {
            let left = max_rows.saturating_sub(count.scanned);
            if left == 0 {
                // P6: an incomplete census is no census, never a partial count
                return Census::NoData(err::ERR_LIMIT_EXCEEDED);
            }
            let limit = u32::try_from(left.min(u64::from(MAX_SCAN_READ))).unwrap_or(MAX_SCAN_READ);
            let page = match snap.scan_directory_census(part, after.take(), limit).await {
                Ok(p) => p,
                Err(e) => return Census::NoData(e.code()),
            };
            count.scanned = count.scanned.saturating_add(u64::from(page.scanned));
            for (_, row) in &page.rows {
                match classify(&row.record, live) {
                    Ok(Row::Skipped) => {}
                    Ok(Row::Safe) => count.safe += 1,
                    Ok(Row::Lost) => count.lost += 1,
                    Ok(Row::Unknown) => count.unknown += 1,
                    Ok(Row::DeadMember { stripe, index }) => {
                        stripes.entry(stripe).or_default().push(index);
                    }
                    Err(code) => return Census::NoData(code),
                }
            }
            match page.next {
                Some(c) => after = Some(c),
                None => break,
            }
        }
    }
    // at most one descriptor read per stripe per snapshot, in the census snapshot itself (P8)
    for (stripe, dead) in &stripes {
        let n = u64::try_from(dead.len()).unwrap_or(u64::MAX);
        match stripe_shape(&mut snap, *stripe).await {
            Some((k, m)) => match rebuild(k, m, dead) {
                Rebuild::Safe => count.safe = count.safe.saturating_add(n),
                Rebuild::Lost(data) => count.lost = count.lost.saturating_add(data),
                Rebuild::Unknown => count.unknown = count.unknown.saturating_add(n),
            },
            None => count.unknown = count.unknown.saturating_add(n),
        }
    }
    Census::Count(count)
}

/// One row's verdict before its stripe is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    /// Not Protected nor UnderProtected.
    Skipped,
    Safe,
    Lost,
    Unknown,
    /// An erasure-coded member with no live holder.
    DeadMember {
        stripe: [u8; 16],
        index: u32,
    },
}

/// A row's verdict against `live`; `Err` (no census) for a state that does not decode.
fn classify(e: &RecordDirectoryEntry, live: &BTreeSet<[u8; 16]>) -> Result<Row, ErrorCode> {
    let state = e.state().map_err(|_| md::MD_VALUE_MALFORMED)?;
    if !matches!(
        state,
        ProtectionState::Protected | ProtectionState::UnderProtected
    ) {
        return Ok(Row::Skipped);
    }
    let held = e
        .placements
        .iter()
        .any(|p| <[u8; 16]>::try_from(p.node_id.as_slice()).is_ok_and(|n| live.contains(&n)));
    if held {
        return Ok(Row::Safe);
    }
    Ok(match &e.stripe {
        None => Row::Lost,
        Some(s) => match <[u8; 16]>::try_from(s.stripe_id.as_slice()) {
            Ok(stripe) => Row::DeadMember {
                stripe,
                index: s.member_index,
            },
            Err(_) => Row::Unknown,
        },
    })
}

/// `(k, m)` of `stripe`'s StripeDescriptor `0x25` row read in `snap`, decoded and checked by SEAM-04's own decoder;
/// `None` (the stripe's dead rows are unknown) when the row is absent, its read fails, it does not decode, or it
/// names another stripe.
async fn stripe_shape<Sn: ReadSnapshot>(snap: &mut Sn, stripe: [u8; 16]) -> Option<(u8, u8)> {
    let id = EcGroupId::from_bytes(stripe).ok()?;
    let body = match snap
        .get::<StripeDescriptorBody>(&StripeDescriptorKey { stripe: id })
        .await
    {
        Ok(Some(b)) => b,
        Ok(None) => {
            tracing::warn!(
                "storage: lost-rows census: a stripe with dead members has no descriptor; its rows are unknown"
            );
            return None;
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "storage: lost-rows census: a stripe descriptor was not read; its rows are unknown");
            return None;
        }
    };
    // SEAM-04 INV-PF-04: SEAM-04's strict decoder (CRC, then every field rule), never a local re-parse; v1 or v2
    // (nv-stx-6e's P9, as amended 22 Nov). SEAM-04 §3.12: a sealed stripe's v2 tag is deliberately UNCHECKED here, as
    // the reclaimer's stripe_parity reads it: the tag guards the read path, which hands out bytes, and this census
    // returns no payload and its count drives no action (P7). P9d: the decoded m and member list never leave this
    // function's answer (k, m): no export, no log of the descriptor bytes, no reuse by repair or reclaim
    // SEAM-03 INV-MD-02: the descriptor was read by a 0x25 point get under the ProtectionCensus scope (P8)
    let Ok((d, _tag)) =
        nv_stx_format::stripe::decode_stripe_descriptor_authenticated(body.record.as_bytes())
    else {
        tracing::warn!(
            "storage: lost-rows census: a stripe descriptor does not decode; its rows are unknown"
        );
        return None;
    };
    if d.stripe_id != stripe {
        tracing::warn!(
            "storage: lost-rows census: a stripe descriptor names another stripe; its rows are unknown"
        );
        return None;
    }
    Some((d.k, d.m))
}

/// A stripe's dead rows, by its shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rebuild {
    /// At most `m` members dead: every dead row is rebuildable.
    Safe,
    /// More than `m` dead: this many dead data rows are lost (dead parity rows count nowhere).
    Lost(u64),
    /// A dead row's member index is outside `k + m`.
    Unknown,
}

fn rebuild(k: u8, m: u8, dead: &[u32]) -> Rebuild {
    let width = u32::from(k) + u32::from(m);
    if dead.iter().any(|i| *i >= width) {
        return Rebuild::Unknown;
    }
    let members: BTreeSet<u32> = dead.iter().copied().collect();
    if members.len() <= usize::from(m) {
        return Rebuild::Safe;
    }
    Rebuild::Lost(
        u64::try_from(dead.iter().filter(|i| **i < u32::from(k)).count()).unwrap_or(u64::MAX),
    )
}

/// The cluster as this node judges it on one tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct View {
    /// The members that count toward the cluster, this node included.
    pub(crate) members: BTreeSet<[u8; 16]>,
    /// This node and the members whose lease is live.
    pub(crate) live: BTreeSet<[u8; 16]>,
}

impl View {
    /// The members not live.
    pub(crate) fn absent(&self) -> BTreeSet<[u8; 16]> {
        self.members.difference(&self.live).copied().collect()
    }
}

/// The members of `rec` that count toward the cluster: every entry but Removed, Drained and Declared-api (an unknown
/// state counts: fail closed toward a smaller majority).
pub(crate) fn counted_members(rec: &ClusterMembership) -> BTreeSet<[u8; 16]> {
    rec.members
        .iter()
        .filter(|m| {
            !matches!(
                m.member_state(),
                MemberState::Removed | MemberState::Drained | MemberState::DeclaredApi
            )
        })
        .filter_map(|m| <[u8; 16]>::try_from(m.node.as_slice()).ok())
        .collect()
}

/// The view of `own` over `members` with `lease_live` the members whose lease this node saw live.
pub(crate) fn view(
    own: [u8; 16],
    members: &BTreeSet<[u8; 16]>,
    lease_live: &BTreeSet<[u8; 16]>,
) -> View {
    let mut members = members.clone();
    members.insert(own);
    let mut live: BTreeSet<[u8; 16]> = lease_live.intersection(&members).copied().collect();
    live.insert(own);
    View { members, live }
}

/// What this node does on a tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// A strict majority is live and this node is its lowest NodeId: it counts.
    Owner,
    /// A strict majority is live and another live node is lower: it counts nothing.
    NotOwner,
    /// No strict majority is live (XO MAJOR): it counts nothing and raises nothing.
    Minority,
}

/// The role of `own` in `v`.
pub(crate) fn role(own: [u8; 16], v: &View) -> Role {
    if v.live.len().saturating_mul(2) <= v.members.len() {
        Role::Minority
    } else if v.live.first() == Some(&own) {
        Role::Owner
    } else {
        Role::NotOwner
    }
}

/// When the owner runs the census (module docs), on this node's monotonic clock.
#[derive(Debug, Default)]
pub(crate) struct Trigger {
    /// Each absent member and when this node first saw it absent.
    absent: BTreeMap<[u8; 16], Duration>,
    /// The members past the threshold a run has already answered.
    answered: BTreeSet<[u8; 16]>,
    last_run: Option<Duration>,
    /// The run with no member absent and lost rows still counted is done.
    cleared: bool,
}

impl Trigger {
    /// Notes the members absent at `now`; `true` when the census runs now.
    pub(crate) fn due(
        &mut self,
        now: Duration,
        absent: &BTreeSet<[u8; 16]>,
        any_lost: bool,
        absent_after: Duration,
        every: Duration,
    ) -> bool {
        self.absent.retain(|n, _| absent.contains(n));
        self.answered.retain(|n| absent.contains(n));
        for n in absent {
            self.absent.entry(*n).or_insert(now);
        }
        let over: BTreeSet<[u8; 16]> = self
            .absent
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= absent_after)
            .map(|(n, _)| *n)
            .collect();
        if !over.is_empty() {
            self.cleared = false;
            let crossed = over.iter().any(|n| !self.answered.contains(n));
            let hourly = self
                .last_run
                .is_some_and(|t| now.saturating_sub(t) >= every);
            if crossed || hourly {
                self.answered.extend(over);
                self.last_run = Some(now);
                return true;
            }
            return false;
        }
        if absent.is_empty() && any_lost && !self.cleared {
            self.cleared = true;
            self.last_run = Some(now);
            return true;
        }
        false
    }

    /// Forgets every run (this node stopped being the owner), keeping when each member went absent.
    pub(crate) fn forget_runs(&mut self) {
        self.answered.clear();
        self.last_run = None;
        self.cleared = false;
    }
}

/// What the census reports; each is one log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// ERROR: a namespace went from no lost row (or never counted) to some.
    Raised(NamespaceScope, Count),
    /// ERROR: a namespace's lost rows went back to none.
    Cleared(NamespaceScope, Count),
    /// WARN when `unknown` is above 0, else INFO: its unknown count changed.
    UnknownChanged(NamespaceScope, Count),
    /// WARN: no complete census of the namespace; its last count stands.
    NoData(NamespaceScope, ErrorCode),
    /// WARN: this node entered the minority; it counts nothing.
    Minority,
    /// INFO: this node is the census owner.
    Owner,
    /// INFO: another node owns the census; this node's counts are forgotten.
    NotOwner,
}

/// A log line's level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Error,
    Warn,
    Info,
}

impl Event {
    pub(crate) fn level(&self) -> Level {
        match self {
            Self::Raised(..) | Self::Cleared(..) => Level::Error,
            Self::UnknownChanged(_, c) if c.unknown > 0 => Level::Warn,
            Self::NoData(..) | Self::Minority => Level::Warn,
            Self::UnknownChanged(..) | Self::Owner | Self::NotOwner => Level::Info,
        }
    }

    /// Logs the line.
    fn emit(&self) {
        match self {
            Self::Raised(ns, c) => tracing::error!(
                tenant = %ns.tenant,
                namespace = %ns.namespace,
                lost = c.lost,
                unknown = c.unknown,
                safe = c.safe,
                snapshot_ts = c.snapshot_ts,
                "storage: protection rows lost: rows of this namespace no live node can serve"
            ),
            Self::Cleared(ns, c) => tracing::error!(
                tenant = %ns.tenant,
                namespace = %ns.namespace,
                unknown = c.unknown,
                safe = c.safe,
                snapshot_ts = c.snapshot_ts,
                "storage: protection rows lost cleared"
            ),
            Self::UnknownChanged(ns, c) if c.unknown > 0 => tracing::warn!(
                tenant = %ns.tenant,
                namespace = %ns.namespace,
                unknown = c.unknown,
                snapshot_ts = c.snapshot_ts,
                "storage: lost-rows census: dead stripe members whose stripe could not be judged"
            ),
            Self::UnknownChanged(ns, c) => tracing::info!(
                tenant = %ns.tenant,
                namespace = %ns.namespace,
                snapshot_ts = c.snapshot_ts,
                "storage: lost-rows census: no dead stripe member is unjudged any more"
            ),
            Self::NoData(ns, code) => tracing::warn!(
                tenant = %ns.tenant,
                namespace = %ns.namespace,
                code = %code,
                "storage: lost-rows census: no complete census (NO DATA); the last count stands"
            ),
            Self::Minority => tracing::warn!(
                "storage: lost-rows census: this node sees no live majority of the members; it counts nothing"
            ),
            Self::Owner => {
                tracing::info!("storage: lost-rows census: this node is the census owner")
            }
            Self::NotOwner => tracing::info!(
                "storage: lost-rows census: another live node owns the census; this node's counts are cleared"
            ),
        }
    }
}

/// The last count of each namespace this node counted.
#[derive(Clone, Copy, Debug, Default)]
struct Last {
    lost: u64,
    unknown: u64,
}

/// The per-namespace transitions (module docs): one ERROR when lost rows appear, one when they clear.
#[derive(Debug, Default)]
pub(crate) struct Transitions(BTreeMap<NamespaceScope, Last>);

impl Transitions {
    /// The events of `ns`'s census `c`. NO DATA keeps the last count.
    pub(crate) fn note(&mut self, ns: NamespaceScope, c: &Census) -> Vec<Event> {
        let n = match c {
            Census::NoData(code) => return vec![Event::NoData(ns, *code)],
            Census::Count(n) => *n,
        };
        let was = self
            .0
            .insert(
                ns,
                Last {
                    lost: n.lost,
                    unknown: n.unknown,
                },
            )
            .unwrap_or_default();
        let mut out = Vec::new();
        if was.lost == 0 && n.lost > 0 {
            out.push(Event::Raised(ns, n));
        } else if was.lost > 0 && n.lost == 0 {
            out.push(Event::Cleared(ns, n));
        }
        if was.unknown != n.unknown {
            out.push(Event::UnknownChanged(ns, n));
        }
        out
    }

    /// Whether any namespace's last count has a lost row.
    pub(crate) fn any_lost(&self) -> bool {
        self.0.values().any(|l| l.lost > 0)
    }

    /// Forgets every count.
    pub(crate) fn forget(&mut self) {
        self.0.clear();
    }
}

/// The census's memory across ticks: one per process.
#[derive(Debug)]
pub(crate) struct LostRows {
    own: [u8; 16],
    /// The one lease watch, kept across ticks.
    watch: LeaseWatch,
    trigger: Trigger,
    states: Transitions,
    role: Option<Role>,
    absent_after: Duration,
    /// The advisory's flag.
    flag: Arc<AtomicBool>,
}

impl LostRows {
    pub(crate) fn new(own: [u8; 16], absent_after: Duration, flag: Arc<AtomicBool>) -> Self {
        Self {
            own,
            watch: LeaseWatch::default(),
            trigger: Trigger::default(),
            states: Transitions::default(),
            role: None,
            absent_after,
            flag,
        }
    }

    /// The members' liveness, from two reads of their lease rows `probe` apart (a lease renews well within its TTL, so
    /// a live holder's row changes between them); `None` (no census this tick) when the record or a lease read fails
    /// or there is no record.
    pub(crate) fn observe(
        &self,
        port: &dyn MembershipPort,
        clock: &dyn WindowClock,
        probe: Duration,
    ) -> Option<View> {
        let rec = match port.read() {
            Ok(Some((rec, _))) => rec,
            Ok(None) => return None,
            Err(e) => {
                tracing::debug!(code = %e.code(), "storage: lost-rows census: the membership was not read; no census this tick");
                return None;
            }
        };
        let members = counted_members(&rec);
        let subjects: Vec<NodeId> = members
            .iter()
            .filter(|n| **n != self.own)
            .filter_map(|n| NodeId::from_bytes(*n).ok())
            .collect();
        let mut lease_live = BTreeSet::new();
        if !subjects.is_empty() {
            for pass in 0..2 {
                if pass == 1 {
                    clock.sleep(probe);
                }
                let t = clock.now();
                match port.leases(&subjects) {
                    Ok(rows) if rows.len() == subjects.len() => {
                        lease_live = self.watch.observe(&subjects, &rows, t);
                    }
                    Ok(_) | Err(_) => {
                        tracing::debug!(
                            "storage: lost-rows census: the members' leases were not read; no census this tick"
                        );
                        return None;
                    }
                }
            }
        }
        Some(view(self.own, &members, &lease_live))
    }

    /// The tick's decision on `v` at `now`: `true` when this node runs the census now. A minority node and a node that
    /// is not the owner forget what they counted and clear the advisory; neither raises an ERROR.
    pub(crate) fn decide(&mut self, v: &View, now: Duration, events: &mut Vec<Event>) -> bool {
        let r = role(self.own, v);
        if self.role != Some(r) {
            self.role = Some(r);
            events.push(match r {
                Role::Owner => Event::Owner,
                Role::NotOwner => Event::NotOwner,
                Role::Minority => Event::Minority,
            });
        }
        let absent = v.absent();
        if r != Role::Owner {
            // the absence clock keeps running; the next owner's first run is not held back by this node's
            let _ = self
                .trigger
                .due(now, &absent, false, Duration::MAX, Duration::MAX);
            self.trigger.forget_runs();
            self.states.forget();
            self.flag.store(false, Ordering::Relaxed);
            return false;
        }
        self.trigger.due(
            now,
            &absent,
            self.states.any_lost(),
            self.absent_after,
            REPEAT_EVERY,
        )
    }

    /// One census of each of `namespaces` against `live`: the gauge after each counted namespace, the transitions'
    /// events, and the advisory flag after the last.
    // LOST is a monitoring signal only (SEAM-03 owner nv-stx-6e's P7): nothing in reclaim, GC, repair-skip or deletion
    // may act on this count, the gauge or the advisory without its own verified read
    pub(crate) async fn run<S: SnapshotSource>(
        &mut self,
        grants: &dyn GrantLive,
        snaps: &S,
        namespaces: &[NamespaceScope],
        live: &BTreeSet<[u8; 16]>,
        max_rows: u64,
        events: &mut Vec<Event>,
    ) {
        for ns in namespaces {
            let c = match mint(grants, *ns).await {
                Ok(grant) => census_namespace(snaps, grant, live, max_rows).await,
                Err(code) => Census::NoData(code),
            };
            if let Census::Count(n) = &c {
                tracing::info!(
                    nvstx_storage_lost_rows = n.lost,
                    tenant = %ns.tenant,
                    namespace = %ns.namespace,
                    unknown = n.unknown,
                    safe = n.safe,
                    scanned = n.scanned,
                    snapshot_ts = n.snapshot_ts,
                    live = live.len(),
                    "storage: lost-rows census"
                );
            }
            events.extend(self.states.note(*ns, &c));
        }
        self.flag.store(self.states.any_lost(), Ordering::Relaxed);
    }
}

/// The kernel's grant for `scope`, from its live view read now.
async fn mint(
    grants: &dyn GrantLive,
    scope: NamespaceScope,
) -> Result<ProtectionCensusGrant, ErrorCode> {
    let live = grants.live(scope).await.map_err(|e| e.code())?;
    nv_stx_kernel::authority::mint_protection_census_grant(
        &*live,
        &grants.local(),
        scope,
        Deadline::after(Instant::now(), GRANT_DEADLINE),
    )
    .map_err(|e| {
        tracing::warn!(namespace = %scope.namespace, refusal = ?e, "storage: lost-rows census: the kernel refused the grant");
        err::ERR_DEPENDENCY_UNAVAILABLE
    })
}

/// What the census thread runs over.
pub(crate) struct Host<S> {
    pub(crate) own: [u8; 16],
    pub(crate) port: Arc<dyn MembershipPort>,
    pub(crate) clock: Arc<dyn WindowClock>,
    pub(crate) grants: Box<dyn GrantLive>,
    pub(crate) snaps: S,
    /// The namespaces with an allocation on this node's pools.
    pub(crate) namespaces: Vec<NamespaceScope>,
    pub(crate) flag: Arc<AtomicBool>,
    /// `membership.release_after_ms`.
    pub(crate) absent_after: Duration,
    /// Below the lease TTL, above its renewal interval.
    pub(crate) probe: Duration,
    pub(crate) rt: tokio::runtime::Handle,
}

/// Starts the census thread (`nvstx-lost-rows`), one tick every [`TICK`] for the life of the process.
pub(crate) fn spawn<S: SnapshotSource>(host: Host<S>) {
    let spawned = std::thread::Builder::new()
        .name("nvstx-lost-rows".into())
        .spawn(move || {
            let mut census = LostRows::new(host.own, host.absent_after, Arc::clone(&host.flag));
            loop {
                host.clock.sleep(TICK);
                let Some(v) = census.observe(&*host.port, &*host.clock, host.probe) else {
                    continue;
                };
                let mut events = Vec::new();
                if census.decide(&v, host.clock.now(), &mut events) {
                    host.rt.block_on(census.run(
                        &*host.grants,
                        &host.snaps,
                        &host.namespaces,
                        &v.live,
                        CENSUS_MAX_ROWS,
                        &mut events,
                    ));
                }
                for e in &events {
                    e.emit();
                }
            }
        });
    if spawned.is_err() {
        tracing::error!(
            "storage: the lost-rows census thread did not start; no lost row is counted"
        );
    }
}

#[cfg(test)]
mod tests;
