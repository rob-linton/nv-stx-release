//! The namespace metrics pull over the SCC (S4.22 task 2 slice 1b; SEAM-17 §3.21.1 `ScMessage.body` tags 12/13, owner
//! ruling R9 of 16 November 2026; SEAM-18 §3.11 plane P3, scope `Namespace`).
//!
//! - **Messages.** `NamespaceMetricsQuery` (agent → nv-stx-lb: `request_id`, `part`, `snapshot_id`) and
//!   `NamespaceMetricsReport` (lb → agent: `request_id`, `snapshot_id`, `part`, `last`, `total_families`, `epoch`,
//!   `series_dropped`, `families`, `families_left_out`, `samples_left_out`, `unrecorded`). A family travels as SEAM-18's telemetry-channel shape
//!   (`nv_stx_telemetry::export::channel::FamilyValue`) beside its namespace's canonical ID text ([`NamespaceFamily`]).
//! - **Pull on demand.** Part 0 carries `snapshot_id` 0: the lb takes one snapshot, packs it ([`pack_reports`]), answers
//!   part 0 with a non-zero `snapshot_id` and keeps the packed parts as session state; the agent then asks parts 1, 2,
//!   … with that `snapshot_id` until the part marked `last`. The agent ([`NsMetricsAssembler`]) abandons the fetch when
//!   a report's `request_id`, part number, `snapshot_id`, `epoch`, `series_dropped`, `total_families`,
//!   `families_left_out`, `samples_left_out` or `unrecorded` is not the expected one.
//! - **Paging.** Each report is packed to at most [`PACK_TARGET_BYTES`] (under the 64 KiB packet bound). A family too
//!   large for one report continues in the next: an entry with the same namespace and name as the one before it is a
//!   continuation and the agent appends its samples. `total_families` counts the distinct families of the snapshot.
//! - **Bounds.** Per snapshot at most [`MAX_REPORT_FAMILIES`] families (every packed family carries at least one
//!   sample, so the sample bound already bounds memory; one family per namespace passes the telemetry channel's
//!   1,024), `MAX_SAMPLES` samples per family (the telemetry channel's), [`MAX_REPORT_SAMPLES`] samples in all and
//!   [`MAX_REPORT_PARTS`] parts; the lb leaves the excess out and says how much ([`Packed`]), the agent refuses a report
//!   set over any of them.
//! - **Fail closed on a cut** (XO MAJOR, #2669 review M1; owner ruling R22). Every part carries the snapshot's
//!   `families_left_out` and `samples_left_out` ([`Packed`]); when either is non-zero the agent abandons the fetch
//!   ([`NsMetricsRefusal::Incomplete`]), so a namespace cut from the snapshot is never read as one without traffic.
//! - **Registry.** The agent rebuilds every family from the registry (`decode_family`): an unregistered name, a metric
//!   not exported at namespace scope, an undeclared label key or a wrong value kind refuses the report; so does a
//!   namespace that is not a canonical ID, and a family that would not render in its own namespace's scope (SEAM-18
//!   INV-TEL-09, INV-TEL-47).
//!
//! No I/O here.

use core::fmt;
use std::collections::BTreeMap;

use nv_stx_telemetry::export::channel::{
    BodyError, FamilyValue, MAX_SAMPLES, SampleValue, decode_family, encode_family,
};
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, RenderError, render};
use nv_stx_types::id::NamespaceId;
use prost::Message as _;
use prost::encoding::encoded_len_varint;

use super::{ScBody, SccSession, SccTransport, decode_packet, encode_packet, may_query_ns_metrics};

/// The size one report is packed to (the packet bound is 64 KiB; the rest is headroom).
pub const PACK_TARGET_BYTES: usize = 56 * 1024;
/// The most parts one snapshot takes.
pub const MAX_REPORT_PARTS: u32 = 512;
/// The most samples one snapshot carries in all (the lb recorder's total series cap).
pub const MAX_REPORT_SAMPLES: usize = 65_536;
/// The most families one snapshot carries: every packed family carries at least one sample, so the sample bound already
/// bounds memory (owner ruling R22; module docs "Bounds").
pub const MAX_REPORT_FAMILIES: usize = MAX_REPORT_SAMPLES;
/// `request_id` length (SEAM-02 `RequestId`, raw).
const REQUEST_ID_LEN: usize = 16;
/// An upper bound on a report's bytes besides its families, with the `ScMessage` envelope: a 16-byte `request_id`, the
/// varints at their longest and `last`.
const HEADER_MAX: usize = 128;

/// One part of a namespace metrics pull, agent → nv-stx-lb.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceMetricsQuery {
    /// 16 raw bytes, not all zero, the same in every part of one fetch; echoed in each report.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The part asked for, from 0.
    #[prost(uint32, tag = "2")]
    pub part: u32,
    /// 0 for part 0 (take a new snapshot); the snapshot's ID, from part 0's report, for every later part.
    #[prost(uint64, tag = "3")]
    pub snapshot_id: u64,
}

/// One family of one namespace in a report.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct NamespaceFamily {
    /// The namespace's canonical ID text.
    #[prost(string, tag = "1")]
    pub namespace: String,
    /// The family (or, after an entry of the same namespace and name, its next samples).
    #[prost(message, optional, tag = "2")]
    pub family: Option<FamilyValue>,
}

/// One part of the lb's namespace metrics snapshot, nv-stx-lb → agent.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct NamespaceMetricsReport {
    /// The query's `request_id`.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The snapshot's ID: non-zero, the same in every part.
    #[prost(uint64, tag = "2")]
    pub snapshot_id: u64,
    /// This part's number, from 0.
    #[prost(uint32, tag = "3")]
    pub part: u32,
    /// Set on the snapshot's final part.
    #[prost(bool, tag = "4")]
    pub last: bool,
    /// The snapshot's distinct families, in all parts.
    #[prost(uint32, tag = "5")]
    pub total_families: u32,
    /// The lb recorder's process-start nonce: a new epoch is a new series (SEAM-18 §3.23 `rate()`).
    #[prost(uint64, tag = "6")]
    pub epoch: u64,
    /// Points the lb recorder dropped since its start at its total series cap.
    #[prost(uint64, tag = "7")]
    pub series_dropped: u64,
    /// This part's families.
    #[prost(message, repeated, tag = "8")]
    pub families: Vec<NamespaceFamily>,
    /// Families the lb left out of the snapshot past its bounds ([`Packed`]), the same in every part; non-zero
    /// abandons the fetch ([`NsMetricsRefusal::Incomplete`]).
    #[prost(uint64, tag = "9")]
    pub families_left_out: u64,
    /// Samples the lb left out of the snapshot past its bounds ([`Packed`]), the same in every part; non-zero abandons
    /// the fetch ([`NsMetricsRefusal::Incomplete`]).
    #[prost(uint64, tag = "10")]
    pub samples_left_out: u64,
    /// Requests the lb recorder could not record since its start because it held its namespace limit; the same in
    /// every part.
    #[prost(uint64, tag = "11")]
    pub unrecorded: u64,
}

/// A whole fetched snapshot, every family rebuilt from the registry under its namespace's scope.
#[derive(Clone, Debug, PartialEq)]
pub struct NsMetricsSnapshot {
    /// The lb's snapshot ID.
    pub snapshot_id: u64,
    /// The lb recorder's epoch.
    pub epoch: u64,
    /// The lb recorder's dropped points.
    pub series_dropped: u64,
    /// The lb recorder's requests not recorded at its namespace limit.
    pub unrecorded: u64,
    /// Per namespace, its families; every sample in `ExportScope::Namespace(<that namespace's ID text>)`.
    pub namespaces: BTreeMap<NamespaceId, Vec<Family>>,
}

/// Why the agent abandoned a fetch. Carries no sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NsMetricsRefusal {
    /// The report's `request_id` is not the query's.
    RequestId,
    /// The report is not the part asked for.
    PartOrder {
        /// The part asked for.
        want: u32,
        /// The part answered.
        got: u32,
    },
    /// Part 0 carries `snapshot_id` 0.
    SnapshotIdZero,
    /// A later part's `snapshot_id`, `epoch`, `series_dropped`, `total_families`, `families_left_out`,
    /// `samples_left_out` or `unrecorded` is not part 0's.
    SnapshotChanged,
    /// Part 0 says the lb left families or samples out of the snapshot: the fetch fails closed rather than read a cut
    /// namespace as one without traffic.
    Incomplete {
        /// Part 0's `families_left_out`.
        families: u64,
        /// Part 0's `samples_left_out`.
        samples: u64,
    },
    /// More than [`MAX_REPORT_PARTS`] parts.
    TooManyParts,
    /// More than [`MAX_REPORT_FAMILIES`] families, or more than `total_families`.
    TooManyFamilies,
    /// More than `MAX_SAMPLES` samples in one family, or [`MAX_REPORT_SAMPLES`] in all.
    TooManySamples,
    /// A namespace that is not a canonical namespace ID.
    Namespace,
    /// An entry without a family, or a family the registry rebuild refused.
    Family(BodyError),
    /// A family that appears again after another family.
    Repeated,
    /// The last part came with a family count other than `total_families`.
    Count,
    /// A family that does not render in its namespace's scope.
    Render(RenderError),
}

impl fmt::Display for NsMetricsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestId => f.write_str("the report's request_id is not the query's"),
            Self::PartOrder { want, got } => write!(f, "part {got} answered, part {want} asked"),
            Self::SnapshotIdZero => f.write_str("part 0 carries snapshot_id 0"),
            Self::SnapshotChanged => f.write_str("the snapshot changed between parts"),
            Self::Incomplete { families, samples } => write!(
                f,
                "the lb left {families} families and {samples} samples out of the snapshot"
            ),
            Self::TooManyParts => write!(f, "more than {MAX_REPORT_PARTS} parts"),
            Self::TooManyFamilies => f.write_str("too many families"),
            Self::TooManySamples => f.write_str("too many samples"),
            Self::Namespace => f.write_str("a namespace is not a canonical namespace ID"),
            Self::Family(e) => write!(f, "a family was refused: {e:?}"),
            Self::Repeated => f.write_str("a family appears twice"),
            Self::Count => f.write_str("the family count is not total_families"),
            Self::Render(e) => write!(f, "a family does not render in its namespace: {e:?}"),
        }
    }
}

impl std::error::Error for NsMetricsRefusal {}

/// Why [`SccSession::namespace_metrics`] got no snapshot. Carries no sample.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NsMetricsError {
    /// The `request_id` is all zero; nothing was sent.
    Malformed,
    /// The checked role is not an lb offering [`super::CAP_NS_METRICS_V1`]; nothing was sent.
    NotOffered,
    /// A report was refused; the fetch was abandoned.
    Abandoned(NsMetricsRefusal),
    /// The socket failed or timed out, the role closed, or it answered with another message or bytes that do not
    /// decode.
    Unavailable,
}

impl fmt::Display for NsMetricsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("the namespace metrics request_id is all zero"),
            Self::NotOffered => f.write_str("the role did not offer ns-metrics.v1"),
            Self::Abandoned(r) => write!(f, "the namespace metrics fetch was abandoned: {r}"),
            Self::Unavailable => {
                f.write_str("the SCC session failed or got no namespace metrics report")
            }
        }
    }
}

impl std::error::Error for NsMetricsError {}

/// The lb's packed snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct Packed {
    /// The reports, part 0 first, `request_id` empty (the lb sets each query's), the last marked `last`.
    pub parts: Vec<NamespaceMetricsReport>,
    /// Families left out past [`MAX_REPORT_FAMILIES`], [`MAX_REPORT_SAMPLES`] or [`MAX_REPORT_PARTS`]; every part
    /// carries it as `families_left_out`.
    pub families_left_out: usize,
    /// Samples left out past `MAX_SAMPLES`, [`MAX_REPORT_SAMPLES`] or [`MAX_REPORT_PARTS`]; every part carries it as
    /// `samples_left_out`.
    pub samples_left_out: usize,
}

/// The bytes of one length-delimited field (a one-byte key) whose content is `n` bytes.
fn field_len(n: usize) -> usize {
    1usize
        .saturating_add(encoded_len_varint(n as u64))
        .saturating_add(n)
}

/// The bytes of one `families` entry: namespace text of `ns` bytes, family name of `name` bytes, samples of `body`.
fn entry_len(ns: usize, name: usize, body: usize) -> usize {
    let fv = field_len(name).saturating_add(body);
    field_len(field_len(ns).saturating_add(field_len(fv)))
}

/// The family being filled.
struct Open {
    ns: String,
    name: String,
    samples: Vec<SampleValue>,
    body: usize,
}

/// Fills reports up to [`PACK_TARGET_BYTES`] each (by exact field arithmetic, the header bounded by [`HEADER_MAX`]).
struct Packer {
    parts: Vec<Vec<NamespaceFamily>>,
    cur: Vec<NamespaceFamily>,
    cur_len: usize,
    open: Option<Open>,
    full: bool,
}

impl Packer {
    fn new() -> Self {
        Self {
            parts: Vec::new(),
            cur: Vec::new(),
            cur_len: HEADER_MAX,
            open: None,
            full: false,
        }
    }

    fn close_open(&mut self) {
        if let Some(o) = self.open.take() {
            self.cur_len = self
                .cur_len
                .saturating_add(entry_len(o.ns.len(), o.name.len(), o.body));
            self.cur.push(NamespaceFamily {
                namespace: o.ns,
                family: Some(FamilyValue {
                    name: o.name,
                    samples: o.samples,
                }),
            });
        }
    }

    /// Closes the current part and opens the next; false (and full from then on) when that would pass
    /// [`MAX_REPORT_PARTS`].
    fn next_part(&mut self) -> bool {
        self.close_open();
        if self.parts.len().saturating_add(2) > MAX_REPORT_PARTS as usize {
            self.full = true;
            return false;
        }
        self.parts.push(std::mem::take(&mut self.cur));
        self.cur_len = HEADER_MAX;
        true
    }

    /// Adds one sample of family `name` of namespace `ns`; false when the part bound left it out.
    fn push(&mut self, ns: &str, name: &str, s: SampleValue) -> bool {
        if self.full {
            return false;
        }
        let add = field_len(s.encoded_len());
        let cur_len = self.cur_len;
        if let Some(o) = self.open.as_mut().filter(|o| o.ns == ns && o.name == name) {
            let body = o.body.saturating_add(add);
            if cur_len.saturating_add(entry_len(ns.len(), name.len(), body)) <= PACK_TARGET_BYTES {
                o.samples.push(s);
                o.body = body;
                return true;
            }
            // the family continues in the next part, as an entry of the same namespace and name
            if !self.next_part() {
                return false;
            }
        } else {
            self.close_open();
            if !self.cur.is_empty()
                && self
                    .cur_len
                    .saturating_add(entry_len(ns.len(), name.len(), add))
                    > PACK_TARGET_BYTES
                && !self.next_part()
            {
                return false;
            }
        }
        self.open = Some(Open {
            ns: ns.to_owned(),
            name: name.to_owned(),
            samples: vec![s],
            body: add,
        });
        true
    }

    fn finish(mut self) -> Vec<Vec<NamespaceFamily>> {
        self.close_open();
        self.parts.push(self.cur);
        self.parts
    }
}

/// The lb's side: `namespaces` (each namespace with its families) packed into reports of `snapshot_id`, `epoch` and
/// `series_dropped` (module docs "Paging", "Bounds"). Only samples in each namespace's own scope are packed (a family the
/// registry does not export at namespace scope is left out unseen); the excess past the bounds is left out and counted.
/// An empty snapshot is one `last` report with no family.
#[must_use]
pub fn pack_reports(
    snapshot_id: u64,
    epoch: u64,
    series_dropped: u64,
    namespaces: &[(NamespaceId, Vec<Family>)],
) -> Packed {
    let mut p = Packer::new();
    let (mut families, mut samples) = (0usize, 0usize);
    let (mut families_left_out, mut samples_left_out) = (0usize, 0usize);
    for (ns, fams) in namespaces {
        let text = ns.to_text();
        let scope = ExportScope::Namespace(text.clone());
        for f in fams {
            // SEAM-18 INV-TEL-09: only this namespace's series cross, under its own ID
            let Some(v) = encode_family(&scope, f) else {
                continue;
            };
            let total = v.samples.len();
            let room = MAX_SAMPLES.min(MAX_REPORT_SAMPLES.saturating_sub(samples));
            if families >= MAX_REPORT_FAMILIES || room == 0 || p.full {
                families_left_out = families_left_out.saturating_add(1);
                samples_left_out = samples_left_out.saturating_add(total);
                continue;
            }
            let mut taken = 0usize;
            for s in v.samples.into_iter().take(room) {
                if !p.push(&text, &v.name, s) {
                    break;
                }
                taken = taken.saturating_add(1);
            }
            if taken > 0 {
                families = families.saturating_add(1);
            } else {
                families_left_out = families_left_out.saturating_add(1);
            }
            samples = samples.saturating_add(taken);
            samples_left_out = samples_left_out.saturating_add(total.saturating_sub(taken));
        }
    }
    let parts = p.finish();
    let n = parts.len();
    let total_families = u32::try_from(families).unwrap_or(u32::MAX);
    // ruling R22: every part says what was cut, so the agent fails closed on any cut
    let (left_fam, left_samples) = (
        u64::try_from(families_left_out).unwrap_or(u64::MAX),
        u64::try_from(samples_left_out).unwrap_or(u64::MAX),
    );
    Packed {
        parts: parts
            .into_iter()
            .enumerate()
            .map(|(i, families)| NamespaceMetricsReport {
                request_id: Vec::new(),
                snapshot_id,
                part: u32::try_from(i).unwrap_or(u32::MAX),
                last: i.saturating_add(1) == n,
                total_families,
                epoch,
                series_dropped,
                families,
                families_left_out: left_fam,
                samples_left_out: left_samples,
                // the caller sets the recorder's count on every part (the lb's `take_snapshot`)
                unrecorded: 0,
            })
            .collect(),
        families_left_out,
        samples_left_out,
    }
}

/// A report's snapshot facts, the same in every part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Head {
    snapshot_id: u64,
    epoch: u64,
    series_dropped: u64,
    total_families: u32,
    families_left_out: u64,
    samples_left_out: u64,
    unrecorded: u64,
}

/// The agent's side of one fetch: the next query to send ([`NsMetricsAssembler::query`]) and each report taken in order
/// ([`NsMetricsAssembler::push`]). After a refusal the fetch is abandoned: the assembler is dropped.
#[derive(Debug)]
pub struct NsMetricsAssembler {
    request_id: [u8; REQUEST_ID_LEN],
    next_part: u32,
    head: Option<Head>,
    namespaces: BTreeMap<NamespaceId, Vec<Family>>,
    last: Option<(NamespaceId, &'static str)>,
    families: usize,
    samples: usize,
}

impl NsMetricsAssembler {
    /// A fetch under `request_id`.
    #[must_use]
    pub fn new(request_id: [u8; REQUEST_ID_LEN]) -> Self {
        Self {
            request_id,
            next_part: 0,
            head: None,
            namespaces: BTreeMap::new(),
            last: None,
            families: 0,
            samples: 0,
        }
    }

    /// The query for the next part: part 0 with `snapshot_id` 0, then each next part with part 0's `snapshot_id`.
    #[must_use]
    pub fn query(&self) -> NamespaceMetricsQuery {
        NamespaceMetricsQuery {
            request_id: self.request_id.to_vec(),
            part: self.next_part,
            snapshot_id: self.head.map_or(0, |h| h.snapshot_id),
        }
    }

    /// Takes the report answering [`NsMetricsAssembler::query`]; the whole snapshot after the `last` part.
    ///
    /// # Errors
    /// [`NsMetricsRefusal`]: the fetch is abandoned and nothing of it is kept.
    pub fn push(
        &mut self,
        r: NamespaceMetricsReport,
    ) -> Result<Option<NsMetricsSnapshot>, NsMetricsRefusal> {
        if r.request_id.as_slice() != self.request_id.as_slice() {
            return Err(NsMetricsRefusal::RequestId);
        }
        if r.part != self.next_part {
            return Err(NsMetricsRefusal::PartOrder {
                want: self.next_part,
                got: r.part,
            });
        }
        if r.part >= MAX_REPORT_PARTS {
            return Err(NsMetricsRefusal::TooManyParts);
        }
        let head = Head {
            snapshot_id: r.snapshot_id,
            epoch: r.epoch,
            series_dropped: r.series_dropped,
            total_families: r.total_families,
            families_left_out: r.families_left_out,
            samples_left_out: r.samples_left_out,
            unrecorded: r.unrecorded,
        };
        match self.head {
            None if head.snapshot_id == 0 => return Err(NsMetricsRefusal::SnapshotIdZero),
            // ruling R22: a cut snapshot is refused whole, never read as namespaces without traffic
            None if head.families_left_out > 0 || head.samples_left_out > 0 => {
                return Err(NsMetricsRefusal::Incomplete {
                    families: head.families_left_out,
                    samples: head.samples_left_out,
                });
            }
            None if head.total_families as usize > MAX_REPORT_FAMILIES => {
                return Err(NsMetricsRefusal::TooManyFamilies);
            }
            None => self.head = Some(head),
            Some(h) if h != head => return Err(NsMetricsRefusal::SnapshotChanged),
            Some(_) => {}
        }
        for e in r.families {
            self.take(e, head.total_families)?;
        }
        self.next_part = self.next_part.saturating_add(1);
        if !r.last {
            return Ok(None);
        }
        if self.families != head.total_families as usize {
            return Err(NsMetricsRefusal::Count);
        }
        // SEAM-18 INV-TEL-09: every family renders in its own namespace's scope (labels, buckets), or none is kept
        for (ns, fams) in &self.namespaces {
            render(&ExportScope::Namespace(ns.to_text()), fams)
                .map_err(NsMetricsRefusal::Render)?;
        }
        Ok(Some(NsMetricsSnapshot {
            snapshot_id: head.snapshot_id,
            epoch: head.epoch,
            series_dropped: head.series_dropped,
            unrecorded: head.unrecorded,
            namespaces: std::mem::take(&mut self.namespaces),
        }))
    }

    /// One entry: a new family, or the next samples of the family before it.
    fn take(&mut self, e: NamespaceFamily, total: u32) -> Result<(), NsMetricsRefusal> {
        let ns = NamespaceId::parse_text(&e.namespace).map_err(|_| NsMetricsRefusal::Namespace)?;
        let value = e
            .family
            .ok_or(NsMetricsRefusal::Family(BodyError::Malformed))?;
        // SEAM-18 INV-TEL-47: the registry rebuild, under this namespace's scope only
        let f = decode_family(&ExportScope::Namespace(e.namespace), value)
            .map_err(NsMetricsRefusal::Family)?;
        let n = f.samples.len();
        let key = (ns, f.desc.name);
        let list = self.namespaces.entry(ns).or_default();
        match list.last_mut().filter(|_| self.last == Some(key)) {
            Some(held) => {
                held.samples.extend(f.samples);
                if held.samples.len() > MAX_SAMPLES {
                    return Err(NsMetricsRefusal::TooManySamples);
                }
            }
            None => {
                if list.iter().any(|g| g.desc.name == f.desc.name) {
                    return Err(NsMetricsRefusal::Repeated);
                }
                self.families = self.families.saturating_add(1);
                if self.families > total as usize || self.families > MAX_REPORT_FAMILIES {
                    return Err(NsMetricsRefusal::TooManyFamilies);
                }
                list.push(f);
                self.last = Some(key);
            }
        }
        self.samples = self.samples.saturating_add(n);
        if self.samples > MAX_REPORT_SAMPLES {
            return Err(NsMetricsRefusal::TooManySamples);
        }
        Ok(())
    }
}

impl<T: SccTransport> SccSession<T> {
    /// The agent's pull of the lb's namespace metrics snapshot under `request_id` (module docs): only from an lb that
    /// offered `ns-metrics.v1` on this session, one query per part, in order, until the `last` report.
    ///
    /// # Errors
    /// [`NsMetricsError`]; `Malformed` and `NotOffered` send nothing. Any error after the first query leaves the
    /// session broken (the owner opens another).
    pub fn namespace_metrics(
        &mut self,
        request_id: [u8; REQUEST_ID_LEN],
    ) -> Result<NsMetricsSnapshot, NsMetricsError> {
        if self.broken {
            return Err(NsMetricsError::Unavailable);
        }
        if request_id.iter().all(|b| *b == 0) {
            return Err(NsMetricsError::Malformed);
        }
        // ruling R9: only an lb that offered ns-metrics.v1 on this session is queried
        if !may_query_ns_metrics(&self.ack) {
            return Err(NsMetricsError::NotOffered);
        }
        let mut a = NsMetricsAssembler::new(request_id);
        self.broken = true;
        for _ in 0..MAX_REPORT_PARTS {
            let q = encode_packet(ScBody::NamespaceMetricsQuery(a.query()))
                .map_err(|_| NsMetricsError::Unavailable)?;
            self.t.send(&q).map_err(|_| NsMetricsError::Unavailable)?;
            let packet = self
                .t
                .recv()
                .map_err(|_| NsMetricsError::Unavailable)?
                .ok_or(NsMetricsError::Unavailable)?;
            let Ok(ScBody::NamespaceMetricsReport(r)) = decode_packet(&packet) else {
                return Err(NsMetricsError::Unavailable);
            };
            if let Some(s) = a.push(r).map_err(NsMetricsError::Abandoned)? {
                self.broken = false;
                return Ok(s);
            }
        }
        Err(NsMetricsError::Abandoned(NsMetricsRefusal::TooManyParts))
    }
}

#[cfg(test)]
#[path = "ns_metrics_tests.rs"]
mod tests;
