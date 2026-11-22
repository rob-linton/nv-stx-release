//! Outbox positions and the invalidation-stream rules (SEAM-03 §3.12 "Frontier v1 and stream consistency", 0.3, and
//! §3.16 `SubscribeInvalidations`). Pure: the broker's outbox reads and the nv-stx-lb hint cache use these rules; this
//! module only decides whether a delivered batch is consistent and whether a subscription may start where asked.

/// Largest partition count a namespace can be created with (§3.12).
pub const MAX_PARTITIONS: u16 = 256;
/// Largest `data` of an event on the LB stream (§3.16 `InvalidationEvent`).
pub const MAX_EVENT_DATA: usize = 16 * 1024;

/// A position in every partition of one namespace's outbox: the last `commit_order` read in each. `commit_order`
/// starts at 1, so 0 means nothing has been read in that partition yet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frontier {
    orders: Vec<u64>,
}

impl Frontier {
    /// The start of a namespace with `partitions` partitions (1..=256): nothing read anywhere.
    pub fn new(partitions: u16) -> Option<Self> {
        if partitions == 0 || partitions > MAX_PARTITIONS {
            return None;
        }
        Some(Self {
            orders: vec![0; usize::from(partitions)],
        })
    }

    /// A frontier from explicit per-partition orders (1..=256 of them).
    pub fn from_orders(orders: Vec<u64>) -> Option<Self> {
        if orders.is_empty() || orders.len() > usize::from(MAX_PARTITIONS) {
            return None;
        }
        Some(Self { orders })
    }

    /// The namespace's partition count `P`.
    pub fn partitions(&self) -> usize {
        self.orders.len()
    }

    /// The last order read in `partition`, or `None` outside `0..P`.
    pub fn get(&self, partition: u16) -> Option<u64> {
        self.orders.get(usize::from(partition)).copied()
    }

    /// Per-partition orders, partition 0 first.
    pub fn orders(&self) -> &[u64] {
        &self.orders
    }
}

macro_rules! event_classes {
    ($($v:ident = $s:literal),+ $(,)?) => {
        /// The SEAM-03 §3.6.6 event-class registry (append-only).
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub enum EventClass { $($v),+ }

        impl EventClass {
            /// Every registered class, in registry order.
            pub const ALL: &'static [EventClass] = &[$(EventClass::$v),+];

            /// The registered name.
            pub fn as_str(self) -> &'static str {
                match self { $(EventClass::$v => $s),+ }
            }

            /// The class with this registered name; an unregistered name is `None`, never a default.
            pub fn parse(s: &str) -> Option<Self> {
                match s { $($s => Some(EventClass::$v),)+ _ => None }
            }
        }
    };
}

event_classes! {
    ObjectCommitted = "object.committed",
    ObjectDeleteMarker = "object.delete-marker",
    ObjectVersionDeleted = "object.version-deleted",
    ObjectMetadataChanged = "object.metadata-changed",
    ObjectAclChanged = "object.acl-changed",
    ObjectTagsChanged = "object.tags-changed",
    ObjectRetentionChanged = "object.retention-changed",
    ObjectLegalHoldChanged = "object.legal-hold-changed",
    ObjectReleaseChanged = "object.release-changed",
    UploadInitiated = "upload.initiated",
    UploadCompleted = "upload.completed",
    UploadAborted = "upload.aborted",
    BucketConfigChanged = "bucket.config-changed",
    BindingChanged = "binding.changed",
    LockChanged = "lock.changed",
    RoutingInvalidate = "routing.invalidate",
    LimitsChanged = "limits.changed",
    MeteringEvidence = "metering.evidence",
    AuditRequired = "audit.required",
    IndexChanged = "index.changed",
    NamespaceFenceChanged = "namespace.fence-changed",
    // SEAM-03 INV-MD-30: appended (WP-D0-13 task 6, XO ruling of 7 November 2026, registry owner informed); the
    // durable CP-017 handoff, emitted only inside the overwrite, DELETE, Abort and first chunk-staging transactions
    GcHandoff = "gc.handoff",
    // SEAM-03 INV-MD-30: appended (S3.9 slice 5a, SEAM-03 owner asked 18 November 2026): an authorised explicit
    // reprocessing request for one pinned object version (SEAM-16 hook `job.requested`, 0x0016). Its data is the
    // `object.committed` event data of that version; written only by the request's own transaction, read by the
    // storage feed's `job.requested` consumer, never streamed to the LB
    JobRequested = "job.requested",
}

impl EventClass {
    /// Whether nv-stx-lb's invalidation stream carries this class (§3.16): only `routing.invalidate` and
    /// `limits.changed`. Object events can carry keys and never reach the LB through this stream.
    pub fn streams_to_lb(self) -> bool {
        matches!(
            self,
            EventClass::RoutingInvalidate | EventClass::LimitsChanged
        )
    }
}

/// One event of the LB invalidation stream with its §3.12 outbox position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidationEvent {
    pub partition: u16,
    pub commit_order: u64,
    pub class: EventClass,
    /// The OutboxEvent `data`, at most 16 KiB.
    pub data: Vec<u8>,
}

/// Stream items of `SubscribeInvalidations` (§3.16).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvalidationDelivery {
    Batch {
        from: Frontier,
        events: Vec<InvalidationEvent>,
        reached: Frontier,
    },
    ResetRequired {
        resume_from: Frontier,
    },
}

/// A batch that is not consistent with the consumer's position (§3.12): the consumer drops the namespace's hints and
/// limit terms and resubscribes. The reason is for logs only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamGap(pub &'static str);

/// Consumer side (§3.12 "consistent batch"): checks a delivered batch against the previous `reached` and returns the
/// new position. Commit orders a class filter skipped are not gaps; anything else that breaks the rules is.
pub fn check_batch(
    prev: &Frontier,
    from: &Frontier,
    events: &[InvalidationEvent],
    reached: &Frontier,
) -> Result<Frontier, StreamGap> {
    // SEAM-03 INV-MD-31: the stream is gap-free per partition, so a batch must start exactly where the last one ended
    if from != prev {
        return Err(StreamGap(
            "batch does not start at the previous reached frontier",
        ));
    }
    if reached.partitions() != from.partitions() {
        return Err(StreamGap("partition count changed"));
    }
    if from
        .orders()
        .iter()
        .zip(reached.orders())
        .any(|(f, r)| r < f)
    {
        return Err(StreamGap("reached is behind from"));
    }
    let mut last = from.orders().to_vec();
    for e in events {
        // SEAM-03 INV-MD-34: the LB stream carries only its two classes; anything else is refused, never applied
        if !e.class.streams_to_lb() {
            return Err(StreamGap("event class not carried by the LB stream"));
        }
        if e.data.len() > MAX_EVENT_DATA {
            return Err(StreamGap("event data above 16 KiB"));
        }
        let p = usize::from(e.partition);
        let (Some(prev_order), Some(limit)) = (last.get_mut(p), reached.orders().get(p)) else {
            return Err(StreamGap("event partition outside the namespace"));
        };
        if e.commit_order <= *prev_order {
            return Err(StreamGap("event at or before the position already read"));
        }
        if e.commit_order > *limit {
            return Err(StreamGap("event beyond reached"));
        }
        *prev_order = e.commit_order;
    }
    Ok(reached.clone())
}

/// Adapter side (§3.12 "reset"): whether a subscription may stream from `from`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Start {
    /// Stream from `from`.
    Read,
    /// Answer `ResetRequired { resume_from }` with the heads at the read timestamp.
    Reset(Frontier),
}

/// Decides where a `SubscribeInvalidations` may start. `floor[p]` is the last order trimmed from partition `p` (the
/// stream can resume after it), `heads[p]` the last order committed. A backlog overflow, a `from` behind the floor or
/// ahead of the head, or a partition count that differs from the namespace's resets to the heads.
pub fn start(from: &Frontier, floor: &Frontier, heads: &Frontier, overflow: bool) -> Start {
    let reset = Start::Reset(heads.clone());
    if overflow
        || from.partitions() != heads.partitions()
        || floor.partitions() != heads.partitions()
    {
        return reset;
    }
    let behind = from
        .orders()
        .iter()
        .zip(floor.orders())
        .any(|(f, fl)| f < fl);
    let ahead = from.orders().iter().zip(heads.orders()).any(|(f, h)| f > h);
    if behind || ahead { reset } else { Start::Read }
}

/// What the nv-stx-lb consumer does with one delivery (§3.12 "Gaps" and "Reset").
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumerAction {
    /// Apply the batch's events, then stand at `reached`.
    Advance(Frontier),
    /// Drop the namespace's hints **and** limit terms, re-read limits through `LookupLimits` before enforcing any
    /// limit term again, then resubscribe from `from`.
    DropAndResubscribe { from: Frontier },
}

impl ConsumerAction {
    /// True when the namespace's hints and limit terms are dropped and no limit term may be enforced until a fresh
    /// `LookupLimits` answer arrives.
    pub fn drops_hints_and_limit_terms(&self) -> bool {
        matches!(self, ConsumerAction::DropAndResubscribe { .. })
    }
}

/// Consumer side: the action for one delivery at position `prev`. A consistent batch advances. A gap resubscribes from
/// `prev`, where the adapter streams or resets. A `ResetRequired` resubscribes from `resume_from`. Both drop hints
/// and limit terms first, because a skipped `limits.changed` must never leave stale shares in force.
pub fn on_delivery(prev: &Frontier, delivery: &InvalidationDelivery) -> ConsumerAction {
    match delivery {
        InvalidationDelivery::Batch {
            from,
            events,
            reached,
        } => match check_batch(prev, from, events, reached) {
            Ok(next) => ConsumerAction::Advance(next),
            Err(_) => ConsumerAction::DropAndResubscribe { from: prev.clone() },
        },
        // SEAM-03 INV-MD-31: history was skipped, so limit terms are as unknown as after a gap (owner ruling, #220)
        InvalidationDelivery::ResetRequired { resume_from } => ConsumerAction::DropAndResubscribe {
            from: resume_from.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_round_trips_and_has_the_section_3_6_6_names() {
        assert_eq!(EventClass::ALL.len(), 23);
        // append-only: the newest class is last, every earlier one keeps its place
        assert_eq!(EventClass::ALL.last(), Some(&EventClass::JobRequested));
        assert_eq!(EventClass::ALL.get(21), Some(&EventClass::GcHandoff));
        assert_eq!(EventClass::GcHandoff.as_str(), "gc.handoff");
        assert_eq!(EventClass::JobRequested.as_str(), "job.requested");
        // (S3.9 slice 5a, the SEAM-03 owner's conditions) every class's wire value pinned by literal, in registry order:
        // the append changed none of the earlier ones
        let names: Vec<&str> = EventClass::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            names,
            [
                "object.committed",
                "object.delete-marker",
                "object.version-deleted",
                "object.metadata-changed",
                "object.acl-changed",
                "object.tags-changed",
                "object.retention-changed",
                "object.legal-hold-changed",
                "object.release-changed",
                "upload.initiated",
                "upload.completed",
                "upload.aborted",
                "bucket.config-changed",
                "binding.changed",
                "lock.changed",
                "routing.invalidate",
                "limits.changed",
                "metering.evidence",
                "audit.required",
                "index.changed",
                "namespace.fence-changed",
                "gc.handoff",
                "job.requested",
            ]
        );
        assert_eq!(
            crate::records::outbox::event_type(EventClass::JobRequested),
            "nvstx.job.requested.v1"
        );
        assert_eq!(
            crate::records::outbox::class_of("nvstx.job.requested.v1"),
            Some(EventClass::JobRequested)
        );
        // a key-carrying object event: never on the LB's invalidation stream
        assert!(!EventClass::JobRequested.streams_to_lb());
        for c in EventClass::ALL {
            assert_eq!(EventClass::parse(c.as_str()), Some(*c));
        }
        assert_eq!(EventClass::parse("routing.invalidated"), None);
        let lb: Vec<_> = EventClass::ALL
            .iter()
            .filter(|c| c.streams_to_lb())
            .map(|c| c.as_str())
            .collect();
        assert_eq!(lb, ["routing.invalidate", "limits.changed"]);
    }

    #[test]
    fn partition_count_bounds() {
        assert!(Frontier::new(0).is_none());
        assert_eq!(Frontier::new(1).map(|f| f.partitions()), Some(1));
        assert_eq!(Frontier::new(256).map(|f| f.partitions()), Some(256));
        assert!(Frontier::new(257).is_none());
        assert!(Frontier::from_orders(vec![]).is_none());
        assert!(Frontier::from_orders(vec![0; 257]).is_none());
    }
}
