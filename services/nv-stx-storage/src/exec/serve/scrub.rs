//! S4.4 slice 2 (WP-D3-04 task 1): background scrub. With `[scrub] bytes_per_s` above 0, every [`SCRUB_TICK`] a
//! thread lists the segments of every opened pool's allocations, lets CP-016's planner pick the least recently
//! scrubbed under the byte rate, and has CP-014 re-read and verify each picked sealed segment whole (every record's
//! prefix CRC, block table, `payload_crc32c` and trailer, and the seal index digest; SEAM-04 §3.19 step 3). Each
//! corrupt record is reported (one ERROR line with the code, pool, allocation, segment, record ID and offset, never a
//! payload byte, and `nvstx_pf_scrub_corrupt_records_total`) and its segment is held: CP-017 never compacts or
//! reclaims it, so its bad copy is never relocated or freed. A media error (a failed read, a header that fails its
//! codec) counts and holds the same way (S4.4 slice 3); a segment that changed under the walk is neither. S4.4 slice 3
//! (#2884): a record whose ID reads is also handed to the reclaimer ([`Reclaimer::suspect`]), whose next pass routes it
//! to the S4.12b repair: an erasure-coded member through its stripe's scrub, a copy of a record with other copies from
//! one of them; a single copy stays reported and held.
//! The hold lives in memory; the next start's scrub finds the record again. The verification runs on this thread,
//! never on an async worker.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_cp_014_xfs_store::store::XfsStore;
use nv_stx_cp_016_repair::scrub::{ScrubPlanner, ScrubPolicy};
use nv_stx_encoded_store::store::StoreScope;

use super::super::reclaim::Reclaimer;
use super::{Allocation, replay_read_scope};

/// A scrub pass every 60 s; its bucket holds one tick of bytes.
pub(super) const SCRUB_TICK: Duration = Duration::from_secs(60);

// CT-TEL-20: the two counters' tracing field names are registered metrics
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::PF_SCRUB_BYTES_TOTAL.name,
    "nvstx_pf_scrub_bytes_total"
));
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::PF_SCRUB_CORRUPT_RECORDS_TOTAL.name,
    "nvstx_pf_scrub_corrupt_records_total"
));

/// What one [`Scrubber::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ScrubRun {
    pub(super) segments: usize,
    pub(super) corrupt: usize,
}

/// The node's scrubber: CP-016's planner over every pool's segments, and the two counters.
pub(super) struct Scrubber {
    planner: Mutex<ScrubPlanner<[u8; 16]>>,
    /// The READ scopes' capability (the kernel's stand-in, as the crash replay's scan).
    cap: [u8; 16],
    bytes: AtomicU64,
    corrupt: AtomicU64,
}

fn hex(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Scrubber {
    /// A scrubber at `bytes_per_s` (0: its planner picks nothing), its scopes under capability `cap`.
    pub(super) fn new(bytes_per_s: u64, cap: [u8; 16]) -> Self {
        let policy = ScrubPolicy {
            bytes_per_s,
            burst_bytes: bytes_per_s.saturating_mul(SCRUB_TICK.as_secs()),
        };
        Self {
            planner: Mutex::new(ScrubPlanner::new(policy)),
            cap,
            bytes: AtomicU64::new(0),
            corrupt: AtomicU64::new(0),
        }
    }

    /// `nvstx_pf_scrub_bytes_total` since start.
    pub(super) fn bytes_total(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// `nvstx_pf_scrub_corrupt_records_total` since start.
    pub(super) fn corrupt_total(&self) -> u64 {
        self.corrupt.load(Ordering::Relaxed)
    }

    /// One pass at the monotonic `now` over `pools` (each store with its allocations). A segment `reclaim` already
    /// holds is not read again in this process.
    pub(super) fn run_once<'a>(
        &self,
        pools: impl IntoIterator<Item = (&'a XfsStore, &'a [Allocation])>,
        reclaim: &Reclaimer,
        now: Instant,
    ) -> ScrubRun {
        let mut listed: Vec<(&XfsStore, StoreScope, [u8; 16], u64)> = Vec::new();
        for (store, allocations) in pools {
            for a in allocations {
                let Ok(scope) = replay_read_scope(a, self.cap) else {
                    continue;
                };
                match store.segment_lengths_blocking(&scope) {
                    Ok(segs) => listed.extend(
                        segs.into_iter()
                            .filter(|(id, _)| !reclaim.is_held(id))
                            .map(|(id, len)| (store, scope.clone(), id, len)),
                    ),
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "scrub: an allocation's segments were not listed")
                    }
                }
            }
        }
        let keys: Vec<([u8; 16], u64)> = listed.iter().map(|l| (l.2, l.3)).collect();
        let chosen = self
            .planner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .select(now, &keys);
        let mut run = ScrubRun::default();
        // S4.4 task 4 (CT-EXT-68): CP-016's picks admitted as positions in this list only
        let admitted = super::super::reclaim::admit_selection(&chosen, listed.len());
        for (store, scope, segment, _) in admitted.iter().filter_map(|&i| listed.get(i)) {
            let v = match store.verify_segment_blocking(scope, segment) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(code = %e.code(), segment = %hex(segment), "scrub: a segment was not verified");
                    continue;
                }
            };
            run.segments += 1;
            let bytes = self.bytes.fetch_add(v.bytes_read, Ordering::Relaxed);
            tracing::debug!(
                nvstx_pf_scrub_bytes_total = bytes.saturating_add(v.bytes_read),
                sealed = v.sealed,
                records_ok = v.records_ok,
                "scrub: segment verified"
            );
            if v.changed {
                // recycled or reclaimed under the walk: the damage it met may be the new life's bytes, so no count and
                // no hold; the planner picks the segment again later
                tracing::debug!(segment = %hex(segment), "scrub: the segment changed under the walk; not reported");
                continue;
            }
            if v.corrupt.is_empty() {
                continue;
            }
            for c in &v.corrupt {
                let total = self
                    .corrupt
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                tracing::error!(
                    code = %c.code,
                    pool = %hex(&store.config().pool_id),
                    allocation = %hex(scope.allocation.as_bytes()),
                    segment = %hex(segment),
                    record = %c.record_id.as_ref().map_or_else(|| "unknown".to_owned(), hex),
                    offset = c.offset,
                    nvstx_pf_scrub_corrupt_records_total = total,
                    "scrub: a corrupt record; its segment is held from compaction and reclaim, and the record is routed to repair"
                );
                // S4.4 slice 3 (WP-D3-04 task 1): the reclaimer's next pass routes it to repair (an EC member or a
                // copy with another copy); a record whose ID did not read cannot be looked up and stays held only
                if let Some(id) = c
                    .record_id
                    .and_then(|b| nv_stx_types::id::RecordId::from_bytes(b).ok())
                {
                    reclaim.suspect(*scope.allocation.as_bytes(), id);
                }
            }
            run.corrupt += v.corrupt.len();
            reclaim.hold([*segment]);
        }
        run
    }
}

/// Runs `scrubber` every [`SCRUB_TICK`] over every open pool of `drives` (with `per_pool`, in its order), holding what
/// it finds corrupt in `reclaim`. Started only with `[scrub] bytes_per_s` above 0.
pub(super) fn spawn_scrubber(
    scrubber: Scrubber,
    reclaim: Arc<Reclaimer>,
    drives: Arc<crate::drives::DriveSet<nv_stx_cp_014_xfs_store::lifecycle::OpenPool>>,
    per_pool: Vec<Vec<Allocation>>,
) {
    let spawned = std::thread::Builder::new()
        .name("nvstx-scrub".into())
        .spawn(move || {
            loop {
                std::thread::sleep(SCRUB_TICK);
                let pools = drives
                    .each()
                    .map(|(_, open)| open.store())
                    .zip(per_pool.iter().map(Vec::as_slice));
                let run = scrubber.run_once(pools, &reclaim, Instant::now());
                if run != ScrubRun::default() {
                    tracing::info!(
                        segments = run.segments,
                        corrupt = run.corrupt,
                        nvstx_pf_scrub_bytes_total = scrubber.bytes_total(),
                        nvstx_pf_scrub_corrupt_records_total = scrubber.corrupt_total(),
                        "scrub: pass"
                    );
                }
            }
        });
    if spawned.is_err() {
        tracing::error!("scrub: the scrub thread did not start; no segment is scrubbed");
    }
}
