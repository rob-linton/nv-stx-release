//! Storage opens its configured pools and hosts object-io's GET engine (D9 EXEC slice E2b). Lane nv-stx's rulings,
//! cited below as §8, §8a and §8b (Q1-Q8), are `PLANS/implementation/notes/D36-D9-E2b-rulings.md`; §7 M1-M4 are the
//! working plan's /check-your-plan items (lane nv-stx5's plan-d9-e2b.md), recorded in PR 697.
//!
//! - [`Opener`] runs the open pass on the read runtime, never inline in the step-8 loop (§7 M1): one discovery
//!   (`discover_host`), then for every configured mount its registration row (§7 M4: a mount with no row, two rows for
//!   one mount, or two rows for one pool ID never opens), the §8a class check (`check_attachment`) and SEAM-04
//!   `PoolLifecycle::open` (§3.21a, 0.13). Every configured pool must open, or none is used (fail closed). A pass that
//!   does not finish within [`POOL_OPEN_TIMEOUT`] is aborted and not retried in this process; a failed discovery is
//!   retried every [`POOL_RETRY_INTERVAL`] (it never latches, §8a); any other refusal is SEAM-04 §3.4 `failed` until a
//!   restart. A refusal is logged at `warn` once per (mount, kind) transition, the mount escaped ([`mount_text`]).
//! - [`GetHost`] hosts the GET engine over every open pool, one [`crate::drives::DriveSet`] drive each (S6.27, which
//!   lifts lane nv-stx's Q3 one-pool ruling): no open pool, a set the drives refuse, or a GET pool that cannot be
//!   allocated, leaves the role `engine_stage_no_worker`.
//! - The sizes are one place: [`GET_SLOT_BYTES`], [`GET_READ`], [`GET_POOL`], [`READ_WORKERS`].
//!
//! Storage start writes nothing to a pool (SEAM-19 §3.12, 0.39): the first write on a pool follows `open`'s full §3.4
//! verification and its `LOCK`, which this module never bypasses.

use std::any::Any;
use std::collections::HashMap;
#[cfg(any(test, feature = "data-path"))]
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_cp_014_xfs_store::lifecycle::check_attachment;
use nv_stx_cp_014_xfs_store::store::SegmentIdSource;
use nv_stx_encoded_store::pool::{
    Attachment, AttachmentClass, PoolLifecycle, PoolRegistration, StorageDiscovery,
};
#[cfg(any(test, feature = "data-path"))]
use nv_stx_encoded_store::store::EncodedStore;
use nv_stx_encoded_store::store::PfError;
use nv_stx_errors::NvStxError;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::resources::buffers::PoolConfig;
#[cfg(any(test, feature = "data-path"))]
use nv_stx_kernel::resources::buffers::{HostPool, Reuse};
use nv_stx_object_io::pipeline::engine::EngineLimits;
#[cfg(any(test, feature = "data-path"))]
use nv_stx_object_io::pipeline::get::{GetEngine, SnapshotSource};
use nv_stx_object_io::pipeline::read::ReadConfig;
use nv_stx_object_io::pipeline::stage::DEFAULT_RESPAWN;
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, SegmentKind};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::engines::{Hosted, OpenDriver, Sources};

/// The read runtime's worker threads (built by `serve::run` for a bed source or, P3b-2 S5, a product META credential).
#[cfg(any(test, feature = "data-path"))]
pub(crate) const READ_WORKERS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

/// The representation registry every pool store of this process writes and reads with: CP-014's raw baseline, and in
/// a `provider-cp-011` build also AES-256-GCM v1, so a sealed record is written and read (WP-M0-20 4c slice 2b), and
/// (S4.8 task 3) in a `provider-cp-010` build also `lz4` versions 1 to 3, so a compressed record is written and read.
/// A build without either refuses that family's codes (SEAM-04 INV-PF-04), as before.
fn store_repr() -> Arc<dyn nv_stx_format::record::ReprRegistry + Send + Sync> {
    #[cfg(feature = "provider-cp-011")]
    let base = crate::cp011::Cp011Repr;
    #[cfg(not(feature = "provider-cp-011"))]
    let base = nv_stx_cp_014_xfs_store::store::BaselineRepr;
    #[cfg(feature = "provider-cp-010")]
    return Arc::new(crate::cp010::Cp010Repr(base));
    #[cfg(not(feature = "provider-cp-010"))]
    Arc::new(base)
}

/// One GET slot holds one whole record of the product PUT path, so no record it writes is ever
/// `RecordLargerThanSlot`, and the read window is 1 MiB. Derived, never retyped.
pub(crate) const GET_SLOT_BYTES: u64 = EngineLimits::DEFAULT.record_size;

/// Records each GET stream reads ahead of its consumer. 4 lets a single cold stream keep reads in flight while it
/// sends: b1, 6 November 2026, 64 MiB GET at c1 cold, 235 and 213 MiB/s at 2 → 257 and 264 MiB/s at 4 (with the read
/// stage reading side by side, #835; evidence/verification/2026/get-readahead-4.json). It sizes the pool: see
/// [`GET_POOL_BYTES`]. Kept at 4 with the per-GET digest thread: b1, 6 November 2026, 64 MiB GET at c32 cold,
/// interleaved, readahead 3 averaged 236 MiB/s over 5 runs against 403 at 4 and 339 without the thread.
pub(crate) const GET_READAHEAD: usize = 4;

/// The GET engine's read path.
///
/// `read_workers` is the read path's count of store reads in flight: each read worker runs one synchronous
/// `read_record` and the record verifier in one `block_in_place`, which holds one of the read runtime's blocking
/// threads (asserted below); the verify workers only pass the verified lease on. A one-window GET reads in place on
/// its session thread instead (nv-stx-object-io `get::ReadInPlace`), so up to `max_streams` more reads can be in flight;
/// the read stages' declared concurrency counts them (`ReadMeters::sources`: workers + `max_streams`). 16
/// lifts c32 cold towards MinIO: b1, 6 November 2026, 64 MiB GET at c32 cold, four interleaved rounds, 2 workers 358,
/// 246, 544 and 511 MiB/s (mean 415), 8 workers mean 598, 16 workers 611, 616, 595 and 573 (mean 599), MinIO 759 and
/// 735; c1 cold 301 and 302 at 16 against 277 and 267 at 2. Pool memory is unchanged.
/// The GET engine's concurrent streams (q114, operator decision, 12 November 2026: "48 on big hosts only"): 48 only
/// in a generic-host build (the `generic` feature, SEAM-19 §3.28) on a host of q114's big size class
/// ([`host_is_big`]), the lb's 48 exec sessions there (#2188); 32 on every smaller generic host and on the BlueField
/// card until a card A/B. Pure.
pub(crate) const fn get_streams(generic_host: bool, big_host: bool) -> usize {
    if generic_host && big_host { 48 } else { 32 }
}

/// q114's size class, the same bounds as the lb's (nv-stx-lb `config::BIG_HOST_MIN_CPUS`/`BIG_HOST_MIN_MEM_KIB`,
/// #2188): the host the 48-session evidence measured, aisf2, an i8ge.24xlarge (96 vCPU, 768 GiB); 700 GiB leaves room
/// for the memory the kernel and firmware keep out of `MemTotal`.
pub(crate) const BIG_HOST_MIN_CPUS: usize = 96;
/// `MemTotal` in KiB at or above which a host is big (with [`BIG_HOST_MIN_CPUS`]).
pub(crate) const BIG_HOST_MIN_MEM_KIB: u64 = 700 * 1024 * 1024;

/// Whether a host of `cpus` usable CPUs and `mem_kib` KiB of `MemTotal` is in q114's big size class. Pure.
pub(crate) const fn host_is_big(cpus: usize, mem_kib: u64) -> bool {
    cpus >= BIG_HOST_MIN_CPUS && mem_kib >= BIG_HOST_MIN_MEM_KIB
}

/// This host's size, as the lb reads it: the CPUs this process may use (`available_parallelism`: affinity and cgroup
/// quota) and `/proc/meminfo`'s `MemTotal`. A value that cannot be read counts as small (0), so an unreadable host
/// never gets the larger pool.
fn host_size() -> (usize, u64) {
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);
    let mem_kib = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().strip_suffix("kB"))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    (cpus, mem_kib)
}

/// Whether this process runs a generic-host build on a big host, read once (the first caller) and logged with the
/// values it read; the GET engine ([`get_read`], [`get_pool`]) and the acceptor (`acceptor::max_sessions`) size from it.
pub(crate) fn big_generic_host() -> bool {
    static BIG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BIG.get_or_init(|| {
        let generic = cfg!(feature = "generic");
        let (cpus, mem_kib) = host_size();
        let big = host_is_big(cpus, mem_kib);
        tracing::info!(
            generic_host = generic,
            cpus,
            mem_kib,
            big_host = big,
            get_streams = get_streams(generic, big),
            "q114: GET pool and sessions by host size class"
        );
        generic && big
    })
}

/// The GET engine's read path on a small host and on the card (32 streams); [`get_read`] is the one a start uses.
pub(crate) const GET_READ: ReadConfig = ReadConfig {
    read_workers: 16,
    verify_workers: 2,
    decode_workers: 1,
    depth: 4,
    // D9-4c PILOT: 32 concurrent GET streams (T1-37's c32 tier; the lb's exec pool of 32 sessions); at 4 a fifth
    // concurrent GET failed with ERR_RESERVE_EXHAUSTED (b1 warp get: c4 0 errors, c5 1, c8 3)
    // q114: 48 only on a big generic host (the lb's 48 exec sessions; LAB ae1a90973 v2 refused none): get_read
    max_streams: get_streams(false, false),
    readahead: GET_READAHEAD,
    respawn: DEFAULT_RESPAWN,
};

/// [`GET_READ`] with this host's [`get_streams`]. Pure in its argument.
pub(crate) const fn get_read_for(big_generic: bool) -> ReadConfig {
    ReadConfig {
        max_streams: get_streams(big_generic, big_generic),
        ..GET_READ
    }
}

/// The GET read path a start uses: [`get_read_for`] this host ([`big_generic_host`]).
pub(crate) fn get_read() -> ReadConfig {
    get_read_for(big_generic_host())
}

/// The GET engine's lease pool: `max_streams × (readahead + 2)` slots (each stream's windows in flight, the record at
/// its digest thread and the one lease its consumer holds) of [`GET_SLOT_BYTES`], allocated once: on the card and on
/// a small generic host 192 slots, [`GET_POOL_BYTES`] = 768 MiB (640 MiB before the digest thread); on a big generic
/// host ([`get_pool`]) 288 slots, 1152 MiB. Memory is fixed whatever the object length (SEAM-05 INV-IO-40);
/// exhaustion fails a stream and never waits. No ResourcePreset budget exists yet for it.
pub(crate) const GET_POOL: PoolConfig = get_pool_for(false);

/// The GET lease pool for [`get_read_for`]`(big_generic)`. Pure.
pub(crate) const fn get_pool_for(big_generic: bool) -> PoolConfig {
    PoolConfig {
        // get_streams × 6 is at most 288: no truncation
        #[allow(clippy::cast_possible_truncation)]
        slots: (get_streams(big_generic, big_generic) * (GET_READAHEAD + 2)) as u32,
        slot_bytes: GET_SLOT_BYTES,
        align: 4096,
    }
}

/// The GET lease pool a start allocates: [`get_pool_for`] this host ([`big_generic_host`]).
pub(crate) fn get_pool() -> PoolConfig {
    get_pool_for(big_generic_host())
}

/// The GET lease pool's memory, the cost of [`GET_READAHEAD`]: `slots × slot_bytes`, 768 MiB per storage process on
/// the card and a small generic host ([`GET_POOL`]); a big generic host's [`get_pool`] holds 1152 MiB.
pub(crate) const GET_POOL_BYTES: u64 = GET_POOL.slots as u64 * GET_POOL.slot_bytes;

const _: () = assert!(
    GET_POOL.slots as usize == GET_READ.max_streams * (GET_READ.readahead + 2)
        && GET_POOL_BYTES == 768 << 20
        && get_pool_for(true).slots as usize
            == get_read_for(true).max_streams * (GET_READ.readahead + 2)
        && get_pool_for(true).slots as u64 * GET_SLOT_BYTES == 1152 << 20
);

// Every read worker can hold a blocking thread of the read runtime at once (each runs its read and verify under
// `block_in_place`; `serve::run` builds the runtime with the default cap), with room left for the runtime's other
// blocking work. Verify workers are counted too, so the bound holds should verify get its own hop back.
const _: () = assert!(
    GET_READ.read_workers + GET_READ.verify_workers
        < nv_stx_runtime::service::RuntimeSpec::DEFAULT_MAX_BLOCKING_THREADS.get()
);

/// The longest one open pass may take before it is aborted (and not retried in this process).
pub(crate) const POOL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// The wait before a pass whose discovery failed is run again.
pub(crate) const POOL_RETRY_INTERVAL: Duration = Duration::from_secs(10);

/// A segment's sealing threshold: SEAM-04 §3.7's [ARCH] "initially 256 MiB to 1 GiB".
const SEGMENT_TARGET_BYTES: u64 = 1 << 30;

// D9 E5 owes: the digest of the artifact that contains CP-014 (SEAM-04 §3.21a `PackageDigest`). It reaches a segment
// header only through a write, and no write path is hosted before E5 (Q5; `pools::tests::no_write_path_reaches_an_opened_pool`
// guards it)
const STUB_PROVIDER_DIGEST_UNTIL_E5: nv_stx_types::ArtifactDigest =
    nv_stx_types::ArtifactDigest([0; 32]);

// D9 E5 owes: S8 adoption reads the allocation's first segment generation; until then nothing writes a segment
const STUB_FIRST_SEGMENT_GENERATION_UNTIL_S8: u64 = 1;

/// CP-014's segment IDs, minted by the storage kernel (kind 0x0009) from the OS CSPRNG.
pub(crate) struct KernelSegmentIds(SystemRandom);

impl KernelSegmentIds {
    pub(crate) fn new() -> Self {
        Self(SystemRandom::new())
    }
}

struct Csprng<'a>(&'a SystemRandom);

impl IdEntropy for Csprng<'_> {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        // an unavailable CSPRNG yields no ID (SEAM-20 §3.6 `DM_INVALID_ID`), never zeros
        self.0.fill(out).map_err(|_| DomainError::InvalidId)
    }
}

impl SegmentIdSource for KernelSegmentIds {
    fn segment_id(&self) -> Result<[u8; 16], PfError> {
        // SEAM-02 INV-DM-24: 16 bytes from the OS CSPRNG through the storage kernel's minter, never derived, never zero
        let id = ids::mint::<Storage, SegmentKind>(&mut Csprng(&self.0))?;
        Ok(*id.as_bytes())
    }
}

/// One registration row, keyed by its mount (§7 M4: `PoolRegistration` has no mount field). Deliberately no `Debug`:
/// a mount is rendered only through [`mount_text`].
#[derive(Clone)]
pub(crate) struct ConfiguredRow {
    pub(crate) mount: PathBuf,
    /// The declared attachment class, checked against discovery before `open` (§8a).
    pub(crate) declared: AttachmentClass,
    pub(crate) cluster_id: [u8; 16],
    pub(crate) node_id: [u8; 16],
    pub(crate) pool_id: [u8; 16],
    pub(crate) fs_uuid: [u8; 16],
    /// (q192 G5) `POOL.desc`'s generation when a Pool `0x08` record names the pool (`open` refuses another); `None`
    /// for a catalog-only row.
    pub(crate) pool_generation: Option<u64>,
    /// (q192 G5) Which registration source named the row.
    pub(crate) source: RowSource,
}

/// (q192 G5) The registration source of a [`ConfiguredRow`]: the signed catalog's `pools[]`, the infrastructure Pool
/// `0x08` record, or both in agreement (one row).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, all(feature = "data-path", not(feature = "bed-config-source")))),
    allow(
        dead_code,
        reason = "only a product data-path build reads the Pool 0x08 records"
    )
)]
pub(crate) enum RowSource {
    /// A catalog row (or the bed file's) alone.
    Catalog,
    /// A Pool `0x08` record alone.
    Record,
    /// A catalog row and a record that agree on every field.
    Both,
}

impl ConfiguredRow {
    /// The registration `open` checks, with the attachment discovery observed.
    fn registration(&self, attachment: Attachment) -> PoolRegistration {
        PoolRegistration {
            cluster_id: self.cluster_id,
            node_id: self.node_id,
            pool_id: self.pool_id,
            fs_uuid: self.fs_uuid,
            attachment,
            pool_generation: self.pool_generation,
        }
    }

    /// (q192 G5) A Pool `0x08` record's row (CP-019's registration source), under the catalog's `cluster`.
    #[cfg(any(test, all(feature = "data-path", not(feature = "bed-config-source"))))]
    pub(crate) fn from_record(
        cluster: [u8; 16],
        r: &nv_stx_metadata::records::pool::PoolRow,
    ) -> Self {
        Self {
            mount: r.mount.clone(),
            declared: r.attachment,
            cluster_id: cluster,
            node_id: *r.node.as_bytes(),
            pool_id: *r.pool.as_bytes(),
            fs_uuid: r.fs_uuid,
            pool_generation: Some(r.pool_generation),
            source: RowSource::Record,
        }
    }

    /// (q192 G5) The names of the registration fields on which a catalog row and a record of one pool differ; never
    /// the values.
    #[cfg(any(test, all(feature = "data-path", not(feature = "bed-config-source"))))]
    pub(crate) fn differing_fields(&self, other: &Self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (same, name) in [
            (self.cluster_id == other.cluster_id, "cluster_id"),
            (self.node_id == other.node_id, "node_id"),
            (self.mount == other.mount, "mount"),
            (self.fs_uuid == other.fs_uuid, "fs_uuid"),
            (self.declared == other.declared, "attachment"),
        ] {
            if !same {
                out.push(name);
            }
        }
        out
    }

    /// A bed file's or a signed catalog's pool row (SEAM-03 0.28 §3.16 item (e); `BedPoolRow` is `CatalogPoolRow`).
    #[cfg(any(feature = "bed-config-source", feature = "provider-cp-019"))]
    fn from_row(
        cluster: [u8; 16],
        r: &nv_stx_cp_019_tikv_metadata::catalog::CatalogPoolRow,
    ) -> Self {
        Self {
            mount: r.mount.clone(),
            declared: r.attachment,
            cluster_id: cluster,
            node_id: *r.node.as_bytes(),
            pool_id: *r.pool.as_bytes(),
            fs_uuid: r.fs_uuid,
            pool_generation: None,
            source: RowSource::Catalog,
        }
    }
}

/// A pool or node ID as lowercase hex (refusal lines carry it; it is an identifier, never a secret).
fn pool_hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// (q192 G5) The registration rows of both sources, for the node `own_node`: every catalog row, and beside them the Pool
/// `0x08` records that name `own_node` (part B, the SEAM-03 owner nv-stx5's ruling (2), the per-node merge):
/// - a record naming another node is foreign: ignored, so it can never stop this node opening a pool (its catalog row
///   of this node opens as before). When it names a pool the catalog assigns to this node it is logged once here, at
///   `warn`, with the pool ID and both node IDs only; a foreign record of a pool this node does not name is another
///   node's own registration and is logged at `debug`;
/// - a record of this node that names a catalog row's pool and agrees with it on every field makes that one row
///   [`RowSource::Both`], carrying the record's `POOL.desc` generation. One that disagrees on any field (a catalog row
///   of another node included) is kept as a second row of that pool, so [`row_for`] refuses the pool
///   (`registration-sources-disagree`, fail closed); the disagreement is logged once here, at `warn`, with the pool ID
///   and the field NAMES only;
/// - a record of this node whose pool no catalog row names is registered by the record alone (`open` then checks it
///   against `POOL.desc`, its generation included).
#[cfg(any(test, all(feature = "data-path", not(feature = "bed-config-source"))))]
pub(crate) fn merge_registrations(
    catalog: Vec<ConfiguredRow>,
    records: Vec<ConfiguredRow>,
    own_node: [u8; 16],
) -> Vec<ConfiguredRow> {
    let mut out = catalog;
    for rec in records {
        // SEAM-03 INV-MD-05: a node registers only its own pools; another node's record never reaches its rows
        if rec.node_id != own_node {
            let ours = out
                .iter()
                .any(|c| c.pool_id == rec.pool_id && c.node_id == own_node);
            if ours {
                tracing::warn!(
                    pool = %pool_hex(&rec.pool_id),
                    record_node = %pool_hex(&rec.node_id),
                    own_node = %pool_hex(&own_node),
                    "storage: a Pool 0x08 record names another node for a pool the catalog assigns this node; the record is ignored"
                );
            } else {
                tracing::debug!(
                    pool = %pool_hex(&rec.pool_id),
                    "storage: another node's Pool 0x08 record is not this node's registration"
                );
            }
            continue;
        }
        let same_pool = out
            .iter_mut()
            .find(|c| c.source == RowSource::Catalog && c.pool_id == rec.pool_id);
        match same_pool {
            Some(c) => {
                let fields = c.differing_fields(&rec);
                if fields.is_empty() {
                    c.source = RowSource::Both;
                    c.pool_generation = rec.pool_generation;
                } else {
                    tracing::warn!(
                        pool = %pool_hex(&rec.pool_id),
                        fields = %fields.join(","),
                        "storage: a pool's catalog row and its Pool 0x08 record disagree; the pool is refused (fail closed)"
                    );
                    out.push(rec);
                }
            }
            None => out.push(rec),
        }
    }
    out
}

/// A mount as log text: `Path`'s `Debug`, so a control character is escaped, never written raw (§8a, §8b LOW 3).
pub(crate) fn mount_text(m: &Path) -> String {
    format!("{m:?}")
}

/// The mount's row when exactly one row names it (what a refusal line carries before `row_for` chose a row).
pub(crate) fn only_row<'a>(mount: &Path, rows: &'a [ConfiguredRow]) -> Option<&'a ConfiguredRow> {
    let mut it = rows.iter().filter(|r| r.mount == mount);
    match (it.next(), it.next()) {
        (Some(r), None) => Some(r),
        _ => None,
    }
}

/// A refusal line's row fields: the row's pool ID (lowercase hex), its declared attachment class and the class
/// discovery observed, each `none` when absent (SEAM-03 §3.16 (e): the line carries the row).
pub(crate) fn refusal_fields(
    row: Option<&ConfiguredRow>,
    observed: Option<AttachmentClass>,
) -> (String, String, String) {
    let none = || "none".to_owned();
    let (pool, declared) = row.map_or_else(
        || (none(), none()),
        |r| (pool_hex(&r.pool_id), format!("{:?}", r.declared)),
    );
    (
        pool,
        declared,
        observed.map_or_else(none, |c| format!("{c:?}")),
    )
}

/// The row a configured mount opens with, or why it opens with none (§7 M4, fail closed). `own_node` is storage's
/// verified node (its admission decision): only a row naming it opens, so the row's `node` is checked against a source
/// independent of the operator-written `POOL.desc` (plan §10 MED-3). Rows of other nodes (E4: a multi-node bed lists
/// every node's pools) are not this node's: a mount only they name is `foreign-node`.
fn row_for<'a>(
    mount: &Path,
    rows: &'a [ConfiguredRow],
    own_node: [u8; 16],
) -> Result<&'a ConfiguredRow, &'static str> {
    let mut it = rows
        .iter()
        .filter(|r| r.mount == mount && r.node_id == own_node);
    // q192 G5: two rows of one mount or one pool from different sources are a catalog row and a Pool 0x08 record that
    // disagree (`merge_registrations` keeps both): the pool is refused under its own kind, fail closed
    const DISAGREE: &str = "registration-sources-disagree";
    let row = match (it.next(), it.next()) {
        (None, _) if rows.iter().any(|r| r.mount == mount) => return Err("foreign-node"),
        (None, _) => return Err("no-registration-row"),
        (Some(a), Some(b)) if a.source != b.source => return Err(DISAGREE),
        (Some(_), Some(_)) => return Err("duplicate-mount"),
        (Some(r), None) => r,
    };
    let mut same_pool = rows.iter().filter(|r| r.pool_id == row.pool_id);
    if same_pool.clone().count() > 1 {
        if same_pool.any(|r| r.source != row.source) {
            return Err(DISAGREE);
        }
        return Err("duplicate-pool");
    }
    Ok(row)
}

/// The last refusal kind logged per mount, so each (mount, kind) transition is logged once.
#[derive(Default)]
pub(crate) struct RefusalLog {
    last: HashMap<PathBuf, String>,
}

impl RefusalLog {
    /// Whether `kind` is new for `mount`; records it.
    pub(crate) fn transition(&mut self, mount: &Path, kind: &str) -> bool {
        if self.last.get(mount).is_some_and(|k| k == kind) {
            return false;
        }
        self.last.insert(mount.to_path_buf(), kind.to_owned());
        true
    }

    fn opened(&mut self, mount: &Path) {
        self.last.remove(mount);
    }
}

/// Where the open pass gets its discovery records (`discover_host` on a node; a double in tests).
pub(crate) trait Discover: Send + Sync + 'static {
    /// One read-only discovery of the host (SEAM-04 §3.2); any failure fails the whole call.
    fn discover(&self) -> Result<Vec<StorageDiscovery>, NvStxError>;
}

/// The node's own discovery: `/proc/self/mountinfo`, `/sys` and the udev database (P7: in every build).
pub(crate) struct HostDiscovery {
    cluster: [u8; 16],
    /// PILOT (`[metadata] bed_plain_pools`): the configured plain-directory pools, reported without reading the host.
    #[cfg(feature = "bed-config-source")]
    plain: Option<Vec<PathBuf>>,
}

impl HostDiscovery {
    /// The node's own discovery under `cluster` (the signed catalog's; zero without one, so no descriptor reads as
    /// ours), reading the host in every build: the supervisor channel's storage discovery query (S1.6 task 5).
    #[cfg(all(feature = "provider-cp-019", feature = "data-path"))]
    pub(crate) fn host(cluster: [u8; 16]) -> Self {
        Self {
            cluster,
            #[cfg(feature = "bed-config-source")]
            plain: None,
        }
    }
}

impl Discover for HostDiscovery {
    fn discover(&self) -> Result<Vec<StorageDiscovery>, NvStxError> {
        use nv_stx_cp_014_xfs_store::discovery::{HostRoots, discover_host};
        #[cfg(feature = "bed-config-source")]
        if let Some(mounts) = &self.plain {
            return Ok(mounts.iter().map(|m| plain_record(m)).collect());
        }
        discover_host(&HostRoots::card(), self.cluster)
    }
}

/// P7 (product data path, G3): where the open pass gets its registration rows (SEAM-03 0.28 pool rows), read once per
/// pass before discovery. A source that has none refuses every configured mount (`no-registration-source`, SEAM-04
/// §3.4 `failed`): the start is not refused, and the role reads `pools_not_open`.
pub(crate) trait PoolRowSource: Send + Sync + 'static {
    /// The registration rows.
    ///
    /// # Errors
    /// The configuration rule the missing source breaks (`DEP_CONFIG_INVALID`).
    fn rows(&self) -> Result<Vec<ConfiguredRow>, &'static str>;
}

/// Rows loaded before the pass (the bed file's pool rows; tests).
impl PoolRowSource for Vec<ConfiguredRow> {
    fn rows(&self) -> Result<Vec<ConfiguredRow>, &'static str> {
        Ok(self.clone())
    }
}

/// S1.23 P7b: the pool rows of the signed catalog accepted at start (`product_start`, SEAM-03 OD-MD-36 C1), with its
/// cluster for discovery. No catalog ([`Self::NONE`]: none configured, one refused, or no product identity) refuses
/// every configured mount (`no-registration-source`), and nothing stands in for the rows.
#[cfg(any(test, not(feature = "bed-config-source")))]
pub(crate) struct CatalogPoolRows {
    #[cfg_attr(
        feature = "bed-config-source",
        allow(dead_code, reason = "a bed build has no product opening")
    )]
    cluster: [u8; 16],
    /// The rows, or the rule that refuses every mount: no catalog (`DEP_CONFIG_INVALID`), or (q192 G5) the Pool `0x08`
    /// records could not be read (their error code).
    rows: Result<Vec<ConfiguredRow>, &'static str>,
}

#[cfg(any(test, not(feature = "bed-config-source")))]
impl CatalogPoolRows {
    /// No catalog: the cluster is unknown (IDs are never zero, so discovery owns no descriptor) and every mount refuses.
    pub(crate) const NONE: Self = Self {
        cluster: [0; 16],
        rows: Err("DEP_CONFIG_INVALID"),
    };

    /// (q192 G5) The catalog's rows with the infrastructure Pool `0x08` records read once at start beside them, for
    /// the node `own_node` (storage's verified node; [`merge_registrations`]: a pool is registered when a catalog row
    /// or a record of this node names it, refused when both do and disagree, and a record of another node is ignored).
    /// Records that could not be read (`Err(code)`) refuse every mount with that code: a record might disagree with a
    /// catalog row, so the catalog alone is never used in their place (fail closed). Without a catalog every mount
    /// stays refused (the cluster is unknown), records or not.
    #[cfg(any(test, feature = "data-path"))]
    pub(crate) fn with_records(
        self,
        records: Result<Vec<nv_stx_metadata::records::pool::PoolRow>, &'static str>,
        own_node: [u8; 16],
    ) -> Self {
        let cluster = self.cluster;
        let rows = self.rows.and_then(|catalog| {
            let records = records?
                .iter()
                .map(|r| ConfiguredRow::from_record(cluster, r))
                .collect();
            Ok(merge_registrations(catalog, records, own_node))
        });
        Self { cluster, rows }
    }

    /// The stand-ins' catalog rows under the catalog's cluster; [`Self::NONE`] without a catalog.
    #[cfg(feature = "provider-cp-019")]
    pub(crate) fn of(stand_ins: &nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns) -> Self {
        use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
        let ProductStandIns::Catalog(c) = stand_ins else {
            return Self::NONE;
        };
        let cluster = *c.cluster().as_bytes();
        Self {
            cluster,
            rows: Ok(c
                .pools()
                .iter()
                .map(|r| ConfiguredRow::from_row(cluster, r))
                .collect()),
        }
    }
}

#[cfg(any(test, not(feature = "bed-config-source")))]
impl PoolRowSource for CatalogPoolRows {
    fn rows(&self) -> Result<Vec<ConfiguredRow>, &'static str> {
        self.rows.clone()
    }
}

/// (q192 G5) The bound on the start's one read of the Pool `0x08` records: a store that does not answer within it
/// refuses every configured mount (`MD_DEADLINE`), never a catalog-only registration.
#[cfg(any(test, all(feature = "data-path", not(feature = "bed-config-source"))))]
pub(crate) const POOL_RECORDS_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// (q192 G5) Storage start's one read of the infrastructure Pool `0x08` records, through CP-019's registration source
/// (`infra_registry`: one snapshot, bounded, every record checked). Storage has no live reload: a record written later
/// (an adopt, `scc_adopt`) is seen at the next start, so an adopted pool opens at the next storage start (q134
/// relaunch or restart). Every node's records are answered; [`merge_registrations`] keeps this node's. A failure is
/// logged and answered as its error code, which refuses every mount.
///
/// # Errors
/// The error code of the read's refusal (`MD_DEADLINE` after [`POOL_RECORDS_READ_TIMEOUT`]).
#[cfg(any(test, all(feature = "data-path", not(feature = "bed-config-source"))))]
pub(crate) async fn read_pool_records<
    S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore,
>(
    store: &S,
) -> Result<Vec<nv_stx_metadata::records::pool::PoolRow>, &'static str> {
    use nv_stx_cp_019_tikv_metadata::infra_registry::{FamilyRead, read_infra_records};
    use nv_stx_cp_019_tikv_metadata::pool_record::PoolFamily;
    let read = async {
        read_infra_records(store, &[FamilyRead::of::<PoolFamily>()])
            .await?
            .rows::<PoolFamily>()
    };
    let code = match tokio::time::timeout(POOL_RECORDS_READ_TIMEOUT, read).await {
        Ok(Ok(rows)) => {
            tracing::info!(
                records = rows.len(),
                "storage: the Pool 0x08 records were read once at start (q192 G5)"
            );
            return Ok(rows);
        }
        Ok(Err(e)) => e.code().name().unwrap_or("MD_AUTHORITY_UNAVAILABLE"),
        Err(_) => "MD_DEADLINE",
    };
    tracing::warn!(
        err.code = code,
        "storage: the Pool 0x08 records could not be read at start; every configured pool is refused (fail closed)"
    );
    Err(code)
}

/// PILOT (XO, 6 Nov 2026; the Captain's q15 fallback): the record of a bed plain-directory pool. Nothing is read from
/// the host: the attachment is `unknown` (the §8a check then opens it with its warning, and CP-014 admits no production
/// pool on it), and the sizes are not observed. CP-014's `bed_plain_dir` lifecycle then opens it.
#[cfg(feature = "bed-config-source")]
fn plain_record(mount: &Path) -> StorageDiscovery {
    use nv_stx_encoded_store::pool::{
        DescriptorPresence, DeviceIdKind, DeviceIdentity, MediaClass,
    };
    let attachment = Attachment::Unknown;
    StorageDiscovery {
        // the configured path itself, which check_attachment compares with `Path::new(&mount_ref)`
        mount_ref: mount.to_string_lossy().into_owned(),
        fs_uuid: None,
        device: DeviceIdentity {
            kind: DeviceIdKind::None,
            id: Vec::new(),
            serial: String::new(),
        },
        attachment,
        size_bytes: 0,
        free_bytes: 0,
        media_class: MediaClass::Nvme,
        descriptor: DescriptorPresence::None,
        occupied: false,
        qualification: attachment.discovery_qualification(),
        excluded: None,
    }
}

/// The end of one open pass.
pub(crate) enum Pass<P> {
    /// Discovery failed: the pass is run again after [`POOL_RETRY_INTERVAL`].
    DiscoveryFailed,
    /// At least one configured pool was refused, or (C0) a pool registered to this node is not configured: SEAM-04
    /// §3.4 `failed`, not retried before a restart.
    NotOpen,
    /// Every configured pool is open, and every pool registered to this node is configured.
    Opened(Vec<P>),
}

struct Inputs<L, D> {
    lc: L,
    discover: D,
    mounts: Vec<PathBuf>,
    rows: Box<dyn PoolRowSource>,
    own_node: [u8; 16],
    log: Mutex<RefusalLog>,
}

impl<L, D> Inputs<L, D> {
    fn log(&self) -> MutexGuard<'_, RefusalLog> {
        self.log.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One warn line per (mount, kind) transition: the kind, the mount reference and, once a row is chosen, the row's
    /// pool ID and declared attachment class, plus the class discovery observed when there is one (SEAM-03 §3.16 (e));
    /// never descriptor bytes.
    fn refused(
        &self,
        mount: &Path,
        kind: &str,
        code: Option<&dyn std::fmt::Display>,
        row: Option<&ConfiguredRow>,
        observed: Option<AttachmentClass>,
    ) {
        if !self.log().transition(mount, kind) {
            return;
        }
        let code = code.map_or_else(|| "none".to_owned(), ToString::to_string);
        let (pool, declared, observed) = refusal_fields(row, observed);
        tracing::warn!(
            mount = %mount_text(mount),
            kind,
            pool = %pool,
            declared = %declared,
            observed = %observed,
            err.code = %code,
            "storage: a configured pool is not opened (SEAM-04 §3.4); the role reads pools_not_open"
        );
    }

    fn unknown_attachment(&self, mount: &Path, kind: &str, row: &ConfiguredRow) {
        if self.log().transition(mount, kind) {
            let (pool, declared, observed) =
                refusal_fields(Some(row), Some(AttachmentClass::Unknown));
            tracing::warn!(
                mount = %mount_text(mount),
                kind,
                pool = %pool,
                declared = %declared,
                observed = %observed,
                "storage: discovery cannot classify the pool's attachment; it opens only through the full §3.4 check"
            );
        }
    }
}

/// A refused `open`'s kind: the never-rendered source's name (an `IdentityMismatch` or I/O step), else the code.
fn open_refusal_kind(e: &PfError) -> String {
    std::error::Error::source(e).map_or_else(|| e.code().to_string(), ToString::to_string)
}

async fn pass<L: PoolLifecycle, D: Discover>(inp: &Inputs<L, D>) -> Pass<L::Pool> {
    // P7: no registration source, no pool: every mount is refused before the host is read (fail closed)
    let rows = match inp.rows.rows() {
        Ok(r) => r,
        Err(rule) => {
            for m in &inp.mounts {
                inp.refused(m, "no-registration-source", Some(&rule), None, None);
            }
            return Pass::NotOpen;
        }
    };
    let records = match inp.discover.discover() {
        Ok(r) => r,
        Err(e) => {
            for m in &inp.mounts {
                let row = only_row(m, &rows);
                inp.refused(m, "discovery-failed", Some(&e.code()), row, None);
            }
            return Pass::DiscoveryFailed;
        }
    };
    // C0 (q79 note 2 review M1; lane nv-stx's flip blocker): every pool registered to this node must be a configured
    // mount. One that is not would never open, yet the pass would read all-open: the replay would not scan it, and the
    // reclaimer would sweep the other pools' row-less records of its answered, unpublished carriers (an acked loss).
    // Such a row keeps the role not open (fail closed), as a refused configured pool does
    let mut unconfigured = false;
    for r in rows
        .iter()
        .filter(|r| r.node_id == inp.own_node && !inp.mounts.contains(&r.mount))
    {
        inp.refused(
            &r.mount,
            "registered-pool-not-configured",
            None,
            Some(r),
            None,
        );
        unconfigured = true;
    }
    let mut opened = Vec::with_capacity(inp.mounts.len());
    for mount in &inp.mounts {
        let row = match row_for(mount, &rows, inp.own_node) {
            Ok(r) => r,
            Err(kind) => {
                // foreign-node and duplicate-pool have the mount's one row; no-row and duplicate-mount have none
                inp.refused(mount, kind, None, only_row(mount, &rows), None);
                continue;
            }
        };
        let observed = records
            .iter()
            .find(|d| Path::new(&d.mount_ref) == mount.as_path())
            .map(|d| d.attachment.class());
        let attachment = match check_attachment(row.declared, mount, &records) {
            Ok((a, warn)) => {
                if let Some(w) = warn {
                    inp.unknown_attachment(mount, w.as_str(), row);
                }
                a
            }
            Err(r) => {
                inp.refused(mount, r.as_str(), None, Some(row), observed);
                continue;
            }
        };
        // SEAM-04 INV-PF-10: the pool is used only after `open`'s full §3.4 verification and its `LOCK`
        match inp.lc.open(mount, &row.registration(attachment)).await {
            Ok(p) => {
                inp.log().opened(mount);
                tracing::info!(mount = %mount_text(mount), "storage: pool opened (SEAM-04 §3.21a)");
                opened.push(p);
            }
            Err(e) => inp.refused(
                mount,
                &open_refusal_kind(&e),
                Some(&e.code()),
                Some(row),
                observed,
            ),
        }
    }
    if opened.len() == inp.mounts.len() && !unconfigured {
        Pass::Opened(opened)
    } else {
        Pass::NotOpen
    }
}

enum State<P> {
    Running {
        task: JoinHandle<Pass<P>>,
        deadline: Instant,
    },
    Waiting {
        at: Instant,
    },
    Done,
}

/// The open pass's driver: spawned on the read runtime, bounded, retried only after a failed discovery.
pub(crate) struct Opener<L: PoolLifecycle, D> {
    inputs: Arc<Inputs<L, D>>,
    read: Handle,
    state: State<L::Pool>,
}

impl<L: PoolLifecycle, D: Discover> Opener<L, D> {
    /// Spawns the first pass on `read` at once.
    pub(crate) fn start(
        lc: L,
        discover: D,
        mounts: Vec<PathBuf>,
        rows: impl PoolRowSource,
        own_node: [u8; 16],
        read: Handle,
    ) -> Self {
        let mut o = Self {
            inputs: Arc::new(Inputs {
                lc,
                discover,
                mounts,
                rows: Box::new(rows),
                own_node,
                log: Mutex::new(RefusalLog::default()),
            }),
            read,
            state: State::Done,
        };
        o.spawn();
        o
    }

    fn spawn(&mut self) {
        let inputs = Arc::clone(&self.inputs);
        let task = self.read.spawn(async move { pass(&inputs).await });
        self.state = State::Running {
            task,
            deadline: Instant::now() + POOL_OPEN_TIMEOUT,
        };
    }

    /// Resolves once, with every configured pool open; pending forever after a refusal, a timeout or an abort.
    /// Cancel-safe: the pass, its deadline and the retry time live in `self`, never in the returned future.
    pub(crate) async fn next_opened(&mut self) -> Vec<L::Pool> {
        loop {
            match &mut self.state {
                State::Done => return std::future::pending().await,
                State::Waiting { at } => {
                    tokio::time::sleep_until(*at).await;
                    self.spawn();
                }
                State::Running { task, deadline } => {
                    let deadline = *deadline;
                    let ended = tokio::select! {
                        r = task => Some(r),
                        () = tokio::time::sleep_until(deadline) => None,
                    };
                    match ended {
                        Some(Ok(Pass::Opened(p))) => {
                            self.state = State::Done;
                            return p;
                        }
                        Some(Ok(Pass::DiscoveryFailed)) => {
                            self.state = State::Waiting {
                                at: Instant::now() + POOL_RETRY_INTERVAL,
                            };
                        }
                        Some(Ok(Pass::NotOpen)) => self.state = State::Done,
                        Some(Err(e)) => {
                            tracing::error!(err.code = "ERR_INTERNAL", error = %e, "storage: the open pass ended abnormally; the role reads pools_not_open");
                            self.state = State::Done;
                        }
                        None => {
                            self.abort();
                            tracing::error!(
                                err.code = "ERR_DEADLINE_EXCEEDED",
                                timeout_s = POOL_OPEN_TIMEOUT.as_secs(),
                                "storage: the open pass did not finish in time and is not retried in this process; the role reads pools_not_open"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Aborts a pass in flight (at stop or timeout). A pass blocked in I/O ends later; whatever it opened is dropped
    /// then, which closes its `LOCK` fd and releases the `flock`.
    pub(crate) fn abort(&mut self) {
        if let State::Running { task, .. } = &self.state {
            task.abort();
        }
        self.state = State::Done;
    }

    /// Whether the opener has nothing left to do (tests).
    #[cfg(test)]
    pub(crate) fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Whether a retry is armed (tests).
    #[cfg(test)]
    pub(crate) fn is_waiting(&self) -> bool {
        matches!(self.state, State::Waiting { .. })
    }
}

/// What storage does with its pools once every one is open.
pub(crate) trait Host<P> {
    /// The bridge's sources, and what must live as long as the process.
    fn host(&mut self, pools: Vec<P>) -> Hosted;
}

/// P3b-2 S5: a product start chooses its host at run time (`ProductHost`).
impl<P, H: Host<P> + ?Sized> Host<P> for Box<H> {
    fn host(&mut self, pools: Vec<P>) -> Hosted {
        (**self).host(pools)
    }
}

/// WP-D0-11 PR-1: the bed build's stage meters to the pool's spool.
#[cfg(feature = "bed-config-source")]
pub(crate) mod spool;

/// Hosts object-io's GET engine over the open pools (S6.27: their [`crate::drives::DriveSet`]), on the read runtime.
/// P3b-2 S4: in every `data-path` build (a product start with an exec server hosts it from S5); the spool stays the
/// bed's.
#[cfg(any(test, feature = "data-path"))]
pub(crate) struct GetHost<M> {
    meta: Option<M>,
    read: Handle,
    slots: PoolConfig,
    /// D9-4 PILOT: the exec server, given the engine and the opened store once hosted.
    #[cfg(feature = "data-path")]
    sink: Option<Arc<dyn crate::exec::serve::DataSink>>,
    /// WP-D0-11 PR-1: the mount whose spool takes the read path's stage lines (the bed's first pool).
    #[cfg(feature = "bed-config-source")]
    spool_mount: Option<PathBuf>,
    /// S6.27 (`drive_writers`, on by default): more than one open pool is hosted only with it on; off keeps lane
    /// nv-stx's Q3 one-pool rule (no engine, `engine_stage_no_worker`), as before.
    drive_writers: bool,
    /// S6.27 (`drive_threads`; absent: [`crate::drives::DriveConfig::GENERIC`]'s 4): the writer threads per drive.
    drive_threads: usize,
}

#[cfg(any(test, feature = "data-path"))]
impl<M> GetHost<M> {
    pub(crate) fn new(meta: M, read: Handle) -> Self {
        Self {
            meta: Some(meta),
            read,
            slots: get_pool(),
            #[cfg(feature = "data-path")]
            sink: None,
            #[cfg(feature = "bed-config-source")]
            spool_mount: None,
            drive_writers: false,
            drive_threads: crate::drives::DriveConfig::GENERIC.threads,
        }
    }

    /// S6.27 (`drive_writers`): hosts the engine over every open pool, one drive each; off, over exactly one.
    pub(crate) fn with_drive_writers(mut self, on: bool) -> Self {
        self.drive_writers = on;
        self
    }

    /// S6.27 (`drive_threads`): starts `threads` writer threads per drive instead of the generic profile's 4.
    pub(crate) fn with_drive_threads(mut self, threads: usize) -> Self {
        self.drive_threads = threads;
        self
    }

    /// WP-D0-11 PR-1: writes the hosted engine's stage lines to `mount`'s spool.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn with_spool(mut self, mount: Option<PathBuf>) -> Self {
        self.spool_mount = mount;
        self
    }

    /// D9-4 PILOT: hands the hosted engine and store to `sink` (the exec server).
    #[cfg(feature = "data-path")]
    pub(crate) fn with_sink(mut self, sink: Option<Arc<dyn crate::exec::serve::DataSink>>) -> Self {
        self.sink = sink;
        self
    }

    /// A host whose lease pool is `slots` instead of [`GET_POOL`] (tests: a pool that cannot be allocated).
    #[cfg(test)]
    pub(crate) fn with_slots(meta: M, read: Handle, slots: PoolConfig) -> Self {
        Self {
            meta: Some(meta),
            read,
            slots,
            #[cfg(feature = "data-path")]
            sink: None,
            #[cfg(feature = "bed-config-source")]
            spool_mount: None,
            drive_writers: false,
            drive_threads: crate::drives::DriveConfig::GENERIC.threads,
        }
    }
}

#[cfg(any(test, feature = "data-path"))]
impl<
    M: SnapshotSource + Send + Sync + 'static,
    P: EncodedStore + crate::drives::PoolIdOf + Send + Sync + 'static,
> Host<P> for GetHost<M>
{
    fn host(&mut self, pools: Vec<P>) -> Hosted {
        let keep_pools = |pools: Vec<P>| Hosted {
            sources: Sources::none(),
            keep: Box::new(pools) as Box<dyn Any + Send>,
        };
        // S6.27 (lifts lane nv-stx's Q3 one-pool ruling): every open pool, one drive each; R1: the opener opened every
        // configured pool or none, so an empty set is the only one refused here
        if pools.is_empty() {
            tracing::warn!(
                "storage: no open pool to host the GET engine over; the role reads engine_stage_no_worker"
            );
            return keep_pools(pools);
        }
        // S6.27: `drive_writers = false` keeps the one-pool rule
        if pools.len() > 1 && !self.drive_writers {
            tracing::warn!(
                pools = pools.len(),
                "storage: more than one open pool needs drive_writers = true; the role reads engine_stage_no_worker"
            );
            return keep_pools(pools);
        }
        let Some(meta) = self.meta.take() else {
            return keep_pools(pools);
        };
        // SEAM-09 INV-TR-05: the GET pool alone skips the release wipe for a verified lease and keeps its bytes for the
        // same tenant and namespace (the operator's q46 ruling "Allow same-namespace"); every other hand-over is zeroed
        let slots = match HostPool::with_reuse(self.slots, Reuse::SameNamespace) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(err.code = "ERR_INTERNAL", error = ?e, "storage: the GET lease pool cannot be allocated; the role reads engine_stage_no_worker");
                return keep_pools(pools);
            }
        };
        let n = pools.len();
        // the set refuses two pools with one ID or a worker thread that cannot start: fail closed, nothing hosted (the
        // pools it was given are closed with it)
        let store = match crate::drives::DriveSet::new(
            pools,
            crate::drives::DriveConfig::GENERIC.with_threads(self.drive_threads),
        ) {
            Ok(set) => set,
            Err(e) => {
                tracing::error!(err.code = %e.code(), pools = n, "storage: the open pools cannot be driven; the role reads engine_stage_no_worker");
                return Hosted {
                    sources: Sources::none(),
                    keep: Box::new(()) as Box<dyn Any + Send>,
                };
            }
        };
        let store = Arc::new(store);
        // s627q C1: each pool's direct-write counters, logged once when the hosting ends
        let drain_log = DataIoDrainLog(Arc::clone(&store));
        // object-io's precondition: the engine starts inside the runtime reserved for the read path
        let engine = {
            let _rt = self.read.enter();
            let read = get_read();
            // the node's served data drives (one per open pool), read by the benchmark kits from this line
            tracing::info!(
                pools = n,
                drives = n,
                drive_writers = self.drive_writers,
                drive_threads = self.drive_threads,
                get_streams = read.max_streams,
                get_lease_slots = self.slots.slots,
                get_lease_slot_bytes = self.slots.slot_bytes,
                "storage: GET engine hosted over the open data pools (one drive each)"
            );
            Arc::new(GetEngine::start(meta, Arc::clone(&store), slots, read))
        };
        // D9-4 PILOT: the exec server serves GETs through this engine and PUTs into this store
        #[cfg(feature = "data-path")]
        if let Some(sink) = &self.sink {
            Arc::clone(sink).hosted(Arc::clone(&engine) as _, Arc::clone(&store) as _);
            // WP-D0-11 PR-4a: the sink's Dispatch spans to the same spool as the stage lines (the bed's)
            #[cfg(feature = "bed-config-source")]
            if let Some(mount) = self.spool_mount.as_deref() {
                sink.attach_spans(mount);
            }
        }
        // WP-D0-11 PR-1: the read path's stage lines to the spool, and (PR-2a) the sink's PUT-side ones with them;
        // instrumentation never stops serving
        #[cfg(feature = "bed-config-source")]
        let exporter = self.spool_mount.as_deref().and_then(|mount| {
            let mut sources = engine.meters().sources(&get_read()).to_vec();
            if let Some(sink) = &self.sink {
                sources.extend(sink.stage_sources());
            }
            match spool::start_stage_export(mount, sources, spool::EXPORT_INTERVAL) {
                Ok(ex) => {
                    tracing::info!(file = ?spool::spool_dir(mount).join(spool::STAGE_FILE), "storage: stage meters to the spool");
                    // PR-3: the log lines follow the stage lines into the spool (stderr until now)
                    match spool::attach_log(mount) {
                        Ok(()) => tracing::info!(file = ?spool::spool_dir(mount).join(spool::LOG_FILE), "storage: log lines to the spool"),
                        Err(e) => tracing::warn!(error = %e, "storage: the log spool cannot be opened; log lines stay on stderr"),
                    }
                    Some(ex)
                }
                Err(e) => {
                    tracing::warn!(error = %e, mount = %mount_text(mount), "storage: the stage spool cannot be opened; the engine serves without it");
                    None
                }
            }
        });
        let sources = Sources {
            read: Some(engine.health()),
            write: None,
        };
        // the drain log goes last in each tuple: it logs once the engine before it has dropped
        #[cfg(feature = "bed-config-source")]
        if let Some(ex) = exporter {
            return Hosted {
                sources,
                keep: Box::new((engine, ex, drain_log)),
            };
        }
        Hosted {
            sources,
            keep: Box::new((engine, drain_log)),
        }
    }
}

/// s627q C1 (XO ruling of 20 Nov 2026: measure why large PUT records skip `O_DIRECT` before building the route): when
/// the hosting ends (the drain: `serve::run` drops what it keeps after the stop sequence), one INFO line per pool with
/// its direct-write counters ([`log_data_io_counters`]). It changes no I/O.
#[cfg(any(test, feature = "data-path"))]
struct DataIoDrainLog<P: EncodedStore + crate::drives::PoolIdOf>(Arc<crate::drives::DriveSet<P>>);

#[cfg(any(test, feature = "data-path"))]
impl<P: EncodedStore + crate::drives::PoolIdOf> Drop for DataIoDrainLog<P> {
    fn drop(&mut self) {
        #[cfg(feature = "provider-cp-014")]
        for (id, pool) in self.0.each() {
            if let Some(s) = pool.data_io_stats() {
                log_data_io_counters(id, &s);
            }
        }
    }
}

/// The drain line for one pool: whether large records went `O_DIRECT` (`direct_writes`), and if not, which of CP-014's
/// counted reasons held (`direct_write_unaligned`, `direct_write_refused`). `direct_write_opens` 0 with written batches
/// (`write_dontneed_batches`) says no record ever qualified: below `data_direct_min_bytes`, or the pool has no direct
/// writer.
///
/// S6.27 C1 instrument (XO GO, 20 Nov 2026): every buffered record is counted by its reason, `buffered_below_min`
/// (direct on, below `data_direct_min_bytes`), `buffered_direct_off` (direct off for the batch), `buffered_other`
/// (latched, no descriptor, a refused write) or `direct_write_unaligned`, with the stored bytes written each way and
/// every record's stored length in the `write_size_*` buckets (`lt_4k` = below 4 KiB ... `ge_64m` = 64 MiB or more).
/// A store lane always has the pool's data I/O state (CP-014 `XfsStore` attaches it to every lane it opens), so there
/// is no "no I/O lane" reason to count.
#[cfg(feature = "provider-cp-014")]
fn log_data_io_counters(pool: [u8; 16], s: &nv_stx_cp_014_xfs_store::data_io::DataIoStats) {
    use std::fmt::Write as _;
    let id = pool.iter().fold(String::with_capacity(32), |mut t, b| {
        let _ = write!(t, "{b:02x}");
        t
    });
    let [lt_4k, lt_64k, lt_256k, lt_1m, lt_4m, lt_16m, lt_64m, ge_64m] = s.write_size_hist;
    tracing::info!(
        pool = %id,
        direct_write_opens = s.direct_write_opens,
        direct_writes = s.direct_writes,
        direct_write_unaligned = s.direct_write_unaligned,
        direct_write_refused = s.direct_write_refused,
        direct_write_refusal_warns = s.direct_write_refusal_warns,
        write_dontneed_batches = s.write_dontneed_batches,
        buffered_below_min = s.buffered_below_min,
        buffered_direct_off = s.buffered_direct_off,
        buffered_other = s.buffered_other,
        direct_write_bytes = s.direct_write_bytes,
        buffered_write_bytes = s.buffered_write_bytes,
        write_size_lt_4k = lt_4k,
        write_size_lt_64k = lt_64k,
        write_size_lt_256k = lt_256k,
        write_size_lt_1m = lt_1m,
        write_size_lt_4m = lt_4m,
        write_size_lt_16m = lt_16m,
        write_size_lt_64m = lt_64m,
        write_size_ge_64m = ge_64m,
        "storage data I/O counters at drain"
    );
}

/// The open pass and what follows it, as the step-8 loop drives them.
pub(crate) struct Opening<L: PoolLifecycle, D, H> {
    pub(crate) opener: Opener<L, D>,
    pub(crate) host: H,
}

impl<L: PoolLifecycle, D: Discover, H: Host<L::Pool>> OpenDriver for Opening<L, D, H> {
    async fn next(&mut self) -> Hosted {
        let pools = self.opener.next_opened().await;
        self.host.host(pools)
    }

    fn abort(&mut self) {
        self.opener.abort();
    }
}

/// D36 lane fan-out (`[metadata] small_record_lanes`): a configured count for every pool; `None` leaves each pool
/// its media-class default (CP-014 `default_small_record_lanes`).
#[cfg(feature = "provider-cp-014")]
fn with_lanes(
    lc: nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle,
    n: Option<u8>,
) -> nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle {
    match n {
        Some(n) => lc.with_small_record_lanes(n),
        None => lc,
    }
}

/// `[metadata] large_record_lanes` (every build; default 4): every pool's large-record batches spread over `n` lanes
/// per key, the effective count from the config. One INFO line at each opening names it in a field the log encoder
/// keeps (`large_record_lanes`; a field named `key` would be written `[redacted]`).
#[cfg(feature = "provider-cp-014")]
fn with_large_lanes(
    lc: nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle,
    n: u8,
) -> nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle {
    tracing::info!(
        large_record_lanes = n,
        "storage large-record lanes: large-record batches spread over this many CP-014 lanes per pool key (each lane \
         keeps its own fdatasync before any receipt)"
    );
    lc.with_large_record_lanes(n)
}

/// S6.29: storage's `data_read_mode`, `data_write_dontneed` and `data_direct_min_bytes` (and S6.27 c)'s
/// `data_write_direct`), one INFO line naming them (the A/B kits match it), and the lifecycle that gives them to every
/// pool's store.
#[cfg(feature = "provider-cp-014")]
fn with_data_io(
    lc: nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle,
    io: nv_stx_cp_014_xfs_store::data_io::DataIo,
) -> nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle {
    log_data_io(&io);
    lc.with_data_io(io)
}

/// The one INFO line naming every data I/O value the pools take (q121 adds `read_advice`, the config readback).
#[cfg(feature = "provider-cp-014")]
fn log_data_io(io: &nv_stx_cp_014_xfs_store::data_io::DataIo) {
    tracing::info!(
        read_mode = io.read_mode.as_str(),
        write_dontneed = io.write_dontneed,
        direct_min_bytes = io.direct_min_bytes,
        write_direct = io.write_direct,
        zero_ahead = io.zero_ahead,
        read_advice = io.read_advice.as_str(),
        random_below_bytes = io.random_below_bytes,
        read_prefetch_bytes = io.read_prefetch_bytes,
        "storage data I/O mode"
    );
}

/// q134 (S6.27 read depth): the `read_ahead_kb` the x86_64 product sets on every pool drive (nv-stx-helper
/// `pool-readahead`, its `READ_AHEAD_KB`); `None` is no target (aarch64, where the helper writes nothing). An
/// `Option`, not 0 for none, so no build compares a drive's value against a constant 0 (clippy
/// `absurd_extreme_comparisons` on aarch64).
#[cfg(feature = "provider-cp-014")]
pub(crate) const READ_AHEAD_TARGET_KB: Option<u64> = if cfg!(target_arch = "x86_64") {
    Some(4096)
} else {
    None
};

// CT-TEL-20: the gauge field `check_read_ahead` logs is a registered metric; removing or renaming its row fails this
// build.
#[cfg(feature = "provider-cp-014")]
const _: () = assert!(nv_stx_telemetry::metric::const_str_eq(
    nv_stx_telemetry::metric::metrics::PF_READ_AHEAD_SHORT_POOLS.name,
    "nvstx_pf_read_ahead_short_pools"
));

/// The `read_ahead_kb` of the block device holding `mount`, read beneath `sys` (`/sys` in a product): the device
/// number's own queue, else its parent's (a partition has none of its own), with the device as `major:minor`. `None`
/// when the mount or both queue files cannot be read.
#[cfg(feature = "provider-cp-014")]
pub(crate) fn read_ahead_kb(sys: &Path, mount: &Path) -> Option<(String, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let dev = std::fs::metadata(mount).ok()?.dev();
    let device = format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev));
    let node = sys.join("dev/block").join(&device);
    let read = |p: PathBuf| -> Option<u64> { std::fs::read_to_string(p).ok()?.trim().parse().ok() };
    let kb = read(node.join("queue/read_ahead_kb"))
        .or_else(|| read(node.join("../queue/read_ahead_kb")))?;
    Some((device, kb))
}

/// q134 (S6.27 read depth, XO order of 17 November 2026): at opening, once per process, one WARN for each pool mount
/// whose drive's `read_ahead_kb` is below [`READ_AHEAD_TARGET_KB`] (the helper did not run or failed: GETs then keep
/// their depth from `data_read_prefetch_bytes` alone), and one INFO line with the gauge
/// `nvstx_pf_read_ahead_short_pools`, 0 included, so the regression is visible with no operator step. Returns the
/// gauge. A drive whose value cannot be read is not counted, and is named on the INFO line's `unread` count.
#[cfg(feature = "provider-cp-014")]
pub(crate) fn check_read_ahead(sys: &Path, mounts: &[PathBuf]) -> u64 {
    let Some(target) = READ_AHEAD_TARGET_KB else {
        return 0;
    };
    let (mut short, mut unread) = (0u64, 0u64);
    for m in mounts {
        match read_ahead_kb(sys, m) {
            Some((device, kb)) if kb < target => {
                short = short.saturating_add(1);
                tracing::warn!(
                    mount = %mount_text(m),
                    device = %device,
                    read_ahead_kb = kb,
                    target_kb = target,
                    "pool drive read_ahead_kb below target: GET read depth comes from data_read_prefetch_bytes alone"
                );
            }
            Some(_) => {}
            None => unread = unread.saturating_add(1),
        }
    }
    tracing::info!(
        nvstx_pf_read_ahead_short_pools = short,
        pools = mounts.len(),
        unread,
        target_kb = target,
        "pool drive read-ahead check"
    );
    short
}

/// The bed build's opening: CP-014's lifecycle over the bed file's pool rows, the GET engine over the shared
/// `TikvAuthority`. Called after `READY=1`: the first pass is spawned on `read` here.
#[cfg(feature = "bed-config-source")]
#[allow(
    clippy::too_many_arguments,
    reason = "the bed's opening inputs, each a separate storage config value (S6.29 adds data_io)"
)]
pub(crate) fn bed_opening(
    mounts: &[PathBuf],
    plain_pools: bool,
    small_record_lanes: Option<u8>,
    large_record_lanes: u8,
    data_io: nv_stx_cp_014_xfs_store::data_io::DataIo,
    drive_writers: bool,
    drive_threads: usize,
    bed: &crate::meta_host::BedMeta,
    read: Handle,
    sink: Option<Arc<dyn crate::exec::serve::DataSink>>,
) -> Opening<
    nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle,
    HostDiscovery,
    GetHost<crate::meta_serve::SharedAuthority>,
> {
    use nv_stx_cp_014_xfs_store::discovery::HostRoots;
    use nv_stx_cp_014_xfs_store::lifecycle::{XfsLifecycle, XfsLifecycleConfig};
    let src = bed.source.source();
    let cluster = *src.cluster().as_bytes();
    // P7: the bed file's pool rows are the bed's registration source
    let rows: Vec<ConfiguredRow> = src
        .pools()
        .iter()
        .map(|r| ConfiguredRow::from_row(cluster, r))
        .collect();
    // q134: a pool drive below the product's read_ahead_kb is logged once and counted (the regression stays visible)
    check_read_ahead(Path::new("/sys"), mounts);
    let lcc = XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(KernelSegmentIds::new()),
        repr: store_repr(),
        provider_digest: STUB_PROVIDER_DIGEST_UNTIL_E5,
        target_size_bytes: SEGMENT_TARGET_BYTES,
        first_segment_generation: STUB_FIRST_SEGMENT_GENERATION_UNTIL_S8,
    };
    // PILOT (`[metadata] bed_plain_pools`): plain-directory pools, opened without block-device discovery
    let (lc, plain) = if plain_pools {
        (XfsLifecycle::bed_plain_dir(lcc), Some(mounts.to_vec()))
    } else {
        (XfsLifecycle::new(lcc), None)
    };
    let lc = with_data_io(
        with_large_lanes(with_lanes(lc, small_record_lanes), large_record_lanes),
        data_io,
    );
    Opening {
        opener: Opener::start(
            lc,
            HostDiscovery { cluster, plain },
            mounts.to_vec(),
            rows,
            bed.own_node,
            read.clone(),
        ),
        host: GetHost::new(bed.meta.clone(), read)
            .with_drive_writers(drive_writers)
            .with_drive_threads(drive_threads)
            .with_sink(sink)
            // the first pool's mount takes the spool (S6.27: with several pools, still one spool, the first mount's)
            .with_spool(mounts.first().cloned()),
    }
}

/// P7: hosts nothing over the open pools (a product start with no exec server, P3b-2 S5: no META credential): they are
/// kept open for the process and the role reports no engine.
#[cfg(any(test, not(feature = "bed-config-source")))]
pub(crate) struct Unhosted;

#[cfg(any(test, not(feature = "bed-config-source")))]
impl<P: Send + 'static> Host<P> for Unhosted {
    fn host(&mut self, pools: Vec<P>) -> Hosted {
        Hosted {
            sources: Sources::none(),
            keep: Box::new(pools) as Box<dyn Any + Send>,
        }
    }
}

/// P3b-2 S5: what a product opening hosts over its open pool: [`GetHost`] handing the engine and store to the product
/// exec server (whose crash replay runs then, before any write is served), or [`Unhosted`] with no exec server.
#[cfg(not(feature = "bed-config-source"))]
pub(crate) type ProductHost =
    Box<dyn Host<<nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle as PoolLifecycle>::Pool> + Send>;

/// P7 (product data path, G3): a product build's opening, CP-014's lifecycle and the host's discovery over the signed
/// catalog's pool rows ([`CatalogPoolRows`], S1.23 P7b), the open pools given to `host` ([`ProductHost`], P3b-2 S5).
/// `own_node` is the product identity's verified node, against which each row's node is checked (`foreign-node`).
/// Called after `READY=1`: the pass is spawned on `rt` here; without a catalog it refuses every mount before the host
/// is read, so the start is not refused and the role reads `pools_not_open`.
#[cfg(not(feature = "bed-config-source"))]
#[allow(
    clippy::too_many_arguments,
    reason = "the product's opening inputs, each a separate storage config or start value (large_record_lanes adds one)"
)]
pub(crate) fn product_opening(
    mounts: &[PathBuf],
    rt: Handle,
    rows: CatalogPoolRows,
    own_node: Option<[u8; 16]>,
    small_record_lanes: Option<u8>,
    large_record_lanes: u8,
    data_io: nv_stx_cp_014_xfs_store::data_io::DataIo,
    host: ProductHost,
) -> Opening<nv_stx_cp_014_xfs_store::lifecycle::XfsLifecycle, HostDiscovery, ProductHost> {
    use nv_stx_cp_014_xfs_store::discovery::HostRoots;
    use nv_stx_cp_014_xfs_store::lifecycle::{XfsLifecycle, XfsLifecycleConfig};
    // no product identity: the node is unknown, and IDs are never zero, so a row checked against it is `foreign-node`
    // (no catalog loads without one either, so every mount refuses first)
    const UNKNOWN: [u8; 16] = [0; 16];
    let cluster = rows.cluster;
    // q134: a pool drive below the product's read_ahead_kb is logged once and counted (the regression stays visible)
    check_read_ahead(Path::new("/sys"), mounts);
    let lcc = XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(KernelSegmentIds::new()),
        repr: store_repr(),
        provider_digest: STUB_PROVIDER_DIGEST_UNTIL_E5,
        target_size_bytes: SEGMENT_TARGET_BYTES,
        first_segment_generation: STUB_FIRST_SEGMENT_GENERATION_UNTIL_S8,
    };
    Opening {
        opener: Opener::start(
            with_data_io(
                with_large_lanes(
                    with_lanes(XfsLifecycle::new(lcc), small_record_lanes),
                    large_record_lanes,
                ),
                data_io,
            ),
            HostDiscovery { cluster },
            mounts.to_vec(),
            rows,
            own_node.unwrap_or(UNKNOWN),
            rt,
        ),
        host,
    }
}

#[cfg(test)]
mod tests;
