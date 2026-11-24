//! The nv-stx-lb release configuration (`nv-stx.lb-config.v1`): the `values` of its SEAM-19 §3.10 effective config,
//! and their validation into the inputs the lb's listener and its storage session use (WP-D0-16 P5-3a).
//!
//! Every level refuses unknown keys (SEAM-19 INV-DEP-41). The file-backed identity table `identity.files` exists only
//! in a build with the `bed-file-identity` feature. SEAM-19 §3.10: a development posture is never a configuration key,
//! so a production build refuses the table as an unknown key.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use nv_stx_config::effective::{ConfigError, EffectiveConfig};
use nv_stx_net::egress::IpNet;
use nv_stx_net::haproxy::Token;
use nv_stx_net::plane::{IfName, ListenerOverride, NetworkPlane, PlaneBinding};
#[cfg(feature = "bed-file-identity")]
use nv_stx_net::proc_ids::OwnerRefusal;
use nv_stx_net::proc_ids::{self, ProcIdsError, ProcessIds};
use nv_stx_net::registry::{ListenerId, ServiceKind};
use nv_stx_types::id::IngressGroupId;
use serde::Deserialize;

/// SEAM-12 §3.3 listener 0x0010 `lb.s3`.
pub(crate) const LB_S3: ListenerId = ListenerId(0x0010);
/// SEAM-12 §3.3: `lb.s3`'s default port.
pub(crate) const LB_S3_DEFAULT_PORT: u16 = 443;
/// SEAM-12 §3.3 listener 0x0012 `lb.readiness` (S5.8 slice 4).
pub(crate) const LB_READINESS: ListenerId = ListenerId(0x0012);
/// SEAM-12 §3.3: `lb.readiness`'s default port.
pub(crate) const LB_READINESS_DEFAULT_PORT: u16 = 7444;
/// S5.8 slice 8: the default `[readiness] drain_s`, the stop's drain window bound in seconds.
pub(crate) const DEFAULT_READINESS_DRAIN_S: u32 = 10;
/// S5.8 slice 8: the largest `[readiness] drain_s`. The shipped unit `packaging/lb/systemd/nv-stx-lb.service` has
/// `TimeoutStopSec=30s`; minus a 15 s budget for the final flush and the shutdown after the window, so a configured
/// drain is never SIGKILLed mid-window (the config test `the_lb_units_stop_timeout_covers_the_largest_drain_window`
/// reads the unit). The ingress group's own bound stays `nv_stx_net::ingress::MAX_DRAIN_BOUND_S`.
pub(crate) const DRAIN_S_MAX: u32 = 15;
/// SEAM-19 §3.9: the runtime directory.
pub(crate) const DEFAULT_RUNTIME_DIR: &str = "/run/nv-stx";
/// SEAM-12 §3.3 listener 0x0021 `storage.rpc.local`, the storage socket the lb dials for its sessions.
pub(crate) const STORAGE_RPC: ListenerId = ListenerId(0x0021);
/// SEAM-12 §3.3 listener 0x0022 `storage.payload.local`, the storage payload socket.
pub(crate) const STORAGE_PAYLOAD: ListenerId = ListenerId(0x0022);

/// The socket path of a storage local listener, relative to the runtime directory, from nv-stx-net's generated
/// `LISTENERS` table (SEAM-12 §3.3, WP-D0-16 P4a-2): the path nv-stx-storage binds. `None` unless the row exists, is
/// nv-stx-storage's and is a Unix socket; the lb then refuses its configuration rather than dial a guessed path.
pub(crate) fn storage_socket(id: ListenerId) -> Option<&'static str> {
    let l = nv_stx_net::registry::listener(id)?;
    if l.service == ServiceKind::Storage && l.transport.is_unix() {
        l.default_socket
    } else {
        None
    }
}
/// The SEAM-02 `ServiceRole` name the effective config must carry.
pub(crate) const ROLE: &str = "lb";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Values {
    net: Net,
    #[serde(default)]
    runtime_dir: Option<String>,
    /// Quiet placement (SEAM-19 §3.10, fragment 1.0-15); absent = off.
    #[serde(default)]
    placement: nv_stx_config::placement::PlacementValues,
    #[cfg(feature = "bed-file-identity")]
    identity: Identity,
    /// P3a: a product build's `[identity]` holds `[identity.store]` ([`StoreValues`]) and (WP-D3-17 L2b) `[identity.feed]`
    /// with `identity.max_clock_skew_s`, never `identity.files`; absent, as before.
    #[cfg(not(feature = "bed-file-identity"))]
    #[serde(default)]
    identity: Option<Identity>,
    /// S1.23 P11 (product builds): `[metadata]`, the signed metadata catalog the endpoint directory comes from
    /// ([`CatalogConfig`]). A bed build keeps its `identity.files.endpoints` file and refuses the table as an unknown
    /// key (78), as before.
    #[cfg(not(feature = "bed-file-identity"))]
    #[serde(default)]
    metadata: Option<Metadata>,
    /// P5-3c-2: the SEAM-19 bootstrap `[topology]` keys `site`, `rack` and `server` (node.toml, SEAM-19 §3.10; SEAM-11
    /// owns their meaning), carried into the effective config for the lb's HELLO `topology` (SEAM-08 §3.6). No new key
    /// is defined here. Required in every build (S1.23: a product start dials storage too, and its HELLO needs them).
    topology: Topology,
    /// S6.27 (every build): how many threads the PUT-ETag MD5 pool starts, 1..=[`MAX_MD5_WORKERS`];
    /// absent means one per two CPUs the lb may run on (`pipeline::md5x::workers_for`). For a host where the lb shares
    /// few cores with storage (a BlueField-3's eight).
    #[serde(default)]
    md5_workers: Option<u32>,
    /// S6.27 lever (e) D1 (every build): whether a PUT-ETag MD5 worker requeues the bodies it just hashed without
    /// waking another worker, and takes them again itself (`pipeline::md5x::worker`); absent means off. An unmeasured
    /// performance lever, so off until its A/B.
    #[serde(default)]
    md5_self_requeue: Option<bool>,
    /// Every build: how many lbs dial each storage process, 1..=[`MAX_LBS_PER_STORAGE`]; absent means 1. Storage holds
    /// at most [`STORAGE_MAX_SESSIONS`] sessions, so each lb's sessions per storage target are sized to its share
    /// ([`exec_sessions_for`]): 1 keeps [`MAX_EXEC_SESSIONS`], 2 gives 15 on a card (19 with the META-only ones), 7 gives 1. For a
    /// host where two or more lbs share one storage.
    #[serde(default)]
    lbs_per_storage: Option<u32>,
    /// D9-4c PILOT (bed only): how many storage sessions the exec path holds, 1..=[`MAX_EXEC_SESSIONS`]; absent means
    /// [`MAX_EXEC_SESSIONS`].
    #[cfg(feature = "bed-file-identity")]
    #[serde(default)]
    exec_sessions: Option<u32>,
    /// S6.29-AIS-L1 option C (every build): whether a single-shot PutObject prefers a storage worker on the lb's own
    /// node (`pipeline::exec::place`); absent means off. The locality preference is an unmeasured performance lever, so
    /// it stays off until measured (the operator's "always measure first"); the namespace-eligibility handling (a
    /// reserve-time decline cached, then one alternate) works either way.
    #[serde(default)]
    put_local_preference: Option<bool>,
    /// E4b, S5.6 (every build since S5.6): the storage nodes, one per node: a 0x0021 socket (`unix:/abs/path`, or the
    /// bare absolute path) or, S5.6-3a, a `storage.rpc` (0x0020) address `tcp://host:port`; absent means the one
    /// registry socket under `runtime_dir`. Each gets `exec_sessions` sessions.
    ///
    /// `tcp://` targets are opt-in. On each such session (slice 1c) the lb admits storage only if its verified service
    /// decision carries key 39, the SEAM-11 instance of its admitted (node, role) (absent: `ID_ADMISSION_MISSING`), and
    /// its HELLO_ACK asserts exactly that instance (another: `ID_ROLE_MISMATCH`); it routes by the decision's instance,
    /// so one admitted node cannot take another's instance.
    #[serde(default)]
    storage_targets: Option<Vec<String>>,
    /// SEAM-08 §3.15 `transport.fallback_profile` (default none; an explicit named profile only). S5.6-3a: a `tcp://`
    /// storage target needs `compat-only`: its payload rides inline in nvrpc frames, declared, never a silent fallback.
    #[serde(default)]
    transport: Option<TransportValues>,
    /// WP-D0-17 task 1 (every build with CP-018 linked; S1.17 opened it to product builds): which namespace
    /// authorization selection this lb's linked CP-018 answers to. Absent: no provider is admitted, and a namespace that
    /// selects one is 503 (SEAM-14 INV-AUZ-62).
    #[cfg(feature = "provider-cp-018")]
    #[serde(default)]
    authz: Option<Authz>,
    /// RDMA R2 (bed only, with the cuObject provider linked; DEVELOPMENT-ONLY): the RDMA device the lb answers a GET
    /// with an `x-amz-rdma-token` through. Absent: no provider is opened, and such a GET stays 501.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    #[serde(default)]
    cuobject: Option<CuObject>,
    /// S2.7 (bed only, `dev-worker` builds): the plugin worker the lb's supervisor runs PutObject's `put.admit` on.
    #[cfg(feature = "dev-worker")]
    #[serde(default)]
    dev_worker: Option<DevWorkerValues>,
    /// `[metering]` (every build since S4.20; [`Metering`]): `append`, a product key, and in a bed build also this lb's
    /// SEAM-18 producer assignment (WP-D3-20 task 1, XO GO; the stage-meter bed-key precedent), a stand-in for the
    /// installed telemetry assignment (SEAM-03 `0x11`) that the product path does not have yet. Without an assignment
    /// no producer is built and nothing is counted (SEAM-25 owner ruling B2); the assignment is refused outside a dev
    /// trust domain at load.
    #[serde(default)]
    metering: Option<Metering>,
    /// S5.8 slice 4 (every build; a bed build refuses it): `[readiness]`, the pool and member `lb.readiness` answers
    /// for (SEAM-12 §3.11.1) and (slice 6) the ingress group whose `frontend` certificates it accepts. Interim: taken
    /// from the configuration until the agent's frontend reconciler delivers the ingress-group record. Absent:
    /// `lb.readiness` is not bound.
    #[serde(default)]
    readiness: Option<ReadinessValues>,
}

/// `[readiness]` as written (S5.8 slice 4).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadinessValues {
    /// The pool reference HAProxy's probe path carries (`nv_stx_net::haproxy::Token`).
    pool: String,
    /// This member's opaque reference in the body.
    member: String,
    /// S5.8 slice 6: this lb's ingress group (SEAM-02 `IngressGroupId` text, `ig_…`), the only qualifier a probe's
    /// `frontend/q/<ingress-group-id>` certificate may carry. Required: absent is refused, never an unbound verifier.
    #[serde(default)]
    ingress_group: Option<String>,
    /// S5.8 slice 7: the approved HAProxy frontend source addresses (IP literals or CIDR prefixes) `lb.readiness`
    /// accepts TCP connections from. Required and non-empty: absent or empty is refused, never "allow all".
    #[serde(default)]
    allowed_sources: Option<Vec<String>>,
    /// S5.8 slice 8: the bound, in seconds, of the stop's drain window, during which `lb.readiness` stays open
    /// answering 404 `draining`: 1 to [`DRAIN_S_MAX`], default [`DEFAULT_READINESS_DRAIN_S`].
    #[serde(default)]
    drain_s: Option<u32>,
}

/// `[dev_worker]` (bed only, `dev-worker` builds; S2.7, SEAM-16 OD-EXT-04 (a)): the plugin worker executable the lb's
/// worker supervisor starts under the local-development launch (SEAM-16 §3.21, never isolation evidence), and the
/// release digest its bytes must have. Absent: the zero-plugin gate. Present: every PutObject runs `put.admit` on that
/// worker before its Dispatch and its first body byte; a worker that cannot run refuses the PUT (INV-EXT-18). The
/// shape of nv-stx-storage's table, with the lb's own slots.
#[cfg(feature = "dev-worker")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevWorkerValues {
    /// The worker executable (an SDK worker binary); absolute.
    exe: String,
    /// The worker's scratch directory; absolute.
    scratch: String,
    /// The SHA-256 of `exe`'s bytes: 64 lower-case hex digits.
    release_digest: String,
    /// An lb worker slot uid (OD-EXT-04 (a), [1065536, 1069631]). Present: the worker runs as
    /// `nvstx-lbworker@<slot_uid>.service`, started through systemd by the lb's `nv-stx-worker-ctl` helper
    /// (SEAM-16 §12.2), not under the local-development launch, and `scratch` is not used. Absent: the
    /// local-development launch. A storage slot is refused.
    #[serde(default)]
    slot_uid: Option<u32>,
}

/// The validated `[dev_worker]` table.
#[cfg(feature = "dev-worker")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevWorkerConfig {
    /// The worker executable.
    pub(crate) exe: PathBuf,
    /// The worker's scratch directory.
    pub(crate) scratch: PathBuf,
    /// The digest the executed bytes must have.
    pub(crate) release_digest: [u8; 32],
    /// The lb worker slot of the systemd unit route; `None` is the local-development launch.
    pub(crate) slot: Option<nv_stx_config::worker_slots::LbSlotUid>,
}

/// The validated `[dev_worker]` table: absolute paths, a 64-digit lower-case hex digest and, if any, an lb slot.
#[cfg(feature = "dev-worker")]
fn dev_worker(v: Option<DevWorkerValues>) -> Result<Option<DevWorkerConfig>, LbConfigError> {
    let Some(v) = v else { return Ok(None) };
    let (exe, scratch) = (PathBuf::from(v.exe), PathBuf::from(v.scratch));
    if !exe.is_absolute() || !scratch.is_absolute() {
        return Err(field(
            "dev_worker",
            "exe and scratch must be absolute paths",
        ));
    }
    let lower = v
        .release_digest
        .bytes()
        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let release_digest = hex32(&v.release_digest).filter(|_| lower).ok_or(field(
        "dev_worker",
        "release_digest must be 64 lower-case hex digits",
    ))?;
    let slot = match v.slot_uid {
        None => None,
        Some(uid) => Some(
            nv_stx_config::worker_slots::LbSlotUid::new(uid).ok_or(field(
                "dev_worker",
                "slot_uid must be an lb worker slot uid (SEAM-16 OD-EXT-04 (a))",
            ))?,
        ),
    };
    Ok(Some(DevWorkerConfig {
        exe,
        scratch,
        release_digest,
        slot,
    }))
}

/// `[metering]`. Bed builds only (WP-D3-20 task 1): `metering.producer_id` (the canonical `tp_` text of a SEAM-02
/// `ProducerId`, minted by the bed's seed tool from OS entropy, never derived) and `metering.producer_index` (the
/// SEAM-18 index, 0-65535), both or neither. A product build has no such fields, so `deny_unknown_fields` refuses them
/// there (SEAM-25 owner ruling B2: no producer without an installed assignment).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metering {
    #[cfg(feature = "bed-file-identity")]
    #[serde(default)]
    producer_id: Option<String>,
    #[cfg(feature = "bed-file-identity")]
    #[serde(default)]
    producer_index: Option<u32>,
    /// S4.20 (XO ruling, 16 November 2026; a product key, every build): whether the producer appends its sealed
    /// checkpoints through C2 `AppendMeterCheckpoint` (SEAM-03 §3.16, SEAM-25 §3.9) instead of discarding them (owner
    /// ruling B1). Default **true** since the S4.20 hot-path A/B (XO ruling of 17 November 2026: no confirmed
    /// regression and no metering cost on the request path); `append = false` turns it off. Without a producer
    /// assignment it is inert, never a refusal (one warning at load when a bed `metering` table is given). S4.21 5b-2b
    /// (XO ruling (d) and the S4.20 gate, 17 November 2026): a product build's producer, the one storage answers to
    /// `OwnMeterProducer`, honours it exactly as the bed's does.
    #[serde(default = "append_default")]
    append: bool,
}

/// `metering.append`'s default: on (S4.20).
fn append_default() -> bool {
    true
}

/// The validated `metering` table.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MeteringConfig {
    /// The SEAM-18 `ProducerId` of this lb's `LbRelay` producer.
    pub(crate) producer_id: nv_stx_types::id::ProducerId,
    /// Its SEAM-18 index on the node.
    pub(crate) producer_index: u16,
}

/// RDMA R2: `cuobject.device` (the RDMA device name, 1-64 bytes), `cuobject.port` (1-255) and `cuobject.gid_index`
/// (the local GID, the IPv4-mapped RoCEv2 GID of the interface clients reach).
#[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CuObject {
    device: String,
    port: u8,
    gid_index: u8,
}

/// WP-D0-17 task 1: `authz.cp018_provider`, the SEAM-02 `ProviderRef` (DM-CBE, 64 bytes as 128 lowercase hex digits,
/// as the bed source and the signed metadata catalog spell a namespace's `authz_selection`) that a namespace must select
/// for CP-018 to decide. A stand-in for SEAM-16 package admission, which replaces it.
#[cfg(feature = "provider-cp-018")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authz {
    cp018_provider: String,
}

/// Whether this build is the `generic-host` deployment profile (SEAM-19 §3.28): the `generic` feature set, as the
/// agent's `lifecycle::probe::deployment_profile` decides. Every other build is the BlueField card's.
pub(crate) const GENERIC_HOST: bool = cfg!(feature = "generic");

/// q114 (operator decision, 12 November 2026: "48 on big hosts only"): the exec pool of a profile. A generic host
/// opens 48 (aisf2, LAB ae1a90973: es48 vs es32, AU 92.62 vs 88.48 %, +4.7 % MiB/s, one run per arm); the BlueField
/// card keeps 32 (T1-37's 32 concurrent requests) until a card A/B, which must resize the RDMA locked-memory limit
/// first. nv-stx-storage sizes its acceptor and its GET engine from the same feature.
pub(crate) const fn max_exec_sessions(generic_host: bool) -> u32 {
    if generic_host { 48 } else { 32 }
}

/// Storage's session limit in a profile (nv-stx-storage `acceptor::MAX_SESSIONS`): the exec pool, the
/// [`META_SESSIONS`] and four to spare.
pub(crate) const fn storage_max_sessions(generic_host: bool) -> u32 {
    if generic_host { 56 } else { 40 }
}

/// D9-4c PILOT: the most storage sessions the lb's exec path opens ([`max_exec_sessions`] of this build's profile;
/// storage accepts [`STORAGE_MAX_SESSIONS`]): the bed's `exec_sessions` key's ceiling (S1.23: a bed tunable, not a
/// SEAM-19 key). The pool a start opens without that key is [`default_exec_sessions`].
pub(crate) const MAX_EXEC_SESSIONS: u32 = max_exec_sessions(GENERIC_HOST);

/// q114's size class ("48 on big hosts only"): the host the 48-session evidence measured, aisf2, an i8ge.24xlarge
/// (96 vCPU, 768 GiB). A host at or above both bounds is "big"; 700 GiB leaves room for the memory the kernel and
/// firmware keep out of `MemTotal` on a 768 GiB host.
pub(crate) const BIG_HOST_MIN_CPUS: usize = 96;
/// `MemTotal` in KiB at or above which a host is big (with [`BIG_HOST_MIN_CPUS`]).
pub(crate) const BIG_HOST_MIN_MEM_KIB: u64 = 700 * 1024 * 1024;

/// Whether a host of `cpus` usable CPUs and `mem_kib` KiB of `MemTotal` is in q114's big size class. Pure.
pub(crate) const fn host_is_big(cpus: usize, mem_kib: u64) -> bool {
    cpus >= BIG_HOST_MIN_CPUS && mem_kib >= BIG_HOST_MIN_MEM_KIB
}

/// The exec pool a start opens without the bed's `exec_sessions` key: 48 only on a generic host of q114's big size
/// class, 32 on every smaller generic host and always on the card (whose build never has the `generic` feature).
pub(crate) const fn exec_sessions_default(generic_host: bool, big_host: bool) -> u32 {
    if generic_host && big_host {
        max_exec_sessions(true)
    } else {
        max_exec_sessions(false)
    }
}

/// This host's size, read once at start: the CPUs this process may use (`available_parallelism`: affinity and cgroup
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

/// [`exec_sessions_default`] for this build on this host, read once (the first start that needs it); the decision is
/// logged with the values it read.
pub(crate) fn default_exec_sessions() -> u32 {
    static DEFAULT: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *DEFAULT.get_or_init(|| {
        let (cpus, mem_kib) = host_size();
        let big = host_is_big(cpus, mem_kib);
        let n = exec_sessions_default(GENERIC_HOST, big);
        tracing::info!(
            generic_host = GENERIC_HOST,
            cpus,
            mem_kib,
            big_host = big,
            exec_sessions = n,
            "q114: exec pool by host size class"
        );
        n
    })
}

// SEAM-08 INV-RPC-16: storage holds at most this many sessions (nv-stx-storage `acceptor::MAX_SESSIONS`) and closes a
// further connection at once, with no wire signal; every lb that dials it shares them
pub(crate) const STORAGE_MAX_SESSIONS: u32 = storage_max_sessions(GENERIC_HOST);

/// The storage sessions beside an exec pool of more than one session that carry META only. Storage answers META on a
/// session's own thread, so on a session shared with exec work a lookup waited behind that work (b1, c32 1 MiB PUT:
/// `ReadPolicyState` 26 ms p50 / 109 ms p90 at the lb against a 5.7 ms serve, authorization 92 / 180 ms; with these,
/// 6.3 / 8.6 ms and 13 / 16 ms). Four keep the exec pool and these under storage's sessions, with room left for a
/// re-established one.
pub(crate) const META_SESSIONS: u32 = 4;

/// The highest `lbs_per_storage`: the most lbs whose sessions ([`exec_sessions_for`]) fit one card storage (the key's
/// range in every profile).
pub(crate) const MAX_LBS_PER_STORAGE: u32 = 7;

/// The exec sessions per storage target of an lb that shares each storage with `lbs_per_storage - 1` others, for a
/// storage of `storage_max` sessions and an exec pool of at most `max_exec`, or `None` when no exec session fits that
/// share or it is past [`MAX_LBS_PER_STORAGE`]. Each lb takes an equal part of `storage_max` less one (the slot a
/// re-established session takes while its lost one still holds its own), and [`META_SESSIONS`] of that part go to the
/// META-only sessions; the rest, at most `max_exec`, is the exec pool. Card (40, 32): 1 → 32, 2 → 15, 3 → 9, 7 → 1
/// (which then carries META too); generic host (56, 48): 1 → 48, 2 → 23, 7 → 3; 0 or 8 and more → `None`.
pub(crate) const fn exec_sessions_sized(
    lbs_per_storage: u32,
    storage_max: u32,
    max_exec: u32,
) -> Option<u32> {
    if lbs_per_storage == 0 || lbs_per_storage > MAX_LBS_PER_STORAGE {
        return None;
    }
    let part = (storage_max - 1) / lbs_per_storage;
    match part.saturating_sub(META_SESSIONS) {
        0 => None,
        n if n > max_exec => Some(max_exec),
        n => Some(n),
    }
}

/// [`exec_sessions_sized`] for this build's profile: the build's ceiling (the const checks below and in `main`).
pub(crate) const fn exec_sessions_for(lbs_per_storage: u32) -> Option<u32> {
    exec_sessions_sized(lbs_per_storage, STORAGE_MAX_SESSIONS, MAX_EXEC_SESSIONS)
}

/// Whether this lb runs a generic-host build on a big host (q114): exactly when [`default_exec_sessions`] chose the
/// larger pool. nv-stx-storage sizes its sessions and GET pool by the same class (`pools::big_generic_host`, the same
/// bounds), so storage holds 56 only where this is true and 40 everywhere else.
pub(crate) fn big_generic_host() -> bool {
    default_exec_sessions() == max_exec_sessions(true)
}

/// [`exec_sessions_sized`] for this host's class: storage's sessions and the exec pool's ceiling of a big generic host
/// (56, 48) or of every smaller host and the card (40, 32), so every lb's share fits what its storage holds.
pub(crate) fn exec_sessions_here(lbs_per_storage: u32) -> Option<u32> {
    let big = big_generic_host();
    exec_sessions_sized(
        lbs_per_storage,
        storage_max_sessions(big),
        max_exec_sessions(big),
    )
}

// the key's range is exactly the shares `exec_sessions_for` sizes, in both profiles
const _: () = assert!(exec_sessions_sized(MAX_LBS_PER_STORAGE, 40, 32).is_some());
const _: () = assert!(exec_sessions_sized(MAX_LBS_PER_STORAGE, 56, 48).is_some());
const _: () = assert!(exec_sessions_for(MAX_LBS_PER_STORAGE + 1).is_none());

/// The `exec_sessions` refusal's range, this profile's.
#[cfg(feature = "bed-file-identity")]
const EXEC_SESSIONS_RANGE: &str = if GENERIC_HOST {
    "must be 1-48"
} else {
    "must be 1-32"
};
/// The `lbs_per_storage` refusal, naming this profile's storage sessions.
const LBS_PER_STORAGE_RANGE: &str = if GENERIC_HOST {
    "must be 1-7 (the lbs that dial each storage process share its 56 sessions)"
} else {
    "must be 1-7 (the lbs that dial each storage process share its 40 sessions)"
};

/// S6.27: the most PUT-ETag MD5 workers the lb starts, and the `md5_workers` key's upper bound.
pub(crate) const MAX_MD5_WORKERS: usize = 16;

/// E4b: the most storage targets (nodes) one lb dials.
pub(crate) const MAX_STORAGE_TARGETS: usize = 4;

/// The SEAM-19 bootstrap `topology.site`, `topology.rack` and `topology.server` keys, as the HELLO carries them.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Topology {
    /// SEAM-02 `SiteName`.
    pub(crate) site: String,
    /// SEAM-02 `RackName`.
    pub(crate) rack: String,
    /// SEAM-02 `ServerName`.
    pub(crate) server: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Net {
    frontend: Frontend,
    /// S5.8 slice 4: the `Management` plane binding `lb.readiness` binds on; required with `[readiness]`.
    #[serde(default)]
    management: Option<Frontend>,
    #[serde(default)]
    listeners: Listeners,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frontend {
    interface: String,
    address: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listeners {
    #[serde(default)]
    lb_s3: LbS3,
    /// S5.8 slice 4: `lb.readiness`'s port override.
    #[serde(default)]
    lb_readiness: LbReadiness,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LbReadiness {
    #[serde(default)]
    port: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LbS3 {
    #[serde(default)]
    port: Option<u32>,
    /// Unauthenticated connections per source (IPv4 address, IPv6 /64) on `lb.s3`: 1..=[`MAX_CONNECTIONS_PER_SOURCE`].
    /// Absent: `serve::gate::DEFAULT_PER_SOURCE` (4,096).
    #[serde(default)]
    max_connections_per_source: Option<u32>,
}

/// SEAM-08 §3.15 `[transport]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransportValues {
    #[serde(default)]
    fallback_profile: Option<String>,
}

/// The one profile `transport.fallback_profile` may name (SEAM-09 `compat-only`): payload inline in nvrpc frames.
pub(crate) const COMPAT_PROFILE: &str = "compat-only";
/// The key that declares it.
pub(crate) const FALLBACK_PROFILE_KEY: &str = "transport.fallback_profile";

/// The host of a `tcp://` storage target: an IP literal, or a DNS name (LDH labels), lowercased.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TcpHost {
    Ip(IpAddr),
    Name(String),
}

impl core::fmt::Display for TcpHost {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TcpHost::Ip(IpAddr::V6(a)) => write!(f, "[{a}]"),
            TcpHost::Ip(a) => write!(f, "{a}"),
            TcpHost::Name(n) => f.write_str(n),
        }
    }
}

/// One storage target (S5.6-3a): the 0x0021 socket of a storage process on this machine, or the `storage.rpc`
/// (0x0020) address of one on another. A `tcp://` target carries the address only: which node must answer there is
/// never configured; it is the node of the admission decision storage proves at HELLO_ACK.
///
/// `tcp://` targets are opt-in. Slice 1c binds the instance a `tcp://` peer asserts at HELLO_ACK to its verified
/// decision's key 39 (absent: `ID_ADMISSION_MISSING`; another instance: `ID_ROLE_MISMATCH`), and the lb routes by the
/// decision's instance, so an admitted storage node cannot impersonate another's instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageTarget {
    Unix(PathBuf),
    Tcp { host: TcpHost, port: u16 },
}

impl StorageTarget {
    /// Parses one `storage_targets` entry: `unix:/abs/path`, a bare absolute path, or `tcp://host:port` (`host` an IPv4
    /// literal, a bracketed IPv6 literal or a DNS name; `port` 1-65535 and never 7451, `storage.xfer.compat`).
    ///
    /// # Errors
    /// The rule broken.
    pub(crate) fn parse(s: &str) -> Result<StorageTarget, &'static str> {
        if let Some(rest) = s.strip_prefix("tcp://") {
            return parse_tcp(rest);
        }
        let path = s.strip_prefix("unix:").unwrap_or(s);
        let p = PathBuf::from(path);
        if !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir) {
            return Err(
                "each must be unix:/abs/path, an absolute path with no `..`, or tcp://host:port",
            );
        }
        Ok(StorageTarget::Unix(p))
    }

    /// The target as the session's inputs name it in logs: the socket path, or `tcp://host:port`.
    pub(crate) fn label(&self) -> PathBuf {
        match self {
            StorageTarget::Unix(p) => p.clone(),
            StorageTarget::Tcp { host, port } => PathBuf::from(format!("tcp://{host}:{port}")),
        }
    }
}

/// `host:port` of a `tcp://` target: no user, path, query or fragment.
fn parse_tcp(rest: &str) -> Result<StorageTarget, &'static str> {
    const BAD_HOST: &str = "a tcp:// host must be an IP literal or a DNS name";
    const BAD_PORT: &str = "a tcp:// port must be 1-65535";
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, p) = v6.split_once("]:").ok_or(BAD_HOST)?;
        let a: std::net::Ipv6Addr = h.parse().map_err(|_| BAD_HOST)?;
        (TcpHost::Ip(IpAddr::V6(a)), p)
    } else {
        let (h, p) = rest.rsplit_once(':').ok_or(BAD_PORT)?;
        let host = match h.parse::<std::net::Ipv4Addr>() {
            Ok(a) => TcpHost::Ip(IpAddr::V4(a)),
            Err(_) if is_dns_name(h) => TcpHost::Name(h.to_ascii_lowercase()),
            Err(_) => return Err(BAD_HOST),
        };
        (host, p)
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD_PORT);
    }
    let port: u16 = port.parse().map_err(|_| BAD_PORT)?;
    if port == 0 {
        return Err(BAD_PORT);
    }
    if port == 7451 {
        return Err("tcp:// port 7451 is storage.xfer.compat (SEAM-12 0x0023), never storage.rpc");
    }
    if matches!(host, TcpHost::Ip(ip) if ip.is_unspecified() || ip.is_multicast()) {
        return Err(BAD_HOST);
    }
    Ok(StorageTarget::Tcp { host, port })
}

/// A DNS name of LDH labels (1-63 bytes each, no leading or trailing hyphen), at most 253 bytes, not all digits.
fn is_dns_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The highest `net.listeners.lb_s3.max_connections_per_source`: the listener's aggregate connection cap (SEAM-07
/// §3.3: 8,192), so one source can never be allowed more than every source together.
pub(crate) const MAX_CONNECTIONS_PER_SOURCE: u32 = 8_192;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[cfg(feature = "bed-file-identity")]
    files: IdentityFiles,
    /// P3a of the product data path: `[identity.store]`, the product identity source ([`IdentityStore`]), in every
    /// build. With `identity.files` it refuses (78).
    #[serde(default)]
    store: Option<StoreValues>,
    /// WP-D3-17 L2b (as storage's; the XO's HIGH 2: every build): `[identity.feed]`, the verifier's revocation feed, in
    /// nv-stx-config's one shape and validation (the SEAM-19 key owner's condition 1; it holds no bed-only key). Absent:
    /// a `dev-*` trust domain starts with the advisory `revocation_feed_unconfigured`, any other refuses the start
    /// (`session::configure_feed`).
    #[serde(default)]
    feed: Option<nv_stx_config::bootstrap::FeedValues>,
    /// SEAM-13 §3.25 `identity.max_clock_skew_s` (default 300), read only with `[identity.feed]`.
    #[serde(default)]
    max_clock_skew_s: Option<u64>,
}

/// `[identity.store]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreValues {
    root_spki_sha256: String,
    trust_bundle: String,
    service_cert_chain: String,
    key_store: String,
    admission_result: String,
    /// P4b: the `lb.s3` endpoint certificate keys, all five or none.
    #[serde(default)]
    endpoint_ca_spki_sha256: Option<String>,
    #[serde(default)]
    endpoint_ca: Option<String>,
    #[serde(default)]
    endpoint_cert_chain: Option<String>,
    #[serde(default)]
    endpoint_key_name: Option<String>,
    #[serde(default)]
    endpoint_alias: Option<String>,
}

/// `[metadata]` as written (product builds): storage's three catalog keys (nv-stx-storage `config.rs`, S1.23 P6).
#[cfg(not(feature = "bed-file-identity"))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    #[serde(default)]
    catalog: Option<String>,
    #[serde(default)]
    catalog_min_generation: Option<u64>,
    #[serde(default)]
    catalog_floor: Option<String>,
}

/// S1.23 P11: the key path of the signed metadata catalog ([`CatalogConfig`]), storage's own name.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) const CATALOG_KEY: &str = "metadata.catalog";
/// S1.23 P11: the key path of the catalog's configured minimum generation.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) const CATALOG_MIN_GENERATION_KEY: &str = "metadata.catalog_min_generation";
/// S1.23 P11: the key path of the catalog floor file.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) const CATALOG_FLOOR_KEY: &str = "metadata.catalog_floor";

/// S1.23 P11 (product builds): `[metadata] catalog`, `catalog_min_generation` and `catalog_floor`, all three or none,
/// with storage's rules and refusals (nv-stx-storage `config::CatalogConfig`, S1.23 P6). The floor in force is
/// max(`min_generation`, the floor file); the file holds the highest generation this lb has accepted, so a restart
/// never lowers it (SEAM-13 INV-ID-12). The lb's catalog door (`pipeline::catalog_door`) reads it.
#[cfg(not(feature = "bed-file-identity"))]
#[cfg_attr(
    not(feature = "provider-cp-021"),
    allow(
        dead_code,
        reason = "the endpoint directory exists only with the S3 front end (CP-021)"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CatalogConfig {
    /// The signed catalog file (`provision-identity sign-catalog`), absolute and normalized.
    pub(crate) path: PathBuf,
    /// The configured minimum generation, at least 1: never defaulted.
    pub(crate) min_generation: core::num::NonZeroU64,
    /// The floor file the lb writes, absolute and normalized, never the catalog's own path.
    pub(crate) floor: PathBuf,
}

/// `[metadata]`'s three keys as one [`CatalogConfig`] or none (storage's `catalog_config`, the same rules and
/// refusals).
#[cfg(not(feature = "bed-file-identity"))]
fn catalog_config(m: Option<&Metadata>) -> Result<Option<CatalogConfig>, LbConfigError> {
    let Some(m) = m else {
        return Ok(None);
    };
    match (
        m.catalog.as_deref(),
        m.catalog_min_generation,
        m.catalog_floor.as_deref(),
    ) {
        (None, None, None) => Ok(None),
        (Some(p), Some(min), Some(f)) => {
            let path = normalized_absolute(p, CATALOG_KEY)?;
            let floor = normalized_absolute(f, CATALOG_FLOOR_KEY)?;
            let min_generation = core::num::NonZeroU64::new(min)
                .ok_or_else(|| field(CATALOG_MIN_GENERATION_KEY, "must be at least 1"))?;
            if floor == path {
                return Err(field(CATALOG_FLOOR_KEY, "must not be the catalog file"));
            }
            Ok(Some(CatalogConfig {
                path,
                min_generation,
                floor,
            }))
        }
        _ => Err(field(
            CATALOG_KEY,
            "metadata.catalog, metadata.catalog_min_generation and metadata.catalog_floor are set together or not at all",
        )),
    }
}

/// An absolute path with no `.` or `..` segment, normalized (storage's `normalized_absolute`).
#[cfg(not(feature = "bed-file-identity"))]
fn normalized_absolute(p: &str, key: &'static str) -> Result<PathBuf, LbConfigError> {
    use std::path::Component;
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        return Err(field(key, "must be an absolute path"));
    }
    // the raw segments too: `Path::components` drops an interior `.` silently
    if p.split('/').any(|s| s == "." || s == "..")
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(field(key, "must not contain `.` or `..`"));
    }
    Ok(path.components().collect())
}

/// P4b of the product data path (SEAM-13 §3.18; `nv_stx_identity::endpoint`, the interim `EndpointIdentity`): the one
/// namespace endpoint certificate `lb.s3` serves, issued by a separately pinned endpoint CA (customer PKI, never a
/// trust-bundle plane), its key in `identity.store.key_store`. Checked at load by [`crate::admission::load_endpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EndpointStore {
    /// `identity.store.endpoint_ca_spki_sha256` (64 lowercase hex digits): SHA-256 of the endpoint CA's DER SPKI.
    pub(crate) ca_spki_sha256: [u8; 32],
    /// `identity.store.endpoint_ca`: the endpoint CA certificate, PEM.
    pub(crate) ca: PathBuf,
    /// `identity.store.endpoint_cert_chain`: PEM, leaf first.
    pub(crate) cert_chain: PathBuf,
    /// `identity.store.endpoint_key_name`: the endpoint key's name in the key store.
    pub(crate) key_name: String,
    /// `identity.store.endpoint_alias`: the alias (SNI) served, a lowercase DNS name.
    pub(crate) alias: String,
}

/// P3a of the product data path (SEAM-13 §3.4; `nv_stx_identity::service_identity`): the lb's product identity source.
/// Keys `identity.store.*` (SEAM-19 rows owed in the docs PR); the key's name in the store is `service`. The bundle's
/// held generation is not persisted yet (floor 0, a named residual). A product start (S1.23) requires it and its
/// endpoint keys (78 without), and judges it on the synchronised kernel clock (P8, SEAM-06 OD-LK-25 widened).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityStore {
    /// `identity.store.root_spki_sha256` (64 lowercase hex digits): SHA-256 of the cluster root's DER SPKI.
    pub(crate) root_spki_sha256: [u8; 32],
    /// `identity.store.trust_bundle`: the signed §3.4 bundle.
    pub(crate) trust_bundle: PathBuf,
    /// `identity.store.service_cert_chain`: PEM, leaf first.
    pub(crate) service_cert_chain: PathBuf,
    /// `identity.store.key_store`: the role's `FileKeyStore` directory.
    pub(crate) key_store: PathBuf,
    /// `identity.store.admission_result`: the lb's signed admission decision.
    pub(crate) admission_result: PathBuf,
    /// P4b: the `lb.s3` endpoint certificate; `None` when no `identity.store.endpoint_*` key is set.
    pub(crate) endpoint: Option<EndpointStore>,
}

#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build refuses identity.store")
)]
fn identity_store(v: &StoreValues) -> Result<IdentityStore, LbConfigError> {
    let root_spki_sha256 = hex32(&v.root_spki_sha256).ok_or(field(
        "identity.store.root_spki_sha256",
        "must be 64 lowercase hex digits",
    ))?;
    let path = |p: &str, key: &'static str| -> Result<PathBuf, LbConfigError> {
        if p.split('/').any(|s| s == "." || s == "..") {
            return Err(field(key, "must not contain `.` or `..`"));
        }
        absolute(p, key)
    };
    let endpoint = match (
        &v.endpoint_ca_spki_sha256,
        &v.endpoint_ca,
        &v.endpoint_cert_chain,
        &v.endpoint_key_name,
        &v.endpoint_alias,
    ) {
        (None, None, None, None, None) => None,
        (Some(pin), Some(ca), Some(chain), Some(key_name), Some(alias)) => Some(EndpointStore {
            ca_spki_sha256: hex32(pin).ok_or(field(
                "identity.store.endpoint_ca_spki_sha256",
                "must be 64 lowercase hex digits",
            ))?,
            ca: path(ca, "identity.store.endpoint_ca")?,
            cert_chain: path(chain, "identity.store.endpoint_cert_chain")?,
            key_name: key_name.clone(),
            alias: alias.clone(),
        }),
        _ => {
            return Err(field(
                "identity.store",
                "the five identity.store.endpoint_* keys go together: name all of them or none",
            ));
        }
    };
    Ok(IdentityStore {
        root_spki_sha256,
        trust_bundle: path(&v.trust_bundle, "identity.store.trust_bundle")?,
        service_cert_chain: path(&v.service_cert_chain, "identity.store.service_cert_chain")?,
        key_store: path(&v.key_store, "identity.store.key_store")?,
        admission_result: path(&v.admission_result, "identity.store.admission_result")?,
        endpoint,
    })
}

/// The bed's file-backed identity inputs (the XO's ruling: a file-backed SEAM-13 `CertResolver` for the bed and dev
/// profile only). Paths only: no key bytes in the config (SEAM-08 INV-RPC-19).
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityFiles {
    pub(crate) service_cert_chain: PathBuf,
    pub(crate) service_key: PathBuf,
    pub(crate) trust_bundle: PathBuf,
    pub(crate) s3_cert_chain: PathBuf,
    pub(crate) s3_key: PathBuf,
    /// SEAM-13 §3.15a (0.22): the raw COSE_Sign1 kind-2 `ServiceAdmissionDecision` of this lb, at most 4,096 bytes,
    /// read and verified at load by [`crate::admission::load`]. Required: READY needs a verified decision.
    pub(crate) admission_result: PathBuf,
    /// SEAM-13 §3.15a (0.22): the bed's unsigned admission-signers file (`dev-*` only, INV-ID-56). Required.
    pub(crate) admission_signers: PathBuf,
    /// WP-D0-16 P5-3d-2 (XO ruling Q3, 5 November 2026): the bed's `lb.s3` endpoint directory
    /// (`nv-stx.lb-endpoints.v1`, `crate::pipeline::endpoint`), a stand-in for SEAM-12's endpoint subscription (SEAM-03
    /// OD-MD-29). Optional: without it the directory is empty and every `lb.s3` request is 421. Refused on a non-dev
    /// trust domain at load.
    #[serde(default)]
    pub(crate) endpoints: Option<PathBuf>,
    /// WP-D0-11 PR-2b (XO GO, 6 November 2026): the directory the lb's stage-meter lines go to
    /// (`crate::pipeline::stage`). Optional: without it the lb writes no stage lines. Refused on a non-dev trust
    /// domain at load.
    #[serde(default)]
    pub(crate) stage_spool: Option<PathBuf>,
}

/// The validated `lb.readiness` inputs (S5.8 slice 4): where it binds and what it answers for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "bed-file-identity",
    allow(
        dead_code,
        reason = "a bed build refuses [readiness]: it has no frontend plane"
    )
)]
pub(crate) struct ReadinessConfig {
    /// The `Management` plane binding (SEAM-12 §3.2).
    pub(crate) management: PlaneBinding,
    /// The `lb.readiness` override: its port.
    pub(crate) listener: ListenerOverride,
    /// The pool this member serves.
    pub(crate) pool: Token,
    /// This member's reference.
    pub(crate) member: Token,
    /// This lb's ingress group: the `frontend` certificate qualifier `lb.readiness` accepts (S5.8 slice 6).
    pub(crate) ingress_group: IngressGroupId,
    /// The approved HAProxy frontend source networks (S5.8 slice 7): never empty, never a /0.
    pub(crate) allowed_sources: Vec<IpNet>,
    /// The stop's drain window bound (S5.8 slice 8): 1 s to [`DRAIN_S_MAX`].
    pub(crate) drain: std::time::Duration,
}

/// The validated configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LbConfig {
    /// The `Frontend` plane binding that `lb.s3` binds on (SEAM-12 §3.2).
    pub(crate) frontend: PlaneBinding,
    /// The `lb.s3` override: its port (SEAM-12 §3.2 `ListenerOverride`).
    pub(crate) lb_s3: ListenerOverride,
    /// `net.listeners.lb_s3.max_connections_per_source`; `None`: the default.
    pub(crate) lb_s3_per_source: Option<usize>,
    /// S5.8 slice 4: `lb.readiness` (`[readiness]` with `[net.management]`); `None`: not bound.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(
            dead_code,
            reason = "a bed build refuses [readiness]: it has no frontend plane"
        )
    )]
    pub(crate) readiness: Option<ReadinessConfig>,
    /// The SEAM-19 runtime directory.
    pub(crate) runtime_dir: PathBuf,
    /// Quiet placement (SEAM-19 §3.10); `None` = off.
    pub(crate) placement: Option<nv_stx_config::placement::QuietPlacement>,
    /// 0x0021's socket path relative to `runtime_dir`, from the registry ([`storage_socket`]).
    pub(crate) storage_rpc_rel: &'static str,
    /// 0x0022's socket path relative to `runtime_dir`, from the registry ([`storage_socket`]).
    pub(crate) storage_payload_rel: &'static str,
    /// The bed's identity files.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) identity: IdentityFiles,
    /// P3a: the product identity source (`[identity.store]`); `None` when absent.
    pub(crate) identity_store: Option<IdentityStore>,
    /// WP-D3-17 L2b (every build): `[identity.feed]` validated by nv-stx-config
    /// ([`nv_stx_config::bootstrap::FeedValues`]); `None` when absent.
    pub(crate) identity_feed: Option<nv_stx_config::bootstrap::IdentityFeed>,
    /// S1.23 P11: the signed metadata catalog of the endpoint directory (`[metadata]`); `None`: an empty directory.
    #[cfg(not(feature = "bed-file-identity"))]
    #[cfg_attr(
        not(feature = "provider-cp-021"),
        allow(
            dead_code,
            reason = "the endpoint directory exists only with the S3 front end (CP-021)"
        )
    )]
    pub(crate) catalog: Option<CatalogConfig>,
    /// The topology labels of the lb's HELLO (each 1-63 bytes, SEAM-08 §3.6).
    pub(crate) topology: Topology,
    /// D9-4c PILOT: the exec path's storage sessions per target (the bed's `exec_sessions`, 1..=[`MAX_EXEC_SESSIONS`],
    /// default [`default_exec_sessions`]; a product build's is that default), at most [`exec_sessions_for`]
    /// `lbs_per_storage`: the smaller wins.
    pub(crate) exec_sessions: u32,
    /// S6.29-AIS-L1 option C: whether a single-shot PutObject prefers the lb's own node (the `put_local_preference`
    /// key, every build, default off).
    pub(crate) put_local_preference: bool,
    /// The `lbs_per_storage` key, 1..=[`MAX_LBS_PER_STORAGE`] (default 1).
    pub(crate) lbs_per_storage: u32,
    /// S6.27: the `md5_workers` key, 1..=16; `None`: the pool sizes itself from the CPUs (`pipeline::md5x::workers_for`).
    pub(crate) md5_workers: Option<usize>,
    /// S6.27 lever (e) D1: the `md5_self_requeue` key (default off).
    pub(crate) md5_self_requeue: bool,
    /// E4b, S5.6: the `storage_targets`; empty means the one registry socket ([`LbConfig::storage_rpc_socket`]).
    pub(crate) storage_targets: Vec<StorageTarget>,
    /// S5.6-3a: `transport.fallback_profile = "compat-only"` is declared (required by a `tcp://` target).
    pub(crate) compat_profile: bool,
    /// WP-D0-17 task 1: the provider release the linked CP-018 answers to (`authz.cp018_provider`), if any.
    #[cfg(feature = "provider-cp-018")]
    pub(crate) cp018_provider: Option<nv_stx_types::profile::ProviderRef>,
    /// RDMA R2: the cuObject provider's device (`cuobject`), if any.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    pub(crate) cuobject: Option<nv_stx_cuobject_rdma::Config>,
    /// S2.7: the supervised `put.admit` worker (`dev_worker`), if any.
    #[cfg(feature = "dev-worker")]
    pub(crate) dev_worker: Option<DevWorkerConfig>,
    /// WP-D3-20 task 1: the bed's producer assignment (`metering`), if any.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) metering: Option<MeteringConfig>,
    /// S4.20: `metering.append` (every build, default false): sealed checkpoints are appended, not discarded. Inert
    /// without a producer assignment. S4.21 5b-2b (the S4.20 gate, XO, 17 November 2026): a product build's producer
    /// (storage's `OwnMeterProducer` answer) appends only with it on, as the bed's does.
    pub(crate) metering_append: bool,
    /// The effective-config generation.
    pub(crate) generation: u64,
    /// The effective config's `release`: the SHA-256 of the role release whose schema validated it (SEAM-19 §3.10).
    /// (P5-3d-2) The S3 front end names CP-021's adapter by it until the lb's own build record is readable at run time.
    pub(crate) release: [u8; 32],
}

impl LbConfig {
    /// 0x0021's socket under `runtime_dir` (SEAM-12 §3.3, from the registry).
    pub(crate) fn storage_rpc_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.storage_rpc_rel)
    }

    /// E4b: every storage target's 0x0021 socket: `storage_targets`, or the one registry socket (S5.6-3a: a `tcp://`
    /// target by its label, [`StorageTarget::label`]).
    #[cfg(test)]
    pub(crate) fn storage_rpc_sockets(&self) -> Vec<PathBuf> {
        self.storage_rpc_targets()
            .iter()
            .map(StorageTarget::label)
            .collect()
    }

    /// S5.6-3a: every storage target, in configured order: `storage_targets`, or the one registry socket.
    pub(crate) fn storage_rpc_targets(&self) -> Vec<StorageTarget> {
        if self.storage_targets.is_empty() {
            vec![StorageTarget::Unix(self.storage_rpc_socket())]
        } else {
            self.storage_targets.clone()
        }
    }

    /// 0x0022's socket under `runtime_dir` (SEAM-12 §3.3, from the registry).
    pub(crate) fn storage_payload_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.storage_payload_rel)
    }
}

/// Why the lb refuses its configuration. Each is exit 78 (SEAM-19 L553).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LbConfigError {
    /// The effective-config envelope or `values` shape (SEAM-19 §3.10).
    Effective(ConfigError),
    /// A field breaks its rule.
    Field {
        /// The key path.
        key: &'static str,
        /// The rule.
        rule: &'static str,
    },
    /// The bed admission decision was refused by SEAM-13 §3.10 rule 2 at load (§3.15a): a field refusal of
    /// `identity.files.admission_result` that also carries the SEAM-13 §6.1 code the refusal maps to.
    #[cfg(feature = "bed-file-identity")]
    Admission {
        /// The rule the decision broke.
        rule: &'static str,
        /// The SEAM-13 `ID_*` code (`DecisionError::code`).
        id_code: &'static str,
    },
    /// P3a: the product identity (`identity.store`) was refused by SEAM-13's load check (`service_identity::load`).
    Store {
        /// The `identity.store.*` key of the refused input.
        key: &'static str,
        /// Why, in words (never key bytes).
        reason: String,
        /// The SEAM-13 `ID_*` code.
        id_code: &'static str,
    },
    /// SEAM-06 OD-LK-25 (P5-3d-2, XO conditions of 5 November 2026): the bed's system-clock `QualifiedNow` producer
    /// (`clock = "system-bed"`) is refused outside a `dev-<id>` trust domain. It carries SEAM-19 §6's name
    /// `DEP_CONFIG_INVALID` (not yet registered in SEAM-20's `dep.v1.toml`); no new code. Only the build with the
    /// producer (bed and CP-021) has it.
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
    BedClock {
        /// The refused trust domain (a name, never a secret).
        trust_domain: String,
    },
}

impl LbConfigError {
    /// The SEAM-19 §6 rule name.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            LbConfigError::Effective(e) => e.rule(),
            LbConfigError::Field { .. } | LbConfigError::Store { .. } => "DEP_CONFIG_INVALID",
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { .. } => "DEP_CONFIG_INVALID",
            // SEAM-06 OD-LK-25: the bed clock's refusal reuses SEAM-19 §6's name (unregistered), never a new code
            #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
            LbConfigError::BedClock { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl core::fmt::Display for LbConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            LbConfigError::Effective(e) => write!(f, "{e}"),
            LbConfigError::Field { key, rule } => write!(f, "`{key}`: {rule}"),
            LbConfigError::Store {
                key,
                reason,
                id_code,
            } => write!(f, "`{key}`: {reason} ({id_code})"),
            #[cfg(feature = "bed-file-identity")]
            LbConfigError::Admission { rule, id_code } => {
                write!(f, "`identity.files.admission_result`: {rule} ({id_code})")
            }
            #[cfg(all(feature = "bed-file-identity", feature = "provider-cp-021"))]
            LbConfigError::BedClock { trust_domain } => write!(
                f,
                "the bed clock (OD-LK-25) is refused outside a dev trust domain: `{trust_domain}`"
            ),
        }
    }
}

pub(crate) fn field(key: &'static str, rule: &'static str) -> LbConfigError {
    LbConfigError::Field { key, rule }
}

fn absolute(p: &str, key: &'static str) -> Result<PathBuf, LbConfigError> {
    let path = PathBuf::from(p);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err(field(key, "must be an absolute path"))
    }
}

/// What [`check_key_facts`] judges about a private key file, read without following a symlink.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyFileFacts {
    /// A regular file (a symlink is not).
    pub(crate) regular: bool,
    /// The permission bits.
    pub(crate) mode: u32,
    /// The owner, as this process sees it.
    pub(crate) owner: u32,
}

/// The private-key rule, pure so that it holds in every environment: a regular file, mode 0600 or tighter (no group or
/// other bits), owned by this process's effective uid under `ids`, through SEAM-13's one rule
/// ([`proc_ids::owner_rule`], INV-ID-58). When the effective uid is the kernel overflow uid, this process runs in a
/// user namespace that does not map it, and every unmapped owner (root's included) reads as that same uid, so ownership
/// cannot be established and the key is refused (fail closed; the aarch64 ci leg's nested unmapped `unshare -U`).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn check_key_facts(
    f: KeyFileFacts,
    ids: ProcessIds,
    key: &'static str,
) -> Result<(), LbConfigError> {
    if !f.regular {
        return Err(field(key, "must be a regular file (no symlink)"));
    }
    if f.mode & 0o077 != 0 {
        return Err(field(key, "must be mode 0600 or tighter"));
    }
    // SEAM-13 INV-ID-14: a key another user controls is never accepted, and one whose owner cannot be told apart from
    // ours is not either
    // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first
    match proc_ids::owner_rule(f.owner, ids) {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err(field(key, "must be owned by the lb's uid")),
        Err(_) => Err(field(
            key,
            "cannot establish file ownership (this process's uid is unmapped)",
        )),
    }
}

/// Where the key-file check reads this process's view of uids, for the key it reports against: [`process_uids`] in the
/// product; a test may pass another view of the same process (`config/tests.rs`). Crate-private, so no caller outside
/// the lb chooses the view (SEAM-13 §3.5 item 1: no public bypass).
pub(crate) type UidView = fn(&'static str) -> Result<ProcessIds, LbConfigError>;

/// This process's view, from SEAM-13's one reader ([`proc_ids::current`], INV-ID-58): its effective uid and the
/// kernel overflow uid, what an unmapped uid reads as. Either source unreadable or malformed fails closed.
pub(crate) fn process_uids(key: &'static str) -> Result<ProcessIds, LbConfigError> {
    proc_ids::current().map_err(|e| match e {
        ProcIdsError::OverflowUnreadable | ProcIdsError::OverflowMalformed => field(
            key,
            "cannot establish file ownership (the kernel overflow uid is unreadable)",
        ),
        _ => field(key, "cannot read this process's uid"),
    })
}

/// A private key file on disk, judged by [`check_key_facts`] against `uids`.
#[cfg(feature = "bed-file-identity")]
fn private_key_file(p: &Path, key: &'static str, uids: UidView) -> Result<(), LbConfigError> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|_| field(key, "cannot be read"))?;
    let ids = uids(key)?;
    let facts = KeyFileFacts {
        regular: md.file_type().is_file(),
        mode: md.mode(),
        owner: md.uid(),
    };
    check_key_facts(facts, ids, key)
}

/// Reads and validates the lb's effective configuration (SEAM-19 §3.10, `nv-stx.lb-config.v1`), with this process's
/// own view of uids for the key files.
pub(crate) fn parse(bytes: &[u8]) -> Result<LbConfig, LbConfigError> {
    parse_with(bytes, process_uids)
}

/// [`parse`], with the key files judged against `uids`.
pub(crate) fn parse_with(bytes: &[u8], uids: UidView) -> Result<LbConfig, LbConfigError> {
    // The view is read only by the bed build's key-file check.
    #[cfg(not(feature = "bed-file-identity"))]
    let _ = uids;
    let eff = EffectiveConfig::<Values>::parse(bytes, ROLE).map_err(LbConfigError::Effective)?;
    let v = eff.values;
    // SEAM-12 INV-NET-01: never `any` or `*`; the wildcard address refusal is plan_bind's (P5-3d)
    let interface = IfName::new(&v.net.frontend.interface)
        .map_err(|_| field("net.frontend.interface", "not a valid interface name"))?;
    let address: IpAddr = v
        .net
        .frontend
        .address
        .parse()
        .map_err(|_| field("net.frontend.address", "not an IP literal"))?;
    // The port is the override or the registry default, never 0: no kernel-chosen port (SEAM-12 §3.4 step 6)
    let port = match v.net.listeners.lb_s3.port {
        None => LB_S3_DEFAULT_PORT,
        Some(p) => u16::try_from(p)
            .ok()
            .filter(|p| *p != 0)
            .ok_or(field("net.listeners.lb_s3.port", "must be 1-65535"))?,
    };
    let lb_s3_per_source = match v.net.listeners.lb_s3.max_connections_per_source {
        None => None,
        Some(n) if (1..=MAX_CONNECTIONS_PER_SOURCE).contains(&n) => usize::try_from(n).ok(),
        Some(_) => {
            return Err(field(
                "net.listeners.lb_s3.max_connections_per_source",
                "must be 1-8192",
            ));
        }
    };
    let readiness = readiness_config(
        v.readiness,
        v.net.management.as_ref(),
        v.net.listeners.lb_readiness.port,
    )?;
    let runtime_dir = absolute(
        v.runtime_dir.as_deref().unwrap_or(DEFAULT_RUNTIME_DIR),
        "runtime_dir",
    )?;
    // the storage sockets are the registry's rows, the paths nv-stx-storage binds (SEAM-12 §3.3)
    let storage_rpc_rel = storage_socket(STORAGE_RPC).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage socket 0x0021",
    ))?;
    let storage_payload_rel = storage_socket(STORAGE_PAYLOAD).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage socket 0x0022",
    ))?;
    // P3a: one identity source; a bed build's `identity.files` is required, so a store beside it is two
    #[cfg(feature = "bed-file-identity")]
    let identity_store = match &v.identity.store {
        Some(_) => {
            return Err(field(
                "identity.store",
                "identity.store and identity.files together: name one identity source",
            ));
        }
        None => None,
    };
    // WP-D3-17 L2b: one parser (the SEAM-19 key owner's condition 1); a threshold at or past TTL_MAX is refused here (3)
    #[cfg(feature = "bed-file-identity")]
    let identity_feed = v
        .identity
        .feed
        .as_ref()
        .map(|f| f.validate(v.identity.max_clock_skew_s))
        .transpose()
        .map_err(|r| field(r.path, r.reason))?;
    // WP-D3-17 L2b (the XO's HIGH 2): the same parser in a product build
    #[cfg(not(feature = "bed-file-identity"))]
    let identity_feed = v
        .identity
        .as_ref()
        .and_then(|i| i.feed.as_ref().map(|f| f.validate(i.max_clock_skew_s)))
        .transpose()
        .map_err(|r| field(r.path, r.reason))?;
    #[cfg(not(feature = "bed-file-identity"))]
    let identity_store = v
        .identity
        .as_ref()
        .and_then(|i| i.store.as_ref())
        .map(identity_store)
        .transpose()?;
    #[cfg(not(feature = "bed-file-identity"))]
    let catalog = catalog_config(v.metadata.as_ref())?;
    #[cfg(feature = "bed-file-identity")]
    let identity = {
        let f = v.identity.files;
        for (p, key) in [
            (&f.service_cert_chain, "identity.files.service_cert_chain"),
            (&f.service_key, "identity.files.service_key"),
            (&f.trust_bundle, "identity.files.trust_bundle"),
            (&f.s3_cert_chain, "identity.files.s3_cert_chain"),
            (&f.s3_key, "identity.files.s3_key"),
            (&f.admission_result, "identity.files.admission_result"),
            (&f.admission_signers, "identity.files.admission_signers"),
        ] {
            if !p.is_absolute() {
                return Err(field(key, "must be an absolute path"));
            }
        }
        if f.endpoints.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(field(
                "identity.files.endpoints",
                "must be an absolute path",
            ));
        }
        if f.stage_spool.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(field(
                "identity.files.stage_spool",
                "must be an absolute path",
            ));
        }
        // SEAM-08 INV-RPC-19: only paths in the config; private keys must not be readable by anyone else
        private_key_file(&f.service_key, "identity.files.service_key", uids)?;
        private_key_file(&f.s3_key, "identity.files.s3_key", uids)?;
        f
    };
    let topology = {
        let t = v.topology;
        for (s, key) in [
            (&t.site, "topology.site"),
            (&t.rack, "topology.rack"),
            (&t.server, "topology.server"),
        ] {
            // SEAM-19 INV-DEP-30: a HELLO topology label is 1-63 bytes (SEAM-08 §3.6); a label storage would refuse is
            // a configuration error now (78), never a session that cannot form and restarts in a loop (75)
            if s.is_empty() || s.len() > nv_stx_rpc::hello::MAX_LABEL {
                return Err(field(key, "must be 1-63 bytes"));
            }
        }
        t
    };
    #[cfg(feature = "bed-file-identity")]
    let exec_sessions = match v.exec_sessions {
        None => default_exec_sessions(),
        Some(n) if (1..=MAX_EXEC_SESSIONS).contains(&n) => n,
        Some(_) => return Err(field("exec_sessions", EXEC_SESSIONS_RANGE)),
    };
    let storage_targets = match v.storage_targets {
        None => Vec::new(),
        Some(t) => {
            const K: &str = "storage_targets";
            if t.is_empty() || t.len() > MAX_STORAGE_TARGETS {
                return Err(field(K, "must list 1-4 sockets"));
            }
            let t = t
                .iter()
                .map(|s| StorageTarget::parse(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|rule| field(K, rule))?;
            // compared parsed, so `unix:/x` and `/x` (or one host in two cases) are one target
            if t.iter()
                .enumerate()
                .any(|(i, p)| t.iter().skip(i + 1).any(|q| q == p))
            {
                return Err(field(K, "must not repeat a socket"));
            }
            t
        }
    };
    let compat_profile = match v
        .transport
        .as_ref()
        .and_then(|t| t.fallback_profile.as_deref())
    {
        None => false,
        Some(COMPAT_PROFILE) => true,
        Some(_) => {
            return Err(field(
                FALLBACK_PROFILE_KEY,
                "must be compat-only (the one profile a tcp:// storage target runs)",
            ));
        }
    };
    // XO ruling Q1: a TCP session's payload is inline under a declared profile, never a silent fallback
    if !compat_profile
        && storage_targets
            .iter()
            .any(|t| matches!(t, StorageTarget::Tcp { .. }))
    {
        return Err(field(
            FALLBACK_PROFILE_KEY,
            "a tcp:// storage target needs transport.fallback_profile = \"compat-only\"",
        ));
    }
    #[cfg(not(feature = "bed-file-identity"))]
    let exec_sessions = default_exec_sessions();
    // S6.29-AIS-L1 option C: off unless the file turns it on (measure first)
    let put_local_preference = v.put_local_preference.unwrap_or(false);
    // SEAM-08 INV-RPC-16: every lb on one storage within its share of storage's sessions, or the last to start is
    // closed at once (no wire signal) and cannot form its pool
    let lbs_per_storage = v.lbs_per_storage.unwrap_or(1);
    let Some(share) = exec_sessions_here(lbs_per_storage) else {
        return Err(field("lbs_per_storage", LBS_PER_STORAGE_RANGE));
    };
    let exec_sessions = exec_sessions.min(share);
    let md5_workers = match v.md5_workers.map(usize::try_from) {
        None => None,
        Some(Ok(n)) if (1..=MAX_MD5_WORKERS).contains(&n) => Some(n),
        Some(_) => return Err(field("md5_workers", "must be 1-16")),
    };
    // S6.27 lever (e) D1: off unless the file turns it on (measure first)
    let md5_self_requeue = v.md5_self_requeue.unwrap_or(false);
    // SEAM-14 INV-AUZ-62: refused at load when it does not spell one ProviderRef, never read as "no provider"
    #[cfg(feature = "provider-cp-018")]
    let cp018_provider = match v.authz {
        None => None,
        Some(a) => Some(provider_ref(&a.cp018_provider).ok_or(field(
            "authz.cp018_provider",
            "must be a ProviderRef: 128 lowercase hex digits, no all-zero ID",
        ))?),
    };
    #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
    let cuobject = match v.cuobject {
        None => None,
        Some(c) if c.device.is_empty() || c.device.len() > 64 => {
            return Err(field("cuobject.device", "must be 1-64 bytes"));
        }
        Some(c) if c.port == 0 => return Err(field("cuobject.port", "must be 1-255")),
        Some(c) => Some(nv_stx_cuobject_rdma::Config::new(
            c.device,
            c.port,
            c.gid_index,
        )),
    };
    #[cfg(feature = "dev-worker")]
    let dev_worker = dev_worker(v.dev_worker)?;
    // S4.20: on unless the table says `append = false`; `given`: a table is present, so the inert warning is for it
    #[cfg(feature = "bed-file-identity")]
    let metering_given = v.metering.is_some();
    let metering_append = v.metering.as_ref().is_none_or(|m| m.append);
    #[cfg(feature = "bed-file-identity")]
    let metering = match v.metering.map(|m| (m.producer_id, m.producer_index)) {
        None | Some((None, None)) => None,
        Some((Some(id), Some(index))) => {
            // SEAM-25 INV-BIL-30: the ProducerId is taken as assigned, a canonical SEAM-02 `tp_` ID, never derived
            let producer_id = nv_stx_types::id::ProducerId::parse_text(&id).map_err(|_| {
                field(
                    "metering.producer_id",
                    "must be a canonical ProducerId (tp_ + 26 base32)",
                )
            })?;
            let producer_index = u16::try_from(index)
                .map_err(|_| field("metering.producer_index", "must be 0-65535"))?;
            Some(MeteringConfig {
                producer_id,
                producer_index,
            })
        }
        Some((Some(_), None)) => {
            return Err(field(
                "metering.producer_index",
                "producer_id and producer_index come together",
            ));
        }
        Some((None, Some(_))) => {
            return Err(field(
                "metering.producer_id",
                "producer_id and producer_index come together",
            ));
        }
    };
    // S4.21 5b-2b: a product build learns its producer at run time (OwnMeterProducer), so the load-time inert warning
    // is the bed's only, and only for a given `metering` table (S4.20: append defaults on)
    #[cfg(feature = "bed-file-identity")]
    if metering_given && metering_append && metering.is_none() {
        // SEAM-25 INV-BIL-30: no producer without an installed assignment, so nothing is counted or appended; a
        // warning, never a refusal (XO ruling, 16 November 2026)
        tracing::warn!(
            key = "metering.append",
            "lb metering: append is on but this lb has no producer assignment; it is inert (nothing is counted or appended)"
        );
    }
    let placement = v.placement.validate().map_err(placement_refused)?;
    Ok(LbConfig {
        placement,
        frontend: PlaneBinding {
            plane: NetworkPlane::Frontend,
            interface,
            addresses: vec![address],
            link_layer: None,
            expected_mtu: None,
        },
        lb_s3: ListenerOverride {
            listener: LB_S3,
            instance: 0,
            port: Some(port),
            address: None,
            disabled: false,
        },
        lb_s3_per_source,
        readiness,
        runtime_dir,
        storage_rpc_rel,
        storage_payload_rel,
        #[cfg(feature = "bed-file-identity")]
        identity,
        identity_store,
        identity_feed,
        #[cfg(not(feature = "bed-file-identity"))]
        catalog,
        topology,
        exec_sessions,
        put_local_preference,
        lbs_per_storage,
        md5_workers,
        md5_self_requeue,
        storage_targets,
        compat_profile,
        #[cfg(feature = "provider-cp-018")]
        cp018_provider,
        #[cfg(all(feature = "bed-file-identity", feature = "provider-cuobject-rdma"))]
        cuobject,
        #[cfg(feature = "dev-worker")]
        dev_worker,
        #[cfg(feature = "bed-file-identity")]
        metering,
        metering_append,
        generation: eff.generation,
        release: hex32(&eff.release)
            .ok_or(LbConfigError::Effective(ConfigError::Envelope("release")))?,
    })
}

/// S5.8 slice 4: `[readiness]`, `[net.management]` and `net.listeners.lb_readiness.port`, validated together. The
/// three are refused alone: a binding or port with no `[readiness]`, or a `[readiness]` with no binding.
fn readiness_config(
    v: Option<ReadinessValues>,
    management: Option<&Frontend>,
    port: Option<u32>,
) -> Result<Option<ReadinessConfig>, LbConfigError> {
    let Some(v) = v else {
        if management.is_some() {
            return Err(field(
                "net.management",
                "is only for lb.readiness: add [readiness]",
            ));
        }
        if port.is_some() {
            return Err(field(
                "net.listeners.lb_readiness.port",
                "is only for lb.readiness: add [readiness]",
            ));
        }
        return Ok(None);
    };
    // SEAM-12 INV-NET-23: lb.readiness binds only on the Management plane (SEAM-12 0x0012); a bed build has no
    // frontend plane in its trust bundle to verify a probe's certificate under (SEAM-13 INV-ID-48), so it refuses
    if cfg!(feature = "bed-file-identity") {
        return Err(field(
            "readiness",
            "lb.readiness needs the trust bundle's frontend plane: product builds only",
        ));
    }
    let m = management.ok_or(field(
        "net.management",
        "lb.readiness needs the Management plane binding",
    ))?;
    let interface = IfName::new(&m.interface)
        .map_err(|_| field("net.management.interface", "not a valid interface name"))?;
    let address: IpAddr = m
        .address
        .parse()
        .map_err(|_| field("net.management.address", "not an IP literal"))?;
    // the override or the registry default, never 0: no kernel-chosen port (SEAM-12 §3.4 step 6)
    let port = match port {
        None => LB_READINESS_DEFAULT_PORT,
        Some(p) => u16::try_from(p)
            .ok()
            .filter(|p| *p != 0)
            .ok_or(field("net.listeners.lb_readiness.port", "must be 1-65535"))?,
    };
    // SEAM-12 INV-NET-27: opaque references only, in the token form the HAProxy renderer writes
    let token = |s: &str, key| {
        Token::new(s).ok_or(field(
            key,
            "must be 1-32 bytes of [a-z0-9_-], starting with a letter",
        ))
    };
    // SEAM-13 INV-ID-48: the probe verifier binds the frontend qualifier to this ingress group, so [readiness] without
    // one, or with text that is not a canonical IngressGroupId, refuses the start; it never falls back to unbound
    let ingress_group = v
        .ingress_group
        .as_deref()
        .ok_or(field(
            "readiness.ingress_group",
            "is required with [readiness]: the ingress group lb.readiness accepts probes for",
        ))
        .and_then(|s| {
            IngressGroupId::parse_text(s).map_err(|_| {
                field(
                    "readiness.ingress_group",
                    "must be an ingress-group ID in canonical text (ig_ + 26 lowercase Crockford base32)",
                )
            })
        })?;
    // SEAM-12 INV-NET-18: lb.readiness takes TCP from approved HAProxy frontend addresses only (§3.3 row 0x0012, §3.13
    // firewall table): absent, empty or any-source refuses the start, never an open listener
    let allowed_sources = match v.allowed_sources.as_deref() {
        None | Some([]) => {
            return Err(field(
                "readiness.allowed_sources",
                "is required with [readiness]: the approved HAProxy frontend source addresses",
            ));
        }
        Some(list) => list
            .iter()
            .map(|s| source_net(s).map_err(|rule| field("readiness.allowed_sources", rule)))
            .collect::<Result<Vec<_>, _>>()?,
    };
    // SEAM-12 INV-NET-12: the drain is bounded (§3.9 `drain_bound_s`'s ceiling); 0 or over the ceiling refuses the
    // start, never an unbounded or skipped window
    let drain_s = v.drain_s.unwrap_or(DEFAULT_READINESS_DRAIN_S);
    if !(1..=DRAIN_S_MAX).contains(&drain_s) {
        return Err(field(
            "readiness.drain_s",
            "must be 1 to DRAIN_S_MAX seconds (the lb unit's TimeoutStopSec minus the stop budget)",
        ));
    }
    Ok(Some(ReadinessConfig {
        management: PlaneBinding {
            plane: NetworkPlane::Management,
            interface,
            addresses: vec![address],
            link_layer: None,
            expected_mtu: None,
        },
        listener: ListenerOverride {
            listener: LB_READINESS,
            instance: 0,
            port: Some(port),
            address: None,
            disabled: false,
        },
        pool: token(&v.pool, "readiness.pool")?,
        member: token(&v.member, "readiness.member")?,
        ingress_group,
        allowed_sources,
        drain: std::time::Duration::from_secs(u64::from(drain_s)),
    }))
}

/// One `readiness.allowed_sources` entry: an IP literal (a host) or `<ip>/<prefix>` in canonical form, as a typed
/// network. Refused, with the rule: no DNS names, no prefix outside 1..=32 (IPv4) or 1..=128 (IPv6) and no other
/// prefix spelling, no host bits below the prefix, no unspecified address and no IPv4-mapped IPv6 entry (peers are
/// matched in their IPv4 form, so it would never match).
pub(crate) fn source_net(s: &str) -> Result<IpNet, &'static str> {
    let (addr, prefix) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
    let addr: IpAddr = addr
        .parse()
        .map_err(|_| "each entry must be an IP literal or <ip>/<prefix> (no DNS names)")?;
    let width: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        None => width,
        // decimal digits only, no sign and no leading zero
        Some(p)
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && !p.starts_with('0') =>
        {
            p.parse::<u8>()
                .ok()
                .filter(|n| *n <= width)
                .ok_or("a prefix length must be 1-32 for IPv4 and 1-128 for IPv6")?
        }
        Some("0") => {
            return Err("an any-source prefix (/0) is not an allowlist");
        }
        Some(_) => return Err("a prefix length must be 1-32 for IPv4 and 1-128 for IPv6"),
    };
    if addr.is_unspecified() {
        return Err("the unspecified address is not a source");
    }
    if let IpAddr::V6(a) = addr
        && a.to_ipv4_mapped().is_some()
    {
        return Err("write an IPv4-mapped IPv6 source in its IPv4 form");
    }
    let net = IpNet { addr, prefix };
    // canonical form: the network address itself, so the entry means what it reads as
    let host_bits = match addr {
        IpAddr::V4(a) => u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0) & a.to_bits() != 0,
        IpAddr::V6(a) => u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0) & a.to_bits() != 0,
    };
    if host_bits {
        return Err("an entry has host bits set below its prefix: write the network address");
    }
    Ok(net)
}

/// A refused `placement` table as the field refusal it is (exit 78).
fn placement_refused(e: nv_stx_config::placement::PlacementError) -> LbConfigError {
    use nv_stx_config::placement::PlacementError as P;
    match e {
        P::TunableWithoutCpus => field(
            "placement",
            "quiet_threshold_count and quiet_settle_ms need quiet_cpus",
        ),
        P::BadCpuList => field(
            "placement.quiet_cpus",
            "must be an ascending, non-overlapping CPU list (a-b,c) below 1024, at most 64 bytes",
        ),
        P::BadThreshold => field("placement.quiet_threshold_count", "must be 1-1024"),
        P::BadSettle => field("placement.quiet_settle_ms", "must be 10-60000"),
    }
}

/// 64 lowercase hex digits as 32 bytes (the envelope's `release`, already checked by nv-stx-config).
fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        if !pair.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// 128 lowercase hex digits as a DM-CBE `ProviderRef` (two 16-byte IDs, never all-zero, then a 32-byte digest).
#[cfg(feature = "provider-cp-018")]
fn provider_ref(s: &str) -> Option<nv_stx_types::profile::ProviderRef> {
    use nv_stx_types::canon::{Cbe as _, Reader};
    let (a, b) = (s.get(..64)?, s.get(64..)?);
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&hex32(a)?);
    bytes.extend_from_slice(&hex32(b)?);
    let mut r = Reader::new(&bytes);
    let p = nv_stx_types::profile::ProviderRef::decode(&mut r).ok()?;
    r.finish().ok()?;
    Some(p)
}

/// Reads the file at `path`, bounded (SEAM-19 §3.10), then [`parse`].
pub(crate) fn load(path: &Path) -> Result<LbConfig, LbConfigError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| field("--config", "cannot be opened"))?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(nv_stx_config::effective::MAX_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    f.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| field("--config", "cannot be read"))?;
    parse(&bytes)
}

// WP-D3-17 L2b: the session's product tests parse their `[identity.feed]` here
#[cfg(test)]
pub(crate) mod tests;
