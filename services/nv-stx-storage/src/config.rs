//! The nv-stx-storage release configuration (`nv-stx.storage-config.v1`): the `values` of its SEAM-19 §3.10 effective
//! config, and their validation into the inputs the storage process uses (D36 D9-1a; the lb's P5-3a is the model).
//!
//! Every level refuses unknown keys (SEAM-19 INV-DEP-41). The file-backed identity table `identity.files` exists only
//! in a build with the `bed-file-identity` feature. SEAM-19 §3.10: a development posture is never a configuration key,
//! so a production build refuses the table as an unknown key. The configuration holds paths and addresses only, never
//! a secret (SEAM-08 INV-RPC-19), and no S3 credential source (D9-1a plan Q1, an operator decision).

use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use nv_stx_config::effective::{ConfigError, EffectiveConfig};
use nv_stx_net::proc_ids::{self, OwnerRefusal, ProcessIds};
use nv_stx_net::registry::{ListenerId, ListenerTransport, ServiceKind};
use nv_stx_types::id::NodeId;
use serde::Deserialize;

/// SEAM-19 §3.9: the runtime directory.
pub(crate) const DEFAULT_RUNTIME_DIR: &str = "/run/nv-stx";
/// SEAM-12 §3.3 listener 0x0021 `storage.rpc.local`; its socket path is the generated registry row's.
pub(crate) const STORAGE_RPC: ListenerId = ListenerId(0x0021);
/// SEAM-12 §3.3 listener 0x0022 `storage.payload.local`; its socket path is the generated registry row's.
pub(crate) const STORAGE_PAYLOAD: ListenerId = ListenerId(0x0022);
/// SEAM-12 §3.3 listener 0x0026 `storage.broker.local` (SEAM-19 §3.9: in `mdbroker/`, never under `storage/`),
/// relative to the runtime directory.
pub(crate) const STORAGE_BROKER_SOCKET: &str = "mdbroker/broker.sock";
/// The socket type of each local listener (SEAM-12 §3.3 transport column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalKind {
    /// `AF_UNIX` seqpacket (0x0021, SEAM-08 §3.7).
    Seqpacket,
    /// `AF_UNIX` stream (0x0022, SEAM-09 §3.13).
    Stream,
}
/// 0x0021's socket type.
pub(crate) const STORAGE_RPC_KIND: LocalKind = LocalKind::Seqpacket;
/// 0x0022's socket type.
pub(crate) const STORAGE_PAYLOAD_KIND: LocalKind = LocalKind::Stream;

/// A storage local listener's socket path, relative to the runtime directory, from nv-stx-net's generated `LISTENERS`
/// table (SEAM-12 §3.3, WP-D0-16 P4a-2). `None` unless the row exists, nv-stx-storage binds it and its transport is
/// the socket type `kind` this binder opens: a registry row storage cannot serve refuses the configuration.
pub(crate) fn registry_socket(id: ListenerId, kind: LocalKind) -> Option<&'static str> {
    let l = nv_stx_net::registry::listener(id)?;
    let same_kind = matches!(
        (l.transport, kind),
        (ListenerTransport::UnixSeqpacket, LocalKind::Seqpacket)
            | (ListenerTransport::UnixStream, LocalKind::Stream)
    );
    if same_kind && l.service == ServiceKind::Storage {
        l.default_socket
    } else {
        None
    }
}
/// The longest Unix socket path `bind` takes: `sun_path` is 108 bytes on Linux, one of them the NUL.
pub(crate) const MAX_SOCKET_PATH: usize = 107;
/// The pool root inside each configured mount (SEAM-04 §3.4: `<mount_ref>/nv-stx/`, owner storage, mode 0700, holding
/// `POOL.desc`, `LOCK` and the segment tree). The T1 launcher's `empty` (A3.7) removes exactly this.
pub(crate) const POOL_SUBTREE: &str = "nv-stx";
/// The SEAM-02 `ServiceRole` name the effective config must carry.
pub(crate) const ROLE: &str = "storage";
/// Bounds of the `pools` list.
pub(crate) const MAX_POOLS: usize = 16;
/// Bounds of the `metadata.pd_endpoints` list.
pub(crate) const MAX_PD_ENDPOINTS: usize = 3;
/// The HELLO topology label bound (SEAM-08 §3.6, `nv_stx_rpc::hello::MAX_LABEL`).
pub(crate) const MAX_TOPOLOGY_LABEL: usize = nv_stx_rpc::hello::MAX_LABEL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Values {
    pools: Vec<String>,
    metadata: Metadata,
    #[serde(default)]
    runtime_dir: Option<String>,
    /// Quiet placement (SEAM-19 §3.10, fragment 1.0-15); absent = off.
    #[serde(default)]
    placement: nv_stx_config::placement::PlacementValues,
    /// S5.6-3a slice 1a: `[net]`, the TCP `storage.rpc` listener (SEAM-12 0x0020) on the Control plane. Absent: no TCP
    /// listener (the default; `rpc.sock` only).
    #[serde(default)]
    net: Option<NetValues>,
    /// SEAM-08 §3.15 `transport.fallback_profile` (default none; an explicit named profile only). S5.6-3a: `compat-only`
    /// declares that a `storage.rpc` TCP session carries its payload inline in nvrpc frames; `[net]` requires it.
    #[serde(default)]
    transport: Option<TransportValues>,
    #[cfg(feature = "bed-file-identity")]
    identity: Identity,
    /// P3a: a product build's `[identity]` holds `[identity.store]` ([`StoreValues`]) and (WP-D3-17 L2b) `[identity.feed]`
    /// with `identity.max_clock_skew_s`, never `identity.files`; absent, as before.
    #[cfg(not(feature = "bed-file-identity"))]
    #[serde(default)]
    identity: Option<Identity>,
    /// D9-1b: the SEAM-19 bootstrap `[topology]` keys (SEAM-11 meaning), carried into the effective config as nv-stx8
    /// carries them for the lb; storage's HELLO_ACK sends them. Bed build only: the HELLO exists only there.
    #[cfg(feature = "bed-file-identity")]
    topology: TopologyValues,
    /// S1.23 P3b: a product build's `[topology]` (the same SEAM-19 bootstrap keys); a start with `[identity.store]`
    /// requires it, as the product acceptor's HELLO_ACK carries it.
    #[cfg(not(feature = "bed-file-identity"))]
    #[serde(default)]
    topology: Option<TopologyValues>,
    /// PILOT: the per-namespace profile switches ([`NamespaceProfiles`]). A bed build accepts every switch; S6.29 P5
    /// (q150): a `data-path` product build accepts only `writer_lock_acquire` (any other key is unknown, exit 78).
    #[cfg(any(feature = "bed-config-source", feature = "data-path"))]
    #[serde(default)]
    namespace_profiles: NamespaceProfiles,
    /// WP-D1-07 slice 2: the development gate ([`DevGateValues`]). Only a `dev-gate` build accepts it; every other
    /// build refuses it as an unknown key (exit 78).
    #[cfg(feature = "dev-gate")]
    #[serde(default)]
    dev_gate: Option<DevGateValues>,
    /// (S3.9 slice 5) `[jobs]` ([`JobsValues`]): the user-callable `job.requested` entry. Only a `dev-gate` build
    /// accepts it (the route's source-read acceptance is behind that feature); every other build refuses it as an
    /// unknown key (exit 78).
    #[cfg(feature = "dev-gate")]
    #[serde(default)]
    jobs: Option<JobsValues>,
    /// WP-D1-07 task 2 (t2b): the supervised local-development worker ([`DevWorkerValues`]). Only a `dev-worker` build
    /// accepts it; every other build refuses it as an unknown key (exit 78).
    #[cfg(feature = "dev-worker")]
    #[serde(default)]
    dev_worker: Option<DevWorkerValues>,
    /// (s39cp8) The bed binding resolver ([`DevResolverValues`]). Only a bed build with `dev-failpoints` and
    /// `dev-worker` accepts it; every other build refuses it as an unknown key (exit 78).
    #[cfg(all(
        feature = "dev-failpoints",
        feature = "dev-worker",
        feature = "dev-gate",
        feature = "bed-config-source"
    ))]
    #[serde(default)]
    dev_resolver: Option<DevResolverValues>,
    /// S4.23 task 5 slice 1c: the product's webhook destinations ([`WebhookEgressValues`]); only a `data-path` build
    /// accepts it (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    webhook_egress: Option<WebhookEgressValues>,
    /// BENCH CEILING ONLY, NOT CRASH-SAFE ([`BENCH_ACK_KEY`]): only a `bench-ack-before-publish` build accepts it; every
    /// other build refuses it as an unknown key (exit 78). Even there it takes effect only with the environment marker
    /// (`exec::bench_ack::gate`).
    #[cfg(feature = "bench-ack-before-publish")]
    #[serde(default)]
    bench_ack_before_publish: bool,
    /// Option (A) 1-sync ([`OBJECT_META_ONE_SYNC_KEY`]; XO, 9 November 2026): only a `data-path` build (`default`,
    /// `generic` and the bed since S1.23 P3b-2 S6) accepts it (every other build: unknown key, exit 78); ON when absent
    /// (operator ruling q76, 9 November 2026: default ON). On a multi-node bed one-sync runs under the q90 cross-node
    /// window (`exec::bench_ack::cluster_window`; before q90 Q3 it fell back to two-sync); a product start, which keeps
    /// no window, answers one-sync only as the ClusterMembership record's sole ack-capable member (q150 P3-2,
    /// `exec::bench_ack::OneSyncFallback::of_membership`). The start is never refused for it.
    #[cfg(feature = "data-path")]
    #[serde(default = "object_meta_one_sync_default")]
    object_meta_one_sync: bool,
    /// S6.28 step 2 ([`OBJECT_META_HEAD_IN_GROUP_KEY`]): ObjectHead rows stored in their object group (metadata layout
    /// 4) instead of the head family (layout 3). OFF when absent. It picks the layout an empty store records at this
    /// start; a store of the other layout refuses the start (never converted). CP-019 builds only.
    #[cfg(feature = "provider-cp-019")]
    #[serde(default)]
    object_meta_head_in_group: bool,
    /// S6.27 ([`DRIVE_WRITERS_KEY`]; XO, 12 November 2026): PUT records written on the per-drive writer threads and
    /// striped over the node's pools. Only a `data-path` build accepts it (every other build: unknown key, exit 78).
    /// ON when absent (since the measured win at N=4 with no loss at N=1); `false` writes every PUT inline as before and
    /// refuses more than one pool at load.
    #[cfg(feature = "data-path")]
    #[serde(default = "drive_writers_default")]
    drive_writers: bool,
    /// S6.27 ([`DRIVE_THREADS_KEY`]; XO, 22 November 2026): the writer threads each drive starts, 1 to
    /// [`MAX_DRIVE_THREADS`]. Absent: [`DEFAULT_DRIVE_THREADS`], the generic profile's 4. Only a `data-path` build accepts
    /// it (every other build: unknown key, exit 78); 0 or above the maximum is refused at load, never clamped.
    #[cfg(feature = "data-path")]
    #[serde(default = "drive_threads_default")]
    drive_threads: u32,

    /// S6.27 ([`PUT_ZERO_COPY_KEY`], the PUT copy-cut): a PUT's windows are received as `Bytes` slices of their frames
    /// and handed to the record write as they are, never copied between the RPC session and the drive writer's
    /// `pwritev`. Only a `data-path` build accepts it (every other build: unknown key, exit 78). ON when absent in
    /// x86_64 builds (since the two i4i.16xlarge A/Bs of 12 November 2026: +14.1 % and +16.1 % PUT MiB/s, −11.7 % and
    /// −12.9 % CPU per GiB), OFF when absent on aarch64 until it is measured there; `false` copies every window into its
    /// records as before.
    #[cfg(feature = "data-path")]
    #[serde(default = "put_zero_copy_default")]
    put_zero_copy: bool,
    /// S6.27 ([`IDLE_TRIM_AFTER_S_KEY`]; operator decision q116, 13 November 2026, "idle malloc_trim"): once storage
    /// has served no request for this many seconds, it calls `malloc_trim(0)` once, so glibc returns the free arena
    /// memory a PUT burst left behind (`exec::idle_trim`); the next request re-arms it. Absent:
    /// [`DEFAULT_IDLE_TRIM_AFTER_S`], 60 s (operator ruling q118, 13 November 2026: on by default, with a longer wait
    /// than the A/B's 10 s); 0 is off; at most [`MAX_IDLE_TRIM_AFTER_S`]. Only a `data-path` build accepts it (every
    /// other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default = "idle_trim_after_s_default")]
    idle_trim_after_s: u32,
    /// S6.29 ([`DATA_READ_MODE_KEY`]; XO-approved design): how GETs read the data files, `buffered`,
    /// `dontneed` or `direct` (absent: CP-014's default, `buffered`). Only a `data-path` build accepts it (every other build: unknown key, exit 78); any other
    /// word refuses the start (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_read_mode: Option<String>,
    /// S6.29 (`data_write_dontneed`): a synced batch's span is advised `DONTNEED` before its receipts. Absent:
    /// CP-014's default, ON. `data-path` builds only (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_write_dontneed: Option<bool>,
    /// S6.29 ([`DATA_DIRECT_MIN_BYTES_KEY`]): the read length from which `dontneed` and `direct` apply, 4096 to 64 MiB;
    /// 1 MiB when absent. `data-path` builds only (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_direct_min_bytes: Option<u64>,
    /// S6.27 c) (`data_write_direct`): a record whose payload is at least `data_direct_min_bytes` and whose span is
    /// page-aligned is written `O_DIRECT` (the same bytes on disk; its covering `fdatasync` still before its receipt).
    /// Absent: CP-014's default, ON (Rob, 13 November 2026: "bypass page cache" meant PUTs). `data-path` builds only
    /// (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_write_direct: Option<bool>,
    /// S6.29 q121 ([`DATA_DIRECT_MIN_OBJECT_BYTES_KEY`]; Rob, "ship whatever is fastest"): the PUT size gate. A PUT
    /// (or part) of at least this many declared bytes writes its records `O_DIRECT`, a smaller one buffered; 0 is the
    /// gate off (every PUT on `data_write_direct`). 4 MiB to 5 GiB or 0; absent: the engine's per-arch default
    /// (`EngineLimits::DEFAULT`: 64 MiB on x86_64, off elsewhere; q121g). `data-path` builds only (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_direct_min_object_bytes: Option<u64>,
    /// S6.28 P1 DIAGNOSTIC (`data_zero_ahead_off`; XO GO of 13 November 2026, a measurement switch, not a lever):
    /// `true` turns CP-014's zero-ahead off on every pool for the card's on/off A/B. OFF when absent (zero-ahead on,
    /// unchanged). `data-path` builds only (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_zero_ahead_off: bool,
    /// q121 ([`DATA_READ_ADVICE_KEY`]; XO order of 13 November 2026): the file advice every GET segment reader takes at
    /// open, `none`, `sequential` or `random`. Absent: CP-014's architecture default (`sequential` on aarch64, `none`
    /// elsewhere). `data-path` builds only (every other build: unknown key, exit 78); any other word refuses the start
    /// (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_read_advice: Option<String>,
    /// S6.18 L2 ([`DATA_RANDOM_BELOW_BYTES_KEY`]): a reader for a record whose span on disk is below this many bytes is
    /// advised `RANDOM` whatever `data_read_advice` says; 0 turns the gate off. Absent: CP-014's 1 MiB. `data-path`
    /// builds only; above 64 MiB refuses the start (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_random_below_bytes: Option<u64>,
    /// S6.27 read depth ([`DATA_READ_PREFETCH_BYTES_KEY`]): how far a window read of a large record advises `WILLNEED`
    /// past itself; 0 turns it off. Absent: CP-014's architecture default (4 MiB on x86_64, off elsewhere). `data-path`
    /// builds only; above 64 MiB refuses the start (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    data_read_prefetch_bytes: Option<u64>,
    /// S6.28 L1 ([`OBJECT_META_GROUP_PUBLICATION_KEY`]; XO, 12 November 2026): answered one-sync PUTs waiting while a
    /// group commits publish several per metadata transaction. OFF when absent until the card and arm64 A/Bs prove it;
    /// a product key (every `data-path` build, so the A/B runs the shipped build with it on). Every other build: unknown
    /// key, exit 78. Without one-sync it does nothing.
    #[cfg(feature = "data-path")]
    #[serde(default)]
    object_meta_group_publication: bool,
    /// q193 (b) ([`OBJECT_META_GROUP_DELETE_KEY`]; operator ruling, option (b)): key DELETEs of one bucket that arrive
    /// while another DELETE of that bucket is in flight are deleted several per metadata transaction, the bucket's
    /// locks taken once per group. OFF when absent; a product key (every `data-path` build). Every other build: unknown
    /// key, exit 78.
    #[cfg(feature = "data-path")]
    #[serde(default)]
    object_meta_group_delete: bool,
    /// q79 slice 3 ([`OBJECT_META_ONE_SYNC_MULTI_RECORD_KEY`]; SEAM-05 ruling (a) of lane nv-stx on #2169): a PutObject
    /// of 2..=16 records is answered one-sync, its last record carrying the OBJECT_META v5 once every earlier record is
    /// durable. ON when absent since q79 slice 4, which landed the last of lane nv-stx's two conditions on #2180 (a failed
    /// carrier sync answered outcome-unknown, slice 3; the start's replay of a v5 carrier checking each earlier record's
    /// SHA-256, slice 4); a product key (every `data-path` build), `false` turns it off. Without one-sync it does nothing.
    #[cfg(feature = "data-path")]
    #[serde(default = "object_meta_one_sync_multi_record_default")]
    object_meta_one_sync_multi_record: bool,
    /// q79 C4 ([`OBJECT_META_ONE_SYNC_CHAINED_KEY`]): a PutObject of more than 16 records, and since C8b an UploadPart,
    /// is answered one-sync as a chain (link records, OBJECT_META v6). ON when absent since C10 (design note 2: the
    /// replay reads v6 carriers since C5, chained parts since C8b, and a multi-node Complete is admitted only under the
    /// cross-node barrier); `false` turns it off. Without multi-record one-sync it does nothing.
    #[cfg(feature = "data-path")]
    #[serde(default = "object_meta_one_sync_chained_default")]
    object_meta_one_sync_chained: bool,
    /// S6.21 gap 3d' ([`OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY`]; SEAM-05 owner ruling of lane nv-stx): an UploadPart
    /// of 2..=16 records is answered one-sync as a PutObject of 2..=16 records is, its last record carrying the
    /// OBJECT_META v5 with the part section. OFF when absent; a product key (every `data-path` build), `true` turns it
    /// on. Without multi-record one-sync it does nothing; PutObject is unchanged either way.
    #[cfg(feature = "data-path")]
    #[serde(default = "object_meta_one_sync_multipart_parts_default")]
    object_meta_one_sync_multipart_parts: bool,
    /// S6.21 gap 3e ([`OBJECT_META_ONE_SYNC_CONDITIONAL_KEY`]; SEAM-05 owner conditions of 24 November 2026): a whole
    /// PutObject with `If-None-Match: *` is answered one-sync on a single node, decided at its answer under the key
    /// writer's fence against the published head and the key's answered-but-unpublished writes. OFF when absent; a
    /// product key (every `data-path` build), `true` turns it on. Without one-sync it does nothing; a multi-record or
    /// chained body needs those keys too; a cluster keeps every conditional PUT two-sync.
    #[cfg(feature = "data-path")]
    #[serde(default = "object_meta_one_sync_conditional_default")]
    object_meta_one_sync_conditional: bool,
    /// S4.12 slice 1 ([`crate::ec::EC_LAYOUT_KEY`]): `"k+m"`, one-stripe erasure coding over the node's pools. Only a
    /// `data-path` build accepts it (every other build: unknown key, exit 78); absent is off. It needs `drive_writers`
    /// and at least k + m pools, and the start is refused until an EC coder is installed. Slice 1 limits: a PUT is
    /// erasure-coded only when its body is at most k x 4 MiB (the engine record size; 16 MiB at 4+2) and cuts into
    /// exactly k records; larger bodies, multipart parts and early-answered PUTs are written plain. S4.12 D1: when a
    /// pool's placement gate refuses the namespace and fewer than k + m (but at least m + 2) pools take its writes, a
    /// PUT is coded k' + m with k' = n - m (no key: the layout's m is kept).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    ec_layout: Option<String>,
    /// S4.4 slice 2 (`[scrub] bytes_per_s`): the background scrub's byte rate over the sealed segments of every opened
    /// pool; absent or 0 is off (a new disk reader changes every A/B, so it is opt-in). `data-path` builds only (every
    /// other build: unknown key, exit 78); a negative or non-integer value refuses the start (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    scrub: ScrubValues,
    /// S3.8 (`[plugins] capabilities`, [`PLUGIN_CAPABILITIES_KEY`]): the operator's grant to bound plugin workers on the
    /// product binding route. `data-path` builds only (every other build: unknown key, exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    plugins: PluginsValues,
    /// S4.4 task 5b (`[rebalance] bytes_per_pass`, XO MAJOR of 17 November 2026): the bytes one reclaimer pass may move
    /// off pools past high-water to pools below it; absent is 1 GiB, 0 is no rebalance. `data-path` builds only (every
    /// other build: unknown key, exit 78); a negative or non-integer value refuses the start (exit 78).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    rebalance: RebalanceValues,
    /// S4.12 slice 2 ([`crate::ec::EC_PROVIDER_KEY`]): the CP-012 provider library `ec_layout` codes with, loaded through
    /// the provider C ABI and pinned by its sha256. Only a `data-path` build accepts it. Without `ec_layout` it is the
    /// read/repair-only decoder of the stripes the node holds (S4.32 S4e-3, SEAM-04 OD-PF-14 (b)).
    #[cfg(feature = "data-path")]
    #[serde(default)]
    ec_provider: Option<EcProviderValues>,
    /// WP-M0-20 task 4c ([`KMS_KEY`]): the colocated data-KMS storage's key provider dials. Only a `data-path` build
    /// accepts it (every other build: unknown key, exit 78); absent, the provider is `Absent` and the data-KMS is
    /// `not_used`.
    #[cfg(feature = "data-path")]
    #[serde(default)]
    kms: Option<KmsValues>,
    /// S6.20 E3b-3 ([`ONE_SYNC_AUDIT_RESERVE_KEY`]): the namespace T1 audit reserve's budget in events, read before a
    /// one-sync PUT is answered; [`crate::exec::audit_reserve::DEFAULT_BUDGET_EVENTS`] when absent. Data-path builds
    /// only (every other build: unknown key, exit 78).
    #[cfg(feature = "bed-config-source")]
    #[serde(default = "one_sync_audit_reserve_default")]
    one_sync_audit_reserve_events: u64,
    /// S6.25 item 1(b) ([`METERING_ENABLED_KEY`]; SEAM-25 §3.22.4, owner ruling STOP-4): every `data-path` build accepts
    /// `[billing]` since S4.19 (every other build: unknown key, exit 78); absent takes [`metering_enabled_default`].
    #[cfg(feature = "data-path")]
    #[serde(default)]
    billing: BillingValues,
    /// S3.4 T7 follow-up M1 ([`METERING_KEY`]): `[metering]`, this storage's SEAM-18 plugin-work producer assignment
    /// ([`MeteringValues`]). Only a bed build (`bed-config-source`) accepts it (every other build: unknown key, exit
    /// 78), so a product build builds no producer and counts nothing (SEAM-25 owner ruling B2).
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    metering: Option<MeteringValues>,
    /// S4.32 S5 ([`STORAGE_PEERS_KEY`]): this node's C4 storage peers, each a node id and its `storage.rpc` address. Only
    /// a bed build (`bed-config-source`) accepts it (every other build: unknown key, exit 78); absent or empty opens
    /// nothing (no inbound C4 target, no dialler).
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    storage_peers: Vec<StoragePeerValues>,
    /// S4.32 S5 part 3 ([`SERVER_KEY`]): this node's own server label, the bed's `servers[]` binding with each
    /// `[[storage_peers]]` entry's `server`. Only a bed build (`bed-config-source`) accepts it (every other build:
    /// unknown key, exit 78); absent everywhere, no server binding exists and every PUT takes case U.
    // S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    server: Option<String>,
    /// S6.23 slice G (H5; [`ONE_SYNC_CROSS_SERVER_GATE_KEY`]): `[one_sync]`, the bed's opener of the S6.26
    /// cross-server one-sync gate. Only a bed build (`bed-config-source`) accepts it (every other build: unknown key,
    /// exit 78), so a product build has no way to open the gate.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    one_sync: OneSyncValues,
    /// S6.23 C1 ([`MEMBERSHIP_LEASE_TTL_KEY`], [`MEMBERSHIP_LEASE_RENEW_KEY`]; lane nv-stx3's ruled exception to "no
    /// new config keys", 15 November 2026): `[membership]`, the writer lease's timing, which only a bed build
    /// (`bed-config-source`) accepts; absent keys take the defaults (20 000 and 5 000 ms). S6.23 L1 (the XO's ruling Q2,
    /// 18 November 2026): every `data-path` build accepts `[membership] release_after_ms`
    /// ([`MEMBERSHIP_RELEASE_AFTER_KEY`], default 10 min, so a product node needs no config); a product build refuses
    /// the lease keys as unknown (exit 78), and every other build the whole table.
    #[cfg(feature = "data-path")]
    #[serde(default)]
    membership: MembershipValues,
    /// S4.2 (every build with CP-018 linked; S1.17 opened it to product builds): which namespace authorization selection
    /// the META host's linked CP-018 answers to ([`CP018_PROVIDER_KEY`]). Absent: no provider is admitted, and a search
    /// in a namespace that selects one is 503 (SEAM-14 INV-AUZ-62).
    #[cfg(feature = "provider-cp-018")]
    #[serde(default)]
    authz: Option<AuthzValues>,
    /// S4.18 T2-0 ([`RECOVERY_PROVIDER_KEY`]): CP-005's `nvpv/1` socket and what its `HELLO` must prove. Every build
    /// accepts it; absent, no backup session is opened and nothing is dialled.
    #[serde(default)]
    recovery_provider: Option<RecoveryProviderValues>,
    /// S4.13 slice 2 ([`SHIM_RELEASE_KEY`]; the SEAM-19 owner's ruling R34 (1), 16 November 2026): `[accelerators]
    /// shim_release`, the artifact digest of the installed `nvidia-shim` native-dependency release CP-015 activates
    /// with. Only a build with CP-015 accepts it (every other build: unknown key, exit 78); absent, CP-015's report is
    /// the explicit absent one and the agent's admitted-native file is never read.
    #[cfg(feature = "provider-cp-015")]
    #[serde(default)]
    accelerators: Option<AcceleratorsValues>,
}

/// The key path of CP-005's session table (S4.18 T2-0).
pub(crate) const RECOVERY_PROVIDER_KEY: &str = "recovery_provider";

/// `[recovery_provider]` (S4.18 T2-0; SEAM-24 §3.6): the CP-005 provider nv-stx-storage hosts over `nvpv/1`
/// `nv-stx.recovery.v1`, on its socket unit's listener (SEAM-12 0x0062 `providers/cp-005/nvpv.sock`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryProviderValues {
    /// CP-005's `nvpv` socket; absolute, with no `.` or `..`.
    socket: String,
    /// CP-005's admitted release digest: 64 lower-case hex digits, not all zero.
    release_digest: String,
    /// The account CP-005 runs as, proved by the credentials of its `HELLO`.
    provider_uid: u32,
}

/// The validated `[recovery_provider]` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryProviderConfig {
    /// CP-005's `nvpv` socket.
    pub(crate) socket: PathBuf,
    /// The release digest CP-005's `HELLO` must carry (SEAM-16 INV-EXT-42).
    pub(crate) release_digest: [u8; 32],
    /// The uid CP-005's `HELLO` credentials must name.
    pub(crate) provider_uid: u32,
}

/// The longest socket path a `sockaddr_un` holds, its terminating NUL excluded.
const SUN_PATH_MAX: usize = 107;

/// The validated `[recovery_provider]` table, `None` when absent.
fn recovery_provider(
    v: Option<&RecoveryProviderValues>,
) -> Result<Option<RecoveryProviderConfig>, StorageConfigError> {
    let Some(v) = v else { return Ok(None) };
    let socket = normalized_absolute(&v.socket, RECOVERY_PROVIDER_KEY)?;
    if socket.as_os_str().len() > SUN_PATH_MAX {
        return Err(field(
            RECOVERY_PROVIDER_KEY,
            "socket is longer than a unix socket path may be",
        ));
    }
    let release_digest = hex_digest(RECOVERY_PROVIDER_KEY, &v.release_digest)?;
    // SEAM-16 INV-EXT-42: an all-zero digest names no admitted release, so no HELLO could be checked against it
    if release_digest == [0u8; 32] {
        return Err(field(
            RECOVERY_PROVIDER_KEY,
            "release_digest must not be all zero",
        ));
    }
    // (uid_t)-1 is the invalid uid, never an account
    if v.provider_uid == u32::MAX {
        return Err(field(
            RECOVERY_PROVIDER_KEY,
            "provider_uid must name an account, not the invalid uid 4294967295",
        ));
    }
    Ok(Some(RecoveryProviderConfig {
        socket,
        release_digest,
        provider_uid: v.provider_uid,
    }))
}

/// S4.13 slice 2: `[accelerators]`; the table exists only to name the release, so `shim_release` is required in it.
#[cfg(feature = "provider-cp-015")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceleratorsValues {
    shim_release: String,
}

/// S4.13 slice 2: the key path of the selected shim release (R34 (1): `"sha256:"` + 64 lowercase hex, digest only).
#[cfg(feature = "provider-cp-015")]
pub(crate) const SHIM_RELEASE_KEY: &str = nv_stx_config::admitted_native::SELECTOR_KEY;

/// S3.8: the `[plugins]` table.
#[cfg(feature = "data-path")]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginsValues {
    #[serde(default)]
    capabilities: Vec<String>,
}

/// S3.8: the key path of the operator's grant to bound plugin workers ([`StorageConfig::plugin_capabilities`]).
#[cfg(feature = "data-path")]
pub(crate) const PLUGIN_CAPABILITIES_KEY: &str = "plugins.capabilities";

/// S3.8: the capabilities `[plugins] capabilities` may name: those a worker unit implements
/// (`nv_stx_extension::sandbox::unit_launch::UNIT_PLATFORM_CAPABILITIES`) except the webhook egress, which only the
/// `[dev_worker]` route configures destinations for. (S3.9 product) With `derived.create` and `source.read`, each
/// bounded by the job's lease: an output only under the job's own binding's grant, a read only of the committed
/// generation the job's event names, as that binding's job principal. `catalog.snapshot` stays out: a product start
/// runs no `job.requested` feed.
#[cfg(feature = "data-path")]
pub(crate) const PRODUCT_PLUGIN_CAPABILITIES: [&str; 5] = [
    "log.emit",
    "metric.emit",
    "state.private",
    "derived.create",
    "source.read",
];

/// S3.8: the operator's grant, checked: each name one of [`PRODUCT_PLUGIN_CAPABILITIES`], none twice.
#[cfg(feature = "data-path")]
fn plugin_capabilities(v: &PluginsValues) -> Result<Vec<String>, StorageConfigError> {
    if v.capabilities
        .iter()
        .any(|c| !PRODUCT_PLUGIN_CAPABILITIES.contains(&c.as_str()))
    {
        return Err(field(
            PLUGIN_CAPABILITIES_KEY,
            "each must be one a bound worker is granted on this route (log.emit, metric.emit, state.private, \
             derived.create, source.read)",
        ));
    }
    let mut seen = v.capabilities.clone();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != v.capabilities.len() {
        return Err(field(PLUGIN_CAPABILITIES_KEY, "names a capability twice"));
    }
    Ok(v.capabilities.clone())
}

/// S4.4 slice 2: the `[scrub]` table.
#[cfg(feature = "data-path")]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScrubValues {
    #[serde(default)]
    bytes_per_s: u64,
}

/// S4.4 task 5b: the `[rebalance]` table.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RebalanceValues {
    #[serde(default = "rebalance_bytes_per_pass_default")]
    bytes_per_pass: u64,
}

#[cfg(feature = "data-path")]
impl Default for RebalanceValues {
    fn default() -> Self {
        Self {
            bytes_per_pass: rebalance_bytes_per_pass_default(),
        }
    }
}

/// S4.4 task 5b: 1 GiB per reclaimer pass (one pass a minute: 60 GiB an hour off pools past high-water).
#[cfg(feature = "data-path")]
const fn rebalance_bytes_per_pass_default() -> u64 {
    1 << 30
}

/// S4.2: `authz.cp018_provider`, the SEAM-02 `ProviderRef` (DM-CBE, 64 bytes as 128 lowercase hex digits, as the bed
/// source and the signed metadata catalog spell a namespace's `authz_selection`) that a namespace must select for
/// CP-018 to decide its broker search. The lb's key of the same name and form (`services/nv-stx-lb/src/config.rs`); a
/// stand-in for SEAM-16 package admission, which replaces both.
#[cfg(feature = "provider-cp-018")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthzValues {
    cp018_provider: String,
}

/// The key path of the CP-018 release the broker admits.
#[cfg(feature = "provider-cp-018")]
pub(crate) const CP018_PROVIDER_KEY: &str = "authz.cp018_provider";

/// The `ProviderRef` spelled by `s`: 128 lowercase hex digits that decode as exactly one DM-CBE `ProviderRef` (whose
/// decoder refuses an all-zero ID). Anything else is `None`.
#[cfg(feature = "provider-cp-018")]
fn provider_ref(s: &str) -> Option<nv_stx_types::profile::ProviderRef> {
    use nv_stx_types::canon::{Cbe as _, Reader};
    let b = s.as_bytes();
    if b.len() != 128 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, _) = b.as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[h, l]| Some((nibble(*h)? << 4) | nibble(*l)?))
        .collect::<Option<Vec<u8>>>()?;
    let mut r = Reader::new(&bytes);
    let p = nv_stx_types::profile::ProviderRef::decode(&mut r).ok()?;
    r.finish().ok()?;
    Some(p)
}

/// `[billing]` (`data-path` builds): SEAM-25's node switches.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BillingValues {
    /// SEAM-25 §3.22.4 `metering_enabled`: absent takes [`metering_enabled_default`] (on in a product build since
    /// S4.20's intake, off in a bed build). `true` writes lifecycle evidence, retained for the registered `cp023.metering` consumer until CP-023's
    /// intake reads it (one WARN at start).
    #[serde(default = "metering_enabled_default")]
    metering_enabled: bool,
}

#[cfg(feature = "data-path")]
impl Default for BillingValues {
    fn default() -> Self {
        Self {
            metering_enabled: metering_enabled_default(),
        }
    }
}

/// (S4.19, S4.20) The metering switch when `[billing] metering_enabled` is absent: ON in a product build, off in a bed
/// build (`bed-config-source`, whose default S6.25 set). S4.20 (the XO's ruling of 19 November 2026, plan #2861
/// "metering default on"): CP-023's intake now reads and acks `metering.evidence`, so the registered `cp023.metering`
/// consumer's cursor advances and the outbox trim releases the evidence behind it; until S4.20 the default was off in
/// every build, because an unread registration held each partition's trim at its first unread event.
#[cfg(feature = "data-path")]
const fn metering_enabled_default() -> bool {
    !cfg!(feature = "bed-config-source")
}

/// The key path of the metering switch (S6.25 item 1(b); SEAM-25 §3.22.4, SEAM-19 `billing.metering_enabled`).
#[cfg(feature = "data-path")]
pub(crate) const METERING_ENABLED_KEY: &str = "billing.metering_enabled";

/// `[metering]` (bed only, `bed-config-source` builds; S3.4 T7 follow-up M1): `producer_id` (the canonical `tp_` text of
/// a SEAM-02 `ProducerId`, a stand-in for the installed telemetry assignment, never derived) and `producer_index` (the
/// SEAM-18 index, 0-65535), both or neither: nv-stx-lb's bed `metering` table without its `append` key (the plugin-work
/// producer has no append path; owner ruling B1).
#[cfg(feature = "bed-config-source")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeteringValues {
    #[serde(default)]
    producer_id: Option<String>,
    #[serde(default)]
    producer_index: Option<u32>,
}

/// The key of the plugin-work producer assignment (S3.4 T7 follow-up M1).
#[cfg(feature = "bed-config-source")]
pub(crate) const METERING_KEY: &str = "metering";
/// S4.32 S5: the bed's C4 storage peers (`[[storage_peers]]`, each `node` and `addr`).
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
pub(crate) const STORAGE_PEERS_KEY: &str = "storage_peers";

/// One `[[storage_peers]]` entry as written.
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoragePeerValues {
    /// The peer's 16-byte NodeId, 32 hex digits.
    node: String,
    /// Its `storage.rpc` (SEAM-12 0x0020) address, `tcp://ip:port`.
    addr: String,
    /// (S4.32 S5 part 3) Its server label ([`SERVER_KEY`]); all entries and the node's own `server` carry one, or
    /// none does.
    #[serde(default)]
    server: Option<String>,
}

/// One C4 storage peer (S4.32 S5): the node the dialler holds the session to (its verified admission decision must
/// name it) and the `storage.rpc` address its directory row grants egress to.
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StoragePeer {
    pub(crate) node: nv_stx_types::id::NodeId,
    pub(crate) addr: std::net::SocketAddr,
    /// (S4.32 S5 part 3) Its server, from its `server` label ([`server_of_label`]); `None` when the bed binds none.
    pub(crate) server: Option<nv_stx_types::id::ServerId>,
}

/// S4.32 S5 part 3: the bed's server binding key, the node's own `server` and each `[[storage_peers]]` entry's.
// S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
#[cfg(feature = "bed-config-source")]
pub(crate) const SERVER_KEY: &str = "server";

/// The longest server label.
#[cfg(feature = "bed-config-source")]
const MAX_SERVER_LABEL: usize = 64;

/// S4.32 S5 part 3: the `ServerId` a bed server label names: the first 16 bytes of SHA-256 over a fixed domain and the
/// label, so every node of the bed derives the same id from the same label. `None` for a label that is empty, longer
/// than 64 bytes or holds a byte outside `[A-Za-z0-9._-]`.
// S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
#[cfg(feature = "bed-config-source")]
pub(crate) fn server_of_label(label: &str) -> Option<nv_stx_types::id::ServerId> {
    let ok = (1..=MAX_SERVER_LABEL).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !ok {
        return None;
    }
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    ctx.update(b"nv-stx/s432-bed-server-label/v1\0");
    ctx.update(label.as_bytes());
    let d = ctx.finish();
    let b = <[u8; 16]>::try_from(d.as_ref().get(..16)?).ok()?;
    nv_stx_types::id::ServerId::from_bytes(b).ok()
}

/// S4.32 S5 part 3: the node's own server (its `server` label) and each peer's: every one labelled, or none (no
/// binding, case U). A label on some but not all is refused (exit 78), so a bed never runs half bound.
// S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
#[cfg(feature = "bed-config-source")]
fn bed_server(
    own: Option<&str>,
    peers: &[StoragePeerValues],
) -> Result<Option<nv_stx_types::id::ServerId>, StorageConfigError> {
    let labelled = peers.iter().filter(|p| p.server.is_some()).count();
    match own {
        None if labelled == 0 => Ok(None),
        Some(l) if labelled == peers.len() => server_of_label(l).map(Some).ok_or_else(|| {
            field(
                SERVER_KEY,
                "a server label is 1-64 bytes of A-Z, a-z, 0-9, '.', '_' or '-'",
            )
        }),
        _ => Err(field(
            SERVER_KEY,
            "the node's own server and every storage_peers entry's server are all set, or none is",
        )),
    }
}

/// The `[[storage_peers]]` entries: each `node` 32 hex digits (a valid NodeId, listed once) and `addr` `tcp://ip:port`
/// (an IP literal, IPv6 bracketed, port 1-65535). The address is a literal so the directory's egress grant names it
/// exactly; a DNS name is refused.
// S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
#[cfg(feature = "bed-config-source")]
fn storage_peers(v: &[StoragePeerValues]) -> Result<Vec<StoragePeer>, StorageConfigError> {
    let mut out: Vec<StoragePeer> = Vec::with_capacity(v.len());
    for p in v {
        let bytes = (p.node.len() == 32)
            .then(|| {
                (0..16)
                    .map(|i| u8::from_str_radix(p.node.get(i * 2..i * 2 + 2)?, 16).ok())
                    .collect::<Option<Vec<u8>>>()
            })
            .flatten()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .ok_or_else(|| field(STORAGE_PEERS_KEY, "each node must be 32 hex digits"))?;
        let node = nv_stx_types::id::NodeId::from_bytes(bytes)
            .map_err(|_| field(STORAGE_PEERS_KEY, "each node must be a valid NodeId"))?;
        let addr = p
            .addr
            .strip_prefix("tcp://")
            .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
            .filter(|a| a.port() != 0)
            .ok_or_else(|| {
                field(
                    STORAGE_PEERS_KEY,
                    "each addr must be tcp://ip:port (an IP literal, port 1-65535)",
                )
            })?;
        if out.iter().any(|o| o.node == node) {
            return Err(field(STORAGE_PEERS_KEY, "each node may be listed once"));
        }
        let server = match p.server.as_deref() {
            None => None,
            Some(l) => Some(server_of_label(l).ok_or_else(|| {
                field(
                    STORAGE_PEERS_KEY,
                    "each server label is 1-64 bytes of A-Z, a-z, 0-9, '.', '_' or '-'",
                )
            })?),
        };
        out.push(StoragePeer { node, addr, server });
    }
    Ok(out)
}

/// Its `ProducerId`.
#[cfg(feature = "bed-config-source")]
const METERING_PRODUCER_ID_KEY: &str = "metering.producer_id";
/// Its index.
#[cfg(feature = "bed-config-source")]
const METERING_PRODUCER_INDEX_KEY: &str = "metering.producer_index";

/// The validated `[metering]` table: the producer assignment of the broker's `ExtensionHost` producer
/// (`crate::plugin_metering`, `dev-worker` builds).
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "read by the plugin-work producer, which only a dev-worker build has"
    )
)]
pub(crate) struct MeteringConfig {
    /// The SEAM-18 `ProducerId` of this storage's `ExtensionHost` producer.
    pub(crate) producer_id: nv_stx_types::id::ProducerId,
    /// Its SEAM-18 index on the node.
    pub(crate) producer_index: u16,
}

/// `[metering]` validated as nv-stx-lb validates its bed table: absent, or neither field, is no producer; a canonical
/// `ProducerId` with a 0-65535 index is the assignment; anything else refuses the start (exit 78).
#[cfg(feature = "bed-config-source")]
fn metering(v: Option<&MeteringValues>) -> Result<Option<MeteringConfig>, StorageConfigError> {
    match v.map(|m| (m.producer_id.as_deref(), m.producer_index)) {
        None | Some((None, None)) => Ok(None),
        Some((Some(id), Some(index))) => {
            // SEAM-25 INV-BIL-30: the ProducerId is taken as assigned, a canonical SEAM-02 `tp_` ID, never derived
            let producer_id = nv_stx_types::id::ProducerId::parse_text(id).map_err(|_| {
                field(
                    METERING_PRODUCER_ID_KEY,
                    "must be a canonical ProducerId (tp_ + 26 base32)",
                )
            })?;
            let producer_index = u16::try_from(index)
                .map_err(|_| field(METERING_PRODUCER_INDEX_KEY, "must be 0-65535"))?;
            Ok(Some(MeteringConfig {
                producer_id,
                producer_index,
            }))
        }
        Some((Some(_), None)) => Err(field(
            METERING_PRODUCER_INDEX_KEY,
            "producer_id and producer_index come together",
        )),
        Some((None, Some(_))) => Err(field(
            METERING_PRODUCER_ID_KEY,
            "producer_id and producer_index come together",
        )),
    }
}

/// `[membership]` (`data-path` builds): T of the release observer in every one (S6.23 L1), and the S6.23 C1 writer
/// lease's timing in a bed build (`bed-config-source`) only.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipValues {
    /// [`MEMBERSHIP_LEASE_TTL_KEY`]: the lease's length in ms (default 20 000). Bed only.
    #[cfg(feature = "bed-config-source")]
    #[serde(default = "lease_ttl_ms_default")]
    lease_ttl_ms: u32,
    /// [`MEMBERSHIP_LEASE_RENEW_KEY`]: the renewal interval in ms (default 5 000). Bed only.
    #[cfg(feature = "bed-config-source")]
    #[serde(default = "lease_renew_ms_default")]
    lease_renew_ms: u32,
    /// [`MEMBERSHIP_RELEASE_AFTER_KEY`]: T, the silence after which a member is released, in ms (default 600 000).
    #[serde(default = "release_after_ms_default")]
    release_after_ms: u64,
    /// [`MEMBERSHIP_UNBLOCK_AFTER_KEY`]: the silence after which a released member's pending bucket list expires, in
    /// ms (default 86 400 000, 24 h).
    #[serde(default = "unblock_after_ms_default")]
    unblock_after_ms: u64,
}

#[cfg(feature = "data-path")]
impl Default for MembershipValues {
    fn default() -> Self {
        Self {
            #[cfg(feature = "bed-config-source")]
            lease_ttl_ms: lease_ttl_ms_default(),
            #[cfg(feature = "bed-config-source")]
            lease_renew_ms: lease_renew_ms_default(),
            release_after_ms: release_after_ms_default(),
            unblock_after_ms: unblock_after_ms_default(),
        }
    }
}

#[cfg(feature = "data-path")]
fn release_after_ms_default() -> u64 {
    crate::exec::membership::DEFAULT_RELEASE_AFTER_MS
}

#[cfg(feature = "data-path")]
fn unblock_after_ms_default() -> u64 {
    crate::exec::membership::DEFAULT_UNBLOCK_AFTER_MS
}

#[cfg(feature = "bed-config-source")]
fn lease_ttl_ms_default() -> u32 {
    crate::exec::writer_lease::DEFAULT_TTL_MS
}

#[cfg(feature = "bed-config-source")]
fn lease_renew_ms_default() -> u32 {
    crate::exec::writer_lease::DEFAULT_RENEW_MS
}

/// The key path of the writer lease's TTL (S6.23 C1). Refused at load unless TTL + 1 s is below 60 s (SEAM-11
/// OD-TOP-07's minimum failure-declaration time) and TTL is above the 1 s ack margin.
#[cfg(feature = "bed-config-source")]
pub(crate) const MEMBERSHIP_LEASE_TTL_KEY: &str = "membership.lease_ttl_ms";

/// The key path of the writer lease's renewal interval (S6.23 C1). Refused at load unless 1 <= renew < TTL / 2.
#[cfg(feature = "bed-config-source")]
pub(crate) const MEMBERSHIP_LEASE_RENEW_KEY: &str = "membership.lease_renew_ms";

/// The key path of T, the release observer's silence bound (S6.23 M6a, R2 q136). Refused at load below 60 000 ms, and
/// unless above the lease's self-fence bound (TTL - 1 s) plus a 10 s clock margin (SEAM-11 co-owner condition B2).
/// S6.23 L1: every `data-path` build (a product build's TTL is the writer lease's default, 20 s).
#[cfg(feature = "data-path")]
pub(crate) const MEMBERSHIP_RELEASE_AFTER_KEY: &str = "membership.release_after_ms";

/// The key path of the unblock timeout (q163 = B, the operator's ruling of 20 November 2026): how long a released
/// member that still lists pending buckets must stay silent before an Active member expires its list (audited) and its
/// buckets serve again. Default 24 h; refused at load below 3 600 000 ms (1 h) or below
/// [`MEMBERSHIP_RELEASE_AFTER_KEY`]'s value (`crate::exec::membership::check_unblock_after`). Every `data-path` build.
#[cfg(feature = "data-path")]
pub(crate) const MEMBERSHIP_UNBLOCK_AFTER_KEY: &str = "membership.unblock_after_ms";

/// Operator ruling q76 (9 November 2026): option (A)'s 1-sync form is on unless the values say `false`.
#[cfg(feature = "data-path")]
fn object_meta_one_sync_default() -> bool {
    true
}

/// q79 slice 4 (XO, 13 November 2026, on lane nv-stx's condition): multi-record one-sync is on unless the values say
/// `false`.
#[cfg(feature = "data-path")]
fn object_meta_one_sync_multi_record_default() -> bool {
    true
}

/// q79 C10 (design note 2): chained one-sync is on unless the values say `false`.
#[cfg(feature = "data-path")]
fn object_meta_one_sync_chained_default() -> bool {
    true
}

/// S6.21 gap 3d' (SEAM-05 owner ruling of lane nv-stx): multi-record one-sync for an UploadPart is off unless the values
/// say `true`.
#[cfg(feature = "data-path")]
fn object_meta_one_sync_multipart_parts_default() -> bool {
    false
}

/// S6.21 gap 3e (SEAM-05 owner condition 1): conditional one-sync is off unless the values say `true`.
#[cfg(feature = "data-path")]
fn object_meta_one_sync_conditional_default() -> bool {
    false
}

/// S6.27 (XO, 12 November 2026): the per-drive writer path is on unless the values say `false`, after the i4i re-run
/// showed a win at four drives and no loss at one.
#[cfg(feature = "data-path")]
fn drive_writers_default() -> bool {
    true
}

/// S6.27 (the PUT copy-cut): on for x86_64 builds unless the values say `false` (XO GO of 13 November 2026, after the
/// copy-cut A/B and its counterbalanced repeat: `evidence/runs/s627-copycut-ab-x86-20261112/` and
/// `evidence/runs/s627-fio-floor-ab2-x86-20261112/`). Off on every other arch, aarch64 (BF3) included, until an
/// aarch64 A/B is measured (XO ruling of 13 November 2026 on #2086: both A/Bs ran on x86 i4i only).
#[cfg(feature = "data-path")]
fn put_zero_copy_default() -> bool {
    cfg!(target_arch = "x86_64")
}

/// S6.20 E3b-3: 65,536 events (256 × `MAX_OUTBOX_READ`; nv-stx5's default, to be confirmed by a c32 reading).
#[cfg(feature = "bed-config-source")]
fn one_sync_audit_reserve_default() -> u64 {
    crate::exec::audit_reserve::DEFAULT_BUDGET_EVENTS
}

/// The key of the namespace T1 audit reserve's budget, in events (S6.20 E3b-3). 1 to [`MAX_AUDIT_RESERVE_EVENTS`]; 0
/// is refused (a reserve with no budget is always at recovery-floor).
#[cfg(feature = "bed-config-source")]
pub(crate) const ONE_SYNC_AUDIT_RESERVE_KEY: &str = "one_sync_audit_reserve_events";

/// `[one_sync]` (bed only, `bed-config-source` builds; S6.23 slice G): `cross_server_gate`, `"open"` or `"closed"`;
/// absent is closed.
#[cfg(feature = "bed-config-source")]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OneSyncValues {
    #[serde(default)]
    cross_server_gate: Option<String>,
}

/// The key of the bed's S6.26 cross-server one-sync gate opener (S6.23 slice G, H5): `"open"` opens it for the
/// process (`exec::bench_ack::BenchAck::open_cross_server_gate_on_bed`), `"closed"` or absent leaves it closed, and
/// any other value refuses the start (exit 78).
#[cfg(feature = "bed-config-source")]
pub(crate) const ONE_SYNC_CROSS_SERVER_GATE_KEY: &str = "one_sync.cross_server_gate";

/// The largest budget the key accepts: 2^24 events (16 × the default).
#[cfg(feature = "bed-config-source")]
pub(crate) const MAX_AUDIT_RESERVE_EVENTS: u64 = 1 << 24;

/// The key of the bench ceiling switch (XO GO 8 November 2026).
#[cfg(feature = "bench-ack-before-publish")]
pub(crate) const BENCH_ACK_KEY: &str = "bench_ack_before_publish";

/// The key of option (A)'s 1-sync form (XO, 9 November 2026): an eligible PUT's data record carries its OBJECT_META
/// and is answered after that record's one fdatasync; its publication runs in the background, and every start replays
/// the unpublished ones before serving.
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_ONE_SYNC_KEY: &str = "object_meta_one_sync";

/// The key of S6.28 step 2 (region locality): each ObjectHead row is stored in its object's group, so a PUT's permit
/// view (head and NoWriterLock key) and its publication's head write share the object's key range. Default off.
#[cfg(feature = "provider-cp-019")]
pub(crate) const OBJECT_META_HEAD_IN_GROUP_KEY: &str = "object_meta_head_in_group";

/// S6.27: the key of the per-drive writer path and striping (on by default).
#[cfg(feature = "data-path")]
pub(crate) const DRIVE_WRITERS_KEY: &str = "drive_writers";

/// S6.27: the key of the writer threads per drive (absent: [`DEFAULT_DRIVE_THREADS`]).
#[cfg(feature = "data-path")]
pub(crate) const DRIVE_THREADS_KEY: &str = "drive_threads";

/// The writer threads per drive when `drive_threads` is absent: the generic profile's (`drives::DriveConfig::GENERIC`).
#[cfg(feature = "data-path")]
pub(crate) const DEFAULT_DRIVE_THREADS: u32 = 4;

/// The most writer threads per drive the key accepts: the per-drive submission depth (`drives::DRIVE_DEPTH`, 64), since
/// a thread beyond the admitted jobs could never take one.
#[cfg(feature = "data-path")]
pub(crate) const MAX_DRIVE_THREADS: u32 = 64;

#[cfg(feature = "data-path")]
fn drive_threads_default() -> u32 {
    DEFAULT_DRIVE_THREADS
}

/// S6.27: the key of the PUT copy-cut (on by default in x86_64 builds, off on aarch64 until measured there).
#[cfg(feature = "data-path")]
pub(crate) const PUT_ZERO_COPY_KEY: &str = "put_zero_copy";

/// S6.27 (operator decision q116): the key of the idle trim, the idle seconds after which storage calls
/// `malloc_trim(0)` once; 0 is off, absent is [`DEFAULT_IDLE_TRIM_AFTER_S`].
#[cfg(feature = "data-path")]
pub(crate) const IDLE_TRIM_AFTER_S_KEY: &str = "idle_trim_after_s";

/// The idle trim's wait when the key is absent: 60 s, on (operator ruling q118, 13 November 2026).
#[cfg(feature = "data-path")]
pub(crate) const DEFAULT_IDLE_TRIM_AFTER_S: u32 = 60;

#[cfg(feature = "data-path")]
fn idle_trim_after_s_default() -> u32 {
    DEFAULT_IDLE_TRIM_AFTER_S
}

/// The largest idle wait the key accepts: one hour. A larger value is refused at load, never clamped.
#[cfg(feature = "data-path")]
pub(crate) const MAX_IDLE_TRIM_AFTER_S: u32 = 3_600;

/// S6.29: the key of the data-file read mode (`buffered`, `dontneed` or `direct`; `buffered` when absent).
#[cfg(feature = "data-path")]
pub(crate) const DATA_READ_MODE_KEY: &str = "data_read_mode";

/// S6.29: the key of the after-sync `DONTNEED` of written batches (on when absent). A boolean has no field rule, so
/// only the tests name it.
#[cfg(all(feature = "data-path", test))]
pub(crate) const DATA_WRITE_DONTNEED_KEY: &str = "data_write_dontneed";

/// S6.29: the key of the read length from which `dontneed` and `direct` apply (CP-014's bounds, 1 MiB when absent).
#[cfg(feature = "data-path")]
pub(crate) const DATA_DIRECT_MIN_BYTES_KEY: &str = "data_direct_min_bytes";

/// S6.27 c): the key of the `O_DIRECT` writes of large records (on when absent). A boolean has no field rule, so only
/// the tests name it.
#[cfg(all(feature = "data-path", test))]
pub(crate) const DATA_WRITE_DIRECT_KEY: &str = "data_write_direct";

/// S6.18 L2: the key of the size gate below which a record's reader is advised `RANDOM` (1 MiB when absent, 0 off).
#[cfg(feature = "data-path")]
pub(crate) const DATA_RANDOM_BELOW_BYTES_KEY: &str = "data_random_below_bytes";

/// S6.27 read depth: the key of a window read's prefetch past itself (the architecture default when absent, 0 off).
#[cfg(feature = "data-path")]
pub(crate) const DATA_READ_PREFETCH_BYTES_KEY: &str = "data_read_prefetch_bytes";

/// q121: the key of the GET segment readers' file advice (`none`, `sequential` or `random`; the architecture default
/// when absent).
#[cfg(feature = "data-path")]
pub(crate) const DATA_READ_ADVICE_KEY: &str = "data_read_advice";

/// S6.29 q121: the key of the PUT size gate (0 off, else 4 MiB to 5 GiB; the engine default when absent).
#[cfg(feature = "data-path")]
pub(crate) const DATA_DIRECT_MIN_OBJECT_BYTES_KEY: &str = "data_direct_min_object_bytes";

/// S6.29 q121: the size gate the values name ([`DATA_DIRECT_MIN_OBJECT_BYTES_KEY`]): absent is the engine default, 0
/// is off, anything else must lie in one record (4 MiB) to S3's largest PUT (5 GiB); refused at start (exit 78) outside
/// it, never clamped.
#[cfg(feature = "data-path")]
fn direct_min_object_bytes(n: Option<u64>) -> Result<u64, StorageConfigError> {
    use nv_stx_object_io::pipeline::engine::{
        EngineLimits, MAX_PUT_SIZE, MIN_DIRECT_MIN_OBJECT_BYTES,
    };
    match n {
        None => Ok(EngineLimits::DEFAULT.direct_min_object_bytes),
        Some(0) => Ok(0),
        Some(n) if (MIN_DIRECT_MIN_OBJECT_BYTES..=MAX_PUT_SIZE).contains(&n) => Ok(n),
        Some(_) => Err(field(
            DATA_DIRECT_MIN_OBJECT_BYTES_KEY,
            "0 (off) or 4194304 (4 MiB) to 5368709120 (5 GiB)",
        )),
    }
}

/// S6.29: the data I/O the values name, each key refused at start (exit 78) outside its words or bounds, never
/// clamped or defaulted silently.
#[cfg(feature = "data-path")]
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per data I/O key, each checked on its own (S6.27 adds data_read_prefetch_bytes)"
)]
fn data_io(
    read_mode: Option<&str>,
    write_dontneed: Option<bool>,
    direct_min_bytes: Option<u64>,
    write_direct: Option<bool>,
    zero_ahead_off: bool,
    read_advice: Option<&str>,
    random_below_bytes: Option<u64>,
    read_prefetch_bytes: Option<u64>,
) -> Result<nv_stx_cp_014_xfs_store::data_io::DataIo, StorageConfigError> {
    use nv_stx_cp_014_xfs_store::data_io::{
        DIRECT_MIN_BYTES_CEILING, DIRECT_MIN_BYTES_FLOOR, DataIo, RANDOM_BELOW_BYTES_CEILING,
        READ_PREFETCH_BYTES_CEILING, ReadAdvice, ReadMode,
    };
    let d = DataIo::default();
    let read_mode = match read_mode {
        None => d.read_mode,
        Some(w) => {
            ReadMode::parse(w).ok_or(field(DATA_READ_MODE_KEY, "buffered, dontneed or direct"))?
        }
    };
    let read_advice = match read_advice {
        None => d.read_advice,
        Some(w) => {
            ReadAdvice::parse(w).ok_or(field(DATA_READ_ADVICE_KEY, "none, sequential or random"))?
        }
    };
    let direct_min_bytes = match direct_min_bytes {
        None => d.direct_min_bytes,
        Some(n) if (DIRECT_MIN_BYTES_FLOOR..=DIRECT_MIN_BYTES_CEILING).contains(&n) => n,
        Some(_) => {
            return Err(field(
                DATA_DIRECT_MIN_BYTES_KEY,
                "4096 to 67108864 (64 MiB)",
            ));
        }
    };
    let random_below_bytes = match random_below_bytes {
        None => d.random_below_bytes,
        Some(n) if n <= RANDOM_BELOW_BYTES_CEILING => n,
        Some(_) => {
            return Err(field(
                DATA_RANDOM_BELOW_BYTES_KEY,
                "0 (off) to 67108864 (64 MiB)",
            ));
        }
    };
    let read_prefetch_bytes = match read_prefetch_bytes {
        None => d.read_prefetch_bytes,
        Some(n) if n <= READ_PREFETCH_BYTES_CEILING => n,
        Some(_) => {
            return Err(field(
                DATA_READ_PREFETCH_BYTES_KEY,
                "0 (off) to 67108864 (64 MiB)",
            ));
        }
    };
    Ok(DataIo {
        read_mode,
        write_dontneed: write_dontneed.unwrap_or(d.write_dontneed),
        direct_min_bytes,
        write_direct: write_direct.unwrap_or(d.write_direct),
        zero_ahead: !zero_ahead_off,
        read_advice,
        random_below_bytes,
        read_prefetch_bytes,
    })
}

/// The key of S6.28 L1's group publication (XO, 12 November 2026): off unless the values say `true`.
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_GROUP_PUBLICATION_KEY: &str = "object_meta_group_publication";

/// The key of q193 (b)'s group DELETE transactions: off unless the values say `true`.
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_GROUP_DELETE_KEY: &str = "object_meta_group_delete";

/// The key of q79's multi-record one-sync (a body of 2..=16 records): on unless the values say `false` (slice 4).
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_ONE_SYNC_MULTI_RECORD_KEY: &str = "object_meta_one_sync_multi_record";

/// The key of q79's chained one-sync (a body of more than 16 records): on unless the values say `false` (C10).
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_ONE_SYNC_CHAINED_KEY: &str = "object_meta_one_sync_chained";

/// The key of S6.21 gap 3d' (an UploadPart of 2..=16 records answered one-sync): off unless the values say `true`.
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY: &str =
    "object_meta_one_sync_multipart_parts";

/// The key of S6.21 gap 3e (a whole PutObject with `If-None-Match: *` answered one-sync on a single node): off unless
/// the values say `true`.
#[cfg(feature = "data-path")]
pub(crate) const OBJECT_META_ONE_SYNC_CONDITIONAL_KEY: &str = "object_meta_one_sync_conditional";

/// `[ec_provider]` (S4.12 slice 2; the XO's ruling of 12 November 2026 under SEAM-16 OD-EXT-03 interim (b)): the CP-012
/// library `ec_layout` codes with, loaded in-process through the provider C ABI, and the sha256 its bytes must have.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EcProviderValues {
    /// The provider library (`libnv_stx_cp_012_ec.so`); absolute, in a store the service account cannot write.
    library: String,
    /// The SHA-256 of the library's bytes: 64 lower-case hex digits.
    sha256: String,
}

/// The validated `[ec_provider]` table, with or without `ec_layout`. S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), 21
/// November 2026) lifts S4.12 slice 2's refusal without `ec_layout` (XO condition 3): a node keeps the decoder of the
/// stripes it holds after a switch back to copies, so the table alone names the read/repair-only decoder
/// ([`crate::ec::read_coder_at_start`]) and writes stay copies. Absent, nothing is loaded.
#[cfg(feature = "data-path")]
fn ec_provider(
    v: Option<&EcProviderValues>,
) -> Result<Option<crate::ec::EcProviderConfig>, StorageConfigError> {
    const KEY: &str = crate::ec::EC_PROVIDER_KEY;
    let Some(v) = v else { return Ok(None) };
    let library = PathBuf::from(&v.library);
    if !library.is_absolute() {
        return Err(field(KEY, "library must be an absolute path"));
    }
    let hex = v.sha256.as_bytes();
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let rule = "sha256 must be 64 lower-case hex digits";
    if hex.len() != 64 {
        return Err(field(KEY, rule));
    }
    let mut sha256 = [0u8; 32];
    for (i, out) in sha256.iter_mut().enumerate() {
        match (nibble(hex[2 * i]), nibble(hex[2 * i + 1])) {
            (Some(h), Some(l)) => *out = (h << 4) | l,
            _ => return Err(field(KEY, rule)),
        }
    }
    Ok(Some(crate::ec::EcProviderConfig { library, sha256 }))
}

/// The key of storage's data-KMS client table (WP-M0-20 task 4c; SEAM-15 §3.12, SEAM-19 §3.10).
#[cfg(feature = "data-path")]
pub(crate) const KMS_KEY: &str = "kms";

/// `[kms]` as written: every key optional here, so a partial table is refused by [`kms_config`] with its own rule.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KmsValues {
    #[serde(default)]
    socket: Option<String>,
    #[serde(default)]
    pinned_root: Option<String>,
    #[serde(default)]
    expected_kms_uri: Option<String>,
    #[serde(default)]
    io_timeout_ms: Option<u64>,
    #[serde(default)]
    call_deadline_ms: Option<u64>,
}

/// The bound of `kms.io_timeout_ms` and `kms.call_deadline_ms`, in milliseconds: the KMS's retirement bound counts one
/// call of at most this long (`retire::ISSUANCE_SLACK_MS`, S4.3 R-S43C1-c).
#[cfg(feature = "data-path")]
const MAX_KMS_MS: u64 = nv_stx_kms_client::retire::KMS_CALL_DEADLINE_MAX_MS;

/// WP-M0-20 task 4c: how storage reaches and authenticates the colocated data-KMS (`kms.local`). Paths only: the client
/// chain and key are storage's own service identity (the leaf it presents to peers, its key in the role key store) and
/// the `HELLO` admission result its own decision, never new secrets.
#[cfg(feature = "data-path")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KmsConfig {
    /// `kms.socket`: the `kms.local` socket (normally `/run/nv-stx/kms/local.sock`, SEAM-19 §3.9).
    pub(crate) socket: PathBuf,
    /// `kms.pinned_root`: the KMS's trust anchor, one PEM certificate.
    pub(crate) pinned_root: PathBuf,
    /// `kms.expected_kms_uri`: the KMS's SEAM-13 §3.12 identity URI, role `kms`.
    pub(crate) expected_kms_uri: String,
    /// `kms.io_timeout_ms` (1-60000): the bound on the handshake and every read and write.
    pub(crate) io_timeout: std::time::Duration,
    /// `kms.call_deadline_ms` (1-60000): each request's `deadline_ms`.
    pub(crate) call_deadline_ms: u32,
}

/// `[kms]`: all five keys or none; a partial or malformed table refuses the start (exit 78).
#[cfg(feature = "data-path")]
fn kms_config(v: Option<&KmsValues>) -> Result<Option<KmsConfig>, StorageConfigError> {
    let Some(v) = v else { return Ok(None) };
    let (Some(socket), Some(root), Some(uri), Some(io), Some(deadline)) = (
        v.socket.as_deref(),
        v.pinned_root.as_deref(),
        v.expected_kms_uri.as_deref(),
        v.io_timeout_ms,
        v.call_deadline_ms,
    ) else {
        return Err(field(
            KMS_KEY,
            "kms.socket, pinned_root, expected_kms_uri, io_timeout_ms and call_deadline_ms are set together or not at \
             all",
        ));
    };
    let socket = normalized_absolute(socket, "kms.socket")?;
    let pinned_root = normalized_absolute(root, "kms.pinned_root")?;
    // SEAM-13 INV-ID-37: an identity URI outside the §3.12 grammar is refused, never repaired
    let parsed = nv_stx_identity::names::parse_svc_uri(uri).map_err(|_| {
        field(
            "kms.expected_kms_uri",
            "must be a SEAM-13 §3.12 identity URI",
        )
    })?;
    if parsed.role() != nv_stx_types::ServiceRole::Kms || parsed.qualifier().is_some() {
        return Err(field(
            "kms.expected_kms_uri",
            "must name role kms, with no qualifier",
        ));
    }
    if !(1..=MAX_KMS_MS).contains(&io) {
        return Err(field("kms.io_timeout_ms", "must be 1-60000"));
    }
    let call_deadline_ms = u32::try_from(deadline)
        .ok()
        .filter(|d| (1..=MAX_KMS_MS).contains(&u64::from(*d)))
        .ok_or_else(|| field("kms.call_deadline_ms", "must be 1-60000"))?;
    Ok(Some(KmsConfig {
        socket,
        pinned_root,
        expected_kms_uri: uri.to_owned(),
        io_timeout: std::time::Duration::from_millis(io),
        call_deadline_ms,
    }))
}

/// (S3.9 slice 5) `[jobs]` (`dev-gate` builds only).
#[cfg(feature = "dev-gate")]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobsValues {
    /// `requested_events`: `POST /v1/namespaces/{namespace_id}/jobs` writes its `job.requested` event and the requested
    /// feed runs, its consumer mandatory in the outbox trim. OFF when absent: the route answers `ERR_FEATURE_DISABLED`
    /// with nothing written, and the feed neither starts nor holds the trim floor. Turn it on only after every
    /// outbox-reading node runs a release that decodes the class (an older node refuses it at decode and stalls).
    #[serde(default)]
    pub(crate) requested_events: bool,
}

/// `[dev_gate]` (bed only, `dev-gate` builds): where `nv-stx-plugin dev --serve` listens and what its `HELLO` must pin.
/// Absent: the zero-plugin host answers put.admit. Present: every PutObject runs put.admit through it, and a missing or
/// failing peer refuses the PUT (SEAM-16 INV-EXT-18).
#[cfg(feature = "dev-gate")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevGateValues {
    /// The socket `dev --serve` printed; absolute.
    socket: String,
    /// The release digest `dev --serve` printed: 64 lower-case hex digits.
    release_digest: String,
    /// The account `dev --serve` runs as.
    provider_uid: u32,
    /// WP-D2-02 slice 2: also run `object.pre-publish` through the gate at W5, as a required gate (policy `deny`).
    /// Absent or `false`: no pre-publish gate runs, as before.
    #[serde(default)]
    pre_publish: bool,
    /// WP-D1-07 task 3, interim: the buckets bound to the gate (S3 bucket names). Absent: every bucket. Listed: only
    /// these run `put.admit` and get `object.committed`; every other bucket takes the empty plan (INV-EXT-38).
    #[serde(default)]
    buckets: Option<Vec<String>>,
    /// WP-D2-03 task 8: also run `get.admit` through the gate on every GET's resolved version, before any byte.
    /// Absent or `false`: no get.admit gate runs, as before.
    #[serde(default)]
    get_admit: bool,
    /// WP-D2-03 task 3: also run `put.inspect` through the gate on every whole PUT's first window, before it is staged.
    /// Absent or `false`: no put.inspect gate runs, as before.
    #[serde(default)]
    put_inspect: bool,
    /// WP-D2-03 task 3: also run `multipart.part-ready` through the gate on every UploadPart, before its commit.
    /// Absent or `false`: no part-ready gate runs, as before.
    #[serde(default)]
    part_ready: bool,
    /// WP-D2-03 task 5 (SEAM-16 §3.10.4): the gates the bed declares optional, by hook name, each at most once; an
    /// optional gate's failure (timeout, author error, crash, missing provider socket) is skipped under
    /// `skip-on-timeout` and grants nothing, and its answers (deny, indeterminate) still refuse. Absent or empty: every
    /// gate is required (`deny`), as before.
    #[serde(default)]
    optional: Vec<String>,
    /// WP-D2-03 task 6: the binding generation the bed's gates run under, at least 1; every gated Dispatch's pinned
    /// `binding` must equal it (a stale pin is refused). Absent: 1, as the bed's lb pins.
    #[serde(default)]
    binding_generation: Option<u64>,
    /// WP-D2-03 task 1: keep the pre-publish gate's allowing receipts this many milliseconds (at least 1) and reuse one
    /// for a later candidate that satisfies the whole SEAM-16 §3.16.1 predicate. Absent: no reuse; every answer still
    /// mints and logs a receipt.
    #[serde(default)]
    receipt_reuse_ms: Option<u64>,
    /// (WP-D2-05 slice D) The DestinationGrant `0x44` the extension's derived outputs are published under: its ID, 32
    /// lower-case hex digits. A pointer only, never authority: the grant record is read and checked in each
    /// publication. Absent: every output is refused (`EXT_CAPABILITY_DENIED`) and its job dead-lettered, never `Done`.
    #[serde(default)]
    output_grant: Option<String>,
    /// (S3.5 slice 3b-ii) Write a lineage record (SEAM-16 §3.17, the DerivedArtifact `0x17` row and ObjectVersion
    /// field 24) with every derived output, in its publication transaction. Absent or `false`: no lineage is written and
    /// a derived output publishes exactly as before.
    #[serde(default)]
    lineage: bool,
    /// (S3.5 slice 4, XO pre-key item 5) The owner principal of the gate's binding: its PrincipalId, 32 lower-case hex
    /// digits. Required with `lineage = true` (absent or malformed refuses the table): a lineage record is written only
    /// when this principal may read every source it names. Ignored with lineage off.
    #[serde(default)]
    owner_principal: Option<String>,
    /// S2.7 task 3 slice 2: the staged release's packed configuration descriptor (`config/descriptor.json` as
    /// `nv-stx-plugin pack` writes it); absolute. Read and admitted at start (a refused one stops the start): its
    /// installations pin its `schema_digest` and its bindings' settings are checked against it. Absent: the release is
    /// configless, as before.
    #[serde(default)]
    descriptor: Option<String>,
}

/// The key path of the staged release's descriptor.
#[cfg(feature = "dev-gate")]
pub(crate) const DESCRIPTOR_KEY: &str = "dev_gate.descriptor";

/// The validated `[dev_gate] descriptor`: an absolute path, read at start.
#[cfg(feature = "dev-gate")]
fn dev_gate_descriptor(v: Option<&DevGateValues>) -> Result<Option<PathBuf>, StorageConfigError> {
    let Some(p) = v.and_then(|v| v.descriptor.as_deref()) else {
        return Ok(None);
    };
    let path = PathBuf::from(p);
    if !path.is_absolute() {
        return Err(field(DESCRIPTOR_KEY, "must be an absolute path"));
    }
    Ok(Some(path))
}

/// The key path of the derived-output grant's ID.
#[cfg(feature = "dev-gate")]
pub(crate) const OUTPUT_GRANT_KEY: &str = "dev_gate.output_grant";

/// The key path of the lineage binding's owner principal.
#[cfg(feature = "dev-gate")]
pub(crate) const OWNER_PRINCIPAL_KEY: &str = "dev_gate.owner_principal";

/// (S3.5 slice 4) The validated `[dev_gate] lineage` with its `owner_principal`: `None` with lineage off; with it on,
/// the owner, which must be a PrincipalId (32 lower-case hex digits, not all zero).
///
/// # Errors
/// [`OWNER_PRINCIPAL_KEY`] when lineage is on and the owner is absent or malformed.
#[cfg(feature = "dev-gate")]
fn lineage_owner(
    v: Option<&DevGateValues>,
) -> Result<Option<nv_stx_types::id::PrincipalId>, StorageConfigError> {
    let Some(v) = v.filter(|v| v.lineage) else {
        return Ok(None);
    };
    v.owner_principal
        .as_deref()
        .and_then(id16)
        .and_then(|b| nv_stx_types::id::PrincipalId::from_bytes(b).ok())
        .map(Some)
        .ok_or_else(|| {
            field(
                OWNER_PRINCIPAL_KEY,
                "is required with lineage = true: a PrincipalId, 32 lower-case hex digits, not all zero",
            )
        })
}

/// A 16-byte opaque ID from 32 lower-case hex digits; `None` for anything else, or all zeros.
#[cfg(feature = "dev-gate")]
fn id16(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.as_bytes();
    if hex.len() != 32 || !hex.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(core::str::from_utf8(hex.get(2 * i..2 * i + 2)?).ok()?, 16).ok()?;
    }
    (out != [0u8; 16]).then_some(out)
}

/// The validated `[dev_gate] output_grant`.
#[cfg(feature = "dev-gate")]
fn output_grant(
    v: Option<&DevGateValues>,
) -> Result<Option<nv_stx_types::id::DestinationGrantId>, StorageConfigError> {
    destination_grant(OUTPUT_GRANT_KEY, v.and_then(|v| v.output_grant.as_deref()))
}

/// A derived-output grant at `key` (`[dev_gate] output_grant`, and S3.2's `[dev_worker] output_grant`): absent is
/// `None`; present must be a DestinationGrant ID, 32 lower-case hex digits, not all zero.
#[cfg(feature = "dev-gate")]
fn destination_grant(
    key: &'static str,
    hex: Option<&str>,
) -> Result<Option<nv_stx_types::id::DestinationGrantId>, StorageConfigError> {
    let Some(hex) = hex else {
        return Ok(None);
    };
    id16(hex)
        .and_then(|b| nv_stx_types::id::DestinationGrantId::from_bytes(b).ok())
        .map(Some)
        .ok_or_else(|| {
            field(
                key,
                "must be a DestinationGrant ID: 32 lower-case hex digits, not all zero",
            )
        })
}

/// The gates `[dev_gate] optional` may name: the bed's gates of class `gate` (SEAM-16 §3.9.1).
#[cfg(feature = "dev-gate")]
pub(crate) const OPTIONAL_GATES: [&str; 5] = [
    "put.admit",
    "get.admit",
    "object.pre-publish",
    "put.inspect",
    "multipart.part-ready",
];

/// The validated `[dev_gate] optional` list: each name one of [`OPTIONAL_GATES`], none twice.
#[cfg(feature = "dev-gate")]
fn optional_gates(v: Option<&DevGateValues>) -> Result<Vec<&'static str>, StorageConfigError> {
    let mut out: Vec<&'static str> = Vec::new();
    for name in v.map_or(&[][..], |v| v.optional.as_slice()) {
        let Some(known) = OPTIONAL_GATES.iter().find(|g| **g == name.as_str()) else {
            return Err(field(
                DEV_GATE_KEY,
                "optional names only put.admit, get.admit, object.pre-publish, put.inspect or multipart.part-ready",
            ));
        };
        if out.contains(known) {
            return Err(field(DEV_GATE_KEY, "optional names each gate at most once"));
        }
        out.push(known);
    }
    Ok(out)
}

/// The key path of the development gate's table.
#[cfg(feature = "dev-gate")]
pub(crate) const DEV_GATE_KEY: &str = "dev_gate";

/// The validated `[dev_gate]` table.
#[cfg(feature = "dev-gate")]
fn dev_gate(
    v: Option<&DevGateValues>,
) -> Result<Option<nv_stx_dev_gate::DevGateConfig>, StorageConfigError> {
    let Some(v) = v else { return Ok(None) };
    let socket = PathBuf::from(&v.socket);
    if !socket.is_absolute() {
        return Err(field(DEV_GATE_KEY, "socket must be an absolute path"));
    }
    let release_digest = hex_digest(DEV_GATE_KEY, &v.release_digest)?;
    Ok(Some(nv_stx_dev_gate::DevGateConfig {
        socket,
        release_digest,
        provider_uid: v.provider_uid,
    }))
}

/// A release digest: exactly 64 lower-case hex digits.
fn hex_digest(key: &'static str, s: &str) -> Result<[u8; 32], StorageConfigError> {
    const RULE: &str = "release_digest must be 64 lower-case hex digits";
    let hex = s.as_bytes();
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut digest = [0u8; 32];
    if hex.len() != 64 {
        return Err(field(key, RULE));
    }
    for (i, out) in digest.iter_mut().enumerate() {
        match (nibble(hex[2 * i]), nibble(hex[2 * i + 1])) {
            (Some(h), Some(l)) => *out = (h << 4) | l,
            _ => return Err(field(key, RULE)),
        }
    }
    Ok(digest)
}

/// `[dev_worker]` (bed only, `dev-worker` builds; WP-D1-07 task 2 t2b): the plugin worker executable storage's worker
/// supervisor starts under the local-development launch (SEAM-16 §3.21, never isolation evidence), and the release
/// digest its bytes must have. Absent: no supervised worker. Present: every PutObject runs put.admit on that worker,
/// which the supervisor starts on first use and replaces when it fails; a worker that cannot run refuses the PUT
/// (SEAM-16 INV-EXT-18). Exclusive with `[dev_gate]`: a process has one put.admit gate.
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
    /// WP-D1-07 t2b-2: a worker slot uid. Present: the worker runs as `nvstx-worker@<slot_uid>.service`, started
    /// through systemd (SEAM-16 §12.2, SEAM-19 §3.5), not under the local-development launch, and `scratch` is not
    /// used. Absent: the local-development launch.
    #[serde(default)]
    slot_uid: Option<u32>,
    /// S3.4: `true` also delivers every PutObject's `object.committed` event to this worker, each as a job whose
    /// lease the worker heartbeats and checkpoints (the committed feed on the dev-worker host). Absent or `false`: the
    /// worker serves `put.admit` only, as before.
    #[serde(default)]
    committed: bool,
    /// (S3.2 output methods) The DestinationGrant `0x44` the worker's derived outputs (0x0003-0x0005) are published
    /// under, with `committed = true`: its ID, 32 lower-case hex digits, validated as `[dev_gate] output_grant`. A
    /// pointer only, never authority: the sink reads and checks the grant record in each publication. Absent: no sink,
    /// and the worker's output calls answer `EXT_UNSUPPORTED`.
    #[serde(default)]
    output_grant: Option<String>,
    /// S4.23 piece B: the capabilities the operator grants the worker's binding, each one a supervised worker's
    /// session implements (`UNIT_PLATFORM_CAPABILITIES`: `log.emit`, `metric.emit`, `egress:https-webhook-v1`,
    /// `derived.create`, since S3.9 slice 3 `source.read`, since S4.24 slice 1 `catalog.snapshot` and since S3.8
    /// `state.private`). `egress:https-webhook-v1` needs `slot_uid`; both launch routes apply the rest (the local
    /// launch since S3.9). Absent or empty: no grant, so every host call is denied, as before.
    #[serde(default)]
    capabilities: Vec<String>,
    /// S4.23 piece B: the PEM certificates the webhook destinations' servers must chain to (never the OS store);
    /// absolute. Required with a destination.
    #[serde(default)]
    webhook_trust_anchors: Option<String>,
    /// S4.23 piece B: the webhook destinations (`[[dev_worker.webhook_destination]]`), each for one namespace.
    #[serde(default)]
    webhook_destination: Vec<WebhookDestinationValues>,
    /// S3.8 slice 3: `true` also runs every PutObject's `object.pre-publish` at W5 on this worker (its proposal
    /// rechecked and prefixed by storage, receipts minted on the bed's own node). Absent or `false`: no pre-publish.
    #[serde(default)]
    pre_publish: bool,
    /// S3.8 slice 4: `true` also runs `get.admit` on this worker on every GET's resolved version, before any byte (a
    /// required gate: a veto or a failure refuses the GET). Absent or `false`: no get.admit gate runs.
    #[serde(default)]
    get_admit: bool,
    /// S3.8 slice 8: `true` also runs `put.inspect` on this worker on every whole PutObject's first window, before it
    /// is staged (a required gate: a veto or a failure refuses the PUT). Absent or `false`: no put.inspect gate runs.
    #[serde(default)]
    put_inspect: bool,
}

/// S4.23 piece B: one webhook destination the operator configures for a namespace. A binding's settings name it; the
/// broker signs with the key (a 0600 or 0400 regular file, never followed through a symlink) and the worker never
/// sees it.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookDestinationValues {
    /// `[a-z0-9][a-z0-9._-]{0,63}`.
    name: String,
    /// `https://host[:port]/path`.
    url: String,
    /// The signing key file; absolute.
    key_file: String,
    /// The namespace whose bindings may use it (SEAM-02 text, `ns_…`); a binding of another namespace is told it does
    /// not exist.
    namespace: String,
}

/// S4.23 piece B: a validated webhook destination; its key is read at start, by the broker's reader. `Debug` names the
/// destination and its namespace only (the URL is class S3, the key file's path is not needed in a log).
#[cfg(feature = "data-path")]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DevWebhookDestination {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) key_file: PathBuf,
    pub(crate) namespace: [u8; 16],
}

#[cfg(feature = "data-path")]
impl std::fmt::Debug for DevWebhookDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevWebhookDestination")
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .finish()
    }
}

/// S4.23 piece B: the operator's webhook configuration of `[dev_worker]` (S4.23 slice 1c: and of a product start's
/// `[webhook_egress]`).
#[cfg(feature = "data-path")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevWebhooks {
    pub(crate) trust_anchors: PathBuf,
    pub(crate) destinations: Vec<DevWebhookDestination>,
}

/// S4.23 task 5 slice 1c: a product start's `[webhook_egress]`, the webhook destinations the bindings' workers may reach
/// (each worker only its own namespace's, and only when its release declares `egress:https-webhook-v1`). Absent: no
/// worker gets egress. A bad table refuses the start (exit 78); a key or anchor file that cannot be read stops it.
#[cfg(feature = "data-path")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookEgressValues {
    /// The PEM certificates the destinations' servers must chain to (never the OS store); absolute. Required with a
    /// destination.
    #[serde(default)]
    webhook_trust_anchors: Option<String>,
    /// The destinations (`[[webhook_egress.webhook_destination]]`), each for one namespace.
    #[serde(default)]
    webhook_destination: Vec<WebhookDestinationValues>,
}

/// The key path of a product start's webhook destinations (S4.23 task 5 slice 1c).
#[cfg(feature = "data-path")]
pub(crate) const WEBHOOK_EGRESS_KEY: &str = "webhook_egress";

/// The key path of the supervised worker's table.
#[cfg(feature = "dev-worker")]
pub(crate) const DEV_WORKER_KEY: &str = "dev_worker";

/// The key path of the supervised worker's derived-output grant ID.
#[cfg(feature = "dev-worker")]
pub(crate) const DEV_WORKER_OUTPUT_GRANT_KEY: &str = "dev_worker.output_grant";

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
    /// The worker slot of the systemd unit route; `None` is the local-development launch.
    pub(crate) slot: Option<nv_stx_config::worker_slots::SlotUid>,
    /// S3.4: whether the committed feed delivers `object.committed` to this worker too (`[dev_worker] committed`).
    pub(crate) committed: bool,
    /// S3.2 output methods: the DestinationGrant the worker's derived outputs are published under (`[dev_worker]
    /// output_grant`); `None` publishes none.
    pub(crate) output_grant: Option<nv_stx_types::id::DestinationGrantId>,
    /// S4.23 piece B: the operator's grant to the worker's binding (each in `UNIT_PLATFORM_CAPABILITIES`); empty: none.
    pub(crate) capabilities: Vec<String>,
    /// S4.23 piece B: the webhook destinations and their trust anchors; `None`: no destination, no egress.
    pub(crate) webhooks: Option<DevWebhooks>,
    /// S3.8 slice 3: whether this worker also answers `object.pre-publish` at W5 (`[dev_worker] pre_publish`).
    pub(crate) pre_publish: bool,
    /// S3.8 slice 4: whether this worker also answers `get.admit` on every GET (`[dev_worker] get_admit`).
    pub(crate) get_admit: bool,
    /// S3.8 slice 8: whether this worker also answers `put.inspect` on every whole PutObject's first window
    /// (`[dev_worker] put_inspect`).
    pub(crate) put_inspect: bool,
}

/// The validated `[dev_worker]` table; `gate_set` is whether `[dev_gate]` is present too (refused).
#[cfg(feature = "dev-worker")]
fn dev_worker(
    v: Option<&DevWorkerValues>,
    gate_set: bool,
) -> Result<Option<DevWorkerConfig>, StorageConfigError> {
    let Some(v) = v else { return Ok(None) };
    if gate_set {
        return Err(field(
            DEV_WORKER_KEY,
            "dev_worker and dev_gate are exclusive: a process has one put.admit gate",
        ));
    }
    let exe = PathBuf::from(&v.exe);
    let scratch = PathBuf::from(&v.scratch);
    if !exe.is_absolute() || !scratch.is_absolute() {
        return Err(field(
            DEV_WORKER_KEY,
            "exe and scratch must be absolute paths",
        ));
    }
    let slot = match v.slot_uid {
        None => None,
        Some(uid) => Some(
            nv_stx_config::worker_slots::SlotUid::new(uid).ok_or_else(|| {
                field(
                    DEV_WORKER_KEY,
                    "slot_uid must be a worker slot uid (SEAM-19 §3.4 slot map)",
                )
            })?,
        ),
    };
    let (capabilities, webhooks) = dev_worker_grant(v, slot.is_some())?;
    Ok(Some(DevWorkerConfig {
        exe,
        scratch,
        release_digest: hex_digest(DEV_WORKER_KEY, &v.release_digest)?,
        slot,
        committed: v.committed,
        output_grant: destination_grant(DEV_WORKER_OUTPUT_GRANT_KEY, v.output_grant.as_deref())?,
        capabilities,
        webhooks,
        pre_publish: v.pre_publish,
        get_admit: v.get_admit,
        put_inspect: v.put_inspect,
    }))
}

/// S4.23 piece B: `[dev_worker]`'s grant and webhook destinations. Both launch routes apply the grant (the local
/// launch since S3.9). DENY (exit 78): a capability a supervised worker's session does not implement, a destination
/// without trust anchors, a relative path, a namespace that is not an `ns_` ID, or two destinations of one name; (S3.8)
/// the webhook egress without a slot (only the unit route has it).
#[cfg(feature = "dev-worker")]
fn dev_worker_grant(
    v: &DevWorkerValues,
    slot: bool,
) -> Result<(Vec<String>, Option<DevWebhooks>), StorageConfigError> {
    use nv_stx_extension::sandbox::unit_launch::UNIT_PLATFORM_CAPABILITIES;
    if v.capabilities
        .iter()
        .any(|c| !UNIT_PLATFORM_CAPABILITIES.contains(&c.as_str()))
    {
        return Err(field(
            DEV_WORKER_KEY,
            "capabilities: each must be one a supervised worker implements (log.emit, metric.emit, \
             egress:https-webhook-v1, derived.create, source.read, catalog.snapshot, state.private)",
        ));
    }
    // S3.8: the local route applies a grant too (as far as local development implements it); the webhook egress is the
    // worker unit route's only
    if v.capabilities
        .iter()
        .any(|c| c == "egress:https-webhook-v1")
        && !slot
    {
        return Err(field(
            DEV_WORKER_KEY,
            "capabilities: egress:https-webhook-v1 needs slot_uid (only the worker unit route has the egress)",
        ));
    }
    Ok((
        v.capabilities.clone(),
        webhook_destinations(
            DEV_WORKER_KEY,
            v.webhook_trust_anchors.as_deref(),
            &v.webhook_destination,
        )?,
    ))
}

/// (s39cp8) `[dev_resolver]` (bed only): bucket bindings resolve to their release's worker, read from the release trees
/// a kit staged under `releases` and run as a local child of this process under its own uid, each in its own directory
/// under `scratch` (local launch, not isolation evidence). Exclusive with `[dev_gate]` and `[dev_worker]`.
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevResolverValues {
    /// The bed's release state directory (`releases/<hex>/` beneath it); absolute.
    releases: String,
    /// The workers' scratch root; absolute.
    scratch: String,
    /// The operator's grant: a worker gets the capabilities its release requests that are named here.
    #[serde(default)]
    capabilities: Vec<String>,
}

/// The key path of the bed resolver's table.
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
pub(crate) const DEV_RESOLVER_KEY: &str = "dev_resolver";

/// The validated `[dev_resolver]` table.
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevResolverConfig {
    /// The bed's release state directory.
    pub(crate) releases: PathBuf,
    /// The workers' scratch root.
    pub(crate) scratch: PathBuf,
    /// The operator's grant, each a supervised worker's capability other than the webhook egress; none twice.
    pub(crate) capabilities: Vec<String>,
}

/// The validated `[dev_resolver]` table; `other_gate` is whether `[dev_gate]` or `[dev_worker]` is present (refused).
/// DENY (exit 78): beside either, a relative path, a capability outside `UNIT_PLATFORM_CAPABILITIES` or the webhook
/// egress (a local launch has none), a capability twice, an unknown key.
#[cfg(all(
    feature = "dev-failpoints",
    feature = "dev-worker",
    feature = "dev-gate",
    feature = "bed-config-source"
))]
fn dev_resolver(
    v: Option<&DevResolverValues>,
    other_gate: bool,
) -> Result<Option<DevResolverConfig>, StorageConfigError> {
    use nv_stx_extension::sandbox::unit_launch::UNIT_PLATFORM_CAPABILITIES;
    let Some(v) = v else { return Ok(None) };
    if other_gate {
        return Err(field(
            DEV_RESOLVER_KEY,
            "dev_resolver is exclusive with dev_gate and dev_worker",
        ));
    }
    let (releases, scratch) = (PathBuf::from(&v.releases), PathBuf::from(&v.scratch));
    if !releases.is_absolute() || !scratch.is_absolute() {
        return Err(field(
            DEV_RESOLVER_KEY,
            "releases and scratch must be absolute paths",
        ));
    }
    // SEAM-16 INV-EXT-14: the operator's list only narrows a release's requests, and never names the egress
    if v.capabilities.iter().any(|c| {
        c == crate::exec::resolver::EGRESS_CAPABILITY
            || !UNIT_PLATFORM_CAPABILITIES.contains(&c.as_str())
    }) {
        return Err(field(
            DEV_RESOLVER_KEY,
            "capabilities: each must be one a supervised worker implements, other than the webhook egress",
        ));
    }
    let mut seen = v.capabilities.clone();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() != v.capabilities.len() {
        return Err(field(DEV_RESOLVER_KEY, "capabilities: names one twice"));
    }
    Ok(Some(DevResolverConfig {
        releases,
        scratch,
        capabilities: v.capabilities.clone(),
    }))
}

/// S4.23 piece B (slice 1c: shared with the product's `[webhook_egress]`): the webhook destinations of table `key`.
/// DENY (exit 78): a destination without trust anchors, a relative path, a namespace that is not an `ns_` ID, or two
/// destinations of one name. No destination: `None`.
#[cfg(feature = "data-path")]
fn webhook_destinations(
    key: &'static str,
    trust_anchors: Option<&str>,
    destination: &[WebhookDestinationValues],
) -> Result<Option<DevWebhooks>, StorageConfigError> {
    if destination.is_empty() {
        return Ok(None);
    }
    let absolute = |p: &str| {
        let p = PathBuf::from(p);
        if p.is_absolute() {
            Ok(p)
        } else {
            Err(field(
                key,
                "webhook_trust_anchors and every key_file must be absolute paths",
            ))
        }
    };
    let trust_anchors = match trust_anchors {
        Some(p) => absolute(p)?,
        None => {
            return Err(field(
                key,
                "a webhook_destination needs webhook_trust_anchors",
            ));
        }
    };
    let mut destinations: Vec<DevWebhookDestination> = Vec::new();
    for d in destination {
        if destinations.iter().any(|e| e.name == d.name) {
            return Err(field(
                key,
                "webhook_destination: two destinations have one name",
            ));
        }
        let namespace = nv_stx_types::id::NamespaceId::parse_text(&d.namespace)
            .map_err(|_| field(key, "webhook_destination: namespace is not an ns_ ID"))?;
        destinations.push(DevWebhookDestination {
            name: d.name.clone(),
            url: d.url.clone(),
            key_file: absolute(&d.key_file)?,
            namespace: *namespace.as_bytes(),
        });
    }
    Ok(Some(DevWebhooks {
        trust_anchors,
        destinations,
    }))
}

/// The validated `[dev_gate] buckets` list (WP-D1-07 task 3, interim); `None` binds every bucket.
#[cfg(feature = "dev-gate")]
fn dev_gate_buckets(
    v: Option<&DevGateValues>,
) -> Result<Option<std::sync::Arc<crate::exec::gate_buckets::GateBuckets>>, StorageConfigError> {
    let Some(names) = v.and_then(|v| v.buckets.as_deref()) else {
        return Ok(None);
    };
    crate::exec::gate_buckets::GateBuckets::parse(names)
        .map(|g| Some(std::sync::Arc::new(g)))
        .map_err(|rule| field(DEV_GATE_KEY, rule))
}

/// The key path of the per-namespace whole-object GET digest switch.
#[cfg(feature = "bed-config-source")]
pub(crate) const GET_WHOLE_DIGEST_ON_KEY: &str = "namespace_profiles.get_whole_digest_on";

/// At most this many namespaces in [`GET_WHOLE_DIGEST_ON_KEY`] (a bound on a list read at start).
#[cfg(feature = "bed-config-source")]
pub(crate) const MAX_GET_WHOLE_DIGEST_ON: usize = 1024;

/// PILOT (XO, 7 November 2026; the operator's "faster than MinIO" directive, item B2): the per-namespace profile
/// switches storage applies. A `bed-config-source` build accepts every switch; S6.29 P5 (q150, Rob 18 Nov: move the
/// bed-only write-path features into the shipped build): a `data-path` product build accepts only
/// `writer_lock_acquire`, and refuses every other switch as an unknown key (exit 78). A build with neither refuses the
/// table as an unknown key.
#[cfg(any(feature = "bed-config-source", feature = "data-path"))]
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespaceProfiles {
    /// The namespaces (SEAM-02 canonical text) whose whole-object GET also checks the version's `payload_sha256`
    /// (switch ON). Every other namespace skips it (OFF, the default since B2); the per-record CRC-32C still verifies
    /// every byte before it is sent.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    get_whole_digest_on: Vec<String>,
    /// B4 (PILOT, XO 7 November 2026): the largest whole PUT stored inline in its version, in bytes, for every
    /// namespace ([`INLINE_MAX_KEY`]); 0 never inlines, at most SEAM-03's `INLINE_PAYLOAD_MAX`. Absent: the engine
    /// default (`EngineLimits::DEFAULT.inline_max`).
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    inline_max_bytes: Option<u64>,
    /// S4.2 slice (d) (`namespace_profiles.content_type_index`): run the built-in content_type index consumer for every
    /// namespace (every PUT and Complete then also writes its `object.committed` event). Absent or false: off, no path
    /// changes.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    content_type_index: bool,
    /// S4.2 (h) (`namespace_profiles.size_index`): the same consumer also writes the built-in size index (the
    /// version's logical length) for every namespace (every PUT and Complete then also writes its `object.committed`
    /// event). Absent or false: off.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    size_index: bool,
    /// S4.6 (XO ruling, 9 November 2026; [`WRITER_LOCK_ACQUIRE_KEY`]): storage serves a writer-lock acquire. Absent or
    /// false (the default until slice 3 brings the holder's PUT under its lock and the break path): every acquire is
    /// refused `ERR_UNSUPPORTED`; heartbeat and release are served either way, so a lock taken while it was on can
    /// always be released. S6.29 P5: a product build reads it too; there the acquire also needs SEAM-06 trusted time
    /// (`writer_lock_time_gate`, `ERR_FEATURE_UNQUALIFIED` without it).
    #[serde(default)]
    writer_lock_acquire: bool,
}

/// The key path of the S4.6 writer-lock acquire switch (named by the exec server's log lines in every `data-path` build).
#[cfg(feature = "data-path")]
pub(crate) const WRITER_LOCK_ACQUIRE_KEY: &str = "namespace_profiles.writer_lock_acquire";

/// The key path of the B4 inline threshold.
#[cfg(feature = "bed-config-source")]
pub(crate) const INLINE_MAX_KEY: &str = "namespace_profiles.inline_max_bytes";

/// S5.6-3a: `[net]`: the Control-plane binding (SEAM-12 §3.2) and the `storage.rpc` override.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetValues {
    control: ControlValues,
    #[serde(default)]
    listeners: NetListeners,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlValues {
    interface: String,
    address: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetListeners {
    #[serde(default)]
    storage_rpc: StorageRpcValues,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageRpcValues {
    #[serde(default)]
    port: Option<u32>,
}

/// SEAM-08 §3.15 `[transport]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransportValues {
    #[serde(default)]
    fallback_profile: Option<String>,
}

/// S5.6-3a: the TCP `storage.rpc` listener as configured: the Control-plane interface and address it binds (planned
/// at start by SEAM-12 `plan_bind`, never a wildcard) and its port (the registry's 7450 unless overridden).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RpcTcp {
    pub(crate) interface: nv_stx_net::plane::IfName,
    pub(crate) address: std::net::IpAddr,
    pub(crate) port: Option<u16>,
}

/// The one profile `transport.fallback_profile` may name ([`crate::acceptor::tcp::COMPAT_PROFILE`]).
pub(crate) const FALLBACK_PROFILE_KEY: &str = "transport.fallback_profile";

/// `[net]` and `[transport]` (S5.6-3a): the TCP listener, and whether the compat profile is declared. A listener without
/// the declared profile, a profile other than `compat-only`, port 0, port 7451 (`storage.xfer.compat`, SEAM-12 0x0023)
/// or a non-literal address is refused (exit 78).
fn rpc_tcp(
    net: Option<&NetValues>,
    transport: Option<&TransportValues>,
) -> Result<(Option<RpcTcp>, bool), StorageConfigError> {
    let declared = match transport.and_then(|t| t.fallback_profile.as_deref()) {
        None => false,
        Some(p) if p == crate::acceptor::tcp::COMPAT_PROFILE => true,
        Some(_) => {
            return Err(field(
                FALLBACK_PROFILE_KEY,
                "must be compat-only (the one profile storage.rpc over TCP runs)",
            ));
        }
    };
    let Some(n) = net else {
        return Ok((None, declared));
    };
    if !declared {
        // XO ruling Q1: payload inline over TCP is a declared profile, never a silent fallback
        return Err(field(
            FALLBACK_PROFILE_KEY,
            "[net] (the storage.rpc TCP listener) needs transport.fallback_profile = \"compat-only\"",
        ));
    }
    let interface = nv_stx_net::plane::IfName::new(&n.control.interface)
        .map_err(|_| field("net.control.interface", "not a valid interface name"))?;
    let address: std::net::IpAddr = n
        .control
        .address
        .parse()
        .map_err(|_| field("net.control.address", "not an IP literal"))?;
    let port = match n.listeners.storage_rpc.port {
        None => None,
        Some(p) => Some(
            u16::try_from(p)
                .ok()
                .filter(|p| *p != 0)
                .ok_or(field("net.listeners.storage_rpc.port", "must be 1-65535"))?,
        ),
    };
    if port == Some(7451) {
        return Err(field(
            "net.listeners.storage_rpc.port",
            "7451 is storage.xfer.compat (SEAM-12 0x0023)",
        ));
    }
    Ok((
        Some(RpcTcp {
            interface,
            address,
            port,
        }),
        declared,
    ))
}

/// The SEAM-19 bootstrap `topology.site`, `topology.rack` and `topology.server` keys (SEAM-11 owns their meaning).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TopologyValues {
    /// SEAM-02 `SiteName`.
    pub(crate) site: String,
    /// SEAM-02 `RackName`.
    pub(crate) rack: String,
    /// SEAM-02 `ServerName`.
    pub(crate) server: String,
}

/// The key path of the bed metadata source (Q8; SEAM-19 0.34 §3.10, placed by lane nv-stx, owner). The name lives here
/// and in the one `Metadata` field below (`bed_source`, serde's name for it); a rename touches exactly those two.
#[cfg(feature = "bed-config-source")]
pub(crate) const BED_SOURCE_KEY: &str = "metadata.bed_source";

/// S6.12: the key path of the TiKV connection count per store.
pub(crate) const TIKV_CONNECTIONS_KEY: &str = "metadata.tikv_connections_per_store";
/// S6.12: one HTTP/2 connection keeps every stream's state behind one lock; on b1 (7 Nov 2026, 64 KiB GET c32) that
/// lock was 40 % of storage's context switches with one connection per store, so requests spread over four.
pub(crate) const DEFAULT_TIKV_CONNECTIONS: usize = 4;
/// S6.12: the most connections per store a configuration may ask for.
const MAX_TIKV_CONNECTIONS: u32 = 16;

/// F (operator ruling q40, 7 Nov 2026): the key path of the storage-to-TiKV link mode: `mtls` (the default) or
/// `loopback-plaintext`, allowed only when every PD endpoint is a loopback IP (PD and TiKV on this host).
pub(crate) const TIKV_LINK_KEY: &str = "metadata.tikv_link";

/// S4.6: the key path of the node's S3 object versioning setting, `on` (the default) or `off`, every build. `off`
/// disables S3 object versioning on this node: no version-lifecycle provider is bound, DELETE takes the unversioned
/// path (no stripe fence) and PutBucketVersioning answers 501.
pub(crate) const VERSIONING_KEY: &str = "metadata.versioning";

/// S6.27: the key path of the bed's drive write variant, `record` or `batch` (bed builds only).
#[cfg(feature = "bed-config-source")]
pub(crate) const BED_STRIPE_KEY: &str = "metadata.bed_stripe";
/// S5.13 spans v2 follow-up (XO, 12 Nov 2026): `[metadata] bed_span_spool_mib`, the size in MiB (1-32) at which the
/// storage span file rotates; absent is [`crate::exec::spans::SPAN_FILE_CAP`] (2 MiB). A measurement setting for card
/// runs whose span join needs more kept seconds. Bed only: every other build refuses it as an unknown key (exit 78).
#[cfg(feature = "bed-config-source")]
pub(crate) const BED_SPAN_SPOOL_KEY: &str = "metadata.bed_span_spool_mib";

/// E5b tail run (XO ruling 3, 12 November 2026): the key path of the bed's publication hold file. While the file
/// exists, every answered one-sync PUT's background publication waits before it starts, so a power cut lands on acked,
/// unpublished PUTs and the next start must replay them. `bed-config-source` builds only.
#[cfg(feature = "bed-config-source")]
pub(crate) const BENCH_PUBLICATION_HOLD_FILE_KEY: &str = "metadata.bench_publication_hold_file";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    pd_endpoints: Vec<String>,
    /// S6.12: the gRPC connections CP-019's TiKV client opens to each TiKV store, used in turn
    /// ([`TIKV_CONNECTIONS_KEY`]; absent is [`DEFAULT_TIKV_CONNECTIONS`]).
    #[serde(default)]
    tikv_connections_per_store: Option<u32>,
    /// F: [`TIKV_LINK_KEY`]; absent is `mtls`.
    #[serde(default)]
    tikv_link: Option<String>,
    /// S4.6: [`VERSIONING_KEY`]; absent is `on`.
    #[serde(default)]
    versioning: Option<String>,
    /// S1.23 P6: [`CATALOG_KEY`], every build.
    #[serde(default)]
    catalog: Option<String>,
    /// S1.23 P6: [`CATALOG_MIN_GENERATION_KEY`].
    #[serde(default)]
    catalog_min_generation: Option<u64>,
    /// S1.23 P6: [`CATALOG_FLOOR_KEY`].
    #[serde(default)]
    catalog_floor: Option<String>,
    /// Q8: the path of CP-019's `nv-stx.bed-metadata-source.v1` file ([`BED_SOURCE_KEY`]). Accepted only in a
    /// `bed-config-source` build; every other build refuses it as an unknown key (SEAM-19 INV-DEP-41, exit 78). Absent
    /// in a bed build: no META host is built, as in a product build.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    bed_source: Option<String>,
    /// PILOT (XO, 6 Nov 2026; the Captain's q15 fallback): every configured pool is a plain directory, opened by CP-014's
    /// `bed_plain_dir` lifecycle without block-device discovery. An explicit opt-in, so a missing mount never becomes a
    /// plain directory silently. Accepted only in a `bed-config-source` build; every other build refuses it as an
    /// unknown key (exit 78).
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    bed_plain_pools: bool,
    /// S6.27 bed A/B: [`BED_STRIPE_KEY`], how a PUT's records go to the drives, `record` (one job per record) or
    /// `batch` (one job per batch, the product's way); absent is `batch`. Accepted only in a `bed-config-source`
    /// build; every other build refuses it as an unknown key (exit 78), so the product default never depends on it.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    bed_stripe: Option<String>,
    /// E5b tail run: [`BENCH_PUBLICATION_HOLD_FILE_KEY`], an absolute path; absent holds nothing. Accepted only in a
    /// `bed-config-source` build; every other build refuses it as an unknown key (exit 78), so a product build can
    /// never hold a publication.
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    bench_publication_hold_file: Option<String>,
    /// S5.13 spans v2 follow-up: [`BED_SPAN_SPOOL_KEY`], the span file's rotation size in MiB. Accepted only in a
    /// `bed-config-source` build; every other build refuses it as an unknown key (exit 78).
    #[cfg(feature = "bed-config-source")]
    #[serde(default)]
    bed_span_spool_mib: Option<u64>,
    /// D36 lane fan-out: CP-014 lanes per key for small-record batches ([`SMALL_RECORD_LANES_KEY`]), every build;
    /// absent, each pool takes CP-014's default for its media class (`default_small_record_lanes`: NVMe/SSD
    /// `DEFAULT_SMALL_RECORD_LANES`, HDD/eMMC 1).
    #[serde(default)]
    small_record_lanes: Option<u8>,
    /// CP-014 lanes per key for large-record batches ([`LARGE_RECORD_LANES_KEY`]), every build, beside its
    /// small-record twin; absent is [`DEFAULT_LARGE_RECORD_LANES`].
    #[serde(default)]
    large_record_lanes: Option<u8>,
}

/// The key path of the D36 lane fan-out count, 1..=`MAX_SMALL_RECORD_LANES`.
pub(crate) const SMALL_RECORD_LANES_KEY: &str = "metadata.small_record_lanes";

/// The key path of the large-record lane count, 1..=`MAX_LARGE_RECORD_LANES` (CP-014 `with_large_record_lanes`): a
/// product key (XO ruling, 14 Nov 2026, under the operator's standing order of 10 Nov 2026 to tune it by A/B; one
/// large-record lane per pool serialised a 12xlarge host's drive writers).
pub(crate) const LARGE_RECORD_LANES_KEY: &str = "metadata.large_record_lanes";

/// [`LARGE_RECORD_LANES_KEY`] when absent: the fastest measured count (q121), an interim default. d2-p6ab A/B (arm64,
/// single copy): N = 4 gave 1.53x N = 1 at c64; a durability-matched A/B of N on x86 and arm64 is owed.
pub(crate) const DEFAULT_LARGE_RECORD_LANES: u8 = 4;

/// The bound of [`LARGE_RECORD_LANES_KEY`]: CP-014's; a build without CP-014 checks the same bound (the key is inert).
#[cfg(feature = "provider-cp-014")]
const MAX_LARGE_RECORD_LANES: u8 = nv_stx_cp_014_xfs_store::store::MAX_LARGE_RECORD_LANES;
#[cfg(not(feature = "provider-cp-014"))]
const MAX_LARGE_RECORD_LANES: u8 = 8;

/// The bound of [`SMALL_RECORD_LANES_KEY`]: CP-014's; a build without CP-014 checks the same bound (the key is inert).
#[cfg(feature = "provider-cp-014")]
const MAX_SMALL_RECORD_LANES: u8 = nv_stx_cp_014_xfs_store::store::MAX_SMALL_RECORD_LANES;
#[cfg(not(feature = "provider-cp-014"))]
const MAX_SMALL_RECORD_LANES: u8 = 8;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    #[cfg(feature = "bed-file-identity")]
    files: IdentityFiles,
    /// P3a of the product data path: `[identity.store]`, the product identity source ([`IdentityStore`]), in every
    /// build. With `identity.files` it refuses (78).
    #[serde(default)]
    store: Option<StoreValues>,
    /// S4.17 (a1): `[identity.feed]`, the verifier's revocation feed ([`FeedConfig`]). WP-D3-17 L2b (the XO's HIGH 2):
    /// in every build, nv-stx-config's one shape (it holds no bed-only key). Absent: a `dev-*` trust domain starts with
    /// the advisory `revocation_feed_unconfigured`, any other refuses the start (`acceptor::Identity::configure_feed`).
    #[serde(default)]
    feed: Option<FeedValues>,
    /// SEAM-13 §3.25 `identity.max_clock_skew_s` (default 300): a feed message dated later than now plus this is refused
    /// (§3.16 rule 3). Read only with `[identity.feed]`.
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
    /// S1.23 P5b: [`MetaStore`]'s three keys (#1834's names), all or none.
    #[serde(default)]
    metadata_trust_bundle: Option<String>,
    #[serde(default)]
    metadata_cert_chain: Option<String>,
    #[serde(default)]
    metadata_key: Option<String>,
    /// P9 ring delivery: the two sealed ring envelopes (`provision-identity ring`).
    #[serde(default)]
    secret_rings: Option<SecretRingValues>,
    /// P9: the ring-recipient key's name in `key_store` (never the service key).
    #[serde(default)]
    ring_key: Option<String>,
    /// P9 bootstrap: the signed first-tenant statement (`provision-identity bootstrap`).
    #[serde(default)]
    bootstrap_statement: Option<String>,
}

/// S1.23 P5b: CP-019's meta-plane credential in the product store (SEAM-13 §3.15a product form,
/// `nv_stx_identity::meta_identity`), keys `identity.store.metadata_trust_bundle` (the CA file, exactly the bundle's
/// `meta` plane), `identity.store.metadata_cert_chain` and `identity.store.metadata_key` (0600). All three or none:
/// without them storage builds no product META host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetaStore {
    /// `identity.store.metadata_trust_bundle`.
    pub(crate) ca: PathBuf,
    /// `identity.store.metadata_cert_chain`.
    pub(crate) cert_chain: PathBuf,
    /// `identity.store.metadata_key`.
    pub(crate) key: PathBuf,
}

/// `[identity.store.secret_rings]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRingValues {
    s3_credential_seal: String,
    cp019_token_root: String,
}

/// P9 ring delivery (S1.23): the cluster-scope ring envelopes storage installs at start, one per purpose.
#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build refuses identity.store")
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecretRings {
    /// `identity.store.secret_rings.s3_credential_seal`: the `s3-credential-seal` ring envelope.
    pub(crate) s3_credential_seal: PathBuf,
    /// `identity.store.secret_rings.cp019_token_root`: the `cp019-token-root` ring envelope.
    pub(crate) cp019_token_root: PathBuf,
}

/// The ring-recipient key's default name, as `provision-identity` creates it.
pub(crate) const DEFAULT_RING_KEY: &str = "ring-recipient";

/// P3a of the product data path (SEAM-13 §3.4; `nv_stx_identity::service_identity`): storage's product identity source.
/// Keys `identity.store.*` (SEAM-19 rows owed in the docs PR). The key's name in the store is fixed (`storage-service`).
/// The bundle's held generation is not persisted yet (floor 0, a named residual). A start with it refuses (78,
/// OD-LK-25) until SEAM-06 trusted time exists (P8).
#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build refuses identity.store")
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityStore {
    /// `identity.store.root_spki_sha256` (64 hex digits): SHA-256 of the cluster identity root's DER SPKI.
    pub(crate) root_spki_sha256: [u8; 32],
    /// `identity.store.trust_bundle`: the signed §3.4 bundle.
    pub(crate) trust_bundle: PathBuf,
    /// `identity.store.service_cert_chain`: PEM, leaf first.
    pub(crate) service_cert_chain: PathBuf,
    /// `identity.store.key_store`: the role's `FileKeyStore` directory.
    pub(crate) key_store: PathBuf,
    /// `identity.store.admission_result`: storage's signed admission decision.
    pub(crate) admission_result: PathBuf,
    /// S1.23 P5b: the meta-plane credential ([`MetaStore`]); `None` builds no product META host.
    pub(crate) meta: Option<MetaStore>,
    /// `identity.store.secret_rings` (P9): required at start with a product identity; `None` refuses the start.
    pub(crate) secret_rings: Option<SecretRings>,
    /// `identity.store.ring_key` (P9; default [`DEFAULT_RING_KEY`]).
    pub(crate) ring_key: String,
    /// `identity.store.bootstrap_statement` (P9): verified at start when present, held for the T1 writer.
    pub(crate) bootstrap_statement: Option<PathBuf>,
}

#[cfg_attr(
    feature = "bed-file-identity",
    allow(dead_code, reason = "a bed build refuses identity.store")
)]
fn identity_store(v: &StoreValues) -> Result<IdentityStore, StorageConfigError> {
    const PIN: &str = "identity.store.root_spki_sha256";
    let hex = v.root_spki_sha256.as_bytes();
    if hex.len() != 64 {
        return Err(field(PIN, "must be 64 hex digits"));
    }
    let mut root_spki_sha256 = [0u8; 32];
    for (i, b) in root_spki_sha256.iter_mut().enumerate() {
        *b = hex
            .get(2 * i..2 * i + 2)
            .and_then(|d| core::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 16).ok())
            .ok_or_else(|| field(PIN, "must be 64 hex digits"))?;
    }
    Ok(IdentityStore {
        root_spki_sha256,
        trust_bundle: normalized_absolute(&v.trust_bundle, "identity.store.trust_bundle")?,
        service_cert_chain: normalized_absolute(
            &v.service_cert_chain,
            "identity.store.service_cert_chain",
        )?,
        key_store: normalized_absolute(&v.key_store, "identity.store.key_store")?,
        admission_result: normalized_absolute(
            &v.admission_result,
            "identity.store.admission_result",
        )?,
        meta: match (
            v.metadata_trust_bundle.as_deref(),
            v.metadata_cert_chain.as_deref(),
            v.metadata_key.as_deref(),
        ) {
            (None, None, None) => None,
            (Some(ca), Some(chain), Some(key)) => Some(MetaStore {
                ca: normalized_absolute(ca, "identity.store.metadata_trust_bundle")?,
                cert_chain: normalized_absolute(chain, "identity.store.metadata_cert_chain")?,
                key: normalized_absolute(key, "identity.store.metadata_key")?,
            }),
            _ => {
                return Err(field(
                    "identity.store.metadata_trust_bundle",
                    "identity.store.metadata_trust_bundle, metadata_cert_chain and metadata_key are set together or \
                     not at all",
                ));
            }
        },
        secret_rings: match &v.secret_rings {
            None => None,
            Some(r) => Some(SecretRings {
                s3_credential_seal: normalized_absolute(
                    &r.s3_credential_seal,
                    "identity.store.secret_rings.s3_credential_seal",
                )?,
                cp019_token_root: normalized_absolute(
                    &r.cp019_token_root,
                    "identity.store.secret_rings.cp019_token_root",
                )?,
            }),
        },
        ring_key: match &v.ring_key {
            None => DEFAULT_RING_KEY.to_owned(),
            Some(k) if k.is_empty() => {
                return Err(field("identity.store.ring_key", "must not be empty"));
            }
            Some(k) => k.clone(),
        },
        bootstrap_statement: v
            .bootstrap_statement
            .as_deref()
            .map(|p| normalized_absolute(p, "identity.store.bootstrap_statement"))
            .transpose()?,
    })
}

/// `[identity.feed]` as written: nv-stx-config's one shape (WP-D3-17 L2b, the SEAM-19 key owner's condition 1: storage,
/// the lb and the agent share its type and its validation).
use nv_stx_config::bootstrap::FeedValues;

/// One verifier member storage reads the feed from (SEAM-13 §3.3 item 8, r11; XO ruling D2 of 9 Nov 2026: a
/// configured list until SEAM-12 names the member-endpoint source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FeedVoterConfig {
    /// `member_id` (32 hex digits): the member, whose feed key comes from the admission-signers file (bed) or the
    /// verified trust bundle's feed-sign members (product), never from configuration.
    pub(crate) member_id: [u8; 16],
    /// `node` (a `NodeId` in its text form): the node the member's `verifier` leaf names.
    pub(crate) node: NodeId,
    /// `addr`: the member's own `verifier.api` address (SEAM-12 0x0040), an IP:port literal.
    pub(crate) addr: SocketAddr,
}

/// S4.17 (a1); WP-D3-17 L2b (the XO's HIGH 2), every build: storage reads the verifier's revocation feed over
/// `verifier.api` with its own `svc` leaf and refuses an lb decision the feed revokes (`ID_ADMISSION_REVOKED`) at its
/// HELLO gate and on every Dispatch, META call and `BindRelayPool` of an established session. `max_staleness_s` is the
/// stale alert's threshold (L2b, operator ruling q122): a stale feed raises the alert and refuses nothing. Keys
/// `identity.feed.*` and `identity.max_clock_skew_s` (SEAM-19 rows owed in the docs PR).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FeedConfig {
    /// `identity.feed.voters`: every verifier member (1-16, each `member_id` once), read by the restart read.
    pub(crate) voters: Vec<FeedVoterConfig>,
    /// `identity.feed.cluster_id` (32 hex digits): the feed's `cluster_id` (a product identity's must be its verified
    /// bundle's cluster; the bed's is the verifier's development cluster).
    pub(crate) cluster_id: [u8; 16],
    /// `identity.feed.max_staleness_s` (default 120, 1-3600), in milliseconds.
    pub(crate) max_staleness_ms: u64,
    /// `identity.max_clock_skew_s` (default 300, 0-3600), in milliseconds.
    pub(crate) max_skew_ms: u64,
}

/// `[identity.feed]` through nv-stx-config's one validation ([`FeedValues::validate`]); `None` when absent.
fn feed_config(
    f: Option<&FeedValues>,
    skew: Option<u64>,
) -> Result<Option<FeedConfig>, StorageConfigError> {
    let Some(f) = f else {
        return Ok(None);
    };
    // SEAM-13 INV-ID-10: (WP-D3-17 L2b, the SEAM-19 key owner's conditions 1 and 3) one parser, and a threshold at or
    // past TTL_MAX refused here
    let v = f.validate(skew).map_err(|r| field(r.path, r.reason))?;
    Ok(Some(FeedConfig {
        voters: v
            .voters
            .into_iter()
            .map(|w| FeedVoterConfig {
                member_id: w.member_id,
                node: w.node,
                addr: w.addr,
            })
            .collect(),
        cluster_id: v.cluster_id,
        max_staleness_ms: v.max_staleness_s.saturating_mul(1000),
        max_skew_ms: v.max_clock_skew_s.saturating_mul(1000),
    }))
}

/// The bed's file-backed identity inputs (the lb's precedent: a file-backed SEAM-13 `CertResolver` for the bed and dev
/// profile only). Paths only: no key bytes in the config (SEAM-08 INV-RPC-19). There is no S3 credential source here:
/// how the bed's credential reaches storage is D9-1a plan Q1, an operator decision.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityFiles {
    /// Storage's service certificate chain for the nvrpc HELLO (SEAM-08 §3.6), PEM, leaf first.
    pub(crate) service_cert_chain: PathBuf,
    /// Its private key, PKCS#8 PEM (0600, owned by storage's uid).
    pub(crate) service_key: PathBuf,
    /// The CA bundle storage verifies its peers against (PEM).
    pub(crate) trust_bundle: PathBuf,
    /// D9-1b, SEAM-13 0.23 §3.15a: storage's own kind-2 `ServiceAdmissionDecision`, the raw COSE_Sign1 bytes (at most
    /// 4,096; 0600, owned by storage's uid, never a symlink).
    pub(crate) admission_result: PathBuf,
    /// D9-1b, SEAM-13 0.23 §3.15a: the bed admission-signers file (0600, owned by storage's uid, never a symlink).
    pub(crate) admission_signers: PathBuf,
    /// CP-019's meta-plane client certificate chain for PD/TiKV mTLS.
    pub(crate) metadata_cert_chain: PathBuf,
    /// Its private key (0600, owned by storage's uid).
    pub(crate) metadata_key: PathBuf,
    /// Q8 (nv-stx ruling, 5 November 2026): the meta-plane CA bundle (PEM) that CP-019's client verifies PD/TiKV server
    /// chains against, and storage's meta-plane leaf is verified to. Never the service-plane `trust_bundle`; on the bed
    /// the two files may hold the same PEM. Required with `metadata_cert_chain` (always present here), under the same
    /// file rules as `trust_bundle`: absolute, no symlink, a regular file (checked when it is read at start).
    pub(crate) metadata_trust_bundle: MetadataTrustBundle,
}

/// `identity.files.metadata_trust_bundle`: its own type, so the service-plane `trust_bundle` (a plain path) cannot be
/// handed to the meta-plane client by mistake; the META host turns only this type into CP-019's `MetaCaBundle`.
#[cfg(feature = "bed-file-identity")]
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub(crate) struct MetadataTrustBundle(PathBuf);

#[cfg(feature = "bed-file-identity")]
impl MetadataTrustBundle {
    /// The bundle's path.
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

/// The validated configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StorageConfig {
    /// The CP-014 pool roots, absolute and normalized, none inside another (SEAM-04).
    pub(crate) pools: Vec<PathBuf>,
    /// S5.6-3a: the TCP `storage.rpc` listener, when `[net]` configures one.
    pub(crate) rpc_tcp: Option<RpcTcp>,
    /// S5.6-3a: whether `transport.fallback_profile = "compat-only"` is declared.
    pub(crate) compat_profile: bool,
    /// Quiet placement (SEAM-19 §3.10); `None` = off.
    pub(crate) placement: Option<nv_stx_config::placement::QuietPlacement>,
    /// CP-019's PD endpoints (SEAM-03 §3.1), each a named address and a non-zero port.
    pub(crate) pd_endpoints: Vec<SocketAddr>,
    /// S6.12: CP-019's gRPC connections per TiKV store ([`TIKV_CONNECTIONS_KEY`]), 1-16. Read where storage connects
    /// to TiKV, today only the bed build's META host (`meta_host`).
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    pub(crate) tikv_connections_per_store: usize,
    /// F: CP-019 reaches PD/TiKV without TLS ([`TIKV_LINK_KEY`] = `loopback-plaintext`); true only when every
    /// `pd_endpoints` entry is a loopback IP. Mutual TLS otherwise.
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    pub(crate) tikv_loopback_plaintext: bool,
    /// S4.6: [`VERSIONING_KEY`]; false only for an explicit `off`.
    pub(crate) versioning: bool,
    /// The SEAM-19 runtime directory.
    pub(crate) runtime_dir: PathBuf,
    /// 0x0021's socket path relative to `runtime_dir`, from the registry ([`registry_socket`]).
    pub(crate) rpc_rel: &'static str,
    /// 0x0022's socket path relative to `runtime_dir`, from the registry ([`registry_socket`]).
    pub(crate) payload_rel: &'static str,
    /// The bed's identity files.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) identity: IdentityFiles,
    /// P3a: the product identity source (`[identity.store]`); `None` when absent.
    pub(crate) identity_store: Option<IdentityStore>,
    /// S4.17 (a1): the revocation feed storage's HELLO gate, Dispatch, META and `BindRelayPool` checks read (WP-D3-17
    /// L2b: every build); `None` reads none (a `dev-*` trust domain only, `acceptor::Identity::configure_feed`).
    pub(crate) identity_feed: Option<FeedConfig>,
    /// The bed's topology labels (each 1-63 bytes, SEAM-08 §3.6).
    #[cfg(feature = "bed-file-identity")]
    pub(crate) topology: TopologyValues,
    /// S1.23 P3b: a product build's topology labels (each 1-63 bytes); a start with `identity_store` requires them.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) topology: Option<TopologyValues>,
    /// Q8: the bed metadata source file ([`BED_SOURCE_KEY`]), absolute and normalized; `None` builds no META host.
    #[cfg(feature = "bed-config-source")]
    pub(crate) bed_source: Option<PathBuf>,
    /// PILOT: `[metadata] bed_plain_pools`, every pool a plain directory (see `Metadata`).
    #[cfg(feature = "bed-config-source")]
    pub(crate) bed_plain_pools: bool,
    /// S6.27: `[metadata] bed_stripe` ([`BED_STRIPE_KEY`]); `Batch` when absent, as every product build.
    #[cfg(feature = "bed-config-source")]
    pub(crate) bed_stripe: nv_stx_object_io::pipeline::put::StripeMode,
    /// E5b tail run: `[metadata] bench_publication_hold_file` ([`BENCH_PUBLICATION_HOLD_FILE_KEY`]), absolute and
    /// normalized; `None` (the default) holds nothing.
    #[cfg(feature = "bed-config-source")]
    pub(crate) bench_publication_hold_file: Option<PathBuf>,
    /// S5.13 spans v2 follow-up: `[metadata] bed_span_spool_mib` ([`BED_SPAN_SPOOL_KEY`]) in bytes; 2 MiB when absent.
    #[cfg(feature = "bed-config-source")]
    pub(crate) bed_span_file_cap: u64,
    /// D36: `[metadata] small_record_lanes` ([`SMALL_RECORD_LANES_KEY`]); `None` takes each pool's media-class
    /// default.
    pub(crate) small_record_lanes: Option<u8>,
    /// `[metadata] large_record_lanes` ([`LARGE_RECORD_LANES_KEY`]), the effective count:
    /// [`DEFAULT_LARGE_RECORD_LANES`] when absent.
    pub(crate) large_record_lanes: u8,
    /// PILOT: the namespaces whose whole-object GET also checks the `payload_sha256` ([`GET_WHOLE_DIGEST_ON_KEY`]);
    /// empty (the default) skips it in every namespace.
    #[cfg(feature = "bed-config-source")]
    pub(crate) get_whole_digest_on: std::collections::BTreeSet<nv_stx_types::id::NamespaceId>,
    /// B4: the inline threshold in bytes ([`INLINE_MAX_KEY`]); `None` keeps the engine default.
    #[cfg(feature = "bed-config-source")]
    pub(crate) inline_max: Option<u64>,
    /// S4.2 slice (d): the content_type index consumer runs (`namespace_profiles.content_type_index`); false (the default) keeps
    /// every path as it was.
    #[cfg(feature = "bed-config-source")]
    pub(crate) content_type_index: bool,
    /// S4.2 (h): the built-in size index is written too (`namespace_profiles.size_index`); false (the default) keeps
    /// every path as it was.
    #[cfg(feature = "bed-config-source")]
    pub(crate) size_index: bool,
    /// S4.6: a writer-lock acquire is served ([`WRITER_LOCK_ACQUIRE_KEY`]); false (the default) refuses every acquire.
    /// S6.29 P5: read by the product start too.
    #[cfg(any(feature = "bed-config-source", feature = "data-path"))]
    pub(crate) writer_lock_acquire: bool,
    /// WP-D1-07 slice 2: the development gate ([`DEV_GATE_KEY`]); `None` keeps the zero-plugin host.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate: Option<nv_stx_dev_gate::DevGateConfig>,
    /// WP-D1-07 task 3, interim: the buckets bound to the development gate; `None` binds every bucket.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_buckets: Option<std::sync::Arc<crate::exec::gate_buckets::GateBuckets>>,
    /// WP-D1-07 task 2 t2b: the supervised local-development worker ([`DEV_WORKER_KEY`]); `None`: none.
    #[cfg(feature = "dev-worker")]
    pub(crate) dev_worker: Option<DevWorkerConfig>,
    /// (s39cp8) The bed binding resolver ([`DEV_RESOLVER_KEY`]); `None`: bound buckets resolve to no worker.
    #[cfg(all(
        feature = "dev-failpoints",
        feature = "dev-worker",
        feature = "dev-gate",
        feature = "bed-config-source"
    ))]
    pub(crate) dev_resolver: Option<DevResolverConfig>,
    /// S4.23 task 5 slice 1c: the product's webhook destinations ([`WEBHOOK_EGRESS_KEY`]); `None`: no worker egress.
    #[cfg(feature = "data-path")]
    pub(crate) webhook_egress: Option<DevWebhooks>,
    /// The bench ceiling switch ([`BENCH_ACK_KEY`]); the start refuses it without the environment marker.
    #[cfg(feature = "bench-ack-before-publish")]
    pub(crate) bench_ack_before_publish: bool,
    /// Option (A)'s 1-sync form ([`OBJECT_META_ONE_SYNC_KEY`]); on by default (q76).
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_one_sync: bool,
    /// S6.28 step 2 ([`OBJECT_META_HEAD_IN_GROUP_KEY`]): the metadata layout this start asks for, 4 when on; off by
    /// default.
    #[cfg(feature = "provider-cp-019")]
    pub(crate) object_meta_head_in_group: bool,
    /// S6.27: the per-drive writer path and striping ([`DRIVE_WRITERS_KEY`]); on by default.
    #[cfg(feature = "data-path")]
    pub(crate) drive_writers: bool,
    /// S6.27: the writer threads per drive ([`DRIVE_THREADS_KEY`]), 1 to 64; 4 by default.
    #[cfg(feature = "data-path")]
    pub(crate) drive_threads: usize,

    /// S6.27: the PUT copy-cut ([`PUT_ZERO_COPY_KEY`]); on by default in x86_64 builds, off on aarch64.
    #[cfg(feature = "data-path")]
    pub(crate) put_zero_copy: bool,
    /// S6.27 (q116, q118): the idle trim's wait in seconds ([`IDLE_TRIM_AFTER_S_KEY`]), 0 to 3600; 0 is off, 60 the
    /// default.
    #[cfg(feature = "data-path")]
    pub(crate) idle_trim_after_s: u32,
    /// S6.29: every pool's data-file I/O ([`DATA_READ_MODE_KEY`], `data_write_dontneed`,
    /// [`DATA_DIRECT_MIN_BYTES_KEY`], and S6.27 c)'s `data_write_direct`); buffered reads, write advice on, 1 MiB,
    /// direct writes of large records by default (Rob, 13 November 2026).
    #[cfg(feature = "data-path")]
    pub(crate) data_io: nv_stx_cp_014_xfs_store::data_io::DataIo,
    /// S6.29 q121: the PUT size gate in bytes ([`DATA_DIRECT_MIN_OBJECT_BYTES_KEY`]); 0 is off.
    #[cfg(feature = "data-path")]
    pub(crate) direct_min_object_bytes: u64,
    /// S6.28 L1's group publication ([`OBJECT_META_GROUP_PUBLICATION_KEY`]); off by default.
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_group_publication: bool,
    /// q193 (b)'s group DELETE transactions ([`OBJECT_META_GROUP_DELETE_KEY`]); off by default.
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_group_delete: bool,
    /// q79's multi-record one-sync ([`OBJECT_META_ONE_SYNC_MULTI_RECORD_KEY`]); on by default (slice 4).
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_one_sync_multi_record: bool,
    /// q79's chained one-sync ([`OBJECT_META_ONE_SYNC_CHAINED_KEY`]); off by default (C4).
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_one_sync_chained: bool,
    /// S6.21 gap 3d': multi-record one-sync for an UploadPart ([`OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY`]); off by
    /// default.
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_one_sync_multipart_parts: bool,
    /// S6.21 gap 3e: conditional (`If-None-Match: *`) one-sync PutObject on a single node
    /// ([`OBJECT_META_ONE_SYNC_CONDITIONAL_KEY`]); off by default.
    #[cfg(feature = "data-path")]
    pub(crate) object_meta_one_sync_conditional: bool,
    /// S4.12 slice 1: the EC layout ([`crate::ec::EC_LAYOUT_KEY`]); `None` (the default) writes every PUT plain.
    #[cfg(feature = "data-path")]
    pub(crate) ec_layout: Option<crate::ec::EcLayout>,
    /// S4.4 slice 2: the scrub's bytes per second (`[scrub] bytes_per_s`); 0 (the default) is off.
    #[cfg(feature = "data-path")]
    pub(crate) scrub_bytes_per_s: u64,
    /// S3.8: the capabilities the operator grants bound plugin workers on the product binding route
    /// ([`PLUGIN_CAPABILITIES_KEY`]). A worker gets the ones its release also requests (SEAM-16 INV-EXT-14: no input
    /// adds a capability); empty (the default) grants none, so every host call is denied.
    #[cfg(feature = "data-path")]
    pub(crate) plugin_capabilities: Vec<String>,
    /// S4.4 task 5b: the rebalance's bytes per reclaimer pass (`[rebalance] bytes_per_pass`); 1 GiB by default, 0 off.
    #[cfg(feature = "data-path")]
    pub(crate) rebalance_bytes_per_pass: u64,
    /// S4.12 slice 2: the pinned CP-012 library ([`crate::ec::EC_PROVIDER_KEY`]); with `ec_layout` the write coder, without
    /// it the read/repair-only decoder (S4.32 S4e-3).
    #[cfg(feature = "data-path")]
    pub(crate) ec_provider: Option<crate::ec::EcProviderConfig>,
    /// WP-M0-20 task 4c: the data-KMS storage's key provider dials ([`KMS_KEY`]); `None` keeps the provider `Absent`.
    #[cfg(feature = "data-path")]
    pub(crate) kms: Option<KmsConfig>,
    /// S6.25 item 1(b), S4.19: `[billing] metering_enabled` ([`METERING_ENABLED_KEY`]); `false` writes no metering
    /// evidence. Absent: on in a product build, off in a bed build ([`metering_enabled_default`]).
    #[cfg(feature = "data-path")]
    pub(crate) metering_enabled: bool,
    /// S3.4 T7 follow-up M1: `[metering]` ([`METERING_KEY`]), the plugin-work producer assignment; `None` (the
    /// default) builds no producer and counts nothing.
    #[cfg(feature = "bed-config-source")]
    pub(crate) metering: Option<MeteringConfig>,
    /// S4.32 S5: `[[storage_peers]]` ([`STORAGE_PEERS_KEY`]); empty (the default) opens no C4 surface.
    // S4.32 INTERIM: removed by S5b (peer addresses derived from 0x22 Active members)
    #[cfg(feature = "bed-config-source")]
    pub(crate) storage_peers: Vec<StoragePeer>,
    /// S4.32 S5 part 3: this node's own server ([`SERVER_KEY`]); `None` (the default) binds no server, so the W1 pin
    /// has no bound view (case U).
    // S4.32 INTERIM: removed by S5b (the server binding comes from the 0x22 member field `server`)
    #[cfg(feature = "bed-config-source")]
    pub(crate) server: Option<nv_stx_types::id::ServerId>,
    /// S4.2: the provider release the broker's linked CP-018 answers to ([`CP018_PROVIDER_KEY`]); `None` admits no
    /// provider.
    #[cfg(feature = "provider-cp-018")]
    pub(crate) cp018_provider: Option<nv_stx_types::profile::ProviderRef>,
    /// (WP-D2-05 slice D) The DestinationGrant derived outputs are published under ([`OUTPUT_GRANT_KEY`]); `None`
    /// names none and every output is refused.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_output_grant: Option<nv_stx_types::id::DestinationGrantId>,
    /// (S3.5 slice 3b-ii) `[dev_gate] lineage = true`: every derived output is published with its lineage record.
    /// `None` (the default, lineage off): none is written. (S3.5 slice 4) With it on, the binding's owner principal
    /// (`[dev_gate] owner_principal`, required), who must be allowed to read every source a record names.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_lineage: Option<nv_stx_types::id::PrincipalId>,
    /// WP-D2-02 slice 2: `[dev_gate] pre_publish = true`, the gate also answers `object.pre-publish` at W5.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_pre_publish: bool,
    /// S2.7 task 3 slice 2: `[dev_gate] descriptor`, the staged release's packed descriptor; `None`: configless.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_descriptor: Option<PathBuf>,
    /// WP-D2-03 task 8: `[dev_gate] get_admit = true`, the gate also answers `get.admit` on every GET.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_get_admit: bool,
    /// (S3.9 slice 5) `[jobs] requested_events` ([`JobsValues`]); off when absent.
    #[cfg(feature = "dev-gate")]
    pub(crate) requested_events: bool,
    /// WP-D2-03 task 3: `[dev_gate] put_inspect = true`, the gate also answers `put.inspect` on a PUT's first window.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_put_inspect: bool,
    /// WP-D2-03 task 3: `[dev_gate] part_ready = true`, the gate also answers `multipart.part-ready` on every part.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_part_ready: bool,
    /// WP-D2-03 task 5: `[dev_gate] optional`, the gates whose failures are skipped (`skip-on-timeout`).
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_optional: Vec<&'static str>,
    /// WP-D2-03 task 6: `[dev_gate] binding_generation` (default 1), the generation a gated Dispatch must pin.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_binding_generation: u64,
    /// WP-D2-03 task 1: `[dev_gate] receipt_reuse_ms`, how long an allowing pre-publish receipt may be reused; `None`
    /// is no reuse.
    #[cfg(feature = "dev-gate")]
    pub(crate) dev_gate_receipt_reuse_ms: Option<u64>,
    /// S1.23 P6: the signed metadata catalog and its generation floor ([`CATALOG_KEY`]); `None` holds no stand-in. The
    /// product start loads it (P7b).
    pub(crate) catalog: Option<CatalogConfig>,
    /// S4.18 T2-0: CP-005's session ([`RECOVERY_PROVIDER_KEY`]); `None`: no session, nothing dialled.
    pub(crate) recovery_provider: Option<RecoveryProviderConfig>,
    /// S6.20 E3b-3: the namespace T1 audit reserve's budget in events ([`ONE_SYNC_AUDIT_RESERVE_KEY`]).
    #[cfg(feature = "bed-config-source")]
    pub(crate) one_sync_audit_reserve_events: u64,
    /// S6.23 slice G: the bed opened the S6.26 cross-server one-sync gate ([`ONE_SYNC_CROSS_SERVER_GATE_KEY`]).
    #[cfg(feature = "bed-config-source")]
    pub(crate) one_sync_cross_server_gate_open: bool,
    /// S6.23 M6a: T in ms ([`MEMBERSHIP_RELEASE_AFTER_KEY`]; S6.23 L1: every `data-path` build).
    #[cfg(feature = "data-path")]
    pub(crate) membership_release_after_ms: u64,
    /// q163 = B: the unblock timeout in ms ([`MEMBERSHIP_UNBLOCK_AFTER_KEY`]; every `data-path` build).
    #[cfg(feature = "data-path")]
    pub(crate) membership_unblock_after_ms: u64,
    /// S6.23 C1: the writer lease's TTL in ms ([`MEMBERSHIP_LEASE_TTL_KEY`]).
    #[cfg(feature = "bed-config-source")]
    pub(crate) membership_lease_ttl_ms: u32,
    /// S6.23 C1: the writer lease's renewal interval in ms ([`MEMBERSHIP_LEASE_RENEW_KEY`]).
    #[cfg(feature = "bed-config-source")]
    pub(crate) membership_lease_renew_ms: u32,
    /// S4.13 slice 2: the selected shim release ([`SHIM_RELEASE_KEY`]); `None` selects none (CP-015 reports absent).
    #[cfg(feature = "provider-cp-015")]
    #[cfg_attr(
        not(all(feature = "provider-cp-019", feature = "data-path")),
        allow(
            dead_code,
            reason = "read by the capability module, which these builds do not compile"
        )
    )]
    pub(crate) shim_release: Option<nv_stx_types::ArtifactDigest>,
    /// S4.13 slice 2: where the agent's admitted-native document is (`admitted-native.json` beside the `--config`
    /// file, R34 (2)); set by [`load`] from the path it read, `None` from [`parse`] alone (no file is then read).
    #[cfg(feature = "provider-cp-015")]
    #[cfg_attr(
        not(all(feature = "provider-cp-019", feature = "data-path")),
        allow(
            dead_code,
            reason = "read by the capability module, which these builds do not compile"
        )
    )]
    pub(crate) admitted_native: Option<PathBuf>,
    /// The effective-config generation.
    pub(crate) generation: u64,
}

/// S1.23 P6 (the keys told to nv-stx8 for P10): `[metadata] catalog`, `catalog_min_generation` and `catalog_floor`,
/// all three or none. The floor in force is max(`min_generation`, the floor file); the file holds the highest
/// generation storage has accepted, so a restart never lowers it (SEAM-13 INV-ID-12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CatalogConfig {
    /// The signed catalog file (`provision-identity sign-catalog`), absolute and normalized.
    pub(crate) path: PathBuf,
    /// The configured minimum generation, at least 1: never defaulted.
    pub(crate) min_generation: std::num::NonZeroU64,
    /// The floor file storage writes, absolute and normalized, never the catalog's own path.
    pub(crate) floor: PathBuf,
}

/// S1.23 P6: the key path of the signed metadata catalog ([`CatalogConfig`]).
pub(crate) const CATALOG_KEY: &str = "metadata.catalog";
/// S1.23 P6: the key path of the catalog's configured minimum generation.
pub(crate) const CATALOG_MIN_GENERATION_KEY: &str = "metadata.catalog_min_generation";
/// S1.23 P6: the key path of the catalog floor file.
pub(crate) const CATALOG_FLOOR_KEY: &str = "metadata.catalog_floor";

impl StorageConfig {
    /// `<runtime_dir>/<0x0021's registry socket>` (SEAM-12 0x0021, `storage/rpc.sock`).
    pub(crate) fn rpc_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.rpc_rel)
    }

    /// `<runtime_dir>/<0x0022's registry socket>` (SEAM-12 0x0022, `storage/payload.sock`).
    pub(crate) fn payload_socket(&self) -> PathBuf {
        self.runtime_dir.join(self.payload_rel)
    }

    /// `<mount>/nv-stx`, the SEAM-04 §3.4 pool root, written only after `PoolLifecycle::open` verified the pool;
    /// storage start never creates it (SEAM-19 §3.12, 0.39). From X10b storage also writes a second subtree,
    /// `<mount>/nv-stx-spool/storage/` on the one spool pool, after the same verification (SEAM-19 0.46 §3.9 spool
    /// rule); this build writes only the pool roots.
    pub(crate) fn pool_subtrees(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.pools.iter().map(|p| p.join(POOL_SUBTREE))
    }
}

/// Why storage refuses its configuration. Each is exit 78 (SEAM-19 L553).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StorageConfigError {
    /// The effective-config envelope or `values` shape (SEAM-19 §3.10).
    Effective(ConfigError),
    /// A field breaks its rule.
    Field {
        /// The key path.
        key: &'static str,
        /// The rule.
        rule: &'static str,
    },
}

impl StorageConfigError {
    /// The SEAM-19 §6 rule name.
    pub(crate) fn rule(&self) -> &'static str {
        match self {
            StorageConfigError::Effective(e) => e.rule(),
            StorageConfigError::Field { .. } => "DEP_CONFIG_INVALID",
        }
    }
}

impl core::fmt::Display for StorageConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StorageConfigError::Effective(e) => write!(f, "{e}"),
            StorageConfigError::Field { key, rule } => write!(f, "`{key}`: {rule}"),
        }
    }
}

fn field(key: &'static str, rule: &'static str) -> StorageConfigError {
    StorageConfigError::Field { key, rule }
}

/// A refused `placement` table as the field refusal it is (exit 78).
fn placement_refused(e: nv_stx_config::placement::PlacementError) -> StorageConfigError {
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

/// An absolute path made only of the root and normal components: no `.`, no `..`, so two spellings of one directory
/// cannot pass the duplicate and nesting checks.
fn normalized_absolute(p: &str, key: &'static str) -> Result<PathBuf, StorageConfigError> {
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

fn pools(raw: &[String]) -> Result<Vec<PathBuf>, StorageConfigError> {
    if raw.is_empty() || raw.len() > MAX_POOLS {
        return Err(field("pools", "must list 1-16 pool roots"));
    }
    let mut out: Vec<PathBuf> = Vec::with_capacity(raw.len());
    for p in raw {
        let path = normalized_absolute(p, "pools")?;
        if path.parent().is_none() {
            return Err(field("pools", "must not be the root directory"));
        }
        // SEAM-04 INV-PF-10: paths resolve beneath one pool; no pool lies inside another, so no write under one
        // mount's `nv-stx/` pool root lands in another, and `empty` of one pool never removes another's data
        if out
            .iter()
            .any(|q| q.starts_with(&path) || path.starts_with(q))
        {
            return Err(field("pools", "must not repeat or nest pool roots"));
        }
        out.push(path);
    }
    Ok(out)
}

fn pd_endpoints(raw: &[String]) -> Result<Vec<SocketAddr>, StorageConfigError> {
    const KEY: &str = "metadata.pd_endpoints";
    if raw.is_empty() || raw.len() > MAX_PD_ENDPOINTS {
        return Err(field(KEY, "must list 1-3 PD endpoints"));
    }
    let mut out: Vec<SocketAddr> = Vec::with_capacity(raw.len());
    for s in raw {
        let a: SocketAddr = s
            .parse()
            .map_err(|_| field(KEY, "must be IP:port literals"))?;
        // SEAM-12 INV-NET-01: a named address only; never a wildcard, multicast or broadcast destination
        let named = match a.ip() {
            IpAddr::V4(v4) => !(v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()),
            IpAddr::V6(v6) => !(v6.is_unspecified() || v6.is_multicast()),
        };
        if !named {
            return Err(field(KEY, "must name a unicast address, never a wildcard"));
        }
        if a.port() == 0 {
            return Err(field(KEY, "port must be 1-65535"));
        }
        if out.contains(&a) {
            return Err(field(KEY, "must not repeat an endpoint"));
        }
        out.push(a);
    }
    Ok(out)
}

/// Where the key-file check reads this process's view of uids, for the key it reports against: [`process_uids`] in the
/// product; a test may pass another view of the same process (`config/tests.rs`). Crate-private, so no caller outside
/// storage chooses the view (SEAM-13 §3.5 item 1: no public bypass).
#[cfg(feature = "bed-file-identity")]
pub(crate) type UidView = fn(&'static str) -> Result<ProcessIds, StorageConfigError>;

/// This process's view, from SEAM-13's one reader ([`proc_ids::current`]): its effective uid and the kernel overflow
/// uid, what an unmapped uid reads as. Either source unreadable or malformed refuses `key` (fail closed).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn process_uids(key: &'static str) -> Result<ProcessIds, StorageConfigError> {
    // SEAM-13 INV-ID-58: the process's ids come only from nv_stx_net::proc_ids, and a reader refusal refuses the key
    proc_ids::current().map_err(|_| field(key, "cannot read this process's uid view"))
}

/// What [`check_key_facts`] judges about a private file, read without following a symlink.
#[cfg_attr(not(feature = "bed-file-identity"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyFileFacts {
    /// A regular file (a symlink is not).
    pub(crate) regular: bool,
    /// The permission bits.
    pub(crate) mode: u32,
    /// The owner, as this process sees it.
    pub(crate) owner: u32,
}

/// The private-file rule, pure so that it holds in every environment: a regular file, mode 0600 or tighter (no group or
/// other bits), and SEAM-13's one owner rule ([`proc_ids::owner_rule`]) against `ids`. When the effective uid is the
/// kernel overflow uid, this process runs in a user namespace that does not map it, where every owner the kernel
/// reports (root's and this process's own included) reads as that same uid, so ownership cannot be established and the
/// file is refused (fail closed).
#[cfg_attr(not(feature = "bed-file-identity"), allow(dead_code))]
pub(crate) fn check_key_facts(
    f: KeyFileFacts,
    ids: ProcessIds,
    key: &'static str,
) -> Result<(), StorageConfigError> {
    if !f.regular {
        return Err(field(key, "must be a regular file (no symlink)"));
    }
    if f.mode & 0o077 != 0 {
        return Err(field(key, "must be mode 0600 or tighter"));
    }
    // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first; any refusal refuses the file
    match proc_ids::owner_rule(f.owner, ids) {
        Ok(()) => Ok(()),
        Err(OwnerRefusal::NotOwner) => Err(field(key, "must be owned by storage's uid")),
        Err(_) => Err(field(
            key,
            "cannot establish file ownership (this process's uid is unmapped)",
        )),
    }
}

/// A private file on disk, judged by [`check_key_facts`] against `uids`.
#[cfg(feature = "bed-file-identity")]
fn private_key_file(p: &Path, key: &'static str, uids: UidView) -> Result<(), StorageConfigError> {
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

/// Reads and validates storage's effective configuration (SEAM-19 §3.10, `nv-stx.storage-config.v1`), with this
/// process's own view of uids for the private files.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn parse(bytes: &[u8]) -> Result<StorageConfig, StorageConfigError> {
    parse_with(bytes, process_uids)
}

/// Reads and validates storage's effective configuration (SEAM-19 §3.10, `nv-stx.storage-config.v1`).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn parse(bytes: &[u8]) -> Result<StorageConfig, StorageConfigError> {
    parse_inner(bytes)
}

/// [`parse`], with the private files judged against `uids`.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn parse_with(bytes: &[u8], uids: UidView) -> Result<StorageConfig, StorageConfigError> {
    parse_inner(bytes, uids)
}

/// A HELLO topology label is 1-63 bytes (SEAM-08 §3.6 rule 6); a label the peer would refuse is a configuration error
/// now.
fn topology_labels(t: TopologyValues) -> Result<TopologyValues, StorageConfigError> {
    for (s, key) in [
        (&t.site, "topology.site"),
        (&t.rack, "topology.rack"),
        (&t.server, "topology.server"),
    ] {
        if s.is_empty() || s.len() > MAX_TOPOLOGY_LABEL {
            return Err(field(key, "must be 1-63 bytes"));
        }
    }
    Ok(t)
}

fn parse_inner(
    bytes: &[u8],
    #[cfg(feature = "bed-file-identity")] uids: UidView,
) -> Result<StorageConfig, StorageConfigError> {
    // SEAM-19 INV-DEP-41: the envelope, its digest, the role and every unknown key are refused here
    let eff =
        EffectiveConfig::<Values>::parse(bytes, ROLE).map_err(StorageConfigError::Effective)?;
    let v = eff.values;
    let pools = pools(&v.pools)?;
    let pd_endpoints = pd_endpoints(&v.metadata.pd_endpoints)?;
    let tikv_connections_per_store = match v.metadata.tikv_connections_per_store {
        None => DEFAULT_TIKV_CONNECTIONS,
        Some(n @ 1..=MAX_TIKV_CONNECTIONS) => {
            usize::try_from(n).unwrap_or(DEFAULT_TIKV_CONNECTIONS)
        }
        Some(_) => return Err(field(TIKV_CONNECTIONS_KEY, "must be 1-16")),
    };
    // F (operator ruling q40): no TLS only to a PD/TiKV on this host; a remote endpoint keeps mutual TLS
    let tikv_loopback_plaintext = match v.metadata.tikv_link.as_deref() {
        None | Some("mtls") => false,
        Some("loopback-plaintext") if pd_endpoints.iter().all(|a| a.ip().is_loopback()) => true,
        Some("loopback-plaintext") => {
            return Err(field(
                TIKV_LINK_KEY,
                "loopback-plaintext needs every metadata.pd_endpoints entry on loopback (127.0.0.0/8 or ::1)",
            ));
        }
        Some(_) => return Err(field(TIKV_LINK_KEY, "must be mtls or loopback-plaintext")),
    };
    // S4.6 (Rob, q140): an unknown word is refused, never read as the default
    let versioning = match v.metadata.versioning.as_deref() {
        None | Some("on") => true,
        Some("off") => false,
        Some(_) => return Err(field(VERSIONING_KEY, "must be on or off")),
    };
    // S6.27: the bed's record-vs-batch A/B; an unknown word is refused, never read as the default
    #[cfg(feature = "bed-config-source")]
    let bed_stripe = match v.metadata.bed_stripe.as_deref() {
        None | Some("batch") => nv_stx_object_io::pipeline::put::StripeMode::Batch,
        Some("record") => nv_stx_object_io::pipeline::put::StripeMode::Record,
        Some(_) => return Err(field(BED_STRIPE_KEY, "must be record or batch")),
    };
    // S5.13 spans v2 follow-up: the span file's rotation size; out of range is refused, never clamped
    #[cfg(feature = "bed-config-source")]
    let bed_span_file_cap = match v.metadata.bed_span_spool_mib {
        None => crate::exec::spans::SPAN_FILE_CAP,
        Some(m @ 1..=32) => m << 20,
        Some(_) => return Err(field(BED_SPAN_SPOOL_KEY, "must be 1 to 32 (MiB)")),
    };
    let runtime_dir = normalized_absolute(
        v.runtime_dir.as_deref().unwrap_or(DEFAULT_RUNTIME_DIR),
        "runtime_dir",
    )?;
    // SEAM-12 INV-NET-05: storage binds only its registry rows, at the registry's socket paths
    let rpc_rel = registry_socket(STORAGE_RPC, STORAGE_RPC_KIND).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage seqpacket socket 0x0021",
    ))?;
    let payload_rel = registry_socket(STORAGE_PAYLOAD, STORAGE_PAYLOAD_KIND).ok_or(field(
        "runtime_dir",
        "the SEAM-12 listener registry has no storage stream socket 0x0022",
    ))?;
    // a socket path `bind` cannot take is a configuration error now, never a confusing start failure later
    for rel in [rpc_rel, payload_rel, STORAGE_BROKER_SOCKET] {
        if runtime_dir.join(rel).as_os_str().len() > MAX_SOCKET_PATH {
            return Err(field(
                "runtime_dir",
                "too long: a socket path must fit in 107 bytes",
            ));
        }
    }
    // WP-D3-17 L2b (the XO's HIGH 2): one parser in every build (the SEAM-19 key owner's condition 1)
    #[cfg(feature = "bed-file-identity")]
    let identity_feed = feed_config(v.identity.feed.as_ref(), v.identity.max_clock_skew_s)?;
    #[cfg(not(feature = "bed-file-identity"))]
    let identity_feed = match &v.identity {
        Some(i) => feed_config(i.feed.as_ref(), i.max_clock_skew_s)?,
        None => None,
    };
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
    #[cfg(not(feature = "bed-file-identity"))]
    let identity_store = v
        .identity
        .as_ref()
        .and_then(|i| i.store.as_ref())
        .map(identity_store)
        .transpose()?;
    #[cfg(feature = "bed-file-identity")]
    let identity = {
        let f = v.identity.files;
        for (p, key) in [
            (&f.service_cert_chain, "identity.files.service_cert_chain"),
            (&f.service_key, "identity.files.service_key"),
            (&f.trust_bundle, "identity.files.trust_bundle"),
            (&f.metadata_cert_chain, "identity.files.metadata_cert_chain"),
            (&f.metadata_key, "identity.files.metadata_key"),
            (
                &f.metadata_trust_bundle.0,
                "identity.files.metadata_trust_bundle",
            ),
            (&f.admission_result, "identity.files.admission_result"),
            (&f.admission_signers, "identity.files.admission_signers"),
        ] {
            if !p.is_absolute() {
                return Err(field(key, "must be an absolute path"));
            }
        }
        // SEAM-08 INV-RPC-19: only paths in the config; private keys must not be readable by anyone else
        private_key_file(&f.service_key, "identity.files.service_key", uids)?;
        private_key_file(&f.metadata_key, "identity.files.metadata_key", uids)?;
        // SEAM-13 INV-ID-56: the bed admission files follow the private-file discipline (0600, storage's uid, no
        // symlink), as the lb's do (§3.15a)
        private_key_file(&f.admission_result, "identity.files.admission_result", uids)?;
        private_key_file(
            &f.admission_signers,
            "identity.files.admission_signers",
            uids,
        )?;
        f
    };
    #[cfg(feature = "bed-file-identity")]
    let topology = topology_labels(v.topology)?;
    // S1.23 P3b: the product acceptor's HELLO_ACK carries the labels; a product start with `[identity.store]` and no
    // `[topology]` refuses (78) right after its identity check (`serve`), before any socket file is written
    #[cfg(not(feature = "bed-file-identity"))]
    let topology = v.topology.map(topology_labels).transpose()?;
    // Q8: the bed source path, under the pool rule (absolute, no `.` or `..`); CP-019 reads and checks the file at start
    #[cfg(feature = "bed-config-source")]
    let bed_source = v
        .metadata
        .bed_source
        .as_deref()
        .map(|p| normalized_absolute(p, BED_SOURCE_KEY))
        .transpose()?;
    // E5b tail run: the hold file path, under the same rule (absolute, no `.` or `..`)
    #[cfg(feature = "bed-config-source")]
    let bench_publication_hold_file = v
        .metadata
        .bench_publication_hold_file
        .as_deref()
        .map(|p| normalized_absolute(p, BENCH_PUBLICATION_HOLD_FILE_KEY))
        .transpose()?;
    // S1.23 P6: one stand-in source; a bed source and a signed catalog together are refused, never merged
    let catalog = catalog_config(&v.metadata)?;
    // S1.23 P5b (#1837 review MED-1): the floor outlives a reboot, so it never sits on the runtime tmpfs (`/run` or
    // `runtime_dir`), where a reboot would reset it to the configured minimum (SEAM-13 INV-ID-12)
    if let Some(c) = &catalog
        && (c.floor.starts_with("/run") || c.floor.starts_with(&runtime_dir))
    {
        return Err(field(
            CATALOG_FLOOR_KEY,
            "must be on persistent storage, never under /run or runtime_dir",
        ));
    }
    #[cfg(feature = "bed-config-source")]
    if catalog.is_some() && bed_source.is_some() {
        return Err(field(
            CATALOG_KEY,
            "must not be set with metadata.bed_source",
        ));
    }
    #[cfg(feature = "bed-config-source")]
    let get_whole_digest_on = {
        let on = &v.namespace_profiles.get_whole_digest_on;
        if on.len() > MAX_GET_WHOLE_DIGEST_ON {
            return Err(field(GET_WHOLE_DIGEST_ON_KEY, "at most 1024 namespaces"));
        }
        on.iter()
            .map(|s| {
                nv_stx_types::id::NamespaceId::parse_text(s).map_err(|_| {
                    field(
                        GET_WHOLE_DIGEST_ON_KEY,
                        "each must be a namespace ID in its canonical text",
                    )
                })
            })
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?
    };
    // B4: never above SEAM-03's bound on an inline payload (a larger value is refused at the write, never truncated)
    #[cfg(feature = "bed-config-source")]
    let inline_max = match v.namespace_profiles.inline_max_bytes {
        Some(n) if n > nv_stx_metadata::value::INLINE_PAYLOAD_MAX as u64 => {
            return Err(field(INLINE_MAX_KEY, "at most 131072 (128 KiB)"));
        }
        n => n,
    };
    // D36 lane fan-out: refused outside 1..=8 at start, never clamped silently
    let small_record_lanes = match v.metadata.small_record_lanes {
        None => None,
        Some(n) if (1..=MAX_SMALL_RECORD_LANES).contains(&n) => Some(n),
        Some(_) => return Err(field(SMALL_RECORD_LANES_KEY, "1 to 8")),
    };
    // the same bound and refusal, never clamped silently; absent is the measured default
    let large_record_lanes = match v.metadata.large_record_lanes {
        None => DEFAULT_LARGE_RECORD_LANES,
        Some(n) if (1..=MAX_LARGE_RECORD_LANES).contains(&n) => n,
        Some(_) => return Err(field(LARGE_RECORD_LANES_KEY, "1 to 8")),
    };
    // S6.20 E3b-3: refused outside 1..=2^24 at start, never clamped silently
    #[cfg(feature = "bed-config-source")]
    if !(1..=MAX_AUDIT_RESERVE_EVENTS).contains(&v.one_sync_audit_reserve_events) {
        return Err(field(ONE_SYNC_AUDIT_RESERVE_KEY, "1 to 16777216 events"));
    }
    // S6.23 slice G: the bed's gate opener is "open" or "closed" (absent: closed); anything else refuses the start
    #[cfg(feature = "bed-config-source")]
    let one_sync_cross_server_gate_open = match v.one_sync.cross_server_gate.as_deref() {
        None | Some("closed") => false,
        Some("open") => true,
        Some(_) => {
            return Err(field(
                ONE_SYNC_CROSS_SERVER_GATE_KEY,
                "\"open\" or \"closed\"",
            ));
        }
    };
    // S6.23 C1: SEAM-11 OD-TOP-07, the lease plus its ack margin ends before the 60 s failure-declaration minimum, and
    // it renews at least twice per TTL; refused at start, never clamped
    #[cfg(feature = "bed-config-source")]
    {
        use nv_stx_metadata::records::member_lease::{TimingRefusal, check_timing};
        match check_timing(v.membership.lease_ttl_ms, v.membership.lease_renew_ms) {
            Ok(()) => {}
            Err(TimingRefusal::Ttl(rule)) => return Err(field(MEMBERSHIP_LEASE_TTL_KEY, rule)),
            Err(TimingRefusal::Renew(rule)) => {
                return Err(field(MEMBERSHIP_LEASE_RENEW_KEY, rule));
            }
        }
    }
    // S6.23 M6a (R2, B2): T at least 60 s and above the lease's self-fence bound plus the margin, never clamped. S6.23
    // L1: a product build too, against the writer lease's default TTL (its only TTL: the lease keys are bed-only)
    #[cfg(feature = "data-path")]
    {
        #[cfg(feature = "bed-config-source")]
        let ttl_ms = v.membership.lease_ttl_ms;
        #[cfg(not(feature = "bed-config-source"))]
        let ttl_ms = crate::exec::writer_lease::DEFAULT_TTL_MS;
        if let Err(rule) =
            crate::exec::membership::check_release_after(v.membership.release_after_ms, ttl_ms)
        {
            return Err(field(MEMBERSHIP_RELEASE_AFTER_KEY, rule));
        }
        // q163 = B: the unblock timeout at least 1 h and at least T, refused at start, never clamped
        if let Err(rule) = crate::exec::membership::check_unblock_after(
            v.membership.unblock_after_ms,
            v.membership.release_after_ms,
        ) {
            return Err(field(MEMBERSHIP_UNBLOCK_AFTER_KEY, rule));
        }
    }
    // SEAM-14 INV-AUZ-62: (S4.2) refused at start when it does not spell one ProviderRef, never read as "no provider"
    #[cfg(feature = "provider-cp-018")]
    let cp018_provider = match &v.authz {
        None => None,
        Some(a) => Some(provider_ref(&a.cp018_provider).ok_or(field(
            CP018_PROVIDER_KEY,
            "must be a ProviderRef: 128 lowercase hex digits, no all-zero ID",
        ))?),
    };
    // S4.13 slice 2 (R34 (1)): refused at start when it is not an artifact digest's text, never read as "no shim"
    #[cfg(feature = "provider-cp-015")]
    let shim_release = match &v.accelerators {
        None => None,
        Some(a) => Some(
            <nv_stx_types::ArtifactDigest as std::str::FromStr>::from_str(&a.shim_release)
                .map_err(|_| {
                    field(
                        SHIM_RELEASE_KEY,
                        "must be an artifact digest: \"sha256:\" + 64 lowercase hex digits",
                    )
                })?,
        ),
    };
    // S4.12 slice 1: refused at load when malformed or inconsistent with the rest of the file, never clamped
    #[cfg(feature = "data-path")]
    let ec_layout = match &v.ec_layout {
        None => None,
        Some(raw) => Some(
            crate::ec::parse_layout(raw, v.drive_writers, pools.len())
                .map_err(|rule| field(crate::ec::EC_LAYOUT_KEY, rule))?,
        ),
    };
    // S4.12 slice 2: the provider library; S4.32 S4e-3: without `ec_layout` too, as the read/repair-only decoder
    #[cfg(feature = "data-path")]
    let ec_provider = ec_provider(v.ec_provider.as_ref())?;
    // S6.27 (q116): refused above one hour at start, never clamped silently
    #[cfg(feature = "data-path")]
    if v.idle_trim_after_s > MAX_IDLE_TRIM_AFTER_S {
        return Err(field(IDLE_TRIM_AFTER_S_KEY, "0 (off) to 3600 seconds"));
    }
    // S6.27: refused outside 1..=64 at start, never clamped (an A/B arm must run the count it names)
    #[cfg(feature = "data-path")]
    if !(1..=MAX_DRIVE_THREADS).contains(&v.drive_threads) {
        return Err(field(DRIVE_THREADS_KEY, "1 to 64 threads per drive"));
    }
    let placement = v.placement.validate().map_err(placement_refused)?;
    let (rpc_tcp, compat_profile) = rpc_tcp(v.net.as_ref(), v.transport.as_ref())?;
    Ok(StorageConfig {
        pools,
        rpc_tcp,
        compat_profile,
        placement,
        pd_endpoints,
        tikv_connections_per_store,
        tikv_loopback_plaintext,
        versioning,
        runtime_dir,
        rpc_rel,
        payload_rel,
        #[cfg(feature = "bed-file-identity")]
        identity,
        identity_store,
        identity_feed,
        topology,
        #[cfg(feature = "bed-config-source")]
        bed_source,
        #[cfg(feature = "bed-config-source")]
        bed_plain_pools: v.metadata.bed_plain_pools,
        #[cfg(feature = "bed-config-source")]
        bed_stripe,
        #[cfg(feature = "bed-config-source")]
        bench_publication_hold_file,
        #[cfg(feature = "bed-config-source")]
        bed_span_file_cap,
        small_record_lanes,
        large_record_lanes,
        #[cfg(feature = "bed-config-source")]
        get_whole_digest_on,
        #[cfg(feature = "bed-config-source")]
        inline_max,
        #[cfg(feature = "bed-config-source")]
        content_type_index: v.namespace_profiles.content_type_index,
        #[cfg(feature = "bed-config-source")]
        size_index: v.namespace_profiles.size_index,
        #[cfg(any(feature = "bed-config-source", feature = "data-path"))]
        writer_lock_acquire: v.namespace_profiles.writer_lock_acquire,
        #[cfg(feature = "dev-gate")]
        dev_gate: dev_gate(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-gate")]
        dev_gate_buckets: dev_gate_buckets(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-worker")]
        dev_worker: dev_worker(v.dev_worker.as_ref(), v.dev_gate.is_some())?,
        #[cfg(all(
            feature = "dev-failpoints",
            feature = "dev-worker",
            feature = "dev-gate",
            feature = "bed-config-source"
        ))]
        dev_resolver: dev_resolver(
            v.dev_resolver.as_ref(),
            v.dev_gate.is_some() || v.dev_worker.is_some(),
        )?,
        #[cfg(feature = "data-path")]
        webhook_egress: match &v.webhook_egress {
            None => None,
            Some(w) => webhook_destinations(
                WEBHOOK_EGRESS_KEY,
                w.webhook_trust_anchors.as_deref(),
                &w.webhook_destination,
            )?,
        },
        #[cfg(feature = "bench-ack-before-publish")]
        bench_ack_before_publish: v.bench_ack_before_publish,
        #[cfg(feature = "data-path")]
        object_meta_one_sync: v.object_meta_one_sync,
        #[cfg(feature = "provider-cp-019")]
        object_meta_head_in_group: v.object_meta_head_in_group,
        #[cfg(feature = "data-path")]
        drive_writers: v.drive_writers,
        #[cfg(feature = "data-path")]
        drive_threads: v.drive_threads as usize,

        #[cfg(feature = "data-path")]
        put_zero_copy: v.put_zero_copy,
        #[cfg(feature = "data-path")]
        idle_trim_after_s: v.idle_trim_after_s,
        #[cfg(feature = "data-path")]
        data_io: data_io(
            v.data_read_mode.as_deref(),
            v.data_write_dontneed,
            v.data_direct_min_bytes,
            v.data_write_direct,
            v.data_zero_ahead_off,
            v.data_read_advice.as_deref(),
            v.data_random_below_bytes,
            v.data_read_prefetch_bytes,
        )?,
        #[cfg(feature = "data-path")]
        direct_min_object_bytes: direct_min_object_bytes(v.data_direct_min_object_bytes)?,
        #[cfg(feature = "data-path")]
        object_meta_group_publication: v.object_meta_group_publication,
        #[cfg(feature = "data-path")]
        object_meta_group_delete: v.object_meta_group_delete,
        #[cfg(feature = "data-path")]
        object_meta_one_sync_multi_record: v.object_meta_one_sync_multi_record,
        #[cfg(feature = "data-path")]
        object_meta_one_sync_chained: v.object_meta_one_sync_chained,
        #[cfg(feature = "data-path")]
        object_meta_one_sync_multipart_parts: v.object_meta_one_sync_multipart_parts,
        #[cfg(feature = "data-path")]
        object_meta_one_sync_conditional: v.object_meta_one_sync_conditional,
        #[cfg(feature = "data-path")]
        ec_layout,
        #[cfg(feature = "data-path")]
        scrub_bytes_per_s: v.scrub.bytes_per_s,
        #[cfg(feature = "data-path")]
        plugin_capabilities: plugin_capabilities(&v.plugins)?,
        #[cfg(feature = "data-path")]
        rebalance_bytes_per_pass: v.rebalance.bytes_per_pass,
        #[cfg(feature = "data-path")]
        ec_provider,
        #[cfg(feature = "data-path")]
        kms: kms_config(v.kms.as_ref())?,
        #[cfg(feature = "data-path")]
        metering_enabled: v.billing.metering_enabled,
        #[cfg(feature = "bed-config-source")]
        metering: metering(v.metering.as_ref())?,
        #[cfg(feature = "bed-config-source")]
        storage_peers: storage_peers(&v.storage_peers)?,
        #[cfg(feature = "bed-config-source")]
        server: bed_server(v.server.as_deref(), &v.storage_peers)?,
        #[cfg(feature = "provider-cp-018")]
        cp018_provider,
        #[cfg(feature = "dev-gate")]
        dev_gate_output_grant: output_grant(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-gate")]
        dev_gate_lineage: lineage_owner(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-gate")]
        dev_gate_pre_publish: v.dev_gate.as_ref().is_some_and(|g| g.pre_publish),
        #[cfg(feature = "dev-gate")]
        dev_gate_descriptor: dev_gate_descriptor(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-gate")]
        dev_gate_get_admit: v.dev_gate.as_ref().is_some_and(|g| g.get_admit),
        #[cfg(feature = "dev-gate")]
        requested_events: v.jobs.as_ref().is_some_and(|j| j.requested_events),
        #[cfg(feature = "dev-gate")]
        dev_gate_put_inspect: v.dev_gate.as_ref().is_some_and(|g| g.put_inspect),
        #[cfg(feature = "dev-gate")]
        dev_gate_part_ready: v.dev_gate.as_ref().is_some_and(|g| g.part_ready),
        #[cfg(feature = "dev-gate")]
        dev_gate_optional: optional_gates(v.dev_gate.as_ref())?,
        #[cfg(feature = "dev-gate")]
        dev_gate_binding_generation: match v.dev_gate.as_ref().and_then(|g| g.binding_generation) {
            None => 1,
            Some(0) => return Err(field(DEV_GATE_KEY, "binding_generation must be at least 1")),
            Some(g) => g,
        },
        #[cfg(feature = "dev-gate")]
        dev_gate_receipt_reuse_ms: match v.dev_gate.as_ref().and_then(|g| g.receipt_reuse_ms) {
            Some(0) => return Err(field(DEV_GATE_KEY, "receipt_reuse_ms must be at least 1")),
            ms => ms,
        },
        catalog,
        recovery_provider: recovery_provider(v.recovery_provider.as_ref())?,
        #[cfg(feature = "bed-config-source")]
        one_sync_audit_reserve_events: v.one_sync_audit_reserve_events,
        #[cfg(feature = "bed-config-source")]
        one_sync_cross_server_gate_open,
        #[cfg(feature = "data-path")]
        membership_release_after_ms: v.membership.release_after_ms,
        #[cfg(feature = "data-path")]
        membership_unblock_after_ms: v.membership.unblock_after_ms,
        #[cfg(feature = "bed-config-source")]
        membership_lease_ttl_ms: v.membership.lease_ttl_ms,
        #[cfg(feature = "bed-config-source")]
        membership_lease_renew_ms: v.membership.lease_renew_ms,
        #[cfg(feature = "provider-cp-015")]
        shim_release,
        #[cfg(feature = "provider-cp-015")]
        admitted_native: None,
        generation: eff.generation,
    })
}

/// S1.23 P6: the three catalog keys, all or none; the floor is never defaulted to 0 and never the catalog file.
fn catalog_config(m: &Metadata) -> Result<Option<CatalogConfig>, StorageConfigError> {
    match (
        m.catalog.as_deref(),
        m.catalog_min_generation,
        m.catalog_floor.as_deref(),
    ) {
        (None, None, None) => Ok(None),
        (Some(p), Some(min), Some(f)) => {
            let path = normalized_absolute(p, CATALOG_KEY)?;
            let floor = normalized_absolute(f, CATALOG_FLOOR_KEY)?;
            let min_generation = std::num::NonZeroU64::new(min)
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

/// Reads the file at `path`, bounded (SEAM-19 §3.10), then [`parse`].
pub(crate) fn load(path: &Path) -> Result<StorageConfig, StorageConfigError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| field("--config", "cannot be opened"))?;
    let mut bytes = Vec::new();
    let limit = u64::try_from(nv_stx_config::effective::MAX_FILE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    f.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| field("--config", "cannot be read"))?;
    #[cfg(feature = "provider-cp-015")]
    {
        // S4.13 slice 2 (R34 (2)): the agent writes the document beside the role's `current.json`, the `--config` path
        let mut cfg = parse(&bytes)?;
        cfg.admitted_native = Some(
            path.parent()
                .unwrap_or(Path::new("."))
                .join(nv_stx_config::admitted_native::FILE_NAME),
        );
        Ok(cfg)
    }
    #[cfg(not(feature = "provider-cp-015"))]
    parse(&bytes)
}

#[cfg(test)]
pub(crate) mod tests;
