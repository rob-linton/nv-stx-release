//! Storage's answer to the supervisor channel's `StoragePoolAdopt` (SEAM-17 §3.21.1 tags 16 and 17; q192 G5 PR2),
//! behind the agent's node `POST /v1/system/nodes/{node_id}/storage-pools/adopt`. The agent journals and relays;
//! storage decides.
//!
//! - **Mount rules.** [`mount_path`] takes the request's mount lexically: absolute, not `/`, no `.` or `..` segment
//!   (repeated and trailing slashes are dropped). It must be one of this node's configured `pools` (compared in the same
//!   form), and `canonicalize` of it must be itself, so no symlink anywhere on the path names it. Each refusal is
//!   `PF_ADOPT_MOUNT_REFUSED`.
//! - **Checks and writes.** CP-014's `adopt::adopt_managed`, never the bed's plain-directory path: mount root, XFS,
//!   udev fs UUID, exclusion, the mount root holding nothing but `nv-stx/`, no clobber, then the §3.5 writes. Its
//!   refusals map to their registered codes (`RefusalKind::route_code`).
//! - **Identity.** Cluster and node come from this process (the signed catalog's cluster, the admission's node), never
//!   from the request. With no cluster the adopt is refused `ERR_FAILED_PREREQUISITE` before any read.
//! - **Pool ID.** The storage kernel mints it (`ids::mint::<Storage, PoolKind>`, nv-stx's SEAM-01/02 ruling of
//!   24 November 2026) inside `adopt_managed`'s draw: once per adoption, only after every check passed. An already
//!   adopted pool answers its recorded ID and nothing is minted.
//! - **Serialised.** One adoption at a time in this process ([`HostAdopter`]'s gate), so two concurrent requests for one
//!   mount are one adoption and one `AlreadyAdopted`.
//! - **Policy.** `provisioning_policy_id` names no policy yet (16 random bytes, as bed-pool-init draws it); a real
//!   policy ID follows with the M1 provisioning policy.
//! - **Registration** (q192 G5 PR3 part B; the SEAM-03 owner nv-stx5's rulings). Once `POOL.desc` is published and
//!   verified (`Adopted`), or found (`AlreadyAdopted`), the pool is registered: CP-019's `insert_pool_record` as this
//!   process's admitted storage identity (`PoolCaller::of_service`), with the `PoolRow` of the descriptor's identity
//!   (pool ID, node, fs UUID, the mount, the observed attachment, `pool_generation`), insert-if-absent. On
//!   `AlreadyAdopted` this heals a crash between `POOL.desc` and the record; an identical stored row is
//!   `AlreadyPresent`, a no-op. A differing stored row is `MD_CONFLICT`, a refusal, never a 200. A failed or unknown
//!   write (`MD_QUORUM_UNAVAILABLE`, `MD_AMBIGUOUS_COMMIT`, ..., or `MD_DEADLINE` after [`RECORD_WRITE_TIMEOUT`]) is
//!   answered as its retryable code with `POOL.desc` kept; the retry is `AlreadyAdopted`, inserts and answers 200.
//!   Before the write, a pool ID the signed catalog assigns to another node is refused `MD_SCOPE_VIOLATION` (writer
//!   hygiene, ruling (1); the security control is the per-node merge in `pools`, ruling (2)). An observed attachment
//!   of `unknown` cannot be named by a record and is refused `PF_ADOPT_DEVICE_EXCLUDED` (`POOL.desc` kept).
//! - **Bed builds** (`bed-config-source`) have no Pool `0x08` reader at start, so the adopt writes `POOL.desc`, skips
//!   the record and logs one WARN saying so; the pool opens there only from the bed file's rows.
//! - **When it opens.** Storage reads the records once at start (`pools::read_pool_records`): an adopted pool opens at
//!   the next storage start (q134 relaunch or restart), never in the running process.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_cp_014_xfs_store::adopt::{
    Adoption, HostView, ManagedAdoptRequest, Refusal, RefusalKind, adopt_managed,
};
use nv_stx_cp_019_tikv_metadata::pool_record::{
    PoolCaller, PoolInsert, PoolRecordStore, insert_pool_record,
};
use nv_stx_encoded_store::pool::AttachmentClass;
use nv_stx_errors::{ErrorCode, err, md, pf};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::records::pool::PoolRow;
use nv_stx_mgmt_api::scc::AdoptAnswer;
use nv_stx_types::id::{ClusterId, IdEntropy as _, NodeId, PoolId, PoolKind};

use crate::exec::entropy::OsEntropy;

/// The bound on the adopt's one Pool `0x08` write: below the agent's 4 s SCC receive bound (`cluster_session`
/// `SCC_TIMEOUT`), so storage answers `MD_DEADLINE` (retryable, `POOL.desc` kept) before the agent gives up on the
/// answer.
#[cfg_attr(
    all(feature = "bed-config-source", not(test)),
    allow(dead_code, reason = "a bed build writes no Pool 0x08 record")
)]
pub(crate) const RECORD_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Where an adoption registers its pool (the infrastructure Pool `0x08` record).
pub(crate) trait Register: Send + Sync + 'static {
    /// Inserts `row`'s record if absent, as this process's admitted identity; blocking.
    ///
    /// # Errors
    /// The write's registered code: `MD_CONFLICT` for a differing stored record, `MD_SCOPE_VIOLATION`, the store's
    /// failure class, or `MD_DEADLINE` after [`RECORD_WRITE_TIMEOUT`].
    fn register(&self, row: &PoolRow) -> Result<PoolInsert, ErrorCode>;
}

/// The product's registration: CP-019's `insert_pool_record` over `store` as `caller`, run on `rt` from the SCC
/// connection's thread and bounded by [`RECORD_WRITE_TIMEOUT`].
#[cfg_attr(
    all(feature = "bed-config-source", not(test)),
    allow(dead_code, reason = "a bed build writes no Pool 0x08 record")
)]
pub(crate) struct RecordRegistrar<S> {
    store: Arc<S>,
    caller: PoolCaller,
    rt: tokio::runtime::Handle,
}

#[cfg_attr(
    all(feature = "bed-config-source", not(test)),
    allow(dead_code, reason = "a bed build writes no Pool 0x08 record")
)]
impl<S> RecordRegistrar<S> {
    pub(crate) fn new(store: Arc<S>, caller: PoolCaller, rt: tokio::runtime::Handle) -> Self {
        Self { store, caller, rt }
    }
}

impl<S: PoolRecordStore + 'static> Register for RecordRegistrar<S> {
    fn register(&self, row: &PoolRow) -> Result<PoolInsert, ErrorCode> {
        let write = insert_pool_record(&*self.store, &self.caller, row);
        // the timer is made inside the runtime (the SCC connection's thread is not one): an async block, never a
        // `timeout` built before `block_on` enters
        match self
            .rt
            .block_on(async { tokio::time::timeout(RECORD_WRITE_TIMEOUT, write).await })
        {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(e)) => Err(e.code()),
            Err(_) => Err(md::MD_DEADLINE),
        }
    }
}

/// One adoption of a mount, answered for the SCC (blocking I/O on the connection's thread).
pub(crate) trait Adopt: Send + Sync + 'static {
    /// Adopts the XFS mounted at `mount` whose fs UUID the request names.
    fn adopt(&self, mount: &str, fs_uuid: [u8; 16]) -> AdoptAnswer;
}

/// The pool ID draw `adopt_managed` calls at most once, after every check.
pub(crate) type Draw<'a> = dyn FnMut() -> Result<PoolId, Refusal> + 'a;
/// CP-014's managed adoption over the card's host (tests inject their own).
pub(crate) type Run =
    dyn Fn(&ManagedAdoptRequest, &mut Draw<'_>) -> Result<Adoption, Refusal> + Send + Sync;

/// The node's adopter: its configured pools, its identity, where it registers a pool and the one gate adoptions take.
pub(crate) struct HostAdopter {
    /// The configured `pools`, each in [`mount_path`]'s form (a row that has none is never matched).
    pools: Vec<PathBuf>,
    cluster: [u8; 16],
    node: [u8; 16],
    run: Box<Run>,
    /// The Pool `0x08` writer; `None` in a bed build (module doc, "Bed builds").
    register: Option<Arc<dyn Register>>,
    /// The pool IDs the signed catalog assigns to another node (writer hygiene, ruling (1)).
    foreign_pools: Vec<[u8; 16]>,
    gate: Mutex<()>,
}

impl HostAdopter {
    /// The adopter over the card's `/proc`, `/sys` and udev, for `pools` under `cluster` (zero without a catalog) and
    /// `node`, registering each pool through `register` (`None`: a bed build) and refusing the `foreign_pools` the
    /// catalog assigns to another node.
    pub(crate) fn host(
        pools: &[PathBuf],
        cluster: [u8; 16],
        node: [u8; 16],
        register: Option<Arc<dyn Register>>,
        foreign_pools: Vec<[u8; 16]>,
    ) -> Self {
        Self::with_run(
            pools,
            cluster,
            node,
            Box::new(|req: &ManagedAdoptRequest, draw: &mut Draw<'_>| {
                adopt_managed(req, &HostView::card(), draw)
            }),
        )
        .with_register(register, foreign_pools)
    }

    pub(crate) fn with_run(
        pools: &[PathBuf],
        cluster: [u8; 16],
        node: [u8; 16],
        run: Box<Run>,
    ) -> Self {
        Self {
            pools: pools
                .iter()
                .filter_map(|p| p.to_str().and_then(|s| mount_path(s).ok()))
                .collect(),
            cluster,
            node,
            run,
            register: None,
            foreign_pools: Vec::new(),
            gate: Mutex::new(()),
        }
    }

    /// This adopter registering through `register`, refusing `foreign_pools`.
    pub(crate) fn with_register(
        mut self,
        register: Option<Arc<dyn Register>>,
        foreign_pools: Vec<[u8; 16]>,
    ) -> Self {
        self.register = register;
        self.foreign_pools = foreign_pools;
        self
    }

    /// Registers the pool `adoption` names at `mount` (module doc, "Registration"), under the adoption gate.
    fn register(&self, mount: &Path, node: NodeId, adoption: &Adoption) -> Result<(), ErrorCode> {
        let (pool, fs_uuid, attachment, pool_generation) = match adoption {
            Adoption::Adopted(out) => (
                PoolId::from_bytes(out.pool.pool_id).map_err(|_| pf::PF_IO)?,
                out.pool.fs_uuid,
                out.attachment,
                out.pool.pool_generation,
            ),
            Adoption::AlreadyAdopted {
                pool_id,
                fs_uuid,
                attachment,
                pool_generation,
            } => (*pool_id, *fs_uuid, *attachment, *pool_generation),
        };
        let Some(register) = &self.register else {
            tracing::warn!(
                "storage pool adopt: a bed build has no Pool 0x08 reader; POOL.desc is written and no record is (the \
                 pool opens only from the bed file's rows)"
            );
            return Ok(());
        };
        // ruling (1), writer hygiene: never register a pool the signed catalog assigns to another node
        if self.foreign_pools.contains(pool.as_bytes()) {
            tracing::warn!(
                pool = %pool.to_text(),
                "storage pool adopt: the signed catalog assigns this pool to another node; not registered (MD_SCOPE_VIOLATION)"
            );
            return Err(md::MD_SCOPE_VIOLATION);
        }
        if attachment.class() == AttachmentClass::Unknown {
            tracing::warn!(
                pool = %pool.to_text(),
                "storage pool adopt: discovery cannot classify the attachment, which a Pool 0x08 record must name; POOL.desc is kept and the pool is not registered"
            );
            return Err(pf::PF_ADOPT_DEVICE_EXCLUDED);
        }
        let row = PoolRow {
            pool,
            node,
            mount: mount.to_path_buf(),
            fs_uuid,
            attachment: attachment.class(),
            pool_generation,
        };
        match register.register(&row) {
            Ok(PoolInsert::Inserted) => {
                tracing::info!(pool = %pool.to_text(), "storage pool adopt: the Pool 0x08 record is written; the pool opens at the next storage start");
                Ok(())
            }
            Ok(PoolInsert::AlreadyPresent) => {
                tracing::info!(pool = %pool.to_text(), "storage pool adopt: the pool's Pool 0x08 record is already stored");
                Ok(())
            }
            Err(code) if code == md::MD_CONFLICT => {
                tracing::warn!(
                    pool = %pool.to_text(),
                    err.code = "MD_CONFLICT",
                    "storage pool adopt: the pool's stored Pool 0x08 record differs from POOL.desc's identity (or a racing writer committed first); refused"
                );
                Err(code)
            }
            Err(code) => {
                tracing::warn!(
                    pool = %pool.to_text(),
                    err.code = code.name().unwrap_or("MD_AUTHORITY_UNAVAILABLE"),
                    "storage pool adopt: the Pool 0x08 record is not written; POOL.desc is kept, and a retry of the adopt registers it"
                );
                Err(code)
            }
        }
    }

    fn decide(&self, mount: &str, fs_uuid: [u8; 16]) -> Result<Adoption, ErrorCode> {
        let (Ok(cluster), Ok(node)) = (
            ClusterId::from_bytes(self.cluster),
            NodeId::from_bytes(self.node),
        ) else {
            tracing::warn!("storage pool adopt: no cluster or node identity; refused");
            return Err(err::ERR_FAILED_PREREQUISITE);
        };
        let path = mount_path(mount)?;
        if !self.pools.contains(&path) {
            tracing::warn!(
                "storage pool adopt: the mount is not one of this node's configured pools"
            );
            return Err(pf::PF_ADOPT_MOUNT_REFUSED);
        }
        no_symlink(&path)?;
        let mount = path.to_str().ok_or(pf::PF_ADOPT_MOUNT_REFUSED)?.to_owned();
        let req = ManagedAdoptRequest {
            mount,
            cluster,
            node,
            fs_uuid,
            device_identity_kind: 0,
            device_identity: Vec::new(),
            provisioning_policy_id: policy_id().map_err(|r| r.kind.route_code())?,
        };
        // SEAM-02 INV-DM-24: the pool ID is the storage kernel's, from the OS CSPRNG, drawn only when adopt_managed
        // reaches its first write
        let mut draw = || {
            ids::mint::<Storage, PoolKind>(&mut OsEntropy::new()).map_err(|e| Refusal {
                kind: RefusalKind::RandomFailed,
                detail: format!("PoolId not drawn: {e:?}"),
            })
        };
        let _one = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let adoption = (self.run)(&req, &mut draw).map_err(|r| {
            tracing::warn!(kind = r.kind.as_str(), detail = %r.detail, "storage pool adopt refused");
            r.kind.route_code()
        })?;
        // SEAM-03 INV-MD-05: the record follows the published, verified POOL.desc and names this process's own node
        self.register(&path, node, &adoption)?;
        Ok(adoption)
    }
}

impl Adopt for HostAdopter {
    fn adopt(&self, mount: &str, fs_uuid: [u8; 16]) -> AdoptAnswer {
        match self.decide(mount, fs_uuid) {
            Ok(Adoption::Adopted(out)) => {
                tracing::info!("storage pool adopted");
                AdoptAnswer::Adopted {
                    pool_id: out.pool.pool_id,
                    fs_uuid: out.pool.fs_uuid,
                }
            }
            Ok(Adoption::AlreadyAdopted {
                pool_id, fs_uuid, ..
            }) => {
                tracing::info!("storage pool adopt: the mount already holds this node's pool");
                AdoptAnswer::AlreadyAdopted {
                    pool_id: *pool_id.as_bytes(),
                    fs_uuid,
                }
            }
            Err(code) => AdoptAnswer::Refused {
                code: code.name().unwrap_or("PF_IO").to_owned(),
            },
        }
    }
}

/// The request's mount in its one lexical form: absolute, not `/`, no `.` or `..` segment; repeated and trailing
/// slashes dropped.
///
/// # Errors
/// `PF_ADOPT_MOUNT_REFUSED`.
pub(crate) fn mount_path(mount: &str) -> Result<PathBuf, ErrorCode> {
    let Some(rest) = mount.strip_prefix('/') else {
        return Err(pf::PF_ADOPT_MOUNT_REFUSED);
    };
    let mut out = String::with_capacity(mount.len());
    for seg in rest.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(pf::PF_ADOPT_MOUNT_REFUSED);
        }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        return Err(pf::PF_ADOPT_MOUNT_REFUSED);
    }
    Ok(PathBuf::from(out))
}

/// The path resolves to itself: no component is a symlink (a missing path is refused too).
fn no_symlink(path: &Path) -> Result<(), ErrorCode> {
    match std::fs::canonicalize(path) {
        Ok(real) if real == path => Ok(()),
        Ok(_) => {
            tracing::warn!("storage pool adopt: the mount path goes through a symlink; refused");
            Err(pf::PF_ADOPT_MOUNT_REFUSED)
        }
        Err(e) => {
            tracing::warn!(error = %e, "storage pool adopt: the mount path does not resolve; refused");
            Err(pf::PF_ADOPT_MOUNT_REFUSED)
        }
    }
}

/// 16 random non-zero bytes from the OS CSPRNG.
fn policy_id() -> Result<[u8; 16], Refusal> {
    let mut b = [0u8; 16];
    let failed = |detail: &str| Refusal {
        kind: RefusalKind::RandomFailed,
        detail: detail.to_owned(),
    };
    OsEntropy::new()
        .fill(&mut b)
        .map_err(|_| failed("provisioning policy ID not drawn"))?;
    if b == [0; 16] {
        return Err(failed("provisioning policy ID drawn all-zero"));
    }
    Ok(b)
}

/// Test support shared with the pools' open tests (`pools::tests`): an in-memory Pool `0x08` store and an adoption.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod test_support {
    use std::collections::BTreeMap;

    use nv_stx_cp_014_xfs_store::adopt::AdoptOutcome;
    use nv_stx_cp_019_tikv_metadata::lb_adapter::{PolicySnapshot, PolicyStateStore, ScanPairs};
    use nv_stx_cp_019_tikv_metadata::pool_record::seal_pool_write;
    use nv_stx_encoded_store::pool::{Attachment, MediaClass};
    use nv_stx_format::desc::{ClonePolicy, FlushProfile, PoolDescriptorV1, Qualification};
    use nv_stx_metadata::authority::MdError;

    use super::*;

    /// One map under one lock: a `read_write` is one transaction (run behind the product port's seal), a snapshot a
    /// copy of the map.
    #[derive(Default)]
    pub(crate) struct MemPools {
        pub(crate) rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    }

    impl MemPools {
        pub(crate) fn stored(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
            self.rows.lock().unwrap().clone()
        }
    }

    impl PoolRecordStore for MemPools {
        async fn read_write<T, F>(
            &self,
            caller: &PoolCaller,
            key: Vec<u8>,
            decide: F,
        ) -> Result<T, MdError>
        where
            T: Send,
            F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
        {
            let decide = seal_pool_write(caller, &key, decide)?;
            let mut rows = self.rows.lock().unwrap();
            let (write, answer) = decide(rows.get(&key).map(Vec::as_slice))?;
            if let Some(v) = write {
                rows.insert(key, v);
            }
            Ok(answer)
        }
    }

    pub(crate) struct MemPoolsSnap(BTreeMap<Vec<u8>, Vec<u8>>);

    impl PolicySnapshot for MemPoolsSnap {
        async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
            Ok(self.0.get(&key).cloned())
        }
        async fn scan(
            &mut self,
            start: Vec<u8>,
            end: Vec<u8>,
            limit: u32,
        ) -> Result<ScanPairs, MdError> {
            if start >= end {
                return Ok(Vec::new());
            }
            Ok(self
                .0
                .range(start..end)
                .take(usize::try_from(limit).unwrap())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        }
    }

    impl PolicyStateStore for MemPools {
        type Snapshot = MemPoolsSnap;
        async fn snapshot(&self) -> Result<MemPoolsSnap, MdError> {
            Ok(MemPoolsSnap(self.stored()))
        }
    }

    /// A fresh adoption's answer: `POOL.desc` of `pool` for `cluster` and `node` at generation 1, on an rdma
    /// (host-exported) device.
    pub(crate) fn adopted(
        cluster: [u8; 16],
        node: [u8; 16],
        pool: [u8; 16],
        fs_uuid: [u8; 16],
    ) -> Adoption {
        Adoption::Adopted(AdoptOutcome {
            pool: PoolDescriptorV1 {
                optional_features: 0,
                cluster_id: cluster,
                node_id: node,
                pool_id: pool,
                fs_uuid,
                media_class: MediaClass::Nvme,
                qualification: Qualification::DevelopmentOnly,
                record_alignment: 4096,
                check_block_size: 65536,
                flush_profile: FlushProfile::DevelopmentUnqualified,
                clone_policy: ClonePolicy::ReflinkBannedInCode,
                pool_generation: 1,
                device_identity_kind: 0,
                device_identity: Vec::new(),
                provisioning_policy_id: [0x31; 16],
                descriptor_seq: 1,
                tlvs: Vec::new(),
            },
            allocations: Vec::new(),
            media: MediaClass::Nvme,
            attachment: Attachment::HostExported {
                transport: nv_stx_encoded_store::pool::FabricTransport::Rdma,
            },
            warnings: Vec::new(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use nv_stx_encoded_store::pool::{Attachment, FabricTransport};
    use nv_stx_metadata::records::pool::{decode_pool_record, encode_pool_record};
    use nv_stx_types::ServiceRole;

    use super::test_support::{MemPools, adopted};
    use super::*;

    const CLUSTER: [u8; 16] = [0x21; 16];
    const NODE: [u8; 16] = [0x22; 16];
    const UUID: [u8; 16] = [0x23; 16];

    /// A scratch directory standing in for a mount point, canonical (the tmp dir may itself be a symlink).
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-scc-adopt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    /// The run a test injects: what it was asked, and the answer.
    struct Seen {
        calls: AtomicUsize,
        mounts: Mutex<Vec<ManagedAdoptRequest>>,
    }

    fn adopter(
        pools: &[PathBuf],
        cluster: [u8; 16],
        seen: &Arc<Seen>,
        answer: fn(&mut Draw<'_>) -> Result<Adoption, Refusal>,
    ) -> HostAdopter {
        let s = Arc::clone(seen);
        HostAdopter::with_run(
            pools,
            cluster,
            NODE,
            Box::new(move |req: &ManagedAdoptRequest, draw: &mut Draw<'_>| {
                s.calls.fetch_add(1, Ordering::SeqCst);
                s.mounts.lock().unwrap().push(req.clone());
                answer(draw)
            }),
        )
    }

    fn seen() -> Arc<Seen> {
        Arc::new(Seen {
            calls: AtomicUsize::new(0),
            mounts: Mutex::new(Vec::new()),
        })
    }

    fn already(_: &mut Draw<'_>) -> Result<Adoption, Refusal> {
        Ok(existing(PoolId::from_bytes([0x24; 16]).unwrap(), UUID))
    }

    /// The answer for an existing pool `pool_id` on an rdma (host-exported) device at POOL.desc generation 1.
    fn existing(pool_id: PoolId, fs_uuid: [u8; 16]) -> Adoption {
        Adoption::AlreadyAdopted {
            pool_id,
            fs_uuid,
            attachment: Attachment::HostExported {
                transport: FabricTransport::Rdma,
            },
            pool_generation: 1,
        }
    }

    /// ALLOW: the lexical form drops repeated and trailing slashes. DENY: relative, `/`, `.` and `..` segments.
    #[test]
    fn the_mount_takes_one_lexical_form() {
        assert_eq!(mount_path("/mnt//x/").unwrap(), PathBuf::from("/mnt/x"));
        for bad in [
            "",
            "mnt/x",
            "/",
            "//",
            "/mnt/./x",
            "/mnt/../etc",
            "/mnt/x/..",
            "./x",
        ] {
            assert_eq!(mount_path(bad), Err(pf::PF_ADOPT_MOUNT_REFUSED), "{bad:?}");
        }
    }

    /// ALLOW: a configured mount reaches CP-014 with this process's cluster and node, the request's fs UUID, a random
    /// non-zero policy ID and no device identity; the answer is relayed as is.
    #[test]
    fn a_configured_mount_reaches_cp014_with_this_processs_identity() {
        let m = scratch("ok");
        let s = seen();
        let a = adopter(std::slice::from_ref(&m), CLUSTER, &s, already);
        let answer = a.adopt(&format!("{}/", m.display()), UUID);
        assert_eq!(
            answer,
            AdoptAnswer::AlreadyAdopted {
                pool_id: [0x24; 16],
                fs_uuid: UUID
            }
        );
        let seen = s.mounts.lock().unwrap();
        let r = &seen[0];
        assert_eq!(Path::new(&r.mount), m.as_path());
        assert_eq!(
            (*r.cluster.as_bytes(), *r.node.as_bytes(), r.fs_uuid),
            (CLUSTER, NODE, UUID)
        );
        assert_ne!(r.provisioning_policy_id, [0; 16]);
        assert_eq!((r.device_identity_kind, r.device_identity.len()), (0, 0));
    }

    /// DENY: a mount outside the configured pools, a `..` path that would resolve to one, a symlink to one, a missing
    /// path and a process with no cluster are refused before CP-014 runs.
    #[test]
    fn refusals_before_cp014_never_run_it() {
        let m = scratch("deny");
        let other = scratch("deny-other");
        let link = m.with_file_name(format!("nvstx-scc-adopt-link-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&m, &link).unwrap();
        let s = seen();
        let pools = [m.clone(), link.clone(), m.join("gone")];
        let a = adopter(&pools, CLUSTER, &s, already);
        let refused = |code: ErrorCode| AdoptAnswer::Refused {
            code: code.name().unwrap().to_owned(),
        };
        let mount_refused = refused(pf::PF_ADOPT_MOUNT_REFUSED);
        for mount in [
            other.display().to_string(),
            format!(
                "{}/../{}",
                m.display(),
                m.file_name().unwrap().to_str().unwrap()
            ),
            link.display().to_string(),
            m.join("gone").display().to_string(),
            "relative".to_owned(),
        ] {
            assert_eq!(a.adopt(&mount, UUID), mount_refused, "{mount}");
        }
        let no_cluster = adopter(std::slice::from_ref(&m), [0; 16], &s, already);
        assert_eq!(
            no_cluster.adopt(m.to_str().unwrap(), UUID),
            refused(err::ERR_FAILED_PREREQUISITE)
        );
        assert_eq!(
            s.calls.load(Ordering::SeqCst),
            0,
            "CP-014 ran for a refused mount"
        );
        let _ = std::fs::remove_file(&link);
    }

    /// CP-014's refusals answer their registered codes; a failed draw is PF_IO.
    #[test]
    fn cp014_refusals_answer_their_registered_codes() {
        let m = scratch("codes");
        let s = seen();
        let not_xfs = adopter(std::slice::from_ref(&m), CLUSTER, &s, |_| {
            Err(Refusal {
                kind: RefusalKind::NotXfs,
                detail: String::new(),
            })
        });
        assert_eq!(
            not_xfs.adopt(m.to_str().unwrap(), UUID),
            AdoptAnswer::Refused {
                code: "PF_ADOPT_NOT_XFS".to_owned()
            }
        );
        let draw_failed = adopter(std::slice::from_ref(&m), CLUSTER, &s, |_| {
            Err(Refusal {
                kind: RefusalKind::RandomFailed,
                detail: String::new(),
            })
        });
        assert_eq!(
            draw_failed.adopt(m.to_str().unwrap(), UUID),
            AdoptAnswer::Refused {
                code: "PF_IO".to_owned()
            }
        );
    }

    /// ALLOW: the draw is the storage kernel's PoolId mint: a non-zero ID, one per call.
    #[test]
    fn the_draw_mints_a_pool_id() {
        let m = scratch("mint");
        let s = seen();
        let a = adopter(std::slice::from_ref(&m), CLUSTER, &s, |draw| {
            let first = draw()?;
            assert_ne!(*first.as_bytes(), [0; 16]);
            assert_ne!(draw()?, first, "two draws gave one ID");
            Ok(existing(first, UUID))
        });
        assert!(matches!(
            a.adopt(m.to_str().unwrap(), UUID),
            AdoptAnswer::AlreadyAdopted { .. }
        ));
    }

    /// DENY (exactly one wins): eight concurrent requests for one mount over a run that adopts when no pool is
    /// recorded yet, with a gap between its check and its write: one adoption, seven already adopted, one draw.
    #[test]
    fn concurrent_adopts_of_one_mount_are_one_adoption() {
        static ADOPTED: Mutex<Option<PoolId>> = Mutex::new(None);
        static DRAWS: AtomicUsize = AtomicUsize::new(0);
        let m = scratch("race");
        let s = seen();
        let a = Arc::new(adopter(std::slice::from_ref(&m), CLUSTER, &s, |draw| {
            let recorded = *ADOPTED.lock().unwrap();
            // the gap a second, unserialised adoption would fall into
            std::thread::sleep(Duration::from_millis(20));
            if let Some(pool_id) = recorded {
                return Ok(existing(pool_id, UUID));
            }
            DRAWS.fetch_add(1, Ordering::SeqCst);
            let pool_id = draw()?;
            *ADOPTED.lock().unwrap() = Some(pool_id);
            Ok(existing(pool_id, [0xAD; 16]))
        }));
        let answers: Vec<AdoptAnswer> = (0..8)
            .map(|_| {
                let (a, mount) = (Arc::clone(&a), m.to_str().unwrap().to_owned());
                std::thread::spawn(move || a.adopt(&mount, UUID))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        // the winner is marked by its fs UUID 0xAD.. (the run's stand-in for Adopted, which needs a written pool)
        let winners = answers
            .iter()
            .filter(|x| matches!(x, AdoptAnswer::AlreadyAdopted { fs_uuid, .. } if *fs_uuid == [0xAD; 16]))
            .count();
        assert_eq!(winners, 1, "{answers:?}");
        assert_eq!(DRAWS.load(Ordering::SeqCst), 1);
        let ids: std::collections::BTreeSet<_> = answers
            .iter()
            .map(|x| match x {
                AdoptAnswer::AlreadyAdopted { pool_id, .. } => *pool_id,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(ids.len(), 1, "the answers named more than one pool");
    }

    // ---- q192 G5 PR3 part B: the adopt registers its pool (a Pool 0x08 record) -------------------------------------
    //
    // The oracle is the store's bytes, decoded by the record codec (never the row the adopter built), and the answer.

    const POOL: [u8; 16] = [0x41; 16];

    /// A multi-thread runtime whose handle the adopter's registration blocks on from the test thread (as from an SCC
    /// connection's thread in the product).
    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap()
    }

    fn storage_caller() -> PoolCaller {
        PoolCaller::for_test(ServiceRole::Storage, NodeId::from_bytes(NODE).unwrap())
    }

    /// The row the adopt of `mount` must register for the pool `adopted` names.
    fn expected(mount: &Path) -> PoolRow {
        PoolRow {
            pool: PoolId::from_bytes(POOL).unwrap(),
            node: NodeId::from_bytes(NODE).unwrap(),
            mount: mount.to_path_buf(),
            fs_uuid: UUID,
            attachment: AttachmentClass::HostExported,
            pool_generation: 1,
        }
    }

    /// The rows stored, decoded.
    fn stored_rows(m: &MemPools) -> Vec<PoolRow> {
        m.stored()
            .iter()
            .map(|(k, v)| decode_pool_record(k, v).unwrap())
            .collect()
    }

    /// A registration over `store` that answers `fail` (without writing, or after writing when `after_write`) for its
    /// first `fails` calls, then writes.
    struct Flaky {
        inner: RecordRegistrar<MemPools>,
        fails: AtomicUsize,
        fail: ErrorCode,
        after_write: bool,
    }

    impl Register for Flaky {
        fn register(&self, row: &PoolRow) -> Result<PoolInsert, ErrorCode> {
            let failing = self
                .fails
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if !failing {
                return self.inner.register(row);
            }
            if self.after_write {
                self.inner.register(row)?;
            }
            Err(self.fail)
        }
    }

    /// The adopter over `mount` whose run answers `answers[i]` on its i-th call (the last one after), registering
    /// through `register`, with `foreign` the catalog's pools of other nodes.
    fn registering(
        mount: &Path,
        answers: &[fn() -> Adoption],
        register: Option<Arc<dyn Register>>,
        foreign: Vec<[u8; 16]>,
    ) -> HostAdopter {
        let answers = answers.to_vec();
        let calls = AtomicUsize::new(0);
        HostAdopter::with_run(
            &[mount.to_path_buf()],
            CLUSTER,
            NODE,
            Box::new(move |_: &ManagedAdoptRequest, _: &mut Draw<'_>| {
                let i = calls.fetch_add(1, Ordering::SeqCst);
                Ok(answers[i.min(answers.len() - 1)]())
            }),
        )
        .with_register(register, foreign)
    }

    fn fresh() -> Adoption {
        adopted(CLUSTER, NODE, POOL, UUID)
    }

    fn found() -> Adoption {
        existing(PoolId::from_bytes(POOL).unwrap(), UUID)
    }

    fn adopted_answer() -> AdoptAnswer {
        AdoptAnswer::Adopted {
            pool_id: POOL,
            fs_uuid: UUID,
        }
    }

    fn already_answer() -> AdoptAnswer {
        AdoptAnswer::AlreadyAdopted {
            pool_id: POOL,
            fs_uuid: UUID,
        }
    }

    fn refused(code: &str) -> AdoptAnswer {
        AdoptAnswer::Refused {
            code: code.to_owned(),
        }
    }

    /// ALLOW: an adoption that published POOL.desc writes the pool's Pool 0x08 record as storage's identity, naming
    /// the descriptor's identity, the mount and the observed attachment. ALLOW: a re-adopt of that pool is a no-op
    /// (AlreadyPresent): the same answer as before, the stored bytes unchanged.
    #[test]
    fn q192b_allow_the_adopt_writes_the_record_and_a_readopt_is_a_noop() {
        let m = scratch("rec-write");
        let rt = rt();
        let store = Arc::new(MemPools::default());
        let reg = RecordRegistrar::new(Arc::clone(&store), storage_caller(), rt.handle().clone());
        let a = registering(&m, &[fresh, found], Some(Arc::new(reg)), Vec::new());
        assert_eq!(a.adopt(m.to_str().unwrap(), UUID), adopted_answer());
        assert_eq!(stored_rows(&store), vec![expected(&m)]);
        let before = store.stored();
        assert_eq!(a.adopt(m.to_str().unwrap(), UUID), already_answer());
        assert_eq!(store.stored(), before, "a re-adopt wrote");
    }

    /// DENY: a re-adopt whose stored record differs from POOL.desc's identity (any one field) is MD_CONFLICT, never
    /// a 200 (no Adopted or AlreadyAdopted answer), and the stored record is never overwritten.
    #[test]
    fn q192b_deny_a_differing_readopt_record_is_md_conflict() {
        let m = scratch("rec-conflict");
        let rt = rt();
        for differing in [
            PoolRow {
                mount: PathBuf::from("/pools/elsewhere"),
                ..expected(&m)
            },
            PoolRow {
                pool_generation: 2,
                ..expected(&m)
            },
            PoolRow {
                attachment: AttachmentClass::DpuPcie,
                ..expected(&m)
            },
        ] {
            let store = Arc::new(MemPools::default());
            let (k, v) = encode_pool_record(&differing).unwrap();
            store.rows.lock().unwrap().insert(k, v);
            let before = store.stored();
            let reg =
                RecordRegistrar::new(Arc::clone(&store), storage_caller(), rt.handle().clone());
            let a = registering(&m, &[found], Some(Arc::new(reg)), Vec::new());
            assert_eq!(
                a.adopt(m.to_str().unwrap(), UUID),
                refused("MD_CONFLICT"),
                "{differing:?}"
            );
            assert_eq!(store.stored(), before, "overwritten for {differing:?}");
        }
    }

    /// ALLOW: a crash between POOL.desc and the record heals on retry. A failed write (nothing stored) and an unknown
    /// one (stored, answer lost) answer their retryable code, never a 200, with POOL.desc kept; the retry finds the
    /// pool (AlreadyAdopted), inserts (or finds its record, AlreadyPresent) and answers AlreadyAdopted, which the
    /// agent turns into its 200 under the journalled intent. A crash after POOL.desc with no write at all heals the
    /// same way.
    #[test]
    fn q192b_allow_a_crash_between_pool_desc_and_the_record_heals_on_retry() {
        let m = scratch("rec-heal");
        let rt = rt();
        for (fail, after_write) in [
            (md::MD_QUORUM_UNAVAILABLE, false),
            (md::MD_AMBIGUOUS_COMMIT, true),
            (md::MD_DEADLINE, false),
        ] {
            let store = Arc::new(MemPools::default());
            let flaky = Flaky {
                inner: RecordRegistrar::new(
                    Arc::clone(&store),
                    storage_caller(),
                    rt.handle().clone(),
                ),
                fails: AtomicUsize::new(1),
                fail,
                after_write,
            };
            let a = registering(&m, &[fresh, found], Some(Arc::new(flaky)), Vec::new());
            let first = a.adopt(m.to_str().unwrap(), UUID);
            assert_eq!(first, refused(fail.name().unwrap()), "{fail:?}");
            assert_eq!(stored_rows(&store).len(), usize::from(after_write));
            assert_eq!(
                a.adopt(m.to_str().unwrap(), UUID),
                already_answer(),
                "{fail:?}"
            );
            assert_eq!(stored_rows(&store), vec![expected(&m)], "{fail:?}");
        }
        // the crash with no write at all: the pool is found, and its record is inserted
        let store = Arc::new(MemPools::default());
        let reg = RecordRegistrar::new(Arc::clone(&store), storage_caller(), rt.handle().clone());
        let a = registering(&m, &[found], Some(Arc::new(reg)), Vec::new());
        assert_eq!(a.adopt(m.to_str().unwrap(), UUID), already_answer());
        assert_eq!(stored_rows(&store), vec![expected(&m)]);
    }

    /// DENY (writer hygiene, ruling (1)): a pool ID the signed catalog assigns to another node is never registered
    /// (MD_SCOPE_VIOLATION, nothing stored). ALLOW (PRESERVE): the same adoption with that pool not in the catalog's
    /// other-node rows is registered.
    #[test]
    fn q192b_deny_a_pool_the_catalog_gives_another_node_is_not_registered() {
        let m = scratch("rec-foreign");
        let rt = rt();
        let store = Arc::new(MemPools::default());
        let reg: Arc<dyn Register> = Arc::new(RecordRegistrar::new(
            Arc::clone(&store),
            storage_caller(),
            rt.handle().clone(),
        ));
        let a = registering(&m, &[found], Some(Arc::clone(&reg)), vec![POOL]);
        assert_eq!(
            a.adopt(m.to_str().unwrap(), UUID),
            refused("MD_SCOPE_VIOLATION")
        );
        assert!(store.stored().is_empty());
        let a = registering(&m, &[found], Some(reg), vec![[0x99; 16]]);
        assert_eq!(a.adopt(m.to_str().unwrap(), UUID), already_answer());
        assert_eq!(stored_rows(&store), vec![expected(&m)]);
    }

    /// DENY: an observed attachment of `unknown` cannot be named by a record: PF_ADOPT_DEVICE_EXCLUDED, nothing
    /// stored. DENY: a registration as a non-storage identity is refused by the port (MD_SCOPE_VIOLATION).
    #[test]
    fn q192b_deny_an_unknown_attachment_or_a_non_storage_identity_registers_nothing() {
        let m = scratch("rec-unknown");
        let rt = rt();
        let store = Arc::new(MemPools::default());
        let reg = RecordRegistrar::new(Arc::clone(&store), storage_caller(), rt.handle().clone());
        fn unknown() -> Adoption {
            Adoption::AlreadyAdopted {
                pool_id: PoolId::from_bytes(POOL).unwrap(),
                fs_uuid: UUID,
                attachment: Attachment::Unknown,
                pool_generation: 1,
            }
        }
        let a = registering(&m, &[unknown], Some(Arc::new(reg)), Vec::new());
        assert_eq!(
            a.adopt(m.to_str().unwrap(), UUID),
            refused("PF_ADOPT_DEVICE_EXCLUDED")
        );
        let lb = PoolCaller::for_test(ServiceRole::Lb, NodeId::from_bytes(NODE).unwrap());
        let reg = RecordRegistrar::new(Arc::clone(&store), lb, rt.handle().clone());
        let a = registering(&m, &[found], Some(Arc::new(reg)), Vec::new());
        assert_eq!(
            a.adopt(m.to_str().unwrap(), UUID),
            refused("MD_SCOPE_VIOLATION")
        );
        assert!(store.stored().is_empty());
    }

    /// A bed build (no registration): POOL.desc's answer stands, no record is written, and one WARN says so.
    #[test]
    fn q192b_a_bed_build_answers_without_a_record_and_warns_once() {
        #[derive(Clone, Default)]
        struct Log(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let m = scratch("rec-bed");
        let a = registering(&m, &[fresh], None, Vec::new());
        let log = Log::default();
        let w = log.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let answer = tracing::subscriber::with_default(sub, || a.adopt(m.to_str().unwrap(), UUID));
        assert_eq!(answer, adopted_answer());
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("no Pool 0x08 reader"), "{text}");
    }
}
