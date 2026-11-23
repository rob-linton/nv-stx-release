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

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use nv_stx_cp_014_xfs_store::adopt::{
    Adoption, HostView, ManagedAdoptRequest, Refusal, RefusalKind, adopt_managed,
};
use nv_stx_errors::{ErrorCode, err, pf};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_mgmt_api::scc::AdoptAnswer;
use nv_stx_types::id::{ClusterId, IdEntropy as _, NodeId, PoolId, PoolKind};

use crate::exec::entropy::OsEntropy;

/// One adoption of a mount, answered for the SCC (blocking I/O on the connection's thread).
pub(crate) trait Adopt: Send + Sync + 'static {
    /// Adopts the XFS mounted at `mount` whose fs UUID the request names.
    fn adopt(&self, mount: &str, fs_uuid: [u8; 16]) -> AdoptAnswer;
}

/// The pool ID draw `adopt_managed` calls at most once, after every check.
type Draw<'a> = dyn FnMut() -> Result<PoolId, Refusal> + 'a;
/// CP-014's managed adoption over the card's host (tests inject their own).
type Run = dyn Fn(&ManagedAdoptRequest, &mut Draw<'_>) -> Result<Adoption, Refusal> + Send + Sync;

/// The node's adopter: its configured pools, its identity and the one gate adoptions take.
pub(crate) struct HostAdopter {
    /// The configured `pools`, each in [`mount_path`]'s form (a row that has none is never matched).
    pools: Vec<PathBuf>,
    cluster: [u8; 16],
    node: [u8; 16],
    run: Box<Run>,
    gate: Mutex<()>,
}

impl HostAdopter {
    /// The adopter over the card's `/proc`, `/sys` and udev, for `pools` under `cluster` (zero without a catalog) and
    /// `node`.
    pub(crate) fn host(pools: &[PathBuf], cluster: [u8; 16], node: [u8; 16]) -> Self {
        Self::with_run(
            pools,
            cluster,
            node,
            Box::new(|req: &ManagedAdoptRequest, draw: &mut Draw<'_>| {
                adopt_managed(req, &HostView::card(), draw)
            }),
        )
    }

    fn with_run(pools: &[PathBuf], cluster: [u8; 16], node: [u8; 16], run: Box<Run>) -> Self {
        Self {
            pools: pools
                .iter()
                .filter_map(|p| p.to_str().and_then(|s| mount_path(s).ok()))
                .collect(),
            cluster,
            node,
            run,
            gate: Mutex::new(()),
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
        (self.run)(&req, &mut draw).map_err(|r| {
            tracing::warn!(kind = r.kind.as_str(), detail = %r.detail, "storage pool adopt refused");
            r.kind.route_code()
        })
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
            Ok(Adoption::AlreadyAdopted { pool_id, fs_uuid }) => {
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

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
        Ok(Adoption::AlreadyAdopted {
            pool_id: PoolId::from_bytes([0x24; 16]).unwrap(),
            fs_uuid: UUID,
        })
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
            Ok(Adoption::AlreadyAdopted {
                pool_id: first,
                fs_uuid: UUID,
            })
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
                return Ok(Adoption::AlreadyAdopted {
                    pool_id,
                    fs_uuid: UUID,
                });
            }
            DRAWS.fetch_add(1, Ordering::SeqCst);
            let pool_id = draw()?;
            *ADOPTED.lock().unwrap() = Some(pool_id);
            Ok(Adoption::AlreadyAdopted {
                pool_id,
                fs_uuid: [0xAD; 16],
            })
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
}
