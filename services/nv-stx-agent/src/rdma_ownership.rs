//! The node's RDMA ownership records and the claims storage gets from them (S4.13 task 5, WP-D3-13; SEAM-26 §3.8,
//! §3.28; SEAM-09 `RdmaDeviceReport.ownership`).
//!
//! - **Inventory.** The node's RDMA functions are the PCI addresses its kernel lists: for each entry of
//!   `<root>/sys/class/infiniband`, the base name of its `device` link (`0000:03:00.0`). Generic Linux inventory: no
//!   vendor name is matched. A name that is not a canonical lower-case `dddd:bb:dd.f` is skipped with one `warn!`; no
//!   class directory is no function. At most [`MAX_ENTRIES`] entries are read.
//! - **Seeding, development mode only.** Beside the M0 baseline, a node in development mode starts with
//!   `nv_stx_platform::ownership::development_rdma_baseline` of those functions (§3.28's fsp01 mapping: each function
//!   platform-owned with `Use` delegated to nv-stx; its RDMA queue budget platform-owned with `Observe` delegated, so no
//!   `Allocate` until the read-only check of §3.28). A production node seeds none: the administrator's assignment route
//!   is owed, and nothing is assumed without it. The mode is the one at agent start.
//! - **Claims.** At each storage launch [`ClaimSource::claims`] lists every `network-function` record whose `Use` the
//!   guard grants nv-stx now, as a `ResourceOwnerRef` on this node: the admitted-native document carries them to
//!   storage, where CP-015 reports and enforces them.

use std::path::Path;
use std::sync::Arc;

use nv_stx_config::admitted_native::MAX_RDMA_CLAIMS;
use nv_stx_platform::ownership::{
    ActorRef, OwnerId, OwnershipGuard as _, PlatformResourceKind, RegistryGuard, ResourceAction,
    ResourceOwnershipRecord, development_rdma_baseline, m0_baseline,
};
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{ResourceOwnerRef, Selector};

/// The kernel's RDMA device class, relative to the probed root.
const INFINIBAND_CLASS: &str = "sys/class/infiniband";
/// The most class entries read; the rest are ignored with a `warn!`.
pub(crate) const MAX_ENTRIES: usize = 64;

/// The PCI addresses of the RDMA functions under `root` (module docs, "Inventory"), sorted, each once.
pub(crate) fn rdma_functions(root: &Path) -> Vec<String> {
    let class = root.join(INFINIBAND_CLASS);
    let entries = match std::fs::read_dir(&class) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "rdma ownership: the RDMA device class is unreadable; no RDMA function is recorded");
            return Vec::new();
        }
    };
    let mut out = std::collections::BTreeSet::new();
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            tracing::warn!(
                max = MAX_ENTRIES,
                "rdma ownership: more RDMA devices than the bound; the rest are not recorded"
            );
            break;
        }
        let Ok(entry) = entry else { continue };
        let device = entry.file_name();
        let target = std::fs::read_link(entry.path().join("device")).ok();
        let bdf = target
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .filter(|b| canonical_bdf(b));
        match bdf {
            Some(b) => {
                out.insert(b.to_owned());
            }
            None => tracing::warn!(
                device = %device.to_string_lossy(),
                "rdma ownership: the RDMA device's function is not a canonical PCI address; it is not recorded"
            ),
        }
    }
    out.into_iter().collect()
}

/// Whether `b` is a canonical lower-case PCI address `dddd:bb:dd.f` (the SEAM-26 §3.2 `fn/` selector body).
fn canonical_bdf(b: &str) -> bool {
    Selector::parse(&format!("fn/{b}")).is_ok()
}

/// The records the registry starts with (module docs, "Seeding"): the M0 baseline, plus the development RDMA records
/// of the functions under `root` when `development`.
pub(crate) fn initial_records(root: &Path, development: bool) -> Vec<ResourceOwnershipRecord> {
    let mut records = m0_baseline();
    if development {
        let functions = rdma_functions(root);
        records.extend(development_rdma_baseline(
            functions.iter().map(String::as_str),
        ));
    }
    records
}

/// The registry and the node the claims are made on (module docs, "Claims").
#[derive(Clone)]
pub(crate) struct ClaimSource {
    pub(crate) guard: Arc<RegistryGuard>,
    pub(crate) node: NodeId,
}

impl ClaimSource {
    /// Every `network-function` record whose `Use` the guard grants nv-stx now, as `ResourceOwnerRef`s, at most
    /// [`MAX_RDMA_CLAIMS`] (in the registry's order; the rest are dropped with a `warn!`).
    pub(crate) fn claims(&self) -> Vec<ResourceOwnerRef> {
        let nvstx = ActorRef {
            owner: OwnerId::NVSTX,
        };
        let snapshot = self.guard.snapshot();
        let mut out: Vec<ResourceOwnerRef> = snapshot
            .records
            .iter()
            .filter(|r| r.kind == PlatformResourceKind::NetworkFunction)
            .filter_map(|r| {
                // SEAM-26 INV-NVP-02: a claim is a Use the guard grants now, at the record's current generation
                self.guard
                    .check(&nvstx, r.kind, &r.resource, ResourceAction::Use)
                    .ok()?
                    .owner_ref(self.node)
                    .ok()
            })
            .collect();
        if out.len() > MAX_RDMA_CLAIMS {
            tracing::warn!(
                claims = out.len(),
                max = MAX_RDMA_CLAIMS,
                "rdma ownership: more claimed functions than the document holds; the rest are not passed to storage"
            );
            out.truncate(MAX_RDMA_CLAIMS);
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use nv_stx_platform::ownership::{DelegatedRights, Registry, ResourceId};
    use std::path::PathBuf;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A fake root whose `sys/class/infiniband/<dev>/device` links to `../../../devices/pci0000:00/<target>`.
    fn sysfs(tag: &str, devices: &[(&str, &str)]) -> Tmp {
        let root = std::env::temp_dir().join(format!("nvstx-s413t5-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (dev, target) in devices {
            let d = root.join(INFINIBAND_CLASS).join(dev);
            std::fs::create_dir_all(&d).unwrap();
            std::os::unix::fs::symlink(
                format!("../../../devices/pci0000:00/{target}"),
                d.join("device"),
            )
            .unwrap();
        }
        std::fs::create_dir_all(&root).unwrap();
        Tmp(root)
    }

    fn node() -> NodeId {
        NodeId::from_bytes([7; 16]).unwrap()
    }

    /// The inventory: each function's PCI address once, sorted; a link whose base name is not a canonical address
    /// (upper-case hex, a short form, a netdev-like name) and an entry without a link are skipped; no class directory
    /// is no function.
    #[test]
    fn s413_the_inventory_reads_canonical_pci_addresses_only() {
        let t = sysfs(
            "inv",
            &[
                ("dev_b", "0000:03:00.1"),
                ("dev_a", "0000:03:00.0"),
                ("dev_c", "0000:03:00.0"),
                ("dev_upper", "0000:0A:00.0"),
                ("dev_short", "03:00.0"),
                ("dev_name", "eth0"),
            ],
        );
        std::fs::create_dir_all(t.0.join(INFINIBAND_CLASS).join("dev_nolink")).unwrap();
        assert_eq!(rdma_functions(&t.0), ["0000:03:00.0", "0000:03:00.1"]);
        let empty = sysfs("none", &[]);
        assert!(rdma_functions(&empty.0).is_empty());
    }

    /// DENY and ALLOW (S4.13 task 5, §3.28): a development node seeds a function record and a queue record per
    /// inventoried function beside the M0 baseline; a production node seeds none over the same tree.
    #[test]
    fn s413_only_a_development_node_seeds_rdma_records() {
        let t = sysfs("seed", &[("dev_a", "0000:03:00.0"), ("dev_x", "junk")]);
        let prod = initial_records(&t.0, false);
        assert_eq!(prod, m0_baseline(), "production: the M0 baseline only");
        let dev = initial_records(&t.0, true);
        let got: Vec<_> = dev
            .iter()
            .map(|r| (r.kind.name(), r.resource.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("clock-servo", "system"),
                ("network-function", "fn/0000:03:00.0"),
                ("queue-allocation", "q/fn/0000:03:00.0/rdma"),
            ]
        );
    }

    /// ALLOW: a function whose `Use` is delegated to nv-stx (the development baseline), and one nv-stx owns, are
    /// claims at their generation and delegation; DENY: a function with only `Observe` delegated, a revoked
    /// delegation, and a queue record are not.
    #[test]
    fn s413_claims_are_the_functions_nvstx_may_use() {
        let guard = Arc::new(RegistryGuard::new(Registry::with_records(
            development_rdma_baseline(["0000:03:00.0", "0000:03:00.1", "0000:04:00.0"]),
        )));
        let fid = |b: &str| ResourceId::new(&format!("fn/{b}")).unwrap();
        guard.update(|r| {
            // 03:00.1: only observed
            r.revoke(
                PlatformResourceKind::NetworkFunction,
                &fid("0000:03:00.1"),
                OwnerId::PLATFORM_OS,
                OwnerId::NVSTX,
            )
            .unwrap();
            r.release_delegation(
                PlatformResourceKind::NetworkFunction,
                &fid("0000:03:00.1"),
                OwnerId::NVSTX,
                true,
            )
            .unwrap();
            r.delegate(
                PlatformResourceKind::NetworkFunction,
                &fid("0000:03:00.1"),
                OwnerId::PLATFORM_OS,
                OwnerId::NVSTX,
                DelegatedRights::Observe,
            )
            .unwrap();
            // 04:00.0: revoked, still draining
            r.revoke(
                PlatformResourceKind::NetworkFunction,
                &fid("0000:04:00.0"),
                OwnerId::PLATFORM_OS,
                OwnerId::NVSTX,
            )
            .unwrap();
            // 05:00.0: nv-stx's own
            r.assign(
                PlatformResourceKind::NetworkFunction,
                &fid("0000:05:00.0"),
                OwnerId::NVSTX,
            )
            .unwrap();
        });
        let claims = ClaimSource {
            guard: Arc::clone(&guard),
            node: node(),
        }
        .claims();
        let got: Vec<_> = claims
            .iter()
            .map(|c| (c.resource.selector.as_str(), c.owner.get(), c.delegation))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "fn/0000:03:00.0",
                    3,
                    Some((nv_stx_types::platform::DelegationId(1), 1))
                ),
                ("fn/0000:05:00.0", 1, None),
            ]
        );
        assert!(claims.iter().all(|c| c.resource.node == node()));
        // no RDMA record: no claim
        let empty = ClaimSource {
            guard: Arc::new(RegistryGuard::new(Registry::with_records(m0_baseline()))),
            node: node(),
        };
        assert!(empty.claims().is_empty());
    }
}
