//! S2.7 (SEAM-16 OD-EXT-04 (a), values ruled by the SEAM-19 owner): the lb's worker template and nested slice carry the
//! ruled values, and the template differs from storage's `nvstx-worker@.service` only where the ruling says.
//! The oracle is the ruling's list (PartOf the lb, the nested slice, 64 MiB per worker, 256 MiB for the slice), never the
//! files' own text; the storage template is read as the second source for every other line.
//!
//! DENY: no [Install], no capability, no privilege, no network; the slice is a child of nvstx-data-workers.slice by name.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::Path;

fn read(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging")
        .join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

/// The unit's directive lines (no comment, no blank).
fn directives(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_lb_template_is_storages_with_the_ruled_differences_only() {
    let lb = directives(&read("lb/systemd/nvstx-lbworker@.service"));
    let storage = directives(&read("storage/systemd/nvstx-worker@.service"));
    // the ruled differences, storage line -> lb line
    let swap = |l: &str| -> String {
        match l {
            "Description=nv-stx plugin/preview worker, uid %i" => {
                "Description=nv-stx lb plugin worker, uid %i".into()
            }
            "PartOf=nv-stx-storage.service" => "PartOf=nv-stx-lb.service".into(),
            "After=nv-stx-storage.service" => "After=nv-stx-lb.service".into(),
            "Slice=nvstx-data-workers.slice" => "Slice=nvstx-data-workers-lb.slice".into(),
            "MemoryMax=256M" => "MemoryMax=64M".into(),
            // the lb's own socket, bound at the launcher's fixed path inside the unit
            "BindPaths=/run/nv-stx/workers/%i.sock" => {
                "BindPaths=/run/nv-stx/lbworkers/%i.sock:/run/nv-stx/workers/%i.sock".into()
            }
            other => other
                .replace("/roles/storage/", "/roles/lb/")
                .replace("/run/nv-stx/workers/", "/run/nv-stx/lbworkers/"),
        }
    };
    let expected: Vec<String> = storage.iter().map(|l| swap(l)).collect();
    assert_eq!(lb, expected);
    // DENY: the security lines are present, and nothing enables an instance
    for must in [
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "PrivateNetwork=yes",
        "Restart=no",
        "MemoryMax=64M",
        "PartOf=nv-stx-lb.service",
        "Slice=nvstx-data-workers-lb.slice",
    ] {
        assert!(lb.iter().any(|l| l == must), "{must} missing");
    }
    assert!(!lb.iter().any(|l| l == "[Install]"), "no [Install]");
    assert!(
        !lb.iter().any(|l| l.contains("roles/storage")),
        "the lb's own launcher"
    );
}

/// The lb's broker-socket directory exists by deployment, never by hand: the release's tmpfiles fragment creates
/// exactly `/run/nv-stx/lbworkers`, owned by the lb's account, 0711 (R-21), and it is the directory the template binds
/// from.
#[test]
fn the_lb_release_creates_its_worker_socket_directory() {
    let lines = directives(&read("lb/tmpfiles.d/nv-stx-lb.conf"));
    let fields: Vec<Vec<&str>> = lines
        .iter()
        .map(|l| l.split_whitespace().collect())
        .collect();
    // the release's other directories are ct_dep_lb_role_unit's; here, exactly one row names the socket directory
    let rows: Vec<&Vec<&str>> = fields
        .iter()
        .filter(|f| f.get(1) == Some(&"/run/nv-stx/lbworkers"))
        .collect();
    assert_eq!(
        rows,
        [&vec![
            "d",
            "/run/nv-stx/lbworkers",
            "0711",
            "nvstx-lb",
            "nvstx-lb",
            "-"
        ]]
    );
    let unit = directives(&read("lb/systemd/nvstx-lbworker@.service"));
    assert!(
        unit.iter()
            .any(|l| l.starts_with("BindPaths=/run/nv-stx/lbworkers/%i.sock:")),
        "the template binds from the created directory"
    );
}

#[test]
fn the_lb_slice_is_nested_and_bounded_at_256_mib() {
    let s = directives(&read("lb/systemd/nvstx-data-workers-lb.slice"));
    assert!(s.iter().any(|l| l == "[Slice]"));
    assert!(s.iter().any(|l| l == "MemoryMax=256M"), "{s:?}");
    assert!(s.iter().any(|l| l == "MemorySwapMax=0"), "{s:?}");
}
