//! Test fixture shared by GET's and CP-017's tests: the pages of a multi-page ASSEMBLY manifest (SEAM-04 §3.13), the
//! form a Complete of more than 509 parts publishes. No I/O: each caller writes the pages with its own metadata double.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // test module; SEAM-01 §3.11

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, InteriorEntry, ManifestPageV1, PartEntry, encode_manifest_page,
};

/// The pages of one manifest.
pub(crate) struct PagedAssembly {
    /// Every page with its number; the root is page 0.
    pub(crate) pages: Vec<(u32, Vec<u8>)>,
    /// The root page's bytes (also in `pages`).
    pub(crate) root: Vec<u8>,
    /// The level-0 ASSEMBLY pages' bytes, in object order.
    pub(crate) level0: Vec<Vec<u8>>,
    /// The version's `page_count` (every page, the root included).
    pub(crate) page_count: u32,
    /// The root's level.
    pub(crate) root_level: u8,
}

/// SHA-256 of `b`.
pub(crate) fn sha(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

/// `parts` (contiguous from offset 0) as level-0 ASSEMBLY pages of at most `per_page` part entries, then interior
/// pages of at most `per_page` entries, level by level, until one interior page is left: the root, page 0. The other
/// pages are numbered 1.. in the order they are built (level 0 first). With `per_page` 509 and 600 parts this is two
/// level-0 pages under a level-1 root (`page_count` 3); a smaller `per_page` gives a deeper tree.
pub(crate) fn paged_assembly(
    manifest: [u8; 16],
    tenant: [u8; 16],
    namespace: [u8; 16],
    parts: &[PartEntry],
    per_page: usize,
) -> PagedAssembly {
    let len = parts.last().map_or(0, |p| p.logical_end);
    let page = |level: u8, root: bool, number: u32, lo: u64, hi: u64, entries| {
        encode_manifest_page(
            &ManifestPageV1 {
                page_level: level,
                root,
                assembly: true,
                manifest_id: manifest,
                page_number: number,
                logical_start: lo,
                logical_end: hi,
                object_logical_length: len,
                tenant_id: tenant,
                namespace_id: namespace,
                entries,
                auth_tag: None,
            },
            AuthTagPolicy::Absent,
        )
        .unwrap()
    };
    let mut pages = Vec::new();
    let mut level0 = Vec::new();
    let mut up = Vec::new();
    let mut next = 1u32;
    for chunk in parts.chunks(per_page) {
        let (lo, hi) = (chunk[0].logical_start, chunk[chunk.len() - 1].logical_end);
        let bytes = page(0, false, next, lo, hi, Entries::Part(chunk.to_vec()));
        up.push(InteriorEntry {
            child_page_number: next,
            logical_start: lo,
            logical_end: hi,
            child_sha256: sha(&bytes),
        });
        pages.push((next, bytes.clone()));
        level0.push(bytes);
        next += 1;
    }
    let mut level = 1u8;
    while up.len() > per_page {
        let mut above = Vec::new();
        for chunk in up.chunks(per_page) {
            let (lo, hi) = (chunk[0].logical_start, chunk[chunk.len() - 1].logical_end);
            let bytes = page(
                level,
                false,
                next,
                lo,
                hi,
                Entries::Interior(chunk.to_vec()),
            );
            above.push(InteriorEntry {
                child_page_number: next,
                logical_start: lo,
                logical_end: hi,
                child_sha256: sha(&bytes),
            });
            pages.push((next, bytes));
            next += 1;
        }
        up = above;
        level += 1;
    }
    let root = page(level, true, 0, 0, len, Entries::Interior(up));
    pages.push((0, root.clone()));
    PagedAssembly {
        pages,
        root,
        level0,
        page_count: next,
        root_level: level,
    }
}
