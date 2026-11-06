//! The bounded descent of a multi-page manifest (SEAM-04 §3.13), without I/O.
//!
//! A manifest whose root is a page of interior entries (`page_count` > 1) names its other pages by number, range and
//! SHA-256. [`Descent`] walks it depth-first in object order. It says which child page to read next
//! ([`Next::Fetch`]), and the caller reads `ManifestPageKey { manifest, page }` with its own handle: a GET's
//! `ReadSnapshot`, or reclaim's `GuardedTxn`. The caller then passes the bytes back through [`Descent::child`], which
//! checks them with SEAM-04 `verify_child` (the parent's `child_sha256`, owner, a level exactly one lower, page number,
//! manifest, ASSEMBLY flag and range) before anything interprets them. Each level-0 page (a leaf page, or an ASSEMBLY
//! page of part entries) is handed out once through [`Descent::take_level0`].
//!
//! The bound: levels strictly decrease along the chain, so the stack is never deeper than the root's level, and no
//! cycle can be followed. A child page number outside `1..page_count` is refused. With a range, only children that
//! overlap it are read: a GET of one page's bytes never reads its neighbours.

use nv_stx_format::FormatError;
use nv_stx_format::manifest::{AuthTagPolicy, Entries, ManifestPageV1, verify_child};
use nv_stx_format::segment::Sha256;

/// Why a descent stopped.
#[derive(Debug)]
pub(crate) enum WalkError {
    /// The manifest's shape disagrees with its root: a level-0 root with `page_count` other than 1 (or an interior
    /// root with 1), a `page_count` of 0, or a child page number outside `1..page_count`.
    Mismatch,
    /// A child page failed SEAM-04's checks (digest, decode, owner, level, number or range).
    Format(FormatError),
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Read this page of the manifest and pass its bytes to [`Descent::child`].
    Fetch(u32),
    /// Every page the range needs has been handed out.
    Done,
}

/// A depth-first walk of one manifest from its verified root page.
pub(crate) struct Descent {
    /// The interior pages on the current path, each with the index of its next entry to consider.
    frames: Vec<(ManifestPageV1, usize)>,
    page_count: u32,
    /// The range `[lo, hi)` a child must overlap (object offsets).
    lo: u64,
    hi: u64,
    /// The level-0 page reached last, until the caller takes it.
    ready: Option<ManifestPageV1>,
    /// The interior entry whose child [`Next::Fetch`] asked for.
    pending: Option<usize>,
}

impl Descent {
    /// A descent from `root` (already checked by `verify_root` and against its version), whose version records
    /// `page_count` pages. With `range` `[lo, hi)`, only pages that overlap it are visited; `None` visits them all.
    pub(crate) fn new(
        root: ManifestPageV1,
        page_count: u32,
        range: Option<(u64, u64)>,
    ) -> Result<Self, WalkError> {
        // SEAM-04 INV-PF-33: `page_count` counts the root (§3.13); a level-0 root is the whole manifest, an interior
        // root is not
        if page_count == 0 || (root.page_level == 0) != (page_count == 1) {
            return Err(WalkError::Mismatch);
        }
        let (lo, hi) = range.unwrap_or((0, u64::MAX));
        let mut d = Descent {
            frames: Vec::new(),
            page_count,
            lo,
            hi,
            ready: None,
            pending: None,
        };
        d.place(root);
        Ok(d)
    }

    fn place(&mut self, page: ManifestPageV1) {
        if matches!(page.entries, Entries::Interior(_)) {
            self.frames.push((page, 0));
        } else {
            self.ready = Some(page);
        }
    }

    /// The level-0 page reached last, once.
    pub(crate) fn take_level0(&mut self) -> Option<ManifestPageV1> {
        self.ready.take()
    }

    /// The next child page to read, or [`Next::Done`]. Call [`Descent::take_level0`] first: a level-0 page not taken
    /// is replaced by the next one.
    pub(crate) fn next(&mut self) -> Result<Next, WalkError> {
        loop {
            let Some((parent, at)) = self.frames.last_mut() else {
                return Ok(Next::Done);
            };
            let Entries::Interior(entries) = &parent.entries else {
                return Err(WalkError::Mismatch);
            };
            let mut pick = None;
            while let Some(e) = entries.get(*at) {
                let index = *at;
                *at += 1;
                if e.logical_start.max(self.lo) < e.logical_end.min(self.hi) {
                    pick = Some((index, e.child_page_number));
                    break;
                }
            }
            let Some((index, child)) = pick else {
                self.frames.pop();
                continue;
            };
            // the root is page 0 and the version records `page_count` pages
            if child == 0 || child >= self.page_count {
                return Err(WalkError::Mismatch);
            }
            self.pending = Some(index);
            return Ok(Next::Fetch(child));
        }
    }

    /// The bytes read for the page [`Next::Fetch`] named: checked by SEAM-04 `verify_child` against its parent's entry
    /// before the descent goes on.
    pub(crate) fn child(
        &mut self,
        bytes: &[u8],
        policy: AuthTagPolicy,
        sha256: Sha256<'_>,
    ) -> Result<(), WalkError> {
        let index = self.pending.take().ok_or(WalkError::Mismatch)?;
        let (parent, _) = self.frames.last().ok_or(WalkError::Mismatch)?;
        // SEAM-04 INV-PF-33: a child page is never interpreted before its parent's digest and fields verify it
        let page = verify_child(parent, index, bytes, policy, sha256).map_err(WalkError::Format)?;
        self.place(page);
        Ok(())
    }
}
