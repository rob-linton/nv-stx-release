//! S4.12 slice 1 (WP-D3-12; XO approval of 12 November 2026, option (a)): the storage product key `ec_layout = "k+m"`
//! and the one place a parity coder reaches nv-stx-storage.
//!
//! Absent (the default), nothing changes: every PUT is written plain, byte-identical to the base. Set, a whole-object
//! PUT of one stripe is written as `k` data and `m` parity records on `k + m` distinct pools of this node (S4.12b A1: a
//! body of several stripes as several such stripes, each on the same `k + m` pools; S4.12b A2: over one page too,
//! published in chunks), and a GET
//! rebuilds a lost record from its stripe (`nv_stx_object_io::pipeline::ec`). Coding scheme 0x8001 (software Cauchy
//! over GF(2^8)/0x11D), matrix v1, is registered, SEAM-04 owner ruling 21 Nov (persistent product data, readable
//! forever).
//!
//! The core links no erasure-coding provider (XO standing order: zero-plugin core; SEAM-01 INV-WS-60): no Cargo edge
//! from this crate to CP-012, of any kind. S4.12 slice 2 (the XO's ruling of 12 November 2026 under SEAM-16 OD-EXT-03
//! interim (b)): the coder is CP-012's library (`libnv_stx_cp_012_ec.so`, built with its `cabi-export` feature), loaded
//! in-process through the SEAM-16 provider C ABI as the family `nv-stx.ec.v1` ([`cabi`], over
//! `nv_stx_extension::providers::ec`, which pins that family), from the path and sha256 of `[ec_provider]`.
//! [`installed_coder`] is the single injection point. [`at_start`] calls it when `ec_layout` is set (the write layout,
//! [`EcSetup`]); with `ec_layout` set and no `[ec_provider]`, or a library the loader refuses (sha256, family, table),
//! the start is refused (exit 78) before the exec server is built.
//!
//! S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), 21 November 2026): the 0x8001 decoder is never retired, so the read
//! and repair path no longer depends on the write layout. With `[ec_provider]` and no `ec_layout`, [`read_coder_at_start`]
//! loads the same library read/repair-only: PUTs are written as copies exactly as without the key, and the GET engine
//! and the reclaimer's scrub and repair get the coder ([`decoder`]), so degraded reads and repair of the stripes the
//! node already holds keep working after a switch back to copies. Without `[ec_provider]` nothing is loaded; a node
//! that then meets an erasure-coded member says so at ERROR (the GET engine and the reclaimer), and a lost member still
//! fails its read (never wrong bytes).

use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_format::stripe::{CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL};
use nv_stx_object_io::pipeline::ec::ParityCoder;

// S4.12 slice 2: the C ABI-backed parity coder (safe code over nv-stx-extension's family-pinned loader)
pub(crate) mod cabi;

/// The key of the EC layout (S4.12 slice 1); absent is off.
pub(crate) const EC_LAYOUT_KEY: &str = "ec_layout";

/// The key of the provider library the EC layout codes with (S4.12 slice 2), and, without [`EC_LAYOUT_KEY`], the
/// decoder of the stripes the node holds (S4.32 S4e-3, OD-PF-14 (b)).
pub(crate) const EC_PROVIDER_KEY: &str = "ec_provider";

/// A validated `[ec_provider]`: the CP-012 library and the SHA-256 its bytes must have (SEAM-16 INV-EXT-42: checked on
/// the opened descriptor before anything is loaded).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EcProviderConfig {
    /// The library; absolute.
    pub(crate) library: PathBuf,
    /// The pinned SHA-256 of its bytes.
    pub(crate) sha256: [u8; 32],
}

impl core::fmt::Debug for EcProviderConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hex: String = self.sha256.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("EcProviderConfig")
            .field("library", &self.library)
            .field("sha256", &hex)
            .finish()
    }
}

/// `k + m` at most 16: one fragment per pool, and a node configures at most 16 pool roots.
pub(crate) const MAX_EC_MEMBERS: u16 = 16;

/// A validated `ec_layout`: `k` data and `m` parity fragments per stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EcLayout {
    pub(crate) k: u8,
    pub(crate) m: u8,
}

/// The rule a malformed value breaks.
const MALFORMED: &str = "must be \"k+m\": two decimal numbers joined by '+', for example \"4+2\"";

/// Parses `ec_layout` against the rest of the configuration (refused at load, exit 78, never clamped): `k` and `m` at
/// least 1, `k + m` at most 16, `drive_writers = true` (the fragments are written on the per-drive writer threads) and
/// at least `k + m` pool roots (one fragment per pool).
///
/// # Errors
/// The rule the value breaks.
pub(crate) fn parse_layout(
    raw: &str,
    drive_writers: bool,
    pool_roots: usize,
) -> Result<EcLayout, &'static str> {
    let (k, m) = raw.split_once('+').ok_or(MALFORMED)?;
    let num = |s: &str| {
        (!s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u16>().ok())
            .flatten()
    };
    let (Some(k), Some(m)) = (num(k), num(m)) else {
        return Err(MALFORMED);
    };
    if k < 1 {
        return Err("k must be at least 1");
    }
    if m < 1 {
        return Err("m must be at least 1 (a layout with no parity protects nothing)");
    }
    // Rob q125 (#2413 review M1): a body that is not coded is stored as m + 1 copies, one placement each in one
    // RecordDirectory entry, which holds at most MAX_PLACEMENTS (SEAM-03 record-directory.v1 `placements` 1..=8). A
    // larger m could never publish its copies, so it is refused at config load, before any write (fail closed)
    if usize::from(m) >= nv_stx_metadata::records::record_directory::MAX_PLACEMENTS {
        return Err(
            "m must be at most 7 (a body that is not coded is stored as m + 1 copies, at most 8 placements)",
        );
    }
    let n = k.saturating_add(m);
    if n > MAX_EC_MEMBERS {
        return Err("k + m must be at most 16");
    }
    if !drive_writers {
        return Err(
            "needs drive_writers = true (each fragment is written on its pool's own writer threads)",
        );
    }
    // S4.32 S4e: the node-local rule. A cross-server stripe (a bound cluster of at least 3 servers under an effective
    // EC layout) is placed by `exec::ec::cluster_pieces`, which no node's own pool count bounds
    if pool_roots < usize::from(n) {
        return Err("needs at least k + m pool roots (each fragment on its own pool)");
    }
    Ok(EcLayout {
        k: u8::try_from(k).map_err(|_| MALFORMED)?,
        m: u8::try_from(m).map_err(|_| MALFORMED)?,
    })
}

/// THE injection point of the parity coder: CP-012's library at `provider`, loaded through the provider C ABI and pinned
/// by its sha256 and the family `nv-stx.ec.v1` ([`cabi::load`]). Called by [`at_start`] with `ec_layout` set, and by
/// [`read_coder_at_start`] with `[ec_provider]` and no `ec_layout`; never without `[ec_provider]`.
///
/// # Errors
/// The refusal's text: the library cannot be opened, or the loader refused it.
pub(crate) fn installed_coder(provider: &EcProviderConfig) -> Result<Arc<dyn ParityCoder>, String> {
    cabi::load(provider)
}

/// Rob q125 (XO ruling of 14 November 2026): PD's `replication.max-replicas`, read at the PUT's decision time, never
/// from configuration. Under an EC layout a body inline in its version row (B4) counts as protected only when TiKV
/// keeps at least `m + 1` replicas of it; below that, or unknown, the body is not inlined and is written as `m + 1`
/// pool copies (`exec::ec::limits`). Tests inject a fixed count.
pub(crate) trait PdReplicas: Send + Sync {
    /// PD's `max-replicas`; `None` when it cannot be read.
    fn max_replicas(&self) -> Option<u64>;
}

/// The reader a node has today: neither the vendored TiKV client (its PD client has no replication-config call) nor any
/// client in this process reads PD's `/pd/api/v1/config/replicate`, so the count is unknown and an inline body under
/// an EC layout is written as `m + 1` pool copies (fail safe: never counted as protected without the count).
#[derive(Debug, Default)]
pub(crate) struct UnreadPdReplicas;

impl PdReplicas for UnreadPdReplicas {
    fn max_replicas(&self) -> Option<u64> {
        None
    }
}

/// The EC layout with its coder, as the exec server takes it ([`crate::exec::serve::ExecHost::with_ec`]).
#[derive(Clone)]
pub(crate) struct EcSetup {
    pub(crate) layout: EcLayout,
    pub(crate) coder: Arc<dyn ParityCoder>,
    /// Rob q125: PD's `max-replicas` reader ([`PdReplicas`]); [`UnreadPdReplicas`] unless a test injects one.
    pub(crate) replicas: Arc<dyn PdReplicas>,
}

impl core::fmt::Debug for EcSetup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcSetup")
            .field("layout", &self.layout)
            .field("scheme", &self.coder.scheme())
            .finish()
    }
}

/// The start's EC setup (S4.12 slice 2): none without a layout, and then `provider` is never loaded (XO condition 3);
/// with a layout, the coder [`installed_coder`] loads from `provider`, through [`setup`].
///
/// # Errors
/// The refusal's text (the start answers it as a configuration error, exit 78): a layout with no `[ec_provider]`, a
/// library the loader refuses, or a coder of another scheme.
pub(crate) fn at_start(
    layout: Option<EcLayout>,
    provider: Option<&EcProviderConfig>,
) -> Result<Option<EcSetup>, String> {
    let Some(layout) = layout else {
        return Ok(None);
    };
    let coder = match provider {
        Some(p) => Some(installed_coder(p)?),
        None => None,
    };
    setup(Some(layout), coder)
}

/// The EC setup of a layout with its coder: none without a layout; refused when a layout is configured and no coder is
/// given, or the coder computes another scheme than the one this slice writes.
///
/// # Errors
/// The refusal's text.
pub(crate) fn setup(
    layout: Option<EcLayout>,
    coder: Option<Arc<dyn ParityCoder>>,
) -> Result<Option<EcSetup>, String> {
    let Some(layout) = layout else {
        return Ok(None);
    };
    let Some(coder) = coder else {
        return Err(format!(
            "`{EC_LAYOUT_KEY}` is set ({}+{}), but no parity coder is installed: the core links no erasure-coding \
             provider, so set `[{EC_PROVIDER_KEY}]` (the CP-012 library and its sha256) or remove the key",
            layout.k, layout.m
        ));
    };
    if coder.scheme()
        != (
            CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            CODING_MATRIX_VERSION_1,
        )
    {
        return Err(format!(
            "`{EC_LAYOUT_KEY}`: the injected parity coder computes scheme {:?}, not 0x8001 v1",
            coder.scheme()
        ));
    }
    Ok(Some(EcSetup {
        layout,
        coder,
        replicas: Arc::new(UnreadPdReplicas),
    }))
}

/// S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b)): whether this node holds or reads EC members, and so keeps the 0x8001
/// decoder whatever its write layout: `[ec_provider]` names the decoder. No state cheap at start says whether a node
/// holds a member (no record or index names it: a RecordDirectory or pool scan would be the only source, and a new
/// field a seam change), so the operator's `[ec_provider]` is the declaration, kept across a switch back to copies.
/// A node that meets a member without it is never silent: the GET engine (`uncoded_stripe_records`) and the reclaimer
/// (`uncoded_stripes_seen`) report it at ERROR, and a lost member fails its read (never wrong bytes).
pub(crate) const fn holds_ec_members(provider: Option<&EcProviderConfig>) -> bool {
    provider.is_some()
}

/// S4.32 S4e-3: the start's read/repair-only decoder. `Some` exactly when the node holds EC members
/// ([`holds_ec_members`]) and `ec_layout` is not set: the library [`installed_coder`] loads, checked to compute 0x8001
/// v1. With `ec_layout` set the write setup's coder ([`at_start`]) serves reads too, so nothing is loaded twice; without
/// `[ec_provider]` the loader is never called.
///
/// # Errors
/// The refusal's text (the start answers it as a configuration error, exit 78): a library the loader refuses, or a
/// coder of another scheme. A named decoder that cannot be loaded is never skipped.
pub(crate) fn read_coder_at_start(
    layout: Option<EcLayout>,
    provider: Option<&EcProviderConfig>,
) -> Result<Option<Arc<dyn ParityCoder>>, String> {
    if layout.is_some() || !holds_ec_members(provider) {
        return Ok(None);
    }
    let Some(provider) = provider else {
        return Ok(None);
    };
    let coder = installed_coder(provider)?;
    // SEAM-04 OD-PF-14: 0x8001 v1 is the registered scheme the node's stripes were written with; any other is refused
    if coder.scheme()
        != (
            CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            CODING_MATRIX_VERSION_1,
        )
    {
        return Err(format!(
            "`{EC_PROVIDER_KEY}`: the parity coder computes scheme {:?}, not 0x8001 v1",
            coder.scheme()
        ));
    }
    tracing::info!(
        key = EC_PROVIDER_KEY,
        "ec: the CP-012 decoder is loaded read/repair-only (no ec_layout): PUTs are written as copies; degraded \
         reads and repair of the erasure-coded stripes this node holds use it (SEAM-04 OD-PF-14 (b))"
    );
    Ok(Some(coder))
}

/// The coder the GET engine and the reclaimer's scrub and repair take: the write setup's when `ec_layout` is set, else
/// the read/repair-only one ([`read_coder_at_start`]); `None` when the node has neither.
pub(crate) fn decoder(
    write: Option<&EcSetup>,
    read: Option<&Arc<dyn ParityCoder>>,
) -> Option<Arc<dyn ParityCoder>> {
    // SEAM-04 OD-PF-14: ruling (b), the read path never depends on the current write layout
    write.map(|e| &e.coder).or(read).map(Arc::clone)
}

/// S4.32 DESIGN §3.2 (plan-check M3): `protection.ec_gate_open`, a compiled constant, false until the gate PR (slice
/// S7g) flips it. While it is false no cluster layout is EC: no CP-012 is loaded for it and no start is refused for a
/// missing `[ec_provider]` ([`cluster_coder_at_start`]).
pub(crate) const EC_GATE_OPEN: bool = false;

/// S4.32 S4e: whether the cluster's effective layout is EC: the EC gate open AND an EC value of
/// `protection.default_layout` (`ec4p2` or `ec4p2-from6`). `replica3`, or any value with the gate closed, is not.
pub(crate) const fn cluster_layout_is_ec(
    default_layout: nv_stx_topology::layout::DefaultLayout,
    gate_open: bool,
) -> bool {
    use nv_stx_topology::layout::DefaultLayout;
    gate_open
        && matches!(
            default_layout,
            DefaultLayout::Ec4p2 | DefaultLayout::Ec4p2From6
        )
}

/// S4.32 S4e (design §5 row S4e): the cluster layout's parity coder at start. S4e-3 (SEAM-04 owner ruling OD-PF-14 (b),
/// nv-stx5's MED-1 on #3996): CP-012 is loaded when the cluster's effective layout is EC (`cluster_ec`,
/// [`cluster_layout_is_ec`]) OR the node holds or reads EC members ([`holds_ec_members`]), whatever the cluster layout,
/// so degraded reads and repair of existing cluster stripes keep working after a switch to `replica3` (or with the gate
/// closed). With neither, nothing is loaded and nothing is refused. The node's decoder `loaded` (the write setup's or the
/// read/repair-only one, [`decoder`]) is reused when there is one (one load per process), else [`installed_coder`]
/// loads it from `provider`.
///
/// # Errors
/// The refusal's text (a configuration error, exit 78): an effective EC layout with no `[ec_provider]`, a library the
/// loader refuses, or a coder of another scheme.
pub(crate) fn cluster_coder_at_start(
    cluster_ec: bool,
    loaded: Option<&Arc<dyn ParityCoder>>,
    provider: Option<&EcProviderConfig>,
) -> Result<Option<Arc<dyn ParityCoder>>, String> {
    // SEAM-04 OD-PF-14: ruling (b), the decoder of the members a node holds never depends on the cluster layout
    if !cluster_ec && !holds_ec_members(provider) {
        return Ok(None);
    }
    if let Some(c) = loaded {
        return Ok(Some(Arc::clone(c)));
    }
    let Some(p) = provider else {
        return Err(format!(
            "`protection.default_layout` is erasure coded and the EC gate is open, but no parity coder is installed: \
             the core links no erasure-coding provider, so set `[{EC_PROVIDER_KEY}]` (the CP-012 library and its \
             sha256)"
        ));
    };
    let coder = installed_coder(p)?;
    // SEAM-04 INV-PF-04: only the registered scheme is ever written under its code
    if coder.scheme()
        != (
            CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            CODING_MATRIX_VERSION_1,
        )
    {
        return Err(format!(
            "`[{EC_PROVIDER_KEY}]`: the cluster layout's parity coder computes scheme {:?}, not 0x8001 v1",
            coder.scheme()
        ));
    }
    Ok(Some(coder))
}

/// S4.32 S5 (XO ruling, 22 November 2026: a run reads the protection from the product rather than declaring it): the
/// message of the one start-up INFO line that names the object-data protection this node serves with ([`protection`]).
pub(crate) const PROTECTION_LINE: &str = "storage protection in effect";

/// The object-data protection a node serves with, as its start-up line ([`PROTECTION_LINE`]) names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Protection {
    /// `"copies"` without `ec_layout`; `"ec"` with it.
    pub(crate) layout: &'static str,
    /// The full copies of a body that is not erasure coded: 1 without `ec_layout`; `m + 1` on `m + 1` distinct pools
    /// with it (Rob q125: under an EC layout no body is acknowledged as one copy).
    pub(crate) copies: u8,
    /// The configured data fragments per stripe (0 without `ec_layout`).
    pub(crate) ec_k: u8,
    /// The configured parity fragments per stripe (0 without `ec_layout`).
    pub(crate) ec_m: u8,
    /// The pool losses on this node an acknowledged body survives: 0 without `ec_layout`, `m` with it.
    pub(crate) pools_tolerated: u8,
    /// The server losses an acknowledged body survives: 0, since every fragment and copy is on this node (S4.32's
    /// cross-server placement is not wired in the product).
    pub(crate) servers_tolerated: u8,
    /// Where the fragments and copies of one body are placed: `"node"` (this node's pools).
    pub(crate) domain: &'static str,
}

/// The protection a node with this `ec_layout` (`None`: the key absent) serves with.
pub(crate) fn protection(layout: Option<EcLayout>) -> Protection {
    let (layout, copies, k, m) = match layout {
        None => ("copies", 1, 0, 0),
        Some(l) => ("ec", l.m.saturating_add(1), l.k, l.m),
    };
    Protection {
        layout,
        copies,
        ec_k: k,
        ec_m: m,
        pools_tolerated: m,
        servers_tolerated: 0,
        domain: "node",
    }
}

#[cfg(test)]
pub(crate) mod tests;
