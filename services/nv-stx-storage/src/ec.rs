//! S4.12 slice 1 (WP-D3-12; XO approval of 12 November 2026, option (a)): the storage product key `ec_layout = "k+m"`
//! and the one place a parity coder reaches nv-stx-storage.
//!
//! Absent (the default), nothing changes: every PUT is written plain, byte-identical to the base. Set, a whole-object
//! PUT of one stripe is written as `k` data and `m` parity records on `k + m` distinct pools of this node, and a GET
//! rebuilds a lost record from its stripe (`nv_stx_object_io::pipeline::ec`). Coding scheme 0x8001 (software Cauchy
//! over GF(2^8)/0x11D) is SEAM-04 `OD-PF-14 provisional`: generic-host only, replaceable at M2.
//!
//! The core links no erasure-coding provider (XO standing order: zero-plugin core; SEAM-01 INV-WS-60), so the coder is
//! injected. [`installed_coder`] is the single injection point; how CP-012 reaches it in production is the XO's
//! decision, and until then it injects none. With `ec_layout` set and no coder injected, [`at_start`] refuses the start
//! (exit 78) with a message that says so, before the exec server is built.

use std::sync::Arc;

use nv_stx_format::stripe::{CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL};
use nv_stx_object_io::pipeline::ec::ParityCoder;

/// The key of the EC layout (S4.12 slice 1); absent is off.
pub(crate) const EC_LAYOUT_KEY: &str = "ec_layout";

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
    let n = k.saturating_add(m);
    if n > MAX_EC_MEMBERS {
        return Err("k + m must be at most 16");
    }
    if !drive_writers {
        return Err(
            "needs drive_writers = true (each fragment is written on its pool's own writer threads)",
        );
    }
    if pool_roots < usize::from(n) {
        return Err("needs at least k + m pool roots (each fragment on its own pool)");
    }
    Ok(EcLayout {
        k: u8::try_from(k).map_err(|_| MALFORMED)?,
        m: u8::try_from(m).map_err(|_| MALFORMED)?,
    })
}

/// THE injection point of the parity coder (S4.12 slice 1). The core links no erasure-coding provider (XO standing
/// order: zero-plugin core), so this build injects none; how CP-012's engine reaches storage in production is the
/// XO's decision, and it lands here.
pub(crate) fn installed_coder() -> Option<Arc<dyn ParityCoder>> {
    None
}

/// The EC layout with its coder, as the exec server takes it ([`crate::exec::serve::ExecHost::with_ec`]).
#[derive(Clone)]
pub(crate) struct EcSetup {
    pub(crate) layout: EcLayout,
    pub(crate) coder: Arc<dyn ParityCoder>,
}

impl core::fmt::Debug for EcSetup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcSetup")
            .field("layout", &self.layout)
            .field("scheme", &self.coder.scheme())
            .finish()
    }
}

/// The start's EC setup: none without a layout; the layout with the injected coder; refused when a layout is
/// configured and no coder is injected, or the coder computes another scheme than the one this slice writes.
///
/// # Errors
/// The refusal's text (the start answers it as a configuration error, exit 78).
pub(crate) fn at_start(
    layout: Option<EcLayout>,
    coder: Option<Arc<dyn ParityCoder>>,
) -> Result<Option<EcSetup>, String> {
    let Some(layout) = layout else {
        return Ok(None);
    };
    let Some(coder) = coder else {
        return Err(format!(
            "`{EC_LAYOUT_KEY}` is set ({}+{}), but this build injects no parity coder: the core links no \
             erasure-coding provider (CP-012), so no stripe can be written or rebuilt; remove the key",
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
            "`{EC_LAYOUT_KEY}`: the injected parity coder computes scheme {:?}, not the provisional 0x8001 v1",
            coder.scheme()
        ));
    }
    Ok(Some(EcSetup { layout, coder }))
}

#[cfg(test)]
pub(crate) mod tests;
