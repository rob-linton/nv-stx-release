//! Action identifiers (SEAM-14 §3.9). The text type is declared in `nv-stx-types` (SEAM-02 §3.13c) so that
//! `nv-stx-metadata` can name it without an edge to this crate; this module re-exports it. The `ActionDescriptor`
//! registry generated from `schemas/records/auz/actions.v1.json` arrives here later; registry membership is checked
//! here, the grammar by the type.

pub use nv_stx_types::action::{ACTION_ID_MAX, ActionId};
