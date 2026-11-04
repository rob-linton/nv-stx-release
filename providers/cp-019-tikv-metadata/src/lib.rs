//! `nv-stx-cp-019-tikv-metadata`: CP-019 provider (static); implements SEAM-03.
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements the seams in `seams-consumed`).
//! WP-M0-11 task 1 adds `client`: the pinned, vendored TiKV client's configuration (meta-plane mTLS only) and the
//! process crypto-provider precondition. The broker arrives with WP-M0-11 task 3.
//! D36 WP-D0-14 S2-min-a adds `authority`: `TikvAuthority`, the SEAM-03 0.11 §3.7a `MetadataAuthority`/`GuardedTxn`
//! subset over that client.
//! D36 D12 part 2a adds `lb_adapter`: the nv-stx-lb metadata adapter server (SEAM-03 §3.16), `LookupCredential` first.
//! The XO's Q1 (b) ruling (SEAM-03 0.21, OD-MD-29) adds `bed_source`, the bed-only metadata source, behind the
//! `bed-config-source` feature. C1's in-language proof: in a build without the feature the module does not exist, so
//! this snippet must fail to compile; with the feature it must compile (each build checks its own half).
//!
#![cfg_attr(not(feature = "bed-config-source"), doc = "```compile_fail")]
#![cfg_attr(feature = "bed-config-source", doc = "```")]
//! use nv_stx_cp_019_tikv_metadata::bed_source::BedConfigSource;
//! let _ = BedConfigSource::marker_len();
//! ```
#![forbid(unsafe_code)]

pub mod authority;
/// The bed-only metadata source (SEAM-03 OD-MD-29; the XO's Q1 (b) ruling): only with the `bed-config-source` feature.
#[cfg(feature = "bed-config-source")]
pub mod bed_source;
pub mod client;
pub mod lb_adapter;
/// The read-only snapshot of one read, `MetadataAuthority::read_snapshot` (SEAM-03 §3.7b, 0.24; D36 X5-c2).
pub mod read_snapshot;
/// A record's owner-stamped stored value, for writes outside `TikvTxn` (SEAM-03 0.21).
pub mod record_value;
/// The LB adapter's skeleton fixture: `cfg(test)` or the sealed `test-doubles` feature only (SEAM-01 INV-WS-40).
#[cfg(any(test, feature = "test-doubles"))]
pub mod test_doubles;
/// The scoped-token envelope's sealing and opening (SEAM-03 §3.10, 0.19; D36 D12 part 4a).
pub mod token_seal;

/// C1 of the XO's Q1 (b) ruling, the manifest half: `bed-config-source` is in neither `default` nor `generic`, and no
/// other feature of this crate turns it on, so only a build that names it gets the bed source. Runs in every build.
#[cfg(test)]
mod bed_source_feature_is_bed_only {
    const MANIFEST: &str = include_str!("../Cargo.toml");

    /// `(name, value)` of every entry of `[features]`, values joined across continuation lines.
    fn features() -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        for line in MANIFEST.lines() {
            let t = line.trim();
            if t.starts_with('[') && !t.starts_with("[\"") {
                inside = t == "[features]";
                continue;
            }
            if !inside || t.is_empty() || t.starts_with('#') {
                continue;
            }
            match t.split_once('=') {
                Some((k, v)) if !k.trim().starts_with('"') => {
                    out.push((k.trim().to_string(), v.trim().to_string()));
                }
                _ => {
                    if let Some(last) = out.last_mut() {
                        last.1.push_str(t);
                    }
                }
            }
        }
        out
    }

    #[test]
    fn only_its_own_entry_names_the_bed_feature() {
        let f = features();
        assert!(
            f.iter().any(|(k, _)| k == "bed-config-source"),
            "harness: the feature is not declared: {f:?}"
        );
        // DENY: no other entry (default and generic included) enables it
        for (k, v) in &f {
            if k != "bed-config-source" {
                assert!(!v.contains("bed-config-source"), "{k} = {v}");
            }
        }
        assert!(
            !f.iter().any(|(k, _)| k == "default"),
            "CP-019 has no default feature set"
        );
        // PRESERVE pair: the parser does see the entries that exist
        assert!(f.iter().any(|(k, v)| k == "generic" && v == "[]"));
    }
}
