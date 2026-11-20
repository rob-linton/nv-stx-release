//! CP-007's correlated state (WP-D2-08 §2.4; SEAM-16 §3.11, the typed request context shared by the ordered hooks of
//! one request): `put.admit` stores what it admitted under the request's correlation key, and the same request's
//! `object.pre-publish` checks the exact candidate against it.
//!
//! The checkpoint is versioned: one format byte ([`FORMAT`]), then the admitted user metadata, each pair as a
//! big-endian `u16` length and the bytes of its key, then the same for its value, in ascending key order. A
//! checkpoint of another format is never read as this one: the gate answers Indeterminate.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// The checkpoint format this worker writes and reads.
pub const FORMAT: u8 = 1;

/// What the request's context holds, as the pre-publish gate reads it.
#[derive(Debug, PartialEq, Eq)]
pub enum Admitted {
    /// No checkpoint: no earlier hook of this request recorded one (a host with no request context, a request whose
    /// `put.admit` ran elsewhere, or the completion of a multipart upload). The candidate is judged on its own.
    Unrecorded,
    /// `put.admit` admitted exactly this candidate's user metadata.
    Same,
    /// `put.admit` admitted other user metadata than the candidate carries: the candidate is not what was admitted.
    Differs,
    /// A checkpoint of a format this worker does not know.
    UnknownFormat,
}

/// The checkpoint of user metadata `md`: [`FORMAT`], then each pair length-prefixed, in ascending key order. A key or
/// value is at most `u16::MAX` bytes (S3's 2 KiB of user metadata is far below it); a longer one is `None`.
pub fn encode<'a>(md: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<Vec<u8>> {
    let sorted: BTreeMap<&str, &str> = md.into_iter().collect();
    let mut out = vec![FORMAT];
    for (k, v) in sorted {
        for part in [k, v] {
            out.extend_from_slice(&u16::try_from(part.len()).ok()?.to_be_bytes());
            out.extend_from_slice(part.as_bytes());
        }
    }
    Some(out)
}

/// What the stored `checkpoint` (`None`: the key is absent) says about a candidate whose own checkpoint is
/// `candidate`.
pub fn compare(checkpoint: Option<&[u8]>, candidate: &[u8]) -> Admitted {
    match checkpoint {
        None => Admitted::Unrecorded,
        Some([FORMAT, ..]) if checkpoint == Some(candidate) => Admitted::Same,
        Some([FORMAT, ..]) => Admitted::Differs,
        Some(_) => Admitted::UnknownFormat,
    }
}

/// Whether a host error means this host keeps no request context for the invocation (no `state.private` grant, a host
/// with no store, or no running handler), so CP-007 runs without correlated state, as before it had any.
pub fn no_context(code: &str) -> bool {
    matches!(
        code,
        "EXT_UNSUPPORTED" | "EXT_CAPABILITY_DENIED" | "no_invocation"
    )
}

/// Set once a state call answered [`no_context`]: this worker process makes no more. A binding that does not grant
/// `state.private` stays ungranted for the worker's life, and SEAM-16 §3.12.4 ends a worker at its third call outside
/// its allowlist, so asking on every request would end the worker on the third PUT.
static NO_CONTEXT: AtomicBool = AtomicBool::new(false);

/// Whether this worker already learned that its host keeps no request context.
pub fn known_absent() -> bool {
    NO_CONTEXT.load(Ordering::Relaxed)
}

/// Records that a state call answered `code`; `true` when that means no request context (and none is asked again).
pub fn absent(code: &str) -> bool {
    let none = no_context(code);
    if none {
        NO_CONTEXT.store(true, Ordering::Relaxed);
    }
    none
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The checkpoint encoding's golden bytes (WP-D2-08 §4, "the checkpoint-encoding golden fixture"): the order is
    /// the keys', whatever order the pairs come in.
    #[test]
    fn unit_the_checkpoint_encoding_is_versioned_and_ordered() {
        let want: &[u8] = b"\x01\x00\x0eclassification\x00\x06public\x00\x0adataset-id\x00\x04ds-7";
        assert_eq!(
            encode([("dataset-id", "ds-7"), ("classification", "public")]).unwrap(),
            want
        );
        assert_eq!(encode([]).unwrap(), [FORMAT]);
        let long = "v".repeat(usize::from(u16::MAX) + 1);
        assert_eq!(encode([("k", long.as_str())]), None);
    }

    /// ALLOW: the same metadata, or no checkpoint at all, lets the candidate be judged. DENY: other metadata, a
    /// shuffled value or an unknown format byte is never read as an admission of this candidate.
    #[test]
    fn unit_a_candidate_is_compared_with_what_put_admit_admitted() {
        let admitted = encode([("classification", "public"), ("dataset-id", "ds-7")]).unwrap();
        let same = encode([("dataset-id", "ds-7"), ("classification", "public")]).unwrap();
        assert_eq!(compare(Some(&admitted), &same), Admitted::Same);
        assert_eq!(compare(None, &same), Admitted::Unrecorded);
        let other = encode([("classification", "secret"), ("dataset-id", "ds-7")]).unwrap();
        assert_eq!(compare(Some(&admitted), &other), Admitted::Differs);
        let fewer = encode([("classification", "public")]).unwrap();
        assert_eq!(compare(Some(&admitted), &fewer), Admitted::Differs);
        let mut v2 = admitted.clone();
        v2[0] = 2;
        assert_eq!(compare(Some(&v2), &same), Admitted::UnknownFormat);
        assert_eq!(compare(Some(&[]), &same), Admitted::UnknownFormat);
        assert!(no_context("EXT_UNSUPPORTED") && no_context("no_invocation"));
        assert!(!no_context("EXT_WORKER_RESOURCE_EXCEEDED"));
    }
}
