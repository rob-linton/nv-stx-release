//! The NodeWindow `0x1B` body (q90 Q1; key `(node_id)`, one row per storage node in each namespace): the buckets one
//! node's one-sync window has pending, and how far that node has settled.
//!
//! q90 makes single-copy cluster writes one-sync. That is an XO ruling under the operator's standing order of
//! 10 November 2026, and it amends MASTER_PLAN §9.12 A3; Rob may reverse it. While the writer X is down, other nodes
//! must not serve stale data, so each node keeps this row:
//! - **Listed before the stamp.** X lists a bucket here, in a committed write, before it takes the order TSO `T` of
//!   any one-sync write to that bucket. So every acked write with order `T` was listed in a row committed before `T`.
//! - **The mark.** X rewrites the row with `s`, the TSO read for that write, and `mark`, which is at most `s` and at
//!   most every pending entry's `T` (or its floor while it is unstamped). A given-up entry holds the mark until X's
//!   restart replay settles or quarantines it.
//! - **The barrier.** A node B ≠ X serving a read, DELETE or conditional write of a key in bucket `b` at TSO `T_R`
//!   waits while X's row lists `b` and is not settled past `T_R` ([`NodeWindow::holds`]); when the wait runs out, it
//!   refuses with a retryable 503, never stale data.
//!
//! The granularity is the bucket, not the key: another key of a bucket pending on X also waits.
//!
//! Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`]. The body names its own node, and a reader refuses a body stored under another node's key (R9's
//! rule, [`crate::authority::Record::self_key`]).
//!
//! Pilot status: `0x0327` is this pilot's allocation in MD's `0x03xx` range, and `0x1B` is a namespace tag cleared
//! against every open PR branch (10 November 2026). The §3.4.4 and §3.6.11 rows, a `node-window.v1.proto` and the
//! generated `key-layout.v1.toml` `schemas` entry follow in the daily docs PR. Until then this file is the only
//! definition of the bytes.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of [`NodeWindow`] (pilot allocation, see the module note).
pub const NODE_WINDOW_SCHEMA_ID: u16 = 0x0327;
/// `schema_version` of [`NodeWindow`].
pub const NODE_WINDOW_SCHEMA_VERSION: u16 = 1;
/// The most buckets one row lists (q90 plan: the value stays far below the 64 KiB value bound, about 4.7 KB).
pub const MAX_WINDOW_BUCKETS: usize = 256;

/// The NodeWindow body v1 (pilot `0x0327`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NodeWindow {
    /// The 16-byte NodeId the row is stored under.
    #[prost(bytes = "vec", tag = "1")]
    pub node: Vec<u8>,
    /// The TSO the writer read for this row write, ≥ 1.
    #[prost(uint64, tag = "2")]
    pub s: u64,
    /// The writer's settled mark: no acked one-sync write of a listed bucket with order at or above it is unpublished
    /// unless that bucket is still listed. 1..=`s`.
    #[prost(uint64, tag = "3")]
    pub mark: u64,
    /// The pending buckets: 16-byte non-zero BucketIds, strictly ascending, at most [`MAX_WINDOW_BUCKETS`].
    #[prost(bytes = "vec", repeated, tag = "4")]
    pub buckets: Vec<Vec<u8>>,
    /// The writer's process epoch, ≥ 1: a restart writes a higher one.
    #[prost(uint64, tag = "5")]
    pub epoch: u64,
    /// q90 Q4: the snapshot TSO of the newest read of every row of the namespace that this node's reader cache took
    /// before this row was written (0: never). A writer listing a bucket at `L′` knows this node's cache holds the
    /// listing once `seen >= L′`. Never above `s`, because the reader reads the rows before the writer takes `S`.
    #[prost(uint64, tag = "6")]
    pub seen: u64,
    /// q79 C10 (XO must-fix, 14 November 2026): what the writing node's build advertises, as bits; 0 (absent) for a
    /// row from an older build. Bit [`NODE_WINDOW_UPLOAD_BARRIER`]: the node's CP-017 waits on other nodes' windows
    /// before an upload-level retire (q79 C8d). An advertisement only: a reader acts on the bits it knows and grants
    /// nothing for a bit it does not, so an unknown bit is not refused. Bit [`NODE_WINDOW_DEPARTED`] states the
    /// writer's planned leave (S6.23); a reader that does not know it treats the row as any other.
    #[prost(uint32, tag = "7")]
    pub features: u32,
}

/// [`NodeWindow::features`] bit 0: the writing node's CP-017 holds an upload-level retire while another node's window
/// lists the bucket (q79 C8d). A multi-node one-sync Complete needs it on every holder's row (q79 C10).
pub const NODE_WINDOW_UPLOAD_BARRIER: u32 = 1 << 0;

/// [`NodeWindow::features`] bit 1 (S6.23 planned leave): the writing process stopped cleanly. It lists no bucket (a
/// body rule) and serves no read from its window cache any more, so a writer's listing handshake need not wait for its
/// `seen`. Its next process rewrites the row without the bit before it serves cache reads again. A reader that does not
/// know the bit waits on the row as before (it never grants anything by ignoring it).
pub const NODE_WINDOW_DEPARTED: u32 = 1 << 1;

impl Body for NodeWindow {
    const SCHEMA_ID: u16 = NODE_WINDOW_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.node, "node is not a 16-byte non-zero id")?;
        if self.s == 0 {
            return Err(bad("s is 0"));
        }
        // SEAM-03 INV-MD-38: the mark never runs ahead of the TSO the row was written at
        if self.mark == 0 || self.mark > self.s {
            return Err(bad("mark outside 1..=s"));
        }
        if self.epoch == 0 {
            return Err(bad("epoch is 0"));
        }
        if self.seen > self.s {
            return Err(bad("seen above s"));
        }
        // SEAM-03 INV-MD-38: a departed row may be skipped by a writer's handshake only because it holds no bucket
        if self.features & NODE_WINDOW_DEPARTED != 0 && !self.buckets.is_empty() {
            return Err(bad("a departed row lists buckets"));
        }
        if self.buckets.len() > MAX_WINDOW_BUCKETS {
            return Err(bad("more than 256 pending buckets"));
        }
        let mut prev: Option<&[u8]> = None;
        for b in &self.buckets {
            id(b, "a pending bucket is not a 16-byte non-zero id")?;
            // one canonical order, so a bucket is listed once and found by binary search
            if prev.is_some_and(|p| p >= b.as_slice()) {
                return Err(bad("pending buckets not strictly ascending"));
            }
            prev = Some(b);
        }
        Ok(())
    }
}

impl NodeWindow {
    /// Whether the row lists `bucket` (16 key bytes) as pending.
    #[must_use]
    pub fn lists(&self, bucket: &[u8; 16]) -> bool {
        self.buckets
            .binary_search_by(|b| b.as_slice().cmp(bucket.as_slice()))
            .is_ok()
    }

    /// Whether the writer has settled past `t_r`: its row was written after `t_r` and its mark is above it.
    #[must_use]
    pub fn settled_past(&self, t_r: u64) -> bool {
        self.s > t_r && self.mark > t_r
    }

    /// The q90 barrier rule for another node reading `bucket` at TSO `t_r`: it must wait while this row lists the
    /// bucket and has not settled past `t_r`.
    #[must_use]
    pub fn holds(&self, bucket: &[u8; 16], t_r: u64) -> bool {
        self.lists(bucket) && !self.settled_past(t_r)
    }

    /// S6.23 M6a: the row as a release settles it on its node's behalf at TSO `s` (at least the stored `s`): no bucket
    /// listed, mark = `s`, [`NODE_WINDOW_DEPARTED`] (the planned leave's departed shape: its holds are released and no
    /// handshake waits on its `seen`), node, epoch, `seen` and the other feature bits kept.
    #[must_use]
    pub fn settled_by_release(&self, s: u64) -> Self {
        let s = s.max(self.s);
        Self {
            node: self.node.clone(),
            s,
            mark: s,
            buckets: Vec::new(),
            epoch: self.epoch,
            seen: self.seen,
            features: self.features | NODE_WINDOW_DEPARTED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn row(buckets: &[u8]) -> NodeWindow {
        NodeWindow {
            node: vec![7; 16],
            s: 100,
            mark: 90,
            buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
            epoch: 1,
            seen: 80,
            features: 0,
        }
    }

    /// S6.23 M6a: a release's settle lists nothing, holds no reader past `s` (mark = s), is departed and passes the body
    /// rules; an `s` below the stored one is raised to it.
    #[test]
    fn s623_m6a_a_released_row_is_settled_and_departed() {
        let mut held = row(&[1, 2]);
        held.features = NODE_WINDOW_UPLOAD_BARRIER;
        let s = held.settled_by_release(150);
        assert!(s.buckets.is_empty() && !s.holds(&[1; 16], 149) && s.settled_past(149));
        assert_eq!((s.s, s.mark, s.epoch, s.seen), (150, 150, 1, 80));
        assert_eq!(
            s.features,
            NODE_WINDOW_UPLOAD_BARRIER | NODE_WINDOW_DEPARTED
        );
        assert!(encode_body(&s).is_ok());
        assert_eq!(held.settled_by_release(10).s, 100);
    }

    /// q79 C10: `features` round-trips; a row from a build before field 7 (absent, 0) has exactly the bytes it had
    /// (prost omits a 0 field, so R4's canonical re-encode holds), and a set bit adds field 7.
    #[test]
    fn c10_features_round_trip_and_an_older_row_keeps_its_bytes() {
        let old = row(&[1, 2]);
        let bytes = encode_body(&old).unwrap();
        assert_eq!(decode_body::<NodeWindow>(&bytes).unwrap().features, 0);
        let mut new = old.clone();
        new.features = NODE_WINDOW_UPLOAD_BARRIER;
        let with = encode_body(&new).unwrap();
        assert_eq!(decode_body::<NodeWindow>(&with).unwrap(), new);
        assert_eq!(
            with.len(),
            bytes.len() + 2,
            "field 7: one tag byte, one value byte"
        );
    }

    #[test]
    fn a_window_round_trips_and_its_rules_are_refused() {
        let ok = row(&[1, 2, 3]);
        let bytes = encode_body(&ok).unwrap();
        assert_eq!(decode_body::<NodeWindow>(&bytes).unwrap(), ok);
        // an empty window and a full one (256 buckets) are both valid
        assert!(encode_body(&row(&[])).is_ok());
        let full: Vec<u8> = (1..=255).collect();
        let mut max = row(&full);
        // 255 buckets [b; 16] plus one more between [0xFE; 16] and [0xFF; 16]
        let last: Vec<u8> = [0xFF; 15].into_iter().chain([0xFE]).collect();
        max.buckets.push(last);
        max.buckets.sort();
        assert_eq!(max.buckets.len(), MAX_WINDOW_BUCKETS);
        assert!(encode_body(&max).is_ok());
        // mark == s is the bound itself
        let mut at_s = ok.clone();
        at_s.mark = at_s.s;
        at_s.seen = at_s.s;
        assert!(encode_body(&at_s).is_ok());
        // q90 Q4: a row from before field 6 (seen 0, never) still decodes
        let mut never = ok.clone();
        never.seen = 0;
        assert!(encode_body(&never).is_ok());
        let mut seen_ahead = ok.clone();
        seen_ahead.seen = seen_ahead.s + 1;
        // S6.23: a departed row with no bucket is valid, with or without the barrier bit
        let mut departed = row(&[]);
        departed.features = NODE_WINDOW_DEPARTED | NODE_WINDOW_UPLOAD_BARRIER;
        assert!(encode_body(&departed).is_ok());
        let mut departed_listing = ok.clone();
        departed_listing.features = NODE_WINDOW_DEPARTED;
        // DENY: each rule broken once
        let mut over = max.clone();
        over.buckets.push(vec![0xFF; 16]);
        let mut zero_node = ok.clone();
        zero_node.node = vec![0; 16];
        let mut short_node = ok.clone();
        short_node.node = vec![7; 15];
        let mut s0 = ok.clone();
        s0.s = 0;
        s0.mark = 0;
        let mut mark0 = ok.clone();
        mark0.mark = 0;
        let mut ahead = ok.clone();
        ahead.mark = ahead.s + 1;
        let mut epoch0 = ok.clone();
        epoch0.epoch = 0;
        let mut zero_bucket = ok.clone();
        zero_bucket.buckets.insert(0, vec![0; 16]);
        let mut short_bucket = ok.clone();
        short_bucket.buckets.insert(0, vec![1; 8]);
        for b in [
            over,
            zero_node,
            short_node,
            s0,
            mark0,
            ahead,
            epoch0,
            zero_bucket,
            short_bucket,
            seen_ahead,
            departed_listing,
            row(&[2, 1]),
            row(&[1, 1]),
        ] {
            assert!(encode_body(&b).is_err(), "{b:?}");
            // a reader refuses the same bytes a writer would have refused
            assert!(decode_body::<NodeWindow>(&prost::Message::encode_to_vec(&b)).is_err());
        }
    }

    #[test]
    fn the_barrier_holds_only_a_listed_bucket_until_the_writer_settles_past_the_read() {
        let w = row(&[1, 3]);
        let (b1, b2) = ([1u8; 16], [2u8; 16]);
        // ALLOW: an unlisted bucket never waits, whatever the mark
        assert!(!w.holds(&b2, 1_000));
        // DENY: a listed bucket waits while the mark (90) is at or below the read
        assert!(w.holds(&b1, 90));
        assert!(w.holds(&b1, 95));
        // ALLOW: a read below the mark (and below s) passes
        assert!(!w.holds(&b1, 89));
        // DENY: s at or below the read holds even with a high mark (the row predates the read)
        let mut stale = w.clone();
        stale.mark = stale.s;
        assert!(stale.holds(&b1, 100));
        assert!(!stale.holds(&b1, 99));
    }
}
