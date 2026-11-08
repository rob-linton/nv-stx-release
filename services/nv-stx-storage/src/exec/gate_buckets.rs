//! WP-D1-07 task 3, interim (the XO's ruling of 8 November 2026, option (a)): the bed's bucket list for the
//! development gate, `[dev_gate] buckets = ["name", ...]`, standing in for `PluginBinding` records until the
//! `B/plugin-bindings` routes exist on the product-dispatch path. A listed bucket is "bound": its PutObjects run
//! `put.admit` through the provider and its `object.committed` events are delivered to it. Every other bucket takes the
//! empty plan: no provider call, no `ext.hook` span, nothing delivered (SEAM-16 INV-EXT-38; the functional half of
//! CT-EXT-43). Without a list every bucket is bound, as before.
//!
//! Storage knows a PUT's bucket by ID only, so the first PUT of each bucket reads its `BucketRecord` (`0x05`) once for
//! the name and the answer is kept for the life of the process: a bucket ID never names another bucket (a re-created
//! bucket has a new ID). A read that fails, or finds no record, counts as bound and is not kept, so a bound bucket never
//! skips its gate because of a metadata error (fail closed, SEAM-16 INV-EXT-18).
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn, MetadataAuthority, MetadataScope, TxnOptions,
};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_types::id::BucketId;
use nv_stx_types::name::BucketName;

/// At most this many buckets keep their answer; past it a bucket is looked up on every PUT (still correct, slower).
const KNOWN_MAX: usize = 4096;

/// The listed bucket names and the answers already looked up.
#[derive(Debug)]
pub(crate) struct GateBuckets {
    names: BTreeSet<Vec<u8>>,
    known: Mutex<HashMap<[u8; 16], bool>>,
}

/// Two lists are equal when they name the same buckets (what was looked up is a cache, not configuration).
impl PartialEq for GateBuckets {
    fn eq(&self, other: &Self) -> bool {
        self.names == other.names
    }
}

impl Eq for GateBuckets {}

impl GateBuckets {
    /// The list `names` from the bed configuration; each must be an S3 bucket name (SEAM-02 §3.3).
    ///
    /// # Errors
    /// The rule the first bad name breaks.
    pub(crate) fn parse(names: &[String]) -> Result<Self, &'static str> {
        let mut set = BTreeSet::new();
        for n in names {
            BucketName::new(n).map_err(|_| "buckets must be S3 bucket names")?;
            if !set.insert(n.as_bytes().to_vec()) {
                return Err("buckets must not repeat a name");
            }
        }
        Ok(Self {
            names: set,
            known: Mutex::new(HashMap::new()),
        })
    }

    /// Whether the bucket named `name` is listed (the feed has the name in hand).
    pub(crate) fn lists(&self, name: &[u8]) -> bool {
        self.names.contains(name)
    }

    /// Whether `bucket` is listed, looked up in `md` under `scope` the first time (module doc).
    pub(crate) async fn bound<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
    ) -> bool {
        if let Some(b) = self.kept(bucket) {
            return b;
        }
        let name = match md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await
        {
            Ok(mut t) => {
                let r = t.get::<BucketRecord>(&BucketRecordKey { bucket }).await;
                let _ = t.rollback().await;
                r.map(|v| v.map(|v| v.record.name))
            }
            Err(e) => Err(e),
        };
        self.decide(bucket, name)
    }

    /// The answer already kept for `bucket`, if any.
    fn kept(&self, bucket: BucketId) -> Option<bool> {
        self.known
            .lock()
            .ok()
            .and_then(|k| k.get(bucket.as_bytes()).copied())
    }

    /// The answer for `bucket` from its looked-up name: listed or not, kept; no record or a failed read counts as
    /// bound and is not kept (module doc).
    fn decide(&self, bucket: BucketId, name: Result<Option<Vec<u8>>, NvStxError>) -> bool {
        match name {
            Ok(Some(n)) => {
                let b = self.lists(&n);
                if let Ok(mut k) = self.known.lock()
                    && k.len() < KNOWN_MAX
                {
                    k.insert(*bucket.as_bytes(), b);
                }
                b
            }
            Ok(None) => true,
            Err(e) => {
                tracing::warn!(err.code = %e.code(), "exec: the gate's bucket list could not be checked; the gate runs");
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope};

    fn id(b: u8) -> BucketId {
        BucketId::from_bytes([b; 16]).unwrap()
    }

    #[test]
    fn a_listed_bucket_is_bound_and_another_is_not_and_both_answers_are_kept() {
        let g = GateBuckets::parse(&["gated-bucket".into()]).unwrap();
        assert!(g.decide(id(1), Ok(Some(b"gated-bucket".to_vec()))));
        assert!(!g.decide(id(2), Ok(Some(b"plain-bucket".to_vec()))));
        assert_eq!((g.kept(id(1)), g.kept(id(2))), (Some(true), Some(false)));
    }

    #[test]
    fn a_bucket_with_no_record_or_a_failed_read_counts_as_bound_and_is_not_kept() {
        let g = GateBuckets::parse(&["gated-bucket".into()]).unwrap();
        assert!(g.decide(id(3), Ok(None)));
        let failed = NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build();
        assert!(g.decide(id(4), Err(failed)));
        assert_eq!((g.kept(id(3)), g.kept(id(4))), (None, None));
        // through the metadata read: no record in the store, so the gate runs and nothing is kept
        let (mem, c) = (Mem::default(), ctx());
        assert!(block_on(g.bound(&mem, &scope(&c), id(5))));
        assert_eq!(g.kept(id(5)), None);
        // a kept answer is served with no read
        assert!(!g.decide(id(6), Ok(Some(b"plain-bucket".to_vec()))));
        let _ = mem.counts();
        assert!(!block_on(g.bound(&mem, &scope(&c), id(6))));
        assert_eq!(mem.counts(), (0, 0, 0));
    }

    #[test]
    fn the_list_holds_bucket_names_only_once_each() {
        assert!(GateBuckets::parse(&[]).unwrap().names.is_empty());
        assert!(GateBuckets::parse(&["Not_A_Bucket".into()]).is_err());
        assert!(GateBuckets::parse(&["a-bucket".into(), "a-bucket".into()]).is_err());
        let g = GateBuckets::parse(&["a-bucket".into(), "b.bucket".into()]).unwrap();
        assert!(g.lists(b"a-bucket") && g.lists(b"b.bucket") && !g.lists(b"c-bucket"));
    }
}
