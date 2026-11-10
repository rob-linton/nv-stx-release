//! SEAM-06 §3.15 infrastructure time state through the broker: [`TikvAuthority::read_time_state`] (TimePolicy `0x0F`
//! and TimeFrontier `0x16` at one read timestamp) and [`TikvAuthority::cas_time_frontier`] (the frontier's
//! compare-and-swap). TrustedTime T2b-2.
//!
//! nv-stx's SEAM-03 ruling (b), 10 November 2026, and its conditions:
//! 1. CP-019-internal: two inherent methods of the TiKV authority, never on the `MetadataAuthority` trait and never
//!    reachable through a tenant or namespace scope (the bodies have no `Record` impl). Only nv-stx-storage calls
//!    them, through its `SharedAuthority`; `time_state_guard` refuses any other caller in the tree.
//! 2. A true CAS: the stored value's exact bytes must equal `expected` (`None`: the key is absent), so a write
//!    racing another, or an ABA back to equal fields at another revision, is a conflict. In the same transaction
//!    `check_frontier_advance` refuses a lower `hwm_lower_ms` and any generation but the stored one + 1.
//! 3. `certified_by` is the authority's writer node, set once at construction from the hosting service's verified
//!    node identity ([`TikvAuthority::with_time_writer`]), never per call; a frontier naming another node is refused,
//!    and an authority without a writer refuses every write.
//! 4. Test-clock state is accepted only in the bed build (`bed-config-source`); every other read applies the bodies'
//!    `check_production`, and every other write refuses a test-clock frontier.
//! 5. One snapshot: both records come from the same read timestamp, which the answer carries.

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::time_state::{
    FrontierRefusal, TimeFrontier, TimePolicy, check_frontier_advance, decode_time_record,
    encode_time_record, time_frontier_key, time_policy_key,
};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use crate::authority::{TikvAuthority, map_client_error};
use crate::lb_adapter::PolicySnapshot;

/// Whether this build may hold test-clock time state (condition 4).
const ALLOW_TEST_CLOCK: bool = cfg!(feature = "bed-config-source");

/// The time state at one read timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeStateRead {
    /// The read timestamp both records come from.
    pub read_ts: u64,
    /// TimePolicy and its `record_revision`, when present.
    pub policy: Option<(TimePolicy, u64)>,
    /// TimeFrontier and its `record_revision`, when present.
    pub frontier: Option<(TimeFrontier, u64)>,
    /// The stored TimeFrontier value bytes: the `expected` of the next [`TikvAuthority::cas_time_frontier`].
    pub frontier_raw: Option<Vec<u8>>,
}

/// The outcome of a frontier CAS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontierCas {
    /// Written.
    Applied,
    /// The stored value is not `expected`: re-read and decide again. `current` is the stored frontier, when there is
    /// one that decodes.
    Conflict {
        /// The stored frontier.
        current: Option<TimeFrontier>,
    },
    /// Refused by the advance rule; nothing written.
    Refused(FrontierRefusal),
}

/// What the CAS transaction does with the value it read (pure; the decision of [`TikvAuthority::cas_time_frontier`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CasStep {
    /// Write these value bytes.
    Write(Vec<u8>),
    /// Do not write; answer this.
    Answer(FrontierCas),
}

/// The CAS decision for the `stored` value bytes (condition 2-4).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a malformed `new` or a stored value that does not decode (never overwritten blindly).
pub(crate) fn decide_frontier_cas(
    key: &[u8],
    stored: Option<&[u8]>,
    expected: Option<&[u8]>,
    new: &TimeFrontier,
    writer: &[u8; 16],
    allow_test_clock: bool,
) -> Result<CasStep, MdError> {
    new.check()?;
    let current = stored
        .map(|v| decode_time_record::<TimeFrontier>(key, v))
        .transpose()?;
    // ruling (b) condition 2: exact bytes, never a field-wise comparison (no ABA)
    if stored != expected {
        return Ok(CasStep::Answer(FrontierCas::Conflict {
            current: current.map(|(f, _)| f),
        }));
    }
    if let Err(r) = check_frontier_advance(
        current.as_ref().map(|(f, _)| f),
        new,
        writer,
        allow_test_clock,
    ) {
        return Ok(CasStep::Answer(FrontierCas::Refused(r)));
    }
    let revision = current.map_or(Some(1), |(_, rev)| rev.checked_add(1));
    let revision = revision.ok_or(MdCodecError::ValueMalformed("frontier revision overflow"))?;
    Ok(CasStep::Write(encode_time_record(key, new, revision)?))
}

fn production_read(
    policy: Option<&TimePolicy>,
    frontier: Option<&TimeFrontier>,
    allow_test_clock: bool,
) -> Result<(), MdError> {
    if !allow_test_clock {
        // ruling (b) condition 4: a production read never serves bed-only time state
        if let Some(p) = policy {
            p.check_production()?;
        }
        if let Some(f) = frontier {
            f.check_production()?;
        }
    }
    Ok(())
}

impl TikvAuthority {
    /// TimePolicy and TimeFrontier at one fresh read timestamp (condition 5), decoded and checked (condition 4).
    ///
    /// # Errors
    /// The store's failure class, or `MD_VALUE_MALFORMED` for a record that does not decode or breaks a rule.
    pub async fn read_time_state(&self) -> Result<TimeStateRead, MdError> {
        let (pk, fk) = (time_policy_key()?, time_frontier_key()?);
        let (read_ts, mut snap) = self.snapshot_at(None).await?;
        let pv = snap.get(pk.clone()).await?;
        let fv = snap.get(fk.clone()).await?;
        drop(snap);
        let policy = pv
            .as_deref()
            .map(|v| decode_time_record::<TimePolicy>(&pk, v))
            .transpose()?;
        let frontier = fv
            .as_deref()
            .map(|v| decode_time_record::<TimeFrontier>(&fk, v))
            .transpose()?;
        production_read(
            policy.as_ref().map(|(p, _)| p),
            frontier.as_ref().map(|(f, _)| f),
            ALLOW_TEST_CLOCK,
        )?;
        Ok(TimeStateRead {
            read_ts,
            policy,
            frontier,
            frontier_raw: fv,
        })
    }

    /// Compare-and-swap TimeFrontier: `expected` is the stored value bytes last read ([`TimeStateRead::frontier_raw`],
    /// `None` when absent); `new` must name this authority's writer node, advance `generation` by 1 and never lower
    /// `hwm_lower_ms` (conditions 2-4).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when no writer node is configured; `MD_VALUE_MALFORMED` for a malformed `new` or stored
    /// value; the store's failure class (an undetermined commit is ambiguous: re-read before deciding again).
    pub async fn cas_time_frontier(
        &self,
        expected: Option<&[u8]>,
        new: &TimeFrontier,
    ) -> Result<FrontierCas, MdError> {
        let writer = self.time_writer().ok_or(MdCodecError::ScopeViolation(
            "no time writer node on this authority",
        ))?;
        let key = time_frontier_key()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client()
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if let Some(a) = &active {
            a.started(txn.start_timestamp().version());
        }
        let stored = match txn.get(key.clone()).await {
            Ok(v) => v,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(map_client_error(&e, None));
            }
        };
        let step = match decide_frontier_cas(
            &key,
            stored.as_deref(),
            expected,
            new,
            &writer,
            ALLOW_TEST_CLOCK,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        match step {
            CasStep::Answer(a) => {
                let _ = txn.rollback().await;
                Ok(a)
            }
            CasStep::Write(v) => {
                if let Err(e) = txn.put(key, v).await {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
                // an optimistic conflict with a concurrent writer surfaces here as the store's error class; the
                // caller re-reads (the next decision then sees the other write's bytes)
                txn.commit().await.map_err(|e| map_client_error(&e, None))?;
                Ok(FrontierCas::Applied)
            }
        }
    }
}

/// What the bed's TimePolicy seed did (`bed-seed-time-policy`, TrustedTime T2; design note §4 "the launcher seeds the
/// policy").
#[cfg(feature = "bed-config-source")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySeed {
    /// The policy was written at this generation (1 when none was stored).
    Written {
        /// The stored generation.
        generation: u64,
    },
    /// The stored policy already says this; nothing written.
    Unchanged {
        /// The stored generation.
        generation: u64,
    },
}

/// The seed's decision over the stored value bytes (pure). An absent policy is written at generation 1 and revision 1.
/// A stored one equal to `new` in everything but the generation is unchanged. Any other is replaced at generation + 1
/// and revision + 1. Every written body passes the policy rules; a production policy (no test clock, at least two
/// agreeing) is the caller's choice.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored value that does not decode, a `new` that breaks a body rule, or an exhausted
/// generation or revision.
#[cfg(feature = "bed-config-source")]
pub(crate) fn decide_policy_seed(
    key: &[u8],
    stored: Option<&[u8]>,
    mut new: TimePolicy,
) -> Result<(PolicySeed, Option<Vec<u8>>), MdError> {
    let current = stored
        .map(|v| decode_time_record::<TimePolicy>(key, v))
        .transpose()?;
    let (generation, revision) = match &current {
        None => (1, 1),
        Some((p, rev)) => {
            new.generation = p.generation;
            if *p == new {
                return Ok((
                    PolicySeed::Unchanged {
                        generation: p.generation,
                    },
                    None,
                ));
            }
            let exhausted =
                || MdCodecError::ValueMalformed("time policy generation or revision exhausted");
            (
                p.generation.checked_add(1).ok_or_else(exhausted)?,
                rev.checked_add(1).ok_or_else(exhausted)?,
            )
        }
    };
    new.generation = generation;
    new.check()?;
    let bytes = encode_time_record(key, &new, revision)?;
    Ok((PolicySeed::Written { generation }, Some(bytes)))
}

/// The bed's TimePolicy seed: one optimistic transaction over `client` (the bed seed tools' raw client), deciding
/// with [`decide_policy_seed`]. Bed only: production writes the policy through its operator route (later, SEAM-17).
///
/// # Errors
/// As [`decide_policy_seed`], or the store's failure class (a lost race is `MD_CONFLICT`; a re-run decides again).
#[cfg(feature = "bed-config-source")]
pub async fn seed_time_policy(
    client: &tikv_client::TransactionClient,
    policy: TimePolicy,
) -> Result<PolicySeed, MdError> {
    let key = time_policy_key()?;
    let mut txn = client
        .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
        .await
        .map_err(|e| map_client_error(&e, None))?;
    let decided = match txn.get(key.clone()).await {
        Ok(stored) => decide_policy_seed(&key, stored.as_deref(), policy),
        Err(e) => Err(map_client_error(&e, None)),
    };
    let (out, bytes) = match decided {
        Ok(d) => d,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let Some(v) = bytes else {
        let _ = txn.rollback().await;
        return Ok(out);
    };
    if let Err(e) = txn.put(key, v).await {
        let _ = txn.rollback().await;
        return Err(map_client_error(&e, None));
    }
    txn.commit().await.map_err(|e| map_client_error(&e, None))?;
    Ok(out)
}

#[cfg(all(test, feature = "bed-config-source"))]
mod seed_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_metadata::records::time_state::{TimePolicySource, TimeSourceKind};

    fn policy(ids: &[&str]) -> TimePolicy {
        TimePolicy::with_defaults(
            ids.iter()
                .map(|id| TimePolicySource {
                    id: (*id).to_owned(),
                    kind: TimeSourceKind::Nts as i32,
                    endpoint_ref: format!("{id}.example:4460"),
                    trust_anchor_ref: "file:/etc/ssl/certs/ca-certificates.crt".to_owned(),
                })
                .collect(),
        )
    }

    /// First write at generation 1 and revision 1; the same policy again is unchanged; a different one replaces it at
    /// generation 2 and revision 2; a policy breaking a body rule and a stored value that does not decode are refused,
    /// never written.
    #[test]
    fn the_policy_seed_writes_once_then_advances_only_on_change() {
        let key = time_policy_key().unwrap();
        let (out, v1) = decide_policy_seed(&key, None, policy(&["a", "b"])).unwrap();
        assert_eq!(out, PolicySeed::Written { generation: 1 });
        let v1 = v1.unwrap();
        assert_eq!(
            decode_time_record::<TimePolicy>(&key, &v1).unwrap(),
            (policy(&["a", "b"]), 1)
        );
        assert_eq!(
            decide_policy_seed(&key, Some(&v1), policy(&["a", "b"])).unwrap(),
            (PolicySeed::Unchanged { generation: 1 }, None)
        );
        let (out, v2) = decide_policy_seed(&key, Some(&v1), policy(&["a", "c"])).unwrap();
        assert_eq!(out, PolicySeed::Written { generation: 2 });
        let (p2, rev) = decode_time_record::<TimePolicy>(&key, &v2.unwrap()).unwrap();
        assert_eq!((p2.generation, rev, p2.sources[1].id.as_str()), (2, 2, "c"));
        // DENY: a body rule (min_agreeing above the sources) and an undecodable stored value
        let bad = TimePolicy {
            min_agreeing_sources: 3,
            ..policy(&["a", "b"])
        };
        assert!(decide_policy_seed(&key, None, bad).is_err());
        assert!(decide_policy_seed(&key, Some(b"junk"), policy(&["a", "b"])).is_err());
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const ME: [u8; 16] = [7; 16];

    fn f(hwm: i64, generation: u64) -> TimeFrontier {
        TimeFrontier {
            hwm_lower_ms: hwm,
            certified_by: ME.to_vec(),
            generation,
            test_clock: false,
        }
    }

    fn stored(fr: &TimeFrontier, rev: u64) -> Vec<u8> {
        encode_time_record(&time_frontier_key().unwrap(), fr, rev).unwrap()
    }

    fn decide(s: Option<&[u8]>, e: Option<&[u8]>, n: &TimeFrontier) -> CasStep {
        decide_frontier_cas(&time_frontier_key().unwrap(), s, e, n, &ME, false).unwrap()
    }

    /// ALLOW: the first write (absent, expected None) at revision 1, then a monotone advance at revision + 1.
    #[test]
    fn allow_the_first_write_and_a_monotone_advance() {
        let key = time_frontier_key().unwrap();
        let CasStep::Write(v1) = decide(None, None, &f(100, 1)) else {
            panic!("first write")
        };
        assert_eq!(
            decode_time_record::<TimeFrontier>(&key, &v1).unwrap(),
            (f(100, 1), 1)
        );
        let CasStep::Write(v2) = decide(Some(&v1), Some(&v1), &f(150, 2)) else {
            panic!("advance")
        };
        assert_eq!(
            decode_time_record::<TimeFrontier>(&key, &v2).unwrap(),
            (f(150, 2), 2)
        );
    }

    /// DENY (condition 2): a stale `expected` is a conflict, including the ABA case of equal fields at another
    /// revision, and `expected None` against a present key.
    #[test]
    fn deny_a_stale_or_aba_expected() {
        let now = stored(&f(150, 2), 2);
        let aba = stored(&f(150, 2), 7); // same fields, another revision: other bytes
        assert_eq!(
            decide(Some(&now), Some(&aba), &f(160, 3)),
            CasStep::Answer(FrontierCas::Conflict {
                current: Some(f(150, 2))
            })
        );
        assert_eq!(
            decide(Some(&now), None, &f(160, 3)),
            CasStep::Answer(FrontierCas::Conflict {
                current: Some(f(150, 2))
            })
        );
        assert_eq!(
            decide(None, Some(&now), &f(1, 1)),
            CasStep::Answer(FrontierCas::Conflict { current: None })
        );
    }

    /// DENY (conditions 2-4): regression, a generation other than + 1, a foreign certifier, a production test clock.
    #[test]
    fn deny_regression_generation_foreign_certifier_and_test_clock() {
        let now = stored(&f(150, 2), 2);
        let refused = |n: &TimeFrontier| decide(Some(&now), Some(&now), n);
        assert_eq!(
            refused(&f(149, 3)),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::Regression))
        );
        assert_eq!(
            refused(&f(160, 4)),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::Generation))
        );
        let foreign = TimeFrontier {
            certified_by: vec![9; 16],
            ..f(160, 3)
        };
        assert_eq!(
            refused(&foreign),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::ForeignCertifier))
        );
        let tc = TimeFrontier {
            test_clock: true,
            ..f(160, 3)
        };
        assert_eq!(
            refused(&tc),
            CasStep::Answer(FrontierCas::Refused(FrontierRefusal::TestClock))
        );
        // a malformed `new` or stored value is an error, never a blind overwrite
        let key = time_frontier_key().unwrap();
        assert!(decide_frontier_cas(&key, None, None, &f(0, 1), &ME, false).is_err());
        assert!(
            decide_frontier_cas(&key, Some(b"junk"), Some(b"junk"), &f(1, 1), &ME, false).is_err()
        );
    }

    /// DENY (condition 4): a production read refuses a stored test-clock frontier or a bed-only policy; the bed
    /// build serves them.
    #[test]
    fn deny_a_test_clock_frontier_on_a_production_read() {
        let tc = TimeFrontier {
            test_clock: true,
            ..f(5, 1)
        };
        assert!(production_read(None, Some(&tc), false).is_err());
        assert!(production_read(None, Some(&tc), true).is_ok());
        assert!(production_read(None, Some(&f(5, 1)), false).is_ok());
        let bed_policy = TimePolicy {
            min_agreeing_sources: 1,
            ..TimePolicy::with_defaults(vec![])
        };
        assert!(production_read(Some(&bed_policy), None, false).is_err());
    }
}
