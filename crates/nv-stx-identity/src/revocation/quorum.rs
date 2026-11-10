//! The restart read (SEAM-13 §3.3 item 8, 0.30 r10 and r11; §3.16 consumer rule 1): a consumer that starts with no
//! installed feed takes its first snapshot as a majority read over the verifier members, never from one member, so a
//! lagging or compromised member cannot make it "fresh" without an entry an up-to-date member holds.
//!
//! [`QuorumRead`] is the accumulator, with no I/O: the feed client offers it each voter's answer, read over that voter's
//! own `verifier.api` session (whose server leaf names the voter's node, `VerifierServerCheck::for_node`).
//!
//! - **Voters** are the configured verifier members (XO ruling D2 of 9 Nov 2026, until SEAM-12 names the
//!   member-endpoint source), each with its own feed-signing key. n is their count and the quorum is ⌊n/2⌋ + 1. A
//!   member or a key named twice is refused at construction, so each voter and each key counts once.
//! - **An answer counts for voter M** only if it verifies under M's own key (another voter's key over M's session is
//!   refused), is a snapshot of this feed's trust domain and cluster, and is fresh: issued no more than
//!   `max_staleness_ms` before the consumer's time and no more than `max_skew_ms` after it. A voter answering again
//!   replaces its earlier answer (it still counts once).
//! - **Before the quorum** each counted answer's entries are returned to the caller to enforce at once
//!   (`RevocationView::enforce`), and nothing else moves: no generation, no age, no freshness.
//! - **At the quorum** [`QuorumRead::complete`] gives the union of every recorded answer's entries, at the highest
//!   generation of the answers still fresh, dated by the oldest of them.
//! - **A higher trust bundle** (phase 1, XO ruling D3, mandatory fail closed): an answer announcing a
//!   `trust_bundle_generation` above the configured one keeps the read from ever completing, because the voters of the
//!   newer bundle are unknown here. The feed stays stale until the configuration catches up (availability only).
//!   Fetching that bundle and repeating the read is a later slice.
//! - `VerifierMember` entries (subject 7) are refused whole by the decoder in this build, so a voter is never silenced
//!   here; that refusal is fail closed.

use super::{FeedError, MAX_MEMBER_KEYS, RevocationEntry, verify_feed};
use crate::decision::MemberKey;

/// One voter: a verifier member and its feed-signing key (an uncompressed P-256 point).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voter {
    /// The member ID.
    pub member_id: [u8; 16],
    /// Its feed-signing public key.
    pub public_key: Vec<u8>,
}

/// One counted answer.
#[derive(Clone, Debug)]
struct Answer {
    generation: u64,
    issued_at_ms: u64,
    entries: Vec<RevocationEntry>,
}

/// The restart read's accumulator (module docs).
#[derive(Debug)]
pub struct QuorumRead {
    voters: Vec<Voter>,
    answers: Vec<Option<Answer>>,
    trust_domain: String,
    cluster_id: [u8; 16],
    bundle_generation: u64,
    max_staleness_ms: u64,
    max_skew_ms: u64,
    /// The highest `trust_bundle_generation` above `bundle_generation` an answer announced.
    announced: Option<u64>,
}

/// A completed restart read, installed with `RevocationView::install_quorum`. Only [`QuorumRead::complete`] makes
/// one, so nothing unverified is ever installed through it.
#[derive(Clone, Debug)]
pub struct QuorumSnapshot {
    trust_domain: String,
    cluster_id: [u8; 16],
    generation: u64,
    issued_at_ms: u64,
    entries: Vec<RevocationEntry>,
}

impl QuorumSnapshot {
    /// The feed's trust domain.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }
    /// The feed's cluster.
    pub fn cluster_id(&self) -> [u8; 16] {
        self.cluster_id
    }
    /// The highest generation among the counted answers.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// The oldest `issued_at_ms` among the counted answers.
    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }
    /// The union of every recorded answer's entries.
    pub fn entries(&self) -> &[RevocationEntry] {
        &self.entries
    }
}

impl QuorumRead {
    /// A read over `voters` for the feed of `trust_domain` and `cluster_id`, at the configured trust-bundle
    /// generation, with §3.16 rule 3's staleness bound and the clock-skew allowance (both in milliseconds).
    ///
    /// # Errors
    /// [`FeedError::Malformed`] for no voter, a member or a key named twice; [`FeedError::TooManyMemberKeys`] for more
    /// than [`MAX_MEMBER_KEYS`].
    pub fn new(
        voters: Vec<Voter>,
        trust_domain: &str,
        cluster_id: [u8; 16],
        bundle_generation: u64,
        max_staleness_ms: u64,
        max_skew_ms: u64,
    ) -> Result<Self, FeedError> {
        if voters.is_empty() {
            return Err(FeedError::Malformed("no verifier member to read"));
        }
        if voters.len() > MAX_MEMBER_KEYS {
            return Err(FeedError::TooManyMemberKeys);
        }
        // SEAM-13 INV-ID-10: (r11) each voter counts once and each key counts once
        for (i, v) in voters.iter().enumerate() {
            let earlier = voters.get(..i).unwrap_or_default();
            if earlier
                .iter()
                .any(|w| w.member_id == v.member_id || w.public_key == v.public_key)
            {
                return Err(FeedError::Malformed("a verifier member or key named twice"));
            }
        }
        let answers = vec![None; voters.len()];
        Ok(Self {
            voters,
            answers,
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            bundle_generation,
            max_staleness_ms,
            max_skew_ms,
            announced: None,
        })
    }

    /// The number of voters (n).
    pub fn voters(&self) -> usize {
        self.voters.len()
    }

    /// The quorum: ⌊n/2⌋ + 1.
    pub fn quorum(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    /// The highest trust-bundle generation above the configured one that an answer announced, if any (the read then
    /// never completes, module docs).
    pub fn announced(&self) -> Option<u64> {
        self.announced
    }

    /// Offers `bytes`, read over voter `voter`'s own session, at the consumer's time `now_ms`. On success the answer
    /// is recorded for that voter (replacing an earlier one) and its entries are returned, to be enforced at once.
    ///
    /// # Errors
    /// Every [`FeedError`] of `verify_feed` under that voter's key alone ([`FeedError::UnknownSigner`] for any other
    /// key), [`FeedError::TrustDomainMismatch`], [`FeedError::NotASnapshot`], [`FeedError::FutureDated`],
    /// [`FeedError::Stale`], and [`FeedError::Malformed`] for a voter index out of range. A refused answer records
    /// nothing.
    pub fn offer(
        &mut self,
        voter: usize,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Vec<RevocationEntry>, FeedError> {
        let v = self
            .voters
            .get(voter)
            .ok_or(FeedError::Malformed("no such voter"))?;
        // SEAM-13 INV-ID-10: (r11) an answer counts for voter M only under M's own key
        let key = [MemberKey {
            member_id: v.member_id,
            public_key: &v.public_key,
        }];
        let (f, _) = verify_feed(bytes, &key)?;
        if f.trust_domain != self.trust_domain || f.cluster_id != self.cluster_id {
            return Err(FeedError::TrustDomainMismatch);
        }
        if f.base_generation != 0 {
            return Err(FeedError::NotASnapshot);
        }
        // SEAM-13 INV-ID-10: (r10) an answer counts only while fresh; a future-dated one never
        if f.issued_at_ms > now_ms.saturating_add(self.max_skew_ms) {
            return Err(FeedError::FutureDated);
        }
        if f.issued_at_ms.saturating_add(self.max_staleness_ms) < now_ms {
            return Err(FeedError::Stale);
        }
        // SEAM-13 INV-ID-10: (D3, phase 1) a newer bundle's voters are unknown here, so the read stays open
        if f.trust_bundle_generation > self.bundle_generation {
            self.announced = Some(self.announced.map_or(f.trust_bundle_generation, |a| {
                a.max(f.trust_bundle_generation)
            }));
        }
        let entries = f.entries.clone();
        if let Some(slot) = self.answers.get_mut(voter) {
            *slot = Some(Answer {
                generation: f.generation,
                issued_at_ms: f.issued_at_ms,
                entries: f.entries,
            });
        }
        Ok(entries)
    }

    /// The answers that count at `now_ms`: recorded and still within the staleness bound.
    fn counted(&self, now_ms: u64) -> impl Iterator<Item = &Answer> {
        self.answers
            .iter()
            .flatten()
            .filter(move |a| a.issued_at_ms.saturating_add(self.max_staleness_ms) >= now_ms)
    }

    /// How many voters' answers count at `now_ms`.
    pub fn answered(&self, now_ms: u64) -> usize {
        self.counted(now_ms).count()
    }

    /// The completed read at `now_ms`, once a quorum of voters' answers count and no answer announced a newer
    /// trust bundle; `None` otherwise (the consumer stays stale).
    pub fn complete(&self, now_ms: u64) -> Option<QuorumSnapshot> {
        if self.announced.is_some() || self.answered(now_ms) < self.quorum() {
            return None;
        }
        let generation = self.counted(now_ms).map(|a| a.generation).max()?;
        let issued_at_ms = self.counted(now_ms).map(|a| a.issued_at_ms).min()?;
        // the union over every recorded answer (a stale one's entries were enforced on receipt and stay)
        let mut entries: Vec<RevocationEntry> = Vec::new();
        for e in self.answers.iter().flatten().flat_map(|a| a.entries.iter()) {
            // SEAM-13 INV-ID-10: (r11) whole-entry equality: a voter reusing another entry's `id` with other content
            // adds a second entry and never hides the first
            if !entries.contains(e) {
                entries.push(e.clone());
            }
        }
        Some(QuorumSnapshot {
            trust_domain: self.trust_domain.clone(),
            cluster_id: self.cluster_id,
            generation,
            issued_at_ms,
            entries,
        })
    }
}

#[cfg(test)]
#[path = "quorum_tests.rs"]
mod tests;
