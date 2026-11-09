//! Two BackupRecord `0xB0` bodies (SEAM-24 §3.3 kinds, §3.12.1): BackupCoverage (kind `0x0C`, one row per namespace)
//! and BackupKeyDependency (kind `0x0B`, key `(key_id, sub = key_version)`).
//!
//! BackupCoverage is the positive fact a `KeyRetentionClearance` reads before it trusts an empty `0x0B` range (XO
//! ruling (ii), 9 November 2026):
//! - an absent row means the namespace's backup history is unknown, so a clearance refuses;
//! - `first_accepted_seq` absent means no checkpoint was ever accepted, so no backup can depend on a key;
//! - `first_accepted_seq` present means `0x0B` is authoritative.
//!
//! The row only moves forward (absent → never accepted → accepted at `n`, `n` never lowered) and is never deleted while
//! the namespace lives. CP-019's commit check enforces that, and also enforces that every `0x0B` put raises it in the
//! same transaction ([`crate::authority::upsert_key_dependency`] is the one typed writer).
//!
//! Pilot status (the ObjectTags `0x0320` pattern): `0x0325`/`0x0326` are this pilot's allocations in MD's `0x03xx`
//! range (`0x0322`/`0x0323` went to the writer-lock index and job idempotency entries, `0x0324` to an open PR). The §3.6.11 table rows, a `backup.v1.proto`, the generated `key-layout.v1.toml` `schemas` entries and
//! reference-laid golden fixtures are owed with the seam text (the daily docs PR); until then this file is the only
//! definition of the bytes.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of [`BackupCoverage`] (pilot allocation, see the module note).
pub const BACKUP_COVERAGE_SCHEMA_ID: u16 = 0x0325;
/// `schema_id` of [`BackupKeyDependency`] (pilot allocation, see the module note).
pub const BACKUP_KEY_DEPENDENCY_SCHEMA_ID: u16 = 0x0326;
/// `schema_version` of both bodies.
pub const BACKUP_SCHEMA_VERSION: u16 = 1;
/// SEAM-24 §3.5: a namespace has at most 4 backup policies, each with its own repository.
pub const MAX_REPOSITORIES: usize = 4;
/// The bound on `provider` (a SEAM-15 provider reference, opaque here).
pub const MAX_PROVIDER_LEN: usize = 64;

/// BackupCoverage v1 (pilot `0x0325`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BackupCoverage {
    /// The first accepted checkpoint's sequence number; absent until a checkpoint is accepted, never 0.
    #[prost(uint64, optional, tag = "1")]
    pub first_accepted_seq: Option<u64>,
}

impl Body for BackupCoverage {
    const SCHEMA_ID: u16 = BACKUP_COVERAGE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: present means accepted, never a defaulted 0
        if self.first_accepted_seq == Some(0) {
            return Err(bad("first_accepted_seq is 0"));
        }
        Ok(())
    }
}

impl BackupCoverage {
    /// Whether `self` may replace `stored` (absent → never accepted → accepted at `n` → accepted at `m ≥ n`).
    #[must_use]
    pub fn moves_forward_from(&self, stored: Option<&Self>) -> bool {
        match (
            stored.map(|s| s.first_accepted_seq),
            self.first_accepted_seq,
        ) {
            (None | Some(None), _) => true,
            (Some(Some(_)), None) => false,
            (Some(Some(n)), Some(m)) => m >= n,
        }
    }
}

/// A repository element's state (SEAM-24 §3.12.1). 0 is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ::prost::Enumeration)]
#[repr(i32)]
pub enum RepositoryState {
    Unspecified = 0,
    Live = 1,
    Retiring = 2,
}

/// One repository whose retained manifests list the key version.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RepositoryDependency {
    /// The 16-byte repository ID.
    #[prost(bytes = "vec", tag = "1")]
    pub repository_id: Vec<u8>,
    /// The first and last checkpoint sequence that list the version, `1 ≤ first_seq ≤ last_seq`.
    #[prost(uint64, tag = "2")]
    pub first_seq: u64,
    #[prost(uint64, tag = "3")]
    pub last_seq: u64,
    #[prost(enumeration = "RepositoryState", tag = "4")]
    pub state: i32,
}

/// BackupKeyDependency v1 (pilot `0x0326`): which retained checkpoints need one key version.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BackupKeyDependency {
    /// The 16-byte security domain of the key.
    #[prost(bytes = "vec", tag = "1")]
    pub security_domain: Vec<u8>,
    /// The key purpose code (SEAM-15), never 0.
    #[prost(uint32, tag = "2")]
    pub purpose: u32,
    /// The key provider reference (SEAM-15), opaque, 1..=[`MAX_PROVIDER_LEN`] bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub provider: Vec<u8>,
    /// 1..=[`MAX_REPOSITORIES`] elements, repository IDs strictly ascending (an empty list is a deleted entry).
    #[prost(message, repeated, tag = "4")]
    pub repositories: Vec<RepositoryDependency>,
}

impl Body for BackupKeyDependency {
    const SCHEMA_ID: u16 = BACKUP_KEY_DEPENDENCY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.security_domain,
            "security_domain is not a 16-byte non-zero id",
        )?;
        if self.purpose == 0 {
            return Err(bad("purpose is 0"));
        }
        if self.provider.is_empty() || self.provider.len() > MAX_PROVIDER_LEN {
            return Err(bad("provider outside 1..=64 bytes"));
        }
        if self.repositories.is_empty() || self.repositories.len() > MAX_REPOSITORIES {
            return Err(bad("repositories outside 1..=4 elements"));
        }
        let mut prev: Option<&[u8]> = None;
        for r in &self.repositories {
            id(
                &r.repository_id,
                "repository_id is not a 16-byte non-zero id",
            )?;
            if prev.is_some_and(|p| p >= r.repository_id.as_slice()) {
                return Err(bad("repository ids not strictly ascending"));
            }
            prev = Some(&r.repository_id);
            if r.first_seq == 0 || r.last_seq < r.first_seq {
                return Err(bad("a repository's seq range is not 1 <= first <= last"));
            }
            if RepositoryState::try_from(r.state).ok() == Some(RepositoryState::Unspecified)
                || RepositoryState::try_from(r.state).is_err()
            {
                return Err(bad("repository state unspecified or unknown"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn repo(id: u8) -> RepositoryDependency {
        RepositoryDependency {
            repository_id: vec![id; 16],
            first_seq: 1,
            last_seq: 3,
            state: RepositoryState::Live as i32,
        }
    }

    fn dep_with(repositories: Vec<RepositoryDependency>) -> BackupKeyDependency {
        BackupKeyDependency {
            security_domain: vec![0x0F; 16],
            purpose: 1,
            provider: b"kms-1".to_vec(),
            repositories,
        }
    }

    fn dep() -> BackupKeyDependency {
        dep_with(vec![repo(0x22)])
    }

    /// ALLOW: both bodies round-trip. DENY: a 0 seq, an empty or oversized repository list, an unordered pair, a bad
    /// range and an unspecified state are refused.
    #[test]
    fn backup_bodies_round_trip_and_their_rules_are_refused() {
        for c in [
            BackupCoverage {
                first_accepted_seq: None,
            },
            BackupCoverage {
                first_accepted_seq: Some(7),
            },
        ] {
            let b = encode_body(&c).unwrap();
            assert_eq!(decode_body::<BackupCoverage>(&b).unwrap(), c);
        }
        assert!(
            encode_body(&BackupCoverage {
                first_accepted_seq: Some(0)
            })
            .is_err()
        );
        let b = encode_body(&dep()).unwrap();
        assert_eq!(decode_body::<BackupKeyDependency>(&b).unwrap(), dep());
        assert!(encode_body(&dep_with(vec![])).is_err(), "empty");
        let five = dep_with((1..=5u8).map(repo).collect());
        assert!(encode_body(&five).is_err(), "five repositories");
        let twice = dep_with(vec![repo(0x22), repo(0x22)]);
        assert!(encode_body(&twice).is_err(), "a duplicate repository");
        let unordered = dep_with(vec![repo(0x23), repo(0x22)]);
        assert!(encode_body(&unordered).is_err(), "unordered repositories");
        let range = dep_with(vec![RepositoryDependency {
            last_seq: 0,
            ..repo(0x22)
        }]);
        assert!(encode_body(&range).is_err(), "last < first");
        let state = dep_with(vec![RepositoryDependency {
            state: 0,
            ..repo(0x22)
        }]);
        assert!(encode_body(&state).is_err(), "unspecified state");
    }

    /// The monotonic rule: absent → never accepted → accepted at n → accepted at m ≥ n; never backwards.
    #[test]
    fn coverage_moves_only_forward() {
        let never = BackupCoverage {
            first_accepted_seq: None,
        };
        let at = |n| BackupCoverage {
            first_accepted_seq: Some(n),
        };
        assert!(never.moves_forward_from(None));
        assert!(at(3).moves_forward_from(None));
        assert!(never.moves_forward_from(Some(&never)));
        assert!(at(3).moves_forward_from(Some(&never)));
        assert!(at(3).moves_forward_from(Some(&at(3))));
        assert!(at(4).moves_forward_from(Some(&at(3))));
        assert!(!never.moves_forward_from(Some(&at(3))), "accepted → never");
        assert!(!at(2).moves_forward_from(Some(&at(3))), "lowered");
    }
}
