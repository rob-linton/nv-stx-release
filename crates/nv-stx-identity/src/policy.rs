//! Admission policy inputs (SEAM-13 §3.2 `src/policy.rs`, §3.9).
//!
//! This slice holds the approved reference values that §3.8 check 7 compares measurements with.
//! `ReferenceSetId`/`ReferenceSetGeneration`, the signed policy document and the `AdmissionPolicy`
//! trait arrive with the SEAM-02 types and the policy schema (`schemas/records/id/`).

use std::collections::BTreeMap;

/// One measurement as carried by an evidence format: an index, an opaque algorithm code from that
/// format and the digest bytes. The meaning of index and algorithm is the format's (BF3 values
/// qualify in M0 against firmware 32.50.1002, D26); this type only compares them exactly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Measurement {
    /// Measurement index within the format.
    pub index: u32,
    /// Format-specific digest algorithm code.
    pub alg: u16,
    /// Digest bytes.
    pub digest: Vec<u8>,
}

/// Why a reference set could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReferenceSetError {
    /// Two measurements share an index.
    DuplicateIndex,
    /// The set is empty: an empty set would approve nothing meaningful.
    Empty,
}

/// Approved measurements and the security-version floor for one hardware class (SEAM-13 §3.8
/// check 7, §3.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceSet {
    measurements: BTreeMap<u32, Measurement>,
    security_version_floor: u64,
}

impl ReferenceSet {
    /// A set of approved measurements with distinct indices.
    pub fn new(
        measurements: Vec<Measurement>,
        security_version_floor: u64,
    ) -> Result<Self, ReferenceSetError> {
        if measurements.is_empty() {
            return Err(ReferenceSetError::Empty);
        }
        let mut map = BTreeMap::new();
        for m in measurements {
            if map.insert(m.index, m).is_some() {
                return Err(ReferenceSetError::DuplicateIndex);
            }
        }
        Ok(Self {
            measurements: map,
            security_version_floor,
        })
    }

    /// The approved measurements, ascending by index (SEAM-13 0.16; since 0.25 a provider builds its challenge
    /// selector from them, `attest::FormatProvider::selector_for`).
    pub fn measurements(&self) -> impl Iterator<Item = &Measurement> {
        self.measurements.values()
    }

    /// The security-version floor.
    pub const fn security_version_floor(&self) -> u64 {
        self.security_version_floor
    }

    /// Whether `observed` equals the approved set exactly: the same indices, algorithms and
    /// digests, no missing and no extra measurement, no duplicate index. A subset never passes.
    pub fn matches(&self, observed: &[Measurement]) -> bool {
        if observed.len() != self.measurements.len() {
            return false;
        }
        let mut seen = BTreeMap::new();
        for m in observed {
            if seen.insert(m.index, ()).is_some() {
                return false;
            }
            match self.measurements.get(&m.index) {
                Some(approved) if approved == m => {}
                _ => return false,
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(index: u32, d: u8) -> Measurement {
        Measurement {
            index,
            alg: 1,
            digest: vec![d; 32],
        }
    }

    /// Check 7 comparison. DENY: a missing, extra, changed, re-algorithmed or duplicated
    /// measurement fails. PRESERVE: the exact set passes in any order.
    #[test]
    fn reference_set_exact_match() {
        let refs = ReferenceSet::new(vec![m(0, 1), m(1, 2)], 5).expect("refs");
        assert!(refs.matches(&[m(1, 2), m(0, 1)]));
        assert!(!refs.matches(&[m(0, 1)]));
        assert!(!refs.matches(&[m(0, 1), m(1, 2), m(2, 3)]));
        assert!(!refs.matches(&[m(0, 1), m(1, 9)]));
        let mut alg = m(1, 2);
        alg.alg = 2;
        assert!(!refs.matches(&[m(0, 1), alg]));
        assert!(!refs.matches(&[m(0, 1), m(0, 1)]));
        assert_eq!(refs.security_version_floor(), 5);
        assert_eq!(
            ReferenceSet::new(vec![m(0, 1), m(0, 2)], 0),
            Err(ReferenceSetError::DuplicateIndex)
        );
        assert_eq!(ReferenceSet::new(vec![], 0), Err(ReferenceSetError::Empty));
    }
}
