//! SEAM-03 §3.4.5 infrastructure TimePolicy `0x0F` and TimeFrontier `0x16`: the value bodies v1 ([`TimePolicy`],
//! `schema_id` 0x0603; [`TimeFrontier`], 0x0604), mirroring `schemas/records/lk/time-policy.v1.proto` and
//! `time-frontier.v1.proto` (SEAM-06 §3.15.2). SEAM-06 owns the meaning of every field; MD owns the bytes. Decoding
//! goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`]. Every refusal is `MD_VALUE_MALFORMED`.
//!
//! Access (nv-stx's SEAM-03 ruling (b), 10 November 2026): CP-019-internal `read_time_state` / `cas_time_frontier`
//! only, never a tenant or namespace scope. [`check_frontier_advance`] is the CAS's in-transaction rule.
//! Production readers also apply `check_production` (no test-clock state, at least two agreeing sources); only the
//! bed path (`bed-config-source`) may skip it.
//!
//! Pilot status: `0x0603`/`0x0604` are SEAM-06's `0x06xx` body range. The §3.6.11 table rows and the generated
//! `key-layout.v1.toml` `schemas` entries are owed with the seam text (the daily docs PR, held by nv-stx); until then
//! the `.proto` files and this file are the definition of the bytes.

use super::publication::{Body, bad, decode_body, encode_body, id, required_enum};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tags (SEAM-03 §3.4.5).
pub const FAMILY_TIME_POLICY: u8 = 0x0F;
/// TimeFrontier's family tag.
pub const FAMILY_TIME_FRONTIER: u8 = 0x16;

/// A time-state body: the family it is stored under.
pub trait TimeStateBody: Body {
    /// The infrastructure family.
    const FAMILY: u8;
}

impl TimeStateBody for TimePolicy {
    const FAMILY: u8 = FAMILY_TIME_POLICY;
}

impl TimeStateBody for TimeFrontier {
    const FAMILY: u8 = FAMILY_TIME_FRONTIER;
}

/// The TimePolicy key `<infrastructure> 0F` (empty tuple).
///
/// # Errors
/// `MD_VALUE_MALFORMED` only if the key codec refuses (never for these constants).
pub fn time_policy_key() -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::infrastructure(FAMILY_TIME_POLICY).finish()
}

/// The TimeFrontier key `<infrastructure> 16` (empty tuple).
///
/// # Errors
/// As [`time_policy_key`].
pub fn time_frontier_key() -> Result<Vec<u8>, MdCodecError> {
    KeyBuf::infrastructure(FAMILY_TIME_FRONTIER).finish()
}

fn time_header<B: TimeStateBody>(key: &[u8]) -> Result<KeyHeader, MdCodecError> {
    let (kh, r) = read_header(key)?;
    if kh.domain != DomainClass::Infrastructure
        || kh.family != B::FAMILY
        || !r.remaining().is_empty()
    {
        return Err(bad("a key outside the record's infrastructure time family"));
    }
    Ok(kh)
}

/// The stored value of `body` at `key` with `record_revision` `revision`: the §3.5 header (infrastructure domain, no
/// owner stamp, no protection, no flags) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the body's family or a body that breaks its rules.
pub fn encode_time_record<B: TimeStateBody>(
    key: &[u8],
    body: &B,
    revision: u64,
) -> Result<Vec<u8>, MdCodecError> {
    let kh = time_header::<B>(key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: B::FAMILY,
        protection: ValueProtection::None,
        schema_id: B::SCHEMA_ID,
        schema_version: TIME_STATE_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The body and `record_revision` of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules). Production readers also call the body's `check_production`.
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_time_record<B: TimeStateBody>(
    key: &[u8],
    bytes: &[u8],
) -> Result<(B, u64), MdCodecError> {
    let kh = time_header::<B>(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != B::SCHEMA_ID
        || v.header.schema_version != TIME_STATE_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a time-state record with another schema, protection or flags",
        ));
    }
    Ok((decode_body(&v.body)?, v.header.record_revision))
}

/// `schema_version` of both bodies.
pub const TIME_STATE_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of [`TimePolicy`].
pub const TIME_POLICY_SCHEMA_ID: u16 = 0x0603;
/// `schema_id` of [`TimeFrontier`].
pub const TIME_FRONTIER_SCHEMA_ID: u16 = 0x0604;
/// The most `sources`.
pub const SOURCES_MAX: usize = 16;
/// A source `id` is 1..=this many bytes.
pub const SOURCE_ID_MAX: usize = 64;
/// `endpoint_ref` and `trust_anchor_ref` are 1..=this many bytes (NTS sources).
pub const REF_MAX: usize = 255;

/// SEAM-06 §3.15.2 `sources[].kind` (closed registry, OD-LK-08).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum TimeSourceKind {
    Unspecified = 0,
    /// Authenticated NTP (RFC 8915).
    Nts = 1,
    /// The development test clock (§3.15.6).
    DevelopmentTestClock = 2,
}

/// SEAM-06 §3.15.2 `hardening` (§3.14.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum RetentionHardening {
    Unspecified = 0,
    Baseline = 1,
    Strict = 2,
}

/// One `sources[]` entry.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TimePolicySource {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(enumeration = "TimeSourceKind", tag = "2")]
    pub kind: i32,
    #[prost(string, tag = "3")]
    pub endpoint_ref: String,
    #[prost(string, tag = "4")]
    pub trust_anchor_ref: String,
}

/// TimePolicy `0x0F` v1 (SEAM-06 §3.15.2).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TimePolicy {
    #[prost(uint64, tag = "1")]
    pub generation: u64,
    #[prost(message, repeated, tag = "2")]
    pub sources: Vec<TimePolicySource>,
    #[prost(uint32, tag = "3")]
    pub min_agreeing_sources: u32,
    #[prost(uint32, tag = "4")]
    pub max_uncertainty_ms: u32,
    #[prost(uint32, tag = "5")]
    pub drift_bound_ppm: u32,
    #[prost(uint32, tag = "6")]
    pub sample_interval_ms: u32,
    #[prost(uint32, tag = "7")]
    pub evidence_max_age_ms: u32,
    #[prost(uint32, tag = "8")]
    pub max_forward_step_ms: u32,
    #[prost(uint32, tag = "9")]
    pub rollback_tolerance_ms: u32,
    #[prost(uint32, tag = "10")]
    pub max_peer_disagreement_ms: u32,
    #[prost(uint32, tag = "11")]
    pub block_view_max_age_ms: u32,
    #[prost(enumeration = "RetentionHardening", tag = "12")]
    pub hardening: i32,
}

/// TimeFrontier `0x16` v1 (SEAM-06 §3.15.2).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct TimeFrontier {
    #[prost(int64, tag = "1")]
    pub hwm_lower_ms: i64,
    #[prost(bytes = "vec", tag = "2")]
    pub certified_by: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    #[prost(bool, tag = "4")]
    pub test_clock: bool,
}

fn ref_ok(s: &str) -> bool {
    (1..=REF_MAX).contains(&s.len())
}

impl TimePolicy {
    /// The §3.15.2 defaults with `generation` 1 and these `sources`.
    #[must_use]
    pub fn with_defaults(sources: Vec<TimePolicySource>) -> Self {
        Self {
            generation: 1,
            sources,
            min_agreeing_sources: 2,
            max_uncertainty_ms: 2_000,
            drift_bound_ppm: 100,
            sample_interval_ms: 32_000,
            evidence_max_age_ms: 300_000,
            max_forward_step_ms: 60_000,
            rollback_tolerance_ms: 2_000,
            max_peer_disagreement_ms: 5_000,
            block_view_max_age_ms: 5_000,
            hardening: RetentionHardening::Baseline as i32,
        }
    }

    /// The production rules on top of [`Body::check`]: no development test clock, and at least two agreeing sources.
    /// Every non-bed reader applies it.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the rule.
    pub fn check_production(&self) -> Result<(), MdCodecError> {
        self.check()?;
        if self
            .sources
            .iter()
            .any(|s| s.kind == TimeSourceKind::DevelopmentTestClock as i32)
        {
            return Err(bad("development_test_clock source outside the bed"));
        }
        if self.min_agreeing_sources < 2 {
            return Err(bad("min_agreeing_sources below 2 outside the bed"));
        }
        Ok(())
    }
}

impl Body for TimePolicy {
    const SCHEMA_ID: u16 = TIME_POLICY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        if !(1..=SOURCES_MAX).contains(&self.sources.len()) {
            return Err(bad("sources is not 1..=16 entries"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for s in &self.sources {
            let id_ok = (1..=SOURCE_ID_MAX).contains(&s.id.len())
                && s.id
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c));
            if !id_ok {
                return Err(bad("source id is not 1..=64 bytes of [a-z0-9._-]"));
            }
            if !ids.insert(s.id.as_str()) {
                return Err(bad("source ids are not unique"));
            }
            let kind: TimeSourceKind = required_enum(s.kind, "source kind is not listed")?;
            match kind {
                TimeSourceKind::Nts if ref_ok(&s.endpoint_ref) && ref_ok(&s.trust_anchor_ref) => {}
                TimeSourceKind::Nts => {
                    return Err(bad("nts source without endpoint_ref and trust_anchor_ref"));
                }
                _ if s.endpoint_ref.is_empty() && s.trust_anchor_ref.is_empty() => {}
                _ => return Err(bad("development_test_clock source with a reference")),
            }
        }
        let n = u32::try_from(self.sources.len()).unwrap_or(u32::MAX);
        if !(1..=n).contains(&self.min_agreeing_sources) {
            return Err(bad("min_agreeing_sources is not 1..=len(sources)"));
        }
        if !(1..=60_000).contains(&self.max_uncertainty_ms) {
            return Err(bad("max_uncertainty_ms is not 1..=60000"));
        }
        if !(1..=1_000).contains(&self.drift_bound_ppm) {
            return Err(bad("drift_bound_ppm is not 1..=1000"));
        }
        if !(1_000..=3_600_000).contains(&self.sample_interval_ms) {
            return Err(bad("sample_interval_ms is not 1000..=3600000"));
        }
        if !(self.sample_interval_ms..=86_400_000).contains(&self.evidence_max_age_ms) {
            return Err(bad(
                "evidence_max_age_ms is not sample_interval_ms..=86400000",
            ));
        }
        if self.max_forward_step_ms == 0
            || self.max_peer_disagreement_ms == 0
            || self.block_view_max_age_ms == 0
        {
            return Err(bad("a bound that must be non-zero is 0"));
        }
        if self.rollback_tolerance_ms > 60_000 {
            return Err(bad("rollback_tolerance_ms above 60000"));
        }
        required_enum::<RetentionHardening>(self.hardening, "hardening is not listed")?;
        Ok(())
    }
}

impl TimeFrontier {
    /// The production rule on top of [`Body::check`]: never a test-clock frontier. Every non-bed reader applies it.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED`.
    pub fn check_production(&self) -> Result<(), MdCodecError> {
        self.check()?;
        if self.test_clock {
            return Err(bad("test_clock frontier outside the bed"));
        }
        Ok(())
    }
}

impl Body for TimeFrontier {
    const SCHEMA_ID: u16 = TIME_FRONTIER_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.hwm_lower_ms < 1 {
            return Err(bad("hwm_lower_ms below 1"));
        }
        id(&self.certified_by, "certified_by is not a 16-byte NodeId")?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        Ok(())
    }
}

/// Why a TimeFrontier write is refused inside the CAS transaction (besides a stale `expected`, which is a conflict).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontierRefusal {
    /// `hwm_lower_ms` below the stored one.
    Regression,
    /// `generation` is not the stored one + 1 (1 for the first write).
    Generation,
    /// `certified_by` is not the writer's authenticated node.
    ForeignCertifier,
    /// A test-clock frontier on a production path.
    TestClock,
}

/// The in-transaction rule of `cas_time_frontier` (nv-stx's ruling, conditions 2-4): `new` must be certified by
/// `writer` (the broker session's authenticated node), at `stored.generation + 1` (1 when absent), and never below
/// `stored.hwm_lower_ms`; a test-clock frontier only when `allow_test_clock` (the bed path). The caller has already
/// checked `new` as a body (`MD_VALUE_MALFORMED` otherwise).
///
/// # Errors
/// [`FrontierRefusal`] naming the first rule broken.
pub fn check_frontier_advance(
    stored: Option<&TimeFrontier>,
    new: &TimeFrontier,
    writer: &[u8; 16],
    allow_test_clock: bool,
) -> Result<(), FrontierRefusal> {
    if new.certified_by.as_slice() != writer {
        return Err(FrontierRefusal::ForeignCertifier);
    }
    if new.test_clock && !allow_test_clock {
        return Err(FrontierRefusal::TestClock);
    }
    let want = stored.map_or(Some(1), |s| s.generation.checked_add(1));
    if Some(new.generation) != want {
        return Err(FrontierRefusal::Generation);
    }
    if stored.is_some_and(|s| new.hwm_lower_ms < s.hwm_lower_ms) {
        return Err(FrontierRefusal::Regression);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::records::publication::{decode_body, encode_body};
    use prost::Message;

    fn nts(id: &str) -> TimePolicySource {
        TimePolicySource {
            id: id.to_owned(),
            kind: TimeSourceKind::Nts as i32,
            endpoint_ref: format!("{id}.example:4460"),
            trust_anchor_ref: "bundle:nts-roots-v1".to_owned(),
        }
    }

    fn frontier(hwm: i64, generation: u64) -> TimeFrontier {
        TimeFrontier {
            hwm_lower_ms: hwm,
            certified_by: vec![7; 16],
            generation,
            test_clock: false,
        }
    }

    #[test]
    fn a_default_policy_and_a_frontier_round_trip_canonically() {
        let p = TimePolicy::with_defaults(vec![nts("cloudflare"), nts("netnod")]);
        let bytes = encode_body(&p).unwrap();
        assert_eq!(decode_body::<TimePolicy>(&bytes).unwrap(), p);
        p.check_production().unwrap();
        let f = frontier(1_794_268_800_000, 1);
        let fb = encode_body(&f).unwrap();
        assert_eq!(decode_body::<TimeFrontier>(&fb).unwrap(), f);
        f.check_production().unwrap();
        let mut extra = bytes.clone();
        extra.extend_from_slice(&[0x68, 0x01]); // field 13
        assert!(decode_body::<TimePolicy>(&extra).is_err());
    }

    #[test]
    fn the_policy_rules_refuse_defaults_and_bad_bounds() {
        let ok = TimePolicy::with_defaults(vec![nts("a"), nts("b")]);
        let tc = TimePolicySource {
            id: "tc".to_owned(),
            kind: TimeSourceKind::DevelopmentTestClock as i32,
            ..TimePolicySource::default()
        };
        let with_sources = |s: Vec<TimePolicySource>| TimePolicy {
            sources: s,
            ..ok.clone()
        };
        let bad_ones = [
            TimePolicy {
                generation: 0,
                ..ok.clone()
            },
            with_sources(vec![]),
            with_sources((0..17).map(|i| nts(&format!("s{i}"))).collect()),
            with_sources(vec![nts("a"), nts("a")]),
            with_sources(vec![nts("A"), nts("b")]),
            with_sources(vec![
                TimePolicySource {
                    kind: 0,
                    ..nts("a")
                },
                nts("b"),
            ]),
            with_sources(vec![
                TimePolicySource {
                    endpoint_ref: String::new(),
                    ..nts("a")
                },
                nts("b"),
            ]),
            with_sources(vec![
                TimePolicySource {
                    endpoint_ref: "x".into(),
                    ..tc.clone()
                },
                nts("b"),
            ]),
            TimePolicy {
                min_agreeing_sources: 0,
                ..ok.clone()
            },
            TimePolicy {
                min_agreeing_sources: 3,
                ..ok.clone()
            },
            TimePolicy {
                max_uncertainty_ms: 0,
                ..ok.clone()
            },
            TimePolicy {
                drift_bound_ppm: 0,
                ..ok.clone()
            },
            TimePolicy {
                sample_interval_ms: 999,
                ..ok.clone()
            },
            TimePolicy {
                evidence_max_age_ms: 31_999,
                ..ok.clone()
            },
            TimePolicy {
                max_forward_step_ms: 0,
                ..ok.clone()
            },
            TimePolicy {
                rollback_tolerance_ms: 60_001,
                ..ok.clone()
            },
            TimePolicy {
                hardening: 0,
                ..ok.clone()
            },
        ];
        for (i, b) in bad_ones.iter().enumerate() {
            assert!(b.check().is_err(), "case {i} passed: {b:?}");
            assert!(
                decode_body::<TimePolicy>(&b.encode_to_vec()).is_err(),
                "case {i}"
            );
        }
        // bed-only: a test clock and min 1 pass the body rules, never the production ones
        let bed = TimePolicy {
            sources: vec![tc],
            min_agreeing_sources: 1,
            ..ok.clone()
        };
        bed.check().unwrap();
        assert!(bed.check_production().is_err());
        assert!(
            TimePolicy {
                min_agreeing_sources: 1,
                ..ok
            }
            .check_production()
            .is_err()
        );
    }

    /// nv-stx's condition 4 DENY: a test-clock frontier decodes on the bed path, never passes a production read.
    #[test]
    fn deny_a_test_clock_frontier_on_a_production_read() {
        let f = TimeFrontier {
            test_clock: true,
            ..frontier(5, 1)
        };
        let bytes = encode_body(&f).unwrap();
        let read = decode_body::<TimeFrontier>(&bytes).unwrap();
        assert!(read.check_production().is_err());
        for bad in [
            frontier(0, 1),
            frontier(5, 0),
            TimeFrontier {
                certified_by: vec![0; 16],
                ..frontier(5, 1)
            },
        ] {
            assert!(decode_body::<TimeFrontier>(&bad.encode_to_vec()).is_err());
        }
    }

    #[test]
    fn the_record_envelope_round_trips_and_refuses_another_family() {
        let (pk, fk) = (time_policy_key().unwrap(), time_frontier_key().unwrap());
        assert_ne!(pk, fk);
        let p = TimePolicy::with_defaults(vec![nts("a"), nts("b")]);
        let pv = encode_time_record(&pk, &p, 3).unwrap();
        assert_eq!(
            decode_time_record::<TimePolicy>(&pk, &pv).unwrap(),
            (p.clone(), 3)
        );
        let f = frontier(9, 1);
        let fv = encode_time_record(&fk, &f, 1).unwrap();
        assert_eq!(
            decode_time_record::<TimeFrontier>(&fk, &fv).unwrap(),
            (f.clone(), 1)
        );
        // a body under the other family's key, or read as the other body, is refused
        assert!(encode_time_record(&fk, &p, 1).is_err());
        assert!(decode_time_record::<TimeFrontier>(&fk, &pv).is_err());
        assert!(decode_time_record::<TimePolicy>(&pk, &fv).is_err());
        // a broken body never gets written
        assert!(encode_time_record(&fk, &frontier(0, 1), 1).is_err());
    }

    #[test]
    fn the_frontier_advance_rule() {
        let me = [7u8; 16];
        // ALLOW: the first write at generation 1, then a monotone advance at +1 (an equal hwm is allowed)
        check_frontier_advance(None, &frontier(100, 1), &me, false).unwrap();
        check_frontier_advance(Some(&frontier(100, 1)), &frontier(100, 2), &me, false).unwrap();
        check_frontier_advance(Some(&frontier(100, 1)), &frontier(150, 2), &me, false).unwrap();
        // DENY: regression, a skipped or repeated generation, another certifier, a test clock in production
        let r =
            |s: Option<&TimeFrontier>, n: &TimeFrontier| check_frontier_advance(s, n, &me, false);
        assert_eq!(
            r(Some(&frontier(100, 1)), &frontier(99, 2)),
            Err(FrontierRefusal::Regression)
        );
        assert_eq!(
            r(Some(&frontier(100, 1)), &frontier(150, 3)),
            Err(FrontierRefusal::Generation)
        );
        assert_eq!(
            r(Some(&frontier(100, 1)), &frontier(150, 1)),
            Err(FrontierRefusal::Generation)
        );
        assert_eq!(r(None, &frontier(150, 2)), Err(FrontierRefusal::Generation));
        assert_eq!(
            r(Some(&frontier(100, u64::MAX)), &frontier(150, u64::MAX)),
            Err(FrontierRefusal::Generation)
        );
        let foreign = TimeFrontier {
            certified_by: vec![8; 16],
            ..frontier(150, 2)
        };
        assert_eq!(
            r(Some(&frontier(100, 1)), &foreign),
            Err(FrontierRefusal::ForeignCertifier)
        );
        let tc = TimeFrontier {
            test_clock: true,
            ..frontier(150, 1)
        };
        assert_eq!(r(None, &tc), Err(FrontierRefusal::TestClock));
        check_frontier_advance(None, &tc, &me, true).unwrap();
    }

    /// DENY (nv-stx's ruling (b) condition 1): no tenant namespace scope reaches either family; a scoped transaction
    /// refuses the infrastructure keys as members. ALLOW: the keys are the infrastructure domain's 0x0F and 0x16.
    #[test]
    fn deny_a_tenant_scope_reaching_either_time_family() {
        let scope = crate::key::ScopeHeader::namespace(&[1; 16], &[2; 16]).unwrap();
        for k in [time_policy_key().unwrap(), time_frontier_key().unwrap()] {
            assert!(
                scope.check_member(&k).is_err(),
                "a tenant scope reached {k:02x?}"
            );
        }
        let infra = |f| KeyBuf::infrastructure(f).finish().unwrap();
        assert_eq!(time_policy_key().unwrap(), infra(FAMILY_TIME_POLICY));
        assert_eq!(time_frontier_key().unwrap(), infra(FAMILY_TIME_FRONTIER));
        assert_ne!(time_policy_key().unwrap(), time_frontier_key().unwrap());
    }
}
