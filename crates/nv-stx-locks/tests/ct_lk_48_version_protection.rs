//! CT-LK-48 (SEAM-06 0.5, §3.14.1 "Encoding"; INV-LK-52): `version-protection.v1` against the golden vectors of the
//! independent reference `tools/fixture-ref/lk_version_protection.py` (written from the seam text, not from this
//! crate; `--check` keeps the file equal to it).
//!
//! PRESERVE: every `ok` vector decodes, re-encodes byte for byte and passes the constructor's rules; SEAM-03 R5's two
//! named cases are exactly `VersionProtection::no_lock(None)`. DENY: every `err` vector is refused, with the named
//! `DomainError` where the vector names one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_locks::protection::{
    LegalHold, LegalHoldChange, Retention, RetentionMode, RetentionSource, VersionProtection,
};
use nv_stx_locks::time::UnixMillis;
use nv_stx_types::DomainError;
use nv_stx_types::canon::Cbe;
use nv_stx_types::generation::{BucketLockConfigGeneration, ProtectionGeneration};

const VECTORS: &str = include_str!("vectors/version-protection-v1.txt");

struct Case {
    name: String,
    bytes: Vec<u8>,
    expect: Option<String>, // None: ok; Some(""): any refusal; Some(name): that DomainError
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if let Some(n) = line.strip_prefix("[case ") {
            out.push(Case {
                name: n.trim_end_matches(']').to_owned(),
                bytes: Vec::new(),
                expect: None,
            });
        } else if let Some(b) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(b);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.strip_prefix("err=").map(str::to_owned);
        }
    }
    out
}

fn name_of(e: &DomainError) -> &'static str {
    match e {
        DomainError::MalformedEncoding => "MalformedEncoding",
        DomainError::UnsupportedSchema => "UnsupportedSchema",
        _ => "other",
    }
}

#[test]
fn ct_lk_48_vectors_cover_both_halves() {
    let c = cases();
    assert!(c.iter().filter(|c| c.expect.is_none()).count() >= 8);
    assert!(c.iter().filter(|c| c.expect.is_some()).count() >= 20);
}

/// PRESERVE: decode, re-encode byte for byte, and the decoded value rebuilds through the constructor.
#[test]
fn ct_lk_48_ok_vectors_round_trip() {
    for c in cases().iter().filter(|c| c.expect.is_none()) {
        let v = VersionProtection::from_cbe_slice(&c.bytes)
            .unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(v.to_cbe_vec(), c.bytes, "{}", c.name);
        let rebuilt = VersionProtection::new(
            v.retention().copied(),
            *v.legal_hold(),
            v.protection_generation(),
            v.published_under().copied(),
            v.bucket_lock_config_generation(),
        )
        .unwrap();
        assert_eq!(rebuilt, v, "{}", c.name);
    }
}

/// DENY: every refusal vector is refused, with the named variant where one is named.
#[test]
fn ct_lk_48_err_vectors_are_refused() {
    for c in cases().iter().filter(|c| c.expect.is_some()) {
        let e = VersionProtection::from_cbe_slice(&c.bytes)
            .expect_err(&format!("{} must be refused", c.name));
        let want = c.expect.as_deref().unwrap();
        if !want.is_empty() {
            assert_eq!(name_of(&e), want, "{}", c.name);
        }
    }
}

/// SEAM-03 R5: the unprotected-version and delete-marker golden bytes are exactly `no_lock(None)`.
#[test]
fn ct_lk_48_r5_named_cases_are_no_lock() {
    let want = VersionProtection::no_lock(None).to_cbe_vec();
    for name in ["unprotected-no-fence", "delete-marker"] {
        let c = cases().into_iter().find(|c| c.name == name).unwrap();
        assert_eq!(c.bytes, want, "{name}");
    }
}

/// The constructor applies the decode rules (INV-LK-52): legal hold on without a change, and a bucket-default retention
/// whose configuration generation differs from (or lacks) the value's, are refused; the paired valid values build.
#[test]
fn ct_lk_48_constructor_rules() {
    let g1 = ProtectionGeneration::FIRST;
    let cfg = BucketLockConfigGeneration::new(3).unwrap();
    let other = BucketLockConfigGeneration::new(4).unwrap();
    let change = LegalHoldChange {
        changed_at: UnixMillis::from_millis(1),
        change_audit_ref: [7; 16],
    };
    let off = LegalHold {
        on: false,
        last_change: None,
    };
    let on_bare = LegalHold {
        on: true,
        last_change: None,
    };
    let on = LegalHold {
        on: true,
        last_change: Some(change),
    };
    let dflt = Retention {
        mode: RetentionMode::Compliance,
        retain_until: UnixMillis::from_millis(10),
        source: RetentionSource::BucketDefault(cfg),
    };
    assert_eq!(
        VersionProtection::new(None, on_bare, g1, None, None),
        Err(DomainError::MalformedEncoding)
    );
    assert!(VersionProtection::new(None, on, g1, None, None).is_ok());
    assert_eq!(
        VersionProtection::new(Some(dflt), off, g1, None, None),
        Err(DomainError::MalformedEncoding)
    );
    assert_eq!(
        VersionProtection::new(Some(dflt), off, g1, None, Some(other)),
        Err(DomainError::MalformedEncoding)
    );
    let v = VersionProtection::new(Some(dflt), off, g1, None, Some(cfg)).unwrap();
    assert_eq!(VersionProtection::from_cbe_slice(&v.to_cbe_vec()), Ok(v));
}
