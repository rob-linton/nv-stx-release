//! SEAM-02 CT-DM-35 (0.22): DM-CBE of `CapabilityBinding` (struct code 0x0201) and its components, both halves.
//!
//! Oracle: `tests/vectors/capability-binding-v1.txt`, written by the independent reference
//! `tools/fixture-ref/dm_capability_binding_ref.py` (its own big-endian writer from the seam text; `--check`
//! reproduces it). Every `ok` case decodes and re-encodes byte for byte; every `err` case is refused with its own
//! error. The PRESERVE half that builds a kernel binding needs `mint-ids` (xtask ci tests this crate with
//! `--all-features`). The no-decoder and no-conversion halves are compile-fail doctests on the types.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_types::Cbe;
use nv_stx_types::context::{
    AdmissionRef, CapabilityBindingClaim, ExtensionContext, OperationCode,
};
use nv_stx_types::error::DomainError;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef};

const VECTORS: &str = include_str!("vectors/capability-binding-v1.txt");

struct Case {
    name: String,
    typ: String,
    bytes: Vec<u8>,
    expect: String,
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
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: n.to_owned(),
                typ: String::new(),
                bytes: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(t) = line.strip_prefix("type=") {
            out.last_mut().unwrap().typ = t.to_owned();
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

/// Decodes as the case's type and, on success, re-encodes; returns the re-encoding or the refusal.
fn run(c: &Case) -> Result<Vec<u8>, DomainError> {
    fn rt<T: Cbe>(b: &[u8]) -> Result<Vec<u8>, DomainError> {
        T::from_cbe_slice(b).map(|v| v.to_cbe_vec())
    }
    match c.typ.as_str() {
        "binding" => rt::<CapabilityBindingClaim>(&c.bytes),
        // B3: the ObjectRead body decoder, the only one that admits the all-zero (unresolved Current) generation
        "binding-object-read" => {
            let mut r = nv_stx_types::canon::Reader::new(&c.bytes);
            let v = CapabilityBindingClaim::decode_object_read(&mut r)?;
            r.finish()?;
            Ok(v.to_cbe_vec())
        }
        "service-instance-ref" => rt::<ServiceInstanceRef>(&c.bytes),
        "instance-ref" => rt::<InstanceRef>(&c.bytes),
        "admission-ref" => rt::<AdmissionRef>(&c.bytes),
        "operation-code" => rt::<OperationCode>(&c.bytes),
        "object-key" => rt::<ObjectKey>(&c.bytes),
        "extension-context" => rt::<ExtensionContext>(&c.bytes),
        other => panic!("[{}] unknown type {other}", c.name),
    }
}

#[test]
fn ct_dm_35_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 25);
    assert_eq!(c.iter().filter(|c| c.expect == "ok").count(), 10);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        15
    );
}

/// PRESERVE: every reference value decodes and re-encodes byte for byte.
#[test]
fn ct_dm_35_reference_values_round_trip() {
    for c in cases().iter().filter(|c| c.expect == "ok") {
        let again = run(c).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(again, c.bytes, "[{}]", c.name);
    }
}

/// DENY: each reference negative is refused with its own error (an empty name accepts any refusal).
#[test]
fn ct_dm_35_reference_negatives_are_refused() {
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let e = run(c)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(got.starts_with(want), "[{}] want {want}, got {got}", c.name);
    }
}

/// DENY: every truncation of a valid binding is refused.
#[test]
fn ct_dm_35_every_truncation_is_refused() {
    let full = cases()
        .into_iter()
        .find(|c| c.name == "ok-binding-full")
        .unwrap()
        .bytes;
    for n in 0..full.len() {
        assert!(
            CapabilityBindingClaim::from_cbe_slice(&full[..n]).is_err(),
            "prefix of {n} bytes accepted"
        );
    }
}

/// PRESERVE with the kernel's constructor: a binding built from real identities encodes to the reference bytes, the
/// claim decoded from them is the binding field by field, and a claim differing in one field is not.
#[cfg(feature = "mint-ids")]
#[test]
fn ct_dm_35_kernel_binding_encodes_to_the_reference_and_its_claim_matches() {
    use nv_stx_types::context::CapabilityBinding;
    use nv_stx_types::generation::{
        BindingGeneration, FencingCounter, PolicyGeneration, ProviderProfileGeneration,
    };
    use nv_stx_types::handle::ByteRange;
    use nv_stx_types::id::{BindingId, InternalGenerationId, TypedId};
    use nv_stx_types::scope::{BucketScope, NamespaceScope};
    use nv_stx_types::topology::ServiceRole;
    use nv_stx_types::version::{ObjectIdentity, ObjectVersionIdentity};

    fn tid<K: nv_stx_types::id::IdKind>(n: u8) -> TypedId<K> {
        let mut b = [0u8; 16];
        b[15] = n;
        TypedId::from_bytes(b).unwrap()
    }
    let object = ObjectIdentity {
        bucket: BucketScope {
            ns: NamespaceScope {
                tenant: tid::<_>(1),
                namespace: tid::<_>(2),
            },
            bucket: tid::<_>(3),
        },
        key: ObjectKey::from_wire_bytes("photos/2026/cat ü.jpg".as_bytes()).unwrap(),
    };
    let generation: InternalGenerationId = tid::<_>(4);
    let worker = ServiceInstanceRef {
        node: tid::<_>(5),
        role: ServiceRole::Storage,
    };
    let binding_id: BindingId = tid::<_>(6);
    // SEAM-02 INV-DM-32: this crate's own tests may take the token (0.27; nv-stx-types is a confined dependent of the seal)
    let seal = nv_stx_mint_seal::token();
    let full = CapabilityBinding::new(
        &seal,
        ObjectVersionIdentity::new(&seal, object.clone(), generation),
        ByteRange::new(0, 1024).unwrap(),
        OperationCode(21),
        worker,
        Some(FencingCounter::new(7).unwrap()),
        ProviderProfileGeneration::new(3).unwrap(),
        Some((binding_id, BindingGeneration::new(2).unwrap())),
        PolicyGeneration::new(9).unwrap(),
    );
    let reference = |name: &str| cases().into_iter().find(|c| c.name == name).unwrap().bytes;
    assert_eq!(full.to_cbe_vec(), reference("ok-binding-full"));
    let claim = CapabilityBindingClaim::from_cbe_slice(&full.to_cbe_vec()).unwrap();
    assert!(full.is_claimed_by(&claim));
    assert_eq!(claim.to_cbe_vec(), full.to_cbe_vec());

    let minimal = CapabilityBinding::new(
        &seal,
        ObjectVersionIdentity::new(&seal, object, generation),
        ByteRange::new(0, 1024).unwrap(),
        OperationCode(21),
        worker,
        None,
        ProviderProfileGeneration::new(3).unwrap(),
        None,
        PolicyGeneration::new(9).unwrap(),
    );
    assert_eq!(minimal.to_cbe_vec(), reference("ok-binding-minimal"));

    // DENY: a claim that differs from the kernel's binding in any one field is not this binding
    let mut other = claim.clone();
    other.object.bucket.ns.namespace = tid::<_>(99);
    assert!(!full.is_claimed_by(&other), "another namespace");
    let mut other = claim.clone();
    other.range = ByteRange::new(0, 2048).unwrap();
    assert!(!full.is_claimed_by(&other), "a wider range");
    let mut other = claim.clone();
    other.operation = OperationCode(20);
    assert!(!full.is_claimed_by(&other), "another operation");
    let mut other = claim;
    other.fence = None;
    assert!(!full.is_claimed_by(&other), "a dropped fence");
    assert!(
        !minimal
            .is_claimed_by(&CapabilityBindingClaim::from_cbe_slice(&full.to_cbe_vec()).unwrap())
    );

    // B3 PRESERVE: the kernel's unresolved read binding encodes to the reference, and only the ObjectRead decoder reads
    // its claim back, as UnresolvedCurrent
    use nv_stx_types::context::BoundGeneration;
    let object = minimal.object().clone();
    let unresolved = CapabilityBinding::new_unresolved_read(
        &seal,
        object,
        ByteRange::new(0, u64::MAX).unwrap(),
        OperationCode(21),
        worker,
        None,
        ProviderProfileGeneration::new(3).unwrap(),
        None,
        PolicyGeneration::new(9).unwrap(),
    );
    let bytes = unresolved.to_cbe_vec();
    assert_eq!(bytes, reference("ok-binding-unresolved-read"));
    let mut r = nv_stx_types::canon::Reader::new(&bytes);
    let claim = CapabilityBindingClaim::decode_object_read(&mut r).unwrap();
    assert_eq!(claim.generation, BoundGeneration::UnresolvedCurrent);
    assert!(unresolved.is_claimed_by(&claim));
    // B3 DENY (SEAM-02 INV-DM-32): every other decoder refuses the zero generation, and a resolved binding is never
    // claimed by an unresolved claim (nor the reverse)
    assert!(matches!(
        CapabilityBindingClaim::from_cbe_slice(&bytes),
        Err(DomainError::InvalidId)
    ));
    assert!(!minimal.is_claimed_by(&claim));
    let mut resolved = claim.clone();
    resolved.generation = BoundGeneration::Resolved(generation);
    assert!(!unresolved.is_claimed_by(&resolved));
    assert!(InternalGenerationId::from_bytes([0u8; 16]).is_err());
}
