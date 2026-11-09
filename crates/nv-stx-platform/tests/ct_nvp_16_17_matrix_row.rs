//! SEAM-26 §3.13 platform matrix rows: CT-NVP-16 (unit + golden fixture) and CT-NVP-17 (unit part).
//!
//! Oracle: `schemas/records/nvp/fixtures/platform-matrix-row/v1/`, written by `tools/fixture-ref/nvp_matrix_row.py`
//! (an independent hand CBOR encoder of the key table, not this crate). Row A of `evidence/bom/sku-os-bsp-matrix.md`
//! (the fsp01 BF3 development row) is the instance.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::matrix::{
    EvidenceLink, MatrixError, PlatformMatrixRow, QualificationClass, RowStatus, row_id,
};

fn fixture(name: &str) -> String {
    let p = format!(
        "{}/../../schemas/records/nvp/fixtures/platform-matrix-row/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("harness: {p} unreadable (NO DATA): {e}"))
}

fn row_a() -> PlatformMatrixRow {
    PlatformMatrixRow::from_json(&fixture("dev-bf3-b3220-doca3.5.json")).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The Rust encoder writes the reference's bytes, and the row ID is their SHA-256 (the fixture's).
#[test]
fn ct_nvp_16_row_a_matches_the_independent_encoding() {
    let r = row_a();
    let cbor = r.dimensions.canonical_cbor().unwrap();
    assert_eq!(hex(&cbor), fixture("dev-bf3-b3220-doca3.5.cbor.hex").trim());
    assert_eq!(row_id(&r.dimensions).unwrap(), r.row_id);
    assert_eq!(
        r.row_id,
        "71ec35f7320463a6f8d209bd15c341f06e986a6b99da717728bb48e90b02807f"
    );
    assert_eq!(r.status, RowStatus::Measured);
}

/// SEAM-26 INV-NVP-11 (CT-NVP-17 unit part): changing any one dimension changes the row ID, so the old row's
/// evidence no longer binds; a row carrying the old ID with changed dimensions is refused.
#[test]
fn ct_nvp_17_each_dimension_change_gives_a_new_row_id() {
    let base = row_a();
    let id0 = base.row_id.clone();
    let mut changes: Vec<(&str, PlatformMatrixRow)> = Vec::new();
    let mut c = |name, f: fn(&mut PlatformMatrixRow)| {
        let mut r = base.clone();
        f(&mut r);
        changes.push((name, r));
    };
    c("firmware", |r| r.dimensions.firmware = "32.50.1004".into());
    c("doca", |r| r.dimensions.doca = "3.6.0".into());
    c("kernel", |r| {
        r.dimensions.kernel = "6.8.0-1031-bluefield".into()
    });
    c("bfb", |r| r.dimensions.bfb.push('x'));
    c("placement", |r| {
        r.dimensions.placement_profile = "prod-combined".into()
    });
    c("release", |r| {
        r.dimensions.nv_stx_release = Some(format!("sha256:{}", "a".repeat(64)));
    });
    c("xfs", |r| r.dimensions.xfs = "xfsprogs 6.6.0".into());
    c("gpu (absent -> present)", |r| {
        r.dimensions.gpu = Some("none".into())
    });
    c("crypto provider", |r| {
        r.dimensions.crypto_providers.push("x 1".into())
    });
    for (name, r) in changes {
        let id = row_id(&r.dimensions).unwrap();
        assert_ne!(id, id0, "{name}");
        assert!(
            matches!(r.check(), Err(MatrixError::RowIdMismatch { .. })),
            "{name}: the old row ID never covers changed dimensions"
        );
    }
    // a set is a set: reordering crypto providers is the same dimensions
    let mut r = base.clone();
    r.dimensions.crypto_providers.reverse();
    assert_eq!(row_id(&r.dimensions).unwrap(), id0);
    r.dimensions
        .crypto_providers
        .push(r.dimensions.crypto_providers[0].clone());
    assert_eq!(
        row_id(&r.dimensions),
        Err(MatrixError::Duplicate("crypto_providers"))
    );
}

fn qualified(mut r: PlatformMatrixRow, class: QualificationClass) -> PlatformMatrixRow {
    r.class = class;
    r.status = RowStatus::Qualified;
    r.approved_by = vec![nv_stx_platform::matrix::ApprovalRecord {
        by: "operator".into(),
        date: "2026-11-08".into(),
    }];
    r
}

/// SEAM-26 INV-NVP-10 (CT-NVP-16): `Qualified` needs a physical evidence link for every claim and an approval
/// (DENY), and the same row with them is accepted (ALLOW); a development row never satisfies a production claim.
#[test]
fn ct_nvp_16_qualified_needs_physical_evidence_and_development_never_satisfies_production() {
    // ALLOW: row A's one claim has physical evidence; approved, it is a valid Qualified development row
    let ok = qualified(row_a(), QualificationClass::Development);
    assert_eq!(ok.check(), Ok(()));
    assert!(ok.is_qualified_for(QualificationClass::Development));
    // ... and never for production (INV-NVP-10), whatever its status
    assert!(!ok.is_qualified_for(QualificationClass::Production));
    // DENY: the evidence is not physical
    let mut r = ok.clone();
    r.evidence[0].physical = false;
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    assert!(!r.is_qualified_for(QualificationClass::Development));
    // DENY: a second claim with no evidence
    let mut r = ok.clone();
    r.claims.push("production-s3".into());
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    // DENY: no approval
    let mut r = ok.clone();
    r.approved_by.clear();
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    // a production-class row with the same evidence satisfies a production claim (the class rule is the only gate)
    let p = qualified(row_a(), QualificationClass::Production);
    assert!(p.is_qualified_for(QualificationClass::Production));
    // Measured is never advertised as qualified
    assert!(!row_a().is_qualified_for(QualificationClass::Development));
}

#[test]
fn ct_nvp_16_status_and_shape_refusals() {
    let base = row_a();
    // Measured without evidence
    let mut r = base.clone();
    r.evidence.clear();
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    // evidence for a claim the row does not make
    let mut r = base.clone();
    r.evidence.push(EvidenceLink {
        claim: "other".into(),
        ..base.evidence[0].clone()
    });
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    // superseded by itself
    let mut r = base.clone();
    r.status = RowStatus::Superseded {
        by: base.row_id.clone(),
    };
    assert!(matches!(r.check(), Err(MatrixError::Status(_))));
    let mut r = base.clone();
    r.status = RowStatus::Superseded { by: "b".repeat(64) };
    assert_eq!(r.check(), Ok(()));
    // slug and schema
    let mut r = base.clone();
    r.slug = "Dev_Row".into();
    assert_eq!(r.check(), Err(MatrixError::Invalid("slug")));
    let mut r = base;
    r.schema = "nv-stx.platform.matrix-row/2".into();
    assert_eq!(r.check(), Err(MatrixError::Invalid("schema")));
    // an unknown field is refused, never ignored
    let text =
        fixture("dev-bf3-b3220-doca3.5.json").replacen("\"slug\"", "\"extra\": 1, \"slug\"", 1);
    assert!(matches!(
        PlatformMatrixRow::from_json(&text),
        Err(MatrixError::Syntax(_))
    ));
}
