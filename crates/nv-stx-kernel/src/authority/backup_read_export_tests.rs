//! S4.18 T5-2 (nv-stx5's SEAM-24 ruling (i), nv-stx's kernel conditions, nv-stx7's SEAM-14 conditions 1-8): the import
//! package mint [`mint_export_read_context`]. ALLOW: the owner's read of its own package's header and manifest, under
//! the export root. DENY (concealed): a key under the repository root through the export mint and a key under the
//! export root through the repository mint (cross-root); the root alone; another export's root; another prefix; another
//! namespace's bucket. The root join of [`backup_export_root`] for an empty and a non-empty prefix.

use super::*;
use nv_stx_types::id::ExportId;

fn xp(x: u8) -> ExportId {
    ExportId::from_bytes([x; 16]).unwrap()
}

fn ekey(x: u8, rel: &str) -> ObjectKey {
    ObjectKey::from_wire_bytes(format!("{}{rel}", backup_export_root(PREFIX, xp(x))).as_bytes())
        .unwrap()
}

fn etarget(scope: NamespaceScope, b: u8, k: ObjectKey, prefix: &str) -> ExportReadTarget<'_> {
    ExportReadTarget {
        scope,
        bucket: bucket(b),
        key: k,
        prefix,
        export: xp(0xE7),
    }
}

fn emint(
    t: ExportReadTarget<'_>,
    a: &AcceptedDecision,
) -> Result<std::sync::Arc<nv_stx_types::context::RequestContext>, DomainError> {
    mint_export_read_context(
        &live(),
        &local(),
        t,
        owner(),
        a,
        RequestId::from_bytes([61; 16]).unwrap(),
        deadline(),
    )
}

#[test]
fn t52_export_root_joins_as_the_repository_root_does() {
    let x = xp(0xE7);
    assert_eq!(backup_export_root("", x), format!("nvstx-exp/v1/{x}/"));
    assert_eq!(
        backup_export_root("exports/ns-a", x),
        format!("exports/ns-a/nvstx-exp/v1/{x}/")
    );
    // never under a repository root, for any prefix
    for p in ["", PREFIX] {
        assert!(!backup_export_root(p, x).starts_with(&backup_repository_root(p, repo(0xB2))));
    }
}

/// ALLOW: the owner's read of its own package's header and manifest: a GetObject Read context of the live view.
#[test]
fn t52_allow_the_owner_reads_its_own_package_header_and_manifest() {
    for rel in ["export", "manifest"] {
        let k = ekey(0xE7, rel);
        let ctx = emint(etarget(ns(), BUCKET, k.clone(), PREFIX), &accepted(&k)).unwrap();
        assert_eq!(*ctx.scope(), ns(), "{rel}");
        assert_eq!(*ctx.principal(), owner(), "{rel}");
        assert_eq!(ctx.operation(), op::GET_OBJECT, "{rel}");
        assert_eq!(ctx.access(), AccessClass::Read, "{rel}");
        assert_eq!(ctx.bucket(), Some(&bucket_ctx(BUCKET)), "{rel}");
        assert!(ctx.fencing().writer.is_none() && ctx.authorized_range().is_none());
    }
}

/// DENY (nv-stx7 condition 3; concealed): a repository key through the export mint, and an export key through the
/// repository mint, each with a decision accepted for exactly that key.
#[test]
fn t52_deny_a_key_of_the_other_root_through_either_mint() {
    let repo_key = key("ckpt/0000000000000001.mf");
    assert_eq!(
        emint(
            etarget(ns(), BUCKET, repo_key.clone(), PREFIX),
            &accepted(&repo_key)
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
    let exp_key = ekey(0xE7, "manifest");
    assert_eq!(
        mint(
            &live(),
            &local(),
            target(ns(), BUCKET, exp_key.clone()),
            owner(),
            &accepted(&exp_key)
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
}

/// DENY (concealed): the export root alone, another export's root, the right key under another prefix than the
/// Destination's, and another namespace's bucket; nothing is minted for any.
#[test]
fn t52_deny_the_root_alone_another_export_another_prefix_and_another_bucket() {
    let bare = ObjectKey::from_wire_bytes(backup_export_root(PREFIX, xp(0xE7)).as_bytes()).unwrap();
    let other_export = ekey(0xE8, "manifest");
    let k = ekey(0xE7, "manifest");
    for (name, t, a) in [
        (
            "the root alone",
            etarget(ns(), BUCKET, bare.clone(), PREFIX),
            accepted(&bare),
        ),
        (
            "another export's root",
            etarget(ns(), BUCKET, other_export.clone(), PREFIX),
            accepted(&other_export),
        ),
        (
            "another prefix",
            etarget(ns(), BUCKET, k.clone(), "elsewhere"),
            accepted(&k),
        ),
    ] {
        assert_eq!(
            emint(t, &a).unwrap_err(),
            DomainError::ScopeMismatch,
            "{name}"
        );
    }
    // bucket 21 is namespace (1, 3)'s: from (1, 2) the live view answers nothing
    let a = accepted_for(
        ns(),
        owner().principal,
        21,
        &k,
        "s3:GetObject",
        r4_pairs(21),
    );
    assert_eq!(
        emint(etarget(ns(), 21, k.clone(), PREFIX), &a).unwrap_err(),
        DomainError::ScopeMismatch
    );
}
