//! S4.19 task 1 slice 4 unit half: the tenant namespace reads over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), with the limits tests' owner rows (tenant [`T`], root
//! [`actor`] at [`GEN`]) and a catalog built by the one catalog parser (`Catalog::parse_unsigned`) listing two tenants.
//!
//! - ALLOW: the tenant's Active root at its session's generation lists exactly its tenant's namespaces in `NamespaceId`
//!   byte order (the other tenant's never appear) and gets its own namespace, the owner check by unlocked reads only;
//!   the store is byte-identical afterwards (nv-stx5's (b)); exactly [`NAMESPACES_LIST_MAX`] namespaces are listed whole.
//! - DENY: on the get, another tenant's principal, a non-root, a stale session generation, a suspended root or tenant,
//!   an action outside the root's implicit set, an unknown namespace and another tenant's REAL namespace each get
//!   exactly what a missing namespace gets (`ERR_CONCEALED_NOT_FOUND`, code and error alike); on the list a refused
//!   caller is the plain `AUZ_DENIED`, never an empty list; one namespace past the bound refuses the whole list
//!   (`MD_BOUND_EXCEEDED`); no catalog is `ERR_DEPENDENCY_UNAVAILABLE` on both, never an empty answer; a generation of 0,
//!   the other target, another actor's scope and another purpose's scope are refused before any transaction.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, commit};
use crate::catalog::Catalog;
use crate::scope_limits::tests::{GEN, actor, owner_rows, scope_as};
use nv_stx_auth::catalogue::{ACTION_NAMESPACES_GET, ACTION_TENANT_NAMESPACES_LIST};
use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PRINCIPAL_SUSPENDED};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TENANT_SUSPENDED};
use nv_stx_types::id::NamespaceProfileId;

/// The limits tests' tenant.
const T: [u8; 16] = [1; 16];
/// Another tenant, which the catalog lists too.
const T_OTHER: [u8; 16] = [9; 16];
/// The tenant's namespaces in the catalog, out of byte order on purpose.
const OWN: [u8; 3] = [0x30, 0x02, 0x11];
/// The other tenant's namespaces in the catalog (real, listed, never this tenant's).
const FOREIGN: [u8; 2] = [0x05, 0x40];
/// A namespace no catalog row names.
const UNKNOWN: u8 = 0x77;

fn tn(b: [u8; 16]) -> TenantId {
    TenantId::from_bytes(b).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn other() -> PrincipalId {
    PrincipalId::from_bytes([0x5B; 16]).unwrap()
}

/// One `namespaces[]` row of the catalog document: every required key, the smallest values.
fn row(tenant: [u8; 16], namespace: u8) -> serde_json::Value {
    serde_json::json!({
        "tenant": tn(tenant).to_text(),
        "namespace": ns(namespace).to_text(),
        "tenant_mirror": 1,
        "default_bucket_profile": "none",
        "namespace_authority": {
            "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
            "profile_version": 1,
            "trust_class": "trusted-infrastructure",
            "namespace_epoch": 1,
            "storage_format_version": 1,
            "authz_selection": "0001",
            "read_audit": "not-required",
            "storage_provider_profile_generation": 1,
        },
    })
}

fn document(rows: Vec<serde_json::Value>) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": crate::catalog::SCHEMA,
        "trust_domain": "prod",
        "cluster": nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap().to_text(),
        "namespaces": rows,
    }))
    .unwrap()
}

/// The catalog stand-in a storage node serves from: the two tenants' namespaces, parsed by the one parser.
fn catalog() -> ProductStandIns {
    let rows = OWN
        .iter()
        .map(|n| row(T, *n))
        .chain(FOREIGN.iter().map(|n| row(T_OTHER, *n)))
        .collect();
    let (cat, _) = Catalog::parse_unsigned(&document(rows), |_| Ok(())).unwrap();
    ProductStandIns::Catalog(Arc::new(cat))
}

/// A synthetic source listing `n` namespaces for every tenant (the catalog's document bound holds fewer rows, see
/// [`s419_t1d_the_catalog_document_bound_holds_fewer_rows_than_the_list_bound`]).
struct Listing(usize);

impl TenantNamespaceSource for Listing {
    fn tenant_namespaces(&self, _: &TenantId) -> Option<Vec<NamespaceId>> {
        Some(
            (0..self.0)
                .rev()
                .map(|i| {
                    let mut b = [0x01; 16];
                    b[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                    NamespaceId::from_bytes(b).unwrap()
                })
                .collect(),
        )
    }
}

fn reader(who: PrincipalId, generation: u64, action: &str) -> NamespaceReader<'_> {
    NamespaceReader {
        actor: who,
        principal_state_generation: generation,
        action,
    }
}

fn list_from<S: TenantNamespaceSource + ?Sized>(
    mem: &Mem,
    who: PrincipalId,
    generation: u64,
    source: &S,
) -> Result<Vec<NamespaceId>, MdError> {
    block_on(list_namespaces(
        mem,
        &scope_as(None, 0x70, who),
        &reader(who, generation, ACTION_TENANT_NAMESPACES_LIST),
        source,
    ))
}

fn list_as(mem: &Mem, who: PrincipalId, generation: u64) -> Result<Vec<NamespaceId>, MdError> {
    list_from(mem, who, generation, &catalog())
}

fn get_from<S: TenantNamespaceSource + ?Sized>(
    mem: &Mem,
    who: PrincipalId,
    generation: u64,
    n: u8,
    source: &S,
) -> Result<NamespaceScope, MdError> {
    block_on(read_namespace(
        mem,
        &scope_as(Some(n), 0x70, who),
        &reader(who, generation, ACTION_NAMESPACES_GET),
        source,
    ))
}

fn get_as(mem: &Mem, who: PrincipalId, generation: u64, n: u8) -> Result<NamespaceScope, MdError> {
    get_from(mem, who, generation, n, &catalog())
}

/// A store whose tenant root is the actor, Active at [`GEN`].
fn owned() -> Mem {
    let mem = Mem::default();
    owner_rows(&mem, actor(), TENANT_ACTIVE, actor(), PRINCIPAL_ACTIVE, GEN);
    mem
}

fn shown(e: &MdError) -> (ErrorCode, String) {
    (e.code(), format!("{e:?}"))
}

/// What the root itself gets for a namespace the catalog does not list: the answer every refused get must equal.
fn missing_namespace() -> (ErrorCode, String) {
    shown(&get_as(&owned(), actor(), GEN, UNKNOWN).unwrap_err())
}

/// ALLOW (tenancy; nv-stx5's (a) and (d)): the root lists exactly its tenant's three namespaces, in byte order, and none
/// of the other tenant's; it gets each of its own; the owner check reads only its two rows, unlocked.
#[test]
fn s419_t1d_the_root_lists_exactly_its_tenants_namespaces_in_byte_order_and_gets_its_own() {
    let mem = owned();
    let listed = list_as(&mem, actor(), GEN).unwrap();
    assert_eq!(listed, vec![ns(0x02), ns(0x11), ns(0x30)]);
    for f in FOREIGN {
        assert!(!listed.contains(&ns(f)), "another tenant's namespace");
    }
    let log = mem.read_log();
    assert_eq!(
        log.len(),
        2,
        "the owner check's 0x01 and 0x04 only: {log:?}"
    );
    assert!(log.iter().all(|(_, locked)| !locked), "{log:?}");
    for n in OWN {
        assert_eq!(
            get_as(&mem, actor(), GEN, n).unwrap(),
            NamespaceScope {
                tenant: tn(T),
                namespace: ns(n),
            }
        );
    }
}

/// nv-stx5's (b) (LimitsAdmin's gate admits a 0x09 put; a read must never write): lists and gets, allowed or refused,
/// leave the store byte-identical, with no guard bound.
#[test]
fn s419_t1d_a_namespace_read_leaves_the_store_byte_identical() {
    let mem = owned();
    let before = mem.snapshot();
    list_as(&mem, actor(), GEN).unwrap();
    get_as(&mem, actor(), GEN, OWN[0]).unwrap();
    assert_eq!(
        list_as(&mem, other(), GEN).unwrap_err().code(),
        auz::AUZ_DENIED
    );
    assert_eq!(
        get_as(&mem, actor(), GEN + 1, OWN[0]).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(
        get_as(&mem, actor(), GEN, FOREIGN[0]).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!(mem.guards(), 0, "no guard bound");
}

/// DENY (tenancy; nv-stx7's condition 1, nv-stx5's (a)): on the get, another tenant's REAL namespace (listed in the
/// catalog under the other tenant), another tenant's principal, a non-root of the tenant, the root at a stale or future
/// generation, a suspended root or tenant and an action outside the root's implicit set each get exactly what a
/// namespace no catalog lists gets: `ERR_CONCEALED_NOT_FOUND`, code and error alike.
#[test]
fn s419_t1d_deny_every_caller_and_another_tenants_namespace_exactly_as_a_missing_namespace() {
    let want = missing_namespace();
    assert_eq!(want.0, err::ERR_CONCEALED_NOT_FOUND);
    let mem = owned();
    for f in FOREIGN {
        assert_eq!(
            shown(&get_as(&mem, actor(), GEN, f).unwrap_err()),
            want,
            "another tenant's real namespace"
        );
    }
    assert_eq!(
        shown(&get_as(&mem, other(), GEN, OWN[0]).unwrap_err()),
        want,
        "another tenant's principal"
    );
    for g in [GEN - 1, GEN + 1] {
        assert_eq!(
            shown(&get_as(&mem, actor(), g, OWN[0]).unwrap_err()),
            want,
            "stale generation {g}"
        );
    }
    // a non-root of the tenant: the tenant's root is someone else
    let non_root = Mem::default();
    owner_rows(
        &non_root,
        other(),
        TENANT_ACTIVE,
        actor(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    assert_eq!(
        shown(&get_as(&non_root, actor(), GEN, OWN[0]).unwrap_err()),
        want,
        "a non-root"
    );
    for (t, p) in [
        (TENANT_SUSPENDED, PRINCIPAL_ACTIVE),
        (TENANT_ACTIVE, PRINCIPAL_SUSPENDED),
    ] {
        let m = Mem::default();
        owner_rows(&m, actor(), t, actor(), p, GEN);
        assert_eq!(
            shown(&get_as(&m, actor(), GEN, OWN[0]).unwrap_err()),
            want,
            "suspended {t}/{p}"
        );
    }
    let outside = block_on(read_namespace(
        &mem,
        &scope_as(Some(OWN[0]), 0x70, actor()),
        &reader(actor(), GEN, "mgmt:namespaces.limits.get"),
        &catalog(),
    ))
    .unwrap_err();
    assert_eq!(shown(&outside), want, "an action outside the implicit set");
}

/// DENY (nv-stx7's condition 2): on the list, a non-root of the tenant, another tenant's principal, a stale generation
/// and a suspended root get the plain tenant deny `AUZ_DENIED`, never an empty list. ALLOW on the same store: the root.
#[test]
fn s419_t1d_a_refused_list_caller_is_auz_denied_never_an_empty_list() {
    let mem = owned();
    assert_eq!(list_as(&mem, actor(), GEN).unwrap().len(), OWN.len());
    assert_eq!(
        list_as(&mem, other(), GEN).unwrap_err().code(),
        auz::AUZ_DENIED
    );
    assert_eq!(
        list_as(&mem, actor(), GEN + 1).unwrap_err().code(),
        auz::AUZ_DENIED
    );
    let non_root = Mem::default();
    owner_rows(
        &non_root,
        other(),
        TENANT_ACTIVE,
        actor(),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    assert_eq!(
        list_as(&non_root, actor(), GEN).unwrap_err().code(),
        auz::AUZ_DENIED
    );
    let suspended = Mem::default();
    owner_rows(
        &suspended,
        actor(),
        TENANT_ACTIVE,
        actor(),
        PRINCIPAL_SUSPENDED,
        GEN,
    );
    assert_eq!(
        list_as(&suspended, actor(), GEN).unwrap_err().code(),
        auz::AUZ_DENIED
    );
}

/// nv-stx5's (c): exactly [`NAMESPACES_LIST_MAX`] namespaces are listed whole, in byte order; one more refuses the whole
/// list with `MD_BOUND_EXCEEDED`, nothing partial.
#[test]
fn s419_t1d_the_list_is_whole_at_256_and_refused_at_257() {
    let mem = owned();
    let at = list_from(&mem, actor(), GEN, &Listing(NAMESPACES_LIST_MAX)).unwrap();
    assert_eq!(at.len(), 256);
    assert!(at.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()));
    let past = list_from(&mem, actor(), GEN, &Listing(NAMESPACES_LIST_MAX + 1)).unwrap_err();
    assert_eq!(past.code(), md::MD_BOUND_EXCEEDED);
}

/// nv-stx5's (e), nv-stx7's condition 4: with no catalog (none configured, or one whose signature did not verify, which
/// `Catalog::from_signed` never loads) the root's list and get are `ERR_DEPENDENCY_UNAVAILABLE`, the tenant `/usage`
/// answer, never an empty list; a refused caller still gets its refusal first (the owner check runs first).
#[test]
fn s419_t1d_no_catalog_is_dependency_unavailable_never_an_empty_answer() {
    let mem = owned();
    let none = ProductStandIns::None;
    assert_eq!(
        list_from(&mem, actor(), GEN, &none).unwrap_err().code(),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(
        get_from(&mem, actor(), GEN, OWN[0], &none)
            .unwrap_err()
            .code(),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(
        list_from(&mem, other(), GEN, &none).unwrap_err().code(),
        auz::AUZ_DENIED
    );
}

/// DENY: a generation of 0, the other route's target, a scope of another actor and a scope of another purpose are
/// refused before any transaction (nothing read).
#[test]
fn s419_t1d_a_malformed_reader_or_scope_is_refused_before_any_read() {
    let mem = owned();
    assert_eq!(
        list_as(&mem, actor(), 0).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(
        get_as(&mem, actor(), 0, OWN[0]).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
    let cat = catalog();
    // the list on a namespace target, the get on a tenant target
    let wrong_list = block_on(list_namespaces(
        &mem,
        &scope_as(Some(OWN[0]), 0x70, actor()),
        &reader(actor(), GEN, ACTION_TENANT_NAMESPACES_LIST),
        &cat,
    ));
    let wrong_get = block_on(read_namespace(
        &mem,
        &scope_as(None, 0x70, actor()),
        &reader(actor(), GEN, ACTION_NAMESPACES_GET),
        &cat,
    ));
    // a scope naming another actor than the reader
    let foreign_actor = block_on(list_namespaces(
        &mem,
        &scope_as(None, 0x70, other()),
        &reader(actor(), GEN, ACTION_TENANT_NAMESPACES_LIST),
        &cat,
    ));
    // a LimitsAdmin scope naming no actor
    let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
    let unnamed = MetadataScope::for_test_limits_admin(tn(T), None, commit(0x70), deadline, None);
    let no_actor = block_on(list_namespaces(
        &mem,
        &unnamed,
        &reader(actor(), GEN, ACTION_TENANT_NAMESPACES_LIST),
        &cat,
    ));
    // a scope of another purpose (an object-path namespace scope)
    let other_purpose = block_on(read_namespace(
        &mem,
        &crate::bucket_admin::tests::scope(OWN[0], 0x5A, None),
        &reader(actor(), GEN, ACTION_NAMESPACES_GET),
        &cat,
    ));
    for (what, r) in [
        ("list on a namespace target", wrong_list.map(drop)),
        ("get on a tenant target", wrong_get.map(drop)),
        ("another actor's scope", foreign_actor.map(drop)),
        ("a scope with no actor", no_actor.map(drop)),
        ("another purpose's scope", other_purpose.map(drop)),
    ] {
        assert_eq!(r.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{what}");
    }
    assert!(mem.read_log().is_empty(), "nothing read");
}

/// The bound's note: the catalog document's length bound (`MAX_FILE_LEN`, 64 KiB) holds fewer than
/// [`NAMESPACES_LIST_MAX`] + 1 smallest `namespaces[]` rows, so no real catalog reaches the list's refusal today; the
/// refusal is tested over a synthetic source above.
#[test]
fn s419_t1d_the_catalog_document_bound_holds_fewer_rows_than_the_list_bound() {
    let rows = (0..=NAMESPACES_LIST_MAX)
        .map(|i| {
            let mut r = row(T, 0x01);
            let mut b = [0x01; 16];
            b[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            r["namespace"] = NamespaceId::from_bytes(b).unwrap().to_text().into();
            r
        })
        .collect();
    let doc = document(rows);
    assert!(
        u64::try_from(doc.len()).unwrap() > crate::catalog::MAX_FILE_LEN,
        "{} bytes",
        doc.len()
    );
}
