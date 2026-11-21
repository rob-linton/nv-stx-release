//! S4.19 task 1 slice 6 unit half: the system namespace reads over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), on a store that runs the real `ScopeGate` of purpose 44
//! ([`Mem::gated`]), with a catalog built by the one catalog parser (`Catalog::parse_unsigned`).
//!
//! - ALLOW: a tenant's namespaces in `NamespaceId` byte order (never another tenant's), and any namespace with its
//!   catalog owner, each after exactly ONE unlocked TenantRecord `0x01` get by its exact key in one transaction (no
//!   TenantNameIndex `0x02` range read: an undecodable `0x02` row is planted and never touched) (nv-stx5's condition 1).
//! - DENY (condition 2): the list of a tenant with no record, and the get of a namespace whose catalog owner has no
//!   record, are `None` (the plain 404's source), with exactly one `warn` naming both IDs on the get; a namespace the
//!   catalog does not name, or names under two tenants, is `None` and reads nothing.
//! - CAP (condition 4, both edges): 256 namespaces answer whole; 257 refuse the whole answer, `MD_BOUND_EXCEEDED`.
//! - READ ONLY (condition 4): every answer and refusal leaves the store byte-identical and binds no guard.
//! - DENY (condition 4): no catalog is `ERR_DEPENDENCY_UNAVAILABLE` on both, before any transaction, never an empty
//!   answer; another purpose's scope and a purpose-44 scope carrying a tenant are `MD_SCOPE_VIOLATION`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code};
use crate::catalog::Catalog;
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::Record as _;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{NamespaceProfileId, PrincipalId};

/// A tenant with a record, and the namespaces the catalog lists under it (out of byte order on purpose).
const T: [u8; 16] = [0x61; 16];
const OWN: [u8; 3] = [0x30, 0x02, 0x11];
/// Another tenant with a record and its namespaces (never answered for [`T`]).
const T_OTHER: [u8; 16] = [0x62; 16];
const FOREIGN: [u8; 2] = [0x05, 0x40];
/// A tenant the catalog names (with one namespace) but no TenantRecord exists for.
const T_GHOST: [u8; 16] = [0x6F; 16];
const GHOSTLY: u8 = 0x50;
/// A namespace ID the catalog lists under both [`T`] and [`T_OTHER`] (an owner it does not name uniquely).
const SHARED: u8 = 0x66;
/// A namespace no catalog row names.
const UNKNOWN: u8 = 0x77;

fn tn(b: [u8; 16]) -> TenantId {
    TenantId::from_bytes(b).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn sscope() -> MetadataScope {
    MetadataScope::for_test_system_inventory_read(None, deadline())
}

fn record_key(t: [u8; 16]) -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(t), 0x01)
        .unwrap()
        .finish()
        .unwrap()
}
fn name_key(n: &str) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x02).unwrap();
    k.esc(n.as_bytes());
    k.finish().unwrap()
}
fn plant(mem: &Mem, key: Vec<u8>, owner: [u8; 16], schema: (u16, u16), body: &[u8]) {
    let (kh, _) = validate_key(&key).unwrap();
    let header = ValueHeader {
        domain: TenantRecord::DOMAIN,
        family: kh.family,
        protection: ValueProtection::None,
        schema_id: schema.0,
        schema_version: schema.1,
        flags: 0,
        owner_tenant: owner,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    mem.insert_value(key.clone(), encode_value(&kh, &header, body).unwrap());
}
/// Tenant `t`'s TenantRecord `0x01`, owner-stamped with the tenant as CP-019 writes it.
fn plant_tenant(mem: &Mem, t: [u8; 16], name: &str) {
    let mut body = Vec::new();
    TenantRecord {
        tenant_id: t.to_vec(),
        root_principal: [0x5A; 16].to_vec(),
        state: TENANT_ACTIVE,
        state_generation: 3,
        name: name.into(),
    }
    .encode_body(&mut body)
    .unwrap();
    plant(
        mem,
        record_key(t),
        t,
        (TenantRecord::SCHEMA_ID, TenantRecord::SCHEMA_VERSION),
        &body,
    );
}

/// The two tenants' records, and a System TenantNameIndex `0x02` row whose body does not decode: any range read of the
/// `0x02` family would fail on it, so an answer proves none was made.
fn populated() -> Mem {
    let mem = Mem::gated();
    plant_tenant(&mem, T, "acme");
    plant_tenant(&mem, T_OTHER, "beta");
    // a well-framed TenantNameIndex value (the codec admits its header) whose body does not decode
    plant(
        &mem,
        name_key("acme"),
        [0; 16],
        (TenantNameIndex::SCHEMA_ID, TenantNameIndex::SCHEMA_VERSION),
        &[0xFF; 3],
    );
    mem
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

/// The catalog stand-in: [`T`]'s, [`T_OTHER`]'s and [`T_GHOST`]'s namespaces and [`SHARED`] under two tenants, parsed by
/// the one parser.
fn catalog() -> ProductStandIns {
    let rows: Vec<_> = OWN
        .iter()
        .map(|n| row(T, *n))
        .chain(FOREIGN.iter().map(|n| row(T_OTHER, *n)))
        .chain([row(T_GHOST, GHOSTLY), row(T, SHARED), row(T_OTHER, SHARED)])
        .collect();
    let doc = serde_json::to_vec(&serde_json::json!({
        "schema": crate::catalog::SCHEMA,
        "trust_domain": "prod",
        "cluster": nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap().to_text(),
        "namespaces": rows,
    }))
    .unwrap();
    let (cat, _) = Catalog::parse_unsigned(&doc, |_| Ok(())).unwrap();
    ProductStandIns::Catalog(Arc::new(cat))
}

/// A synthetic source listing `n` namespaces for every tenant (the catalog's 64 KiB document bound holds fewer rows).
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
impl SystemNamespaceSource for Listing {
    fn namespace_tenants(&self, _: &NamespaceId) -> Option<Vec<TenantId>> {
        Some(vec![tn(T)])
    }
}

fn list_from<S: SystemNamespaceSource + ?Sized>(
    mem: &Mem,
    t: [u8; 16],
    source: &S,
) -> Result<Option<Vec<NamespaceId>>, MdError> {
    block_on(list_tenant_namespaces_system(mem, &sscope(), tn(t), source))
}
fn list(mem: &Mem, t: [u8; 16]) -> Result<Option<Vec<NamespaceId>>, MdError> {
    list_from(mem, t, &catalog())
}
fn get(mem: &Mem, n: u8) -> Result<Option<NamespaceScope>, MdError> {
    block_on(read_namespace_system(mem, &sscope(), ns(n), &catalog()))
}

/// One `tracing` event: its level and its fields' values.
type Event = (tracing::Level, BTreeMap<String, String>);

/// Every `tracing` event `f` emits, with its level and its fields' values (a scoped subscriber of this thread).
fn events<R>(f: impl FnOnce() -> R) -> (R, Vec<Event>) {
    use tracing::field::{Field, Visit};
    use tracing::span;
    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_debug(&mut self, f: &Field, v: &dyn core::fmt::Debug) {
            self.0.insert(f.name().to_owned(), format!("{v:?}"));
        }
    }
    type Seen = Arc<Mutex<Vec<Event>>>;
    struct Capture(Seen);
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            let mut v = Fields::default();
            e.record(&mut v);
            self.0.lock().unwrap().push((*e.metadata().level(), v.0));
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }
    // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let seen = Seen::default();
    let out = tracing::subscriber::with_default(Capture(Arc::clone(&seen)), || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let taken = seen.lock().unwrap().clone();
    (out, taken)
}

/// ALLOW (conditions 1 and 6): the tenant's namespaces in `NamespaceId` byte order, none of another tenant's, after
/// exactly one transaction holding exactly one unlocked point read, the tenant's own `0x01` key; the undecodable `0x02`
/// row is never read. The other tenant's list is its own.
#[test]
fn s419_t1f_a_system_list_reads_one_tenant_record_and_answers_its_namespaces_in_id_order() {
    let mem = populated();
    let l = list(&mem, T).unwrap().unwrap();
    assert_eq!(l, vec![ns(0x02), ns(0x11), ns(0x30), ns(SHARED)]);
    assert!(FOREIGN.iter().all(|f| !l.contains(&ns(*f))));
    assert_eq!(mem.begins(), 1, "one transaction");
    assert_eq!(
        mem.read_log(),
        vec![(record_key(T), false)],
        "one exact 0x01 get"
    );
    let l = list(&mem, T_OTHER).unwrap().unwrap();
    assert_eq!(l, vec![ns(0x05), ns(0x40), ns(SHARED)]);
}

/// ALLOW (conditions 1 and 6): any namespace the catalog names under one tenant, with that owner tenant, after exactly
/// one transaction holding one unlocked point read, the owner's `0x01` key.
#[test]
fn s419_t1f_a_system_get_reads_only_the_owner_tenants_record() {
    let mem = populated();
    assert_eq!(
        get(&mem, 0x40).unwrap(),
        Some(NamespaceScope {
            tenant: tn(T_OTHER),
            namespace: ns(0x40),
        })
    );
    assert_eq!(mem.begins(), 1);
    assert_eq!(mem.read_log(), vec![(record_key(T_OTHER), false)]);
}

/// DENY (condition 2): the catalog names [`GHOSTLY`] under [`T_GHOST`], which has no TenantRecord: the get is `None`
/// (the plain 404) with exactly one warn naming both IDs, and the list of [`T_GHOST`] is `None` too, never its
/// namespace. A tenant neither the store nor the catalog knows is `None` with no warn.
#[test]
fn s419_t1f_never_a_namespace_under_a_tenant_that_does_not_exist() {
    let mem = populated();
    let (got, seen) = events(|| get(&mem, GHOSTLY));
    assert_eq!(got.unwrap(), None);
    assert_eq!(mem.read_log(), vec![(record_key(T_GHOST), false)]);
    let warns: Vec<_> = seen
        .iter()
        .filter(|(l, _)| *l == tracing::Level::WARN)
        .collect();
    assert_eq!(warns.len(), 1, "{seen:?}");
    assert_eq!(warns[0].1["tenant_id"], tn(T_GHOST).to_string());
    assert_eq!(warns[0].1["namespace_id"], ns(GHOSTLY).to_string());

    let (listed, seen) = events(|| list(&mem, T_GHOST));
    assert_eq!(listed.unwrap(), None);
    let warns: Vec<_> = seen
        .iter()
        .filter(|(l, _)| *l == tracing::Level::WARN)
        .collect();
    assert_eq!(warns.len(), 1, "{seen:?}");
    assert_eq!(warns[0].1["tenant_id"], tn(T_GHOST).to_string());

    let (listed, seen) = events(|| list(&mem, [0x7E; 16]));
    assert_eq!(listed.unwrap(), None);
    assert!(
        seen.iter().all(|(l, _)| *l != tracing::Level::WARN),
        "{seen:?}"
    );
}

/// DENY (conditions 1 and 7): a namespace the catalog does not name and one it names under two tenants are `None`, and
/// nothing is read for either (no owner is chosen).
#[test]
fn s419_t1f_an_unknown_or_ambiguous_namespace_is_none_and_reads_nothing() {
    let mem = populated();
    assert_eq!(get(&mem, UNKNOWN).unwrap(), None);
    assert_eq!(get(&mem, SHARED).unwrap(), None);
    assert_eq!(mem.begins(), 0);
    assert!(mem.read_log().is_empty());
}

/// CAP (condition 4): exactly 256 namespaces answer whole, in byte order; 257 refuse the whole answer with
/// `MD_BOUND_EXCEEDED`, never truncated.
#[test]
fn s419_t1f_256_namespaces_answer_whole_and_257_are_refused_whole() {
    let mem = populated();
    let l = list_from(&mem, T, &Listing(256)).unwrap().unwrap();
    assert_eq!(l.len(), NAMESPACES_LIST_MAX);
    assert!(l.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()));
    assert_eq!(
        code(list_from(&mem, T, &Listing(257))),
        md::MD_BOUND_EXCEEDED
    );
}

/// READ ONLY (condition 4): a list, a get, a missing tenant's list, a ghost's get and a refused list leave the store
/// byte-identical and bind no guard; every read was unlocked.
#[test]
fn s419_t1f_a_system_namespace_read_leaves_the_store_byte_identical() {
    let mem = populated();
    let before = mem.snapshot();
    list(&mem, T).unwrap().unwrap();
    get(&mem, 0x02).unwrap().unwrap();
    assert_eq!(list(&mem, [0x7E; 16]).unwrap(), None);
    assert_eq!(get(&mem, GHOSTLY).unwrap(), None);
    assert!(list_from(&mem, T, &Listing(257)).is_err());
    assert_eq!(mem.snapshot(), before, "zero writes");
    assert_eq!(mem.guards(), 0, "no guard bound");
    assert!(mem.read_log().iter().all(|(_, locked)| !locked));
}

/// DENY (condition 4): no catalog is `ERR_DEPENDENCY_UNAVAILABLE` on the list and the get, before any transaction,
/// never an empty answer. DENY (scope): the tenant inventory read's scope and a purpose-44 scope carrying a tenant are
/// `MD_SCOPE_VIOLATION`, before any transaction.
#[test]
fn s419_t1f_no_catalog_is_unavailable_and_another_scope_is_refused() {
    let mem = populated();
    let none = ProductStandIns::None;
    assert_eq!(
        code(list_from(&mem, T, &none)),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(
        code(block_on(read_namespace_system(
            &mem,
            &sscope(),
            ns(0x02),
            &none
        ))),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(mem.begins(), 0);
    let other = MetadataScope::for_test_tenant_inventory_read(
        Some(tn(T)),
        deadline(),
        PrincipalId::from_bytes([0x5A; 16]).unwrap(),
    );
    let carrying = MetadataScope::for_test_system_inventory_read(Some(tn(T)), deadline());
    for s in [&other, &carrying] {
        assert_eq!(
            code(block_on(list_tenant_namespaces_system(
                &mem,
                s,
                tn(T),
                &catalog()
            ))),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(block_on(read_namespace_system(
                &mem,
                s,
                ns(0x02),
                &catalog()
            ))),
            md::MD_SCOPE_VIOLATION
        );
    }
    assert_eq!(mem.begins(), 0);
}
