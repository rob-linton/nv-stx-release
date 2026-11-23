//! S4.20 P3 prerequisite (XO ruling of 23 November 2026; SEAM-03 co-owner read: nv-stx5), over the same in-memory store
//! with the real `ScopeGate` and the kernel's real mints: ROUTE-origin `records.commit` of CP-023's Invoice `0x1C`
//! (tenant scope, key `01 20 01 ‖ tenant ‖ 0x1C ‖ invoice_id`) and BillingSystem `0x1F` (system scope, key
//! `01 20 00 ‖ 0x1F ‖ kind ‖ key`), and the route's reads of them. Security-relevant (tenancy, a gap-free counter):
//! every refusal is paired with the allowed case it must not break.
//!
//! - ALLOW: a route inserts its own tenant's draft invoice and compare-and-sets it; inserts and compare-and-sets the
//!   counter; a finalization's invoice CAS and counter CAS in one batch commit together; the route reads its tenant's
//!   invoice by key and as the tenant's whole family, and the counter by key.
//! - DENY: a route of another tenant (by its home, through the chain, by the key's header or by the value) is
//!   concealed or refused and writes nothing; a stored invoice naming another tenant is never released; a stale CAS on
//!   either family is `MD_CONFLICT` and writes nothing, also inside the batch (the other write is not applied); of two
//!   counter CASes at one revision exactly one wins; the route still cannot write `0x14`..`0x1B`; the tick cannot write
//!   `0x1C`/`0x1F`; a delete, a plain put or an ack from the route is refused; a non-CP-023 provider writes neither.
//! - (XO tenancy ruling of 23 November 2026) The counter's prefix begins with its tenant's 16 id bytes: a route acting
//!   in tenant A inserts, compare-and-sets and reads by key only a counter whose prefix begins with A's id; one naming
//!   tenant B, shorter than a tenant ID or untenanted is concealed, unread and unwritten; a stored counter whose value
//!   names B is never released.

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingSystem, INVOICE_SCHEMA_ID,
    Invoice, encode_billing_system, encode_invoice, invoice_state,
};
use nv_stx_mgmt_api::provider_records::{RecordsReadAnswer, hex};
use nv_stx_types::id::TenantId;

use super::*;

const FOREIGN: [u8; 16] = [0x99; 16];

fn own() -> [u8; 16] {
    *ns().tenant.as_bytes()
}

/// A number prefix bound to `tenant` (XO tenancy ruling of 23 November 2026): its 16 id bytes, then `rest`.
fn prefix_of(tenant: [u8; 16], rest: &[u8]) -> Vec<u8> {
    [&tenant[..], rest].concat()
}

/// The own tenant's counter prefix.
fn own_prefix() -> Vec<u8> {
    prefix_of(own(), b"INV-2026")
}

fn ix_key(tenant: [u8; 16], id: u8) -> Vec<u8> {
    ix_key_in(AdminScope::Tenant(tenant), id)
}

fn ix_body(tenant: [u8; 16], id: u8, state: u32) -> Vec<u8> {
    encode_invoice(&Invoice {
        tenant_id: tenant.to_vec(),
        invoice_id: vec![id; 16],
        state,
    })
    .unwrap()
}

fn ctr_key_in(scope: AdminScope, prefix: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1F).unwrap();
    k.u8(1).esc(prefix);
    k.finish().unwrap()
}

fn ctr_key() -> Vec<u8> {
    ctr_key_in(AdminScope::System, &own_prefix())
}

/// A counter body under `prefix`, naming the tenant the prefix begins with.
fn ctr_body(prefix: &[u8], n: u64) -> Vec<u8> {
    encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: prefix.to_vec(),
        last_number: n,
        tenant_id: prefix[..16].to_vec(),
    })
    .unwrap()
}

/// The whole SEAM-03 value of `body` under `key`, owned as the key's (a tenant key: the tenant; a system key: nobody).
fn val(key: &[u8], schema_id: u16, body: &[u8]) -> Vec<u8> {
    let (h, _) = nv_stx_metadata::families::validate_key(key).unwrap();
    encode_value(
        &h,
        &ValueHeader {
            domain: h.domain,
            family: h.record_family,
            protection: ValueProtection::None,
            schema_id,
            schema_version: 1,
            flags: 0,
            owner_tenant: h.tenant.unwrap_or([0; 16]),
            owner_namespace: [0; 16],
            record_revision: 1,
            required_caps: Vec::new(),
            ext: Vec::new(),
        },
        body,
    )
    .unwrap()
}

fn ix_write(key: &[u8], body: &[u8], kind: &str, rev: Option<u64>) -> serde_json::Value {
    write(0x1C, key, &val(key, INVOICE_SCHEMA_ID, body), kind, rev)
}

fn ctr_write(key: &[u8], body: &[u8], kind: &str, rev: Option<u64>) -> serde_json::Value {
    write(
        0x1F,
        key,
        &val(key, BILLING_SYSTEM_SCHEMA_ID, body),
        kind,
        rev,
    )
}

/// A route `records.commit` of a caller homed in `home`, through the chain `scope`, from `origin`.
fn route_commit_as(
    d: &Deps,
    origin: &Origin,
    scope: NamespaceScope,
    home: Option<[u8; 16]>,
    body: &serde_json::Value,
) -> DispatchResponse {
    let req = as_route(request(OP_RECORDS_COMMIT, scope, body), home);
    answer_commit(d, origin, &RID, &req, clock(T0, 0))
}

/// A route `records.commit` of `writes` by its own tenant's caller.
fn route_commit(d: &Deps, writes: Vec<serde_json::Value>) -> DispatchResponse {
    route_commit_as(d, &cp023(), ns(), Some(own()), &commit_body(writes, None))
}

fn route_read_as(d: &Deps, home: Option<[u8; 16]>, body: &serde_json::Value) -> DispatchResponse {
    let req = as_route(request(OP_RECORDS_READ, ns(), body), home);
    answer_records_read(d, &cp023(), &RID, &req, clock(T0, 0))
}

fn answer(r: &DispatchResponse) -> RecordsReadAnswer {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

fn keys_body(family: u8, keys: &[String]) -> serde_json::Value {
    serde_json::json!({"family": family, "namespace_id": hex(ns().namespace.as_bytes()), "keys": keys, "limit": 256})
}

fn prefix_body(family: u8, prefix: &[u8], after: Option<String>) -> serde_json::Value {
    let mut b = serde_json::json!({"family": family, "namespace_id": hex(ns().namespace.as_bytes()), "prefix": hex(prefix), "limit": 256});
    if let Some(a) = after {
        b["after"] = serde_json::Value::String(a);
    }
    b
}

/// The family-relative suffix of `key` (after `header ‖ family`, 20 bytes for a tenant key, 4 for a system key).
fn suffix(key: &[u8]) -> String {
    let (h, _) = nv_stx_metadata::families::validate_key(key).unwrap();
    let hl = if h.tenant.is_some() { 20 } else { 4 };
    hex(&key[hl..])
}

/// A committed row, written straight into the store (a provider's write the checks would refuse).
fn seed_raw(d: &Deps, key: &[u8], body: Vec<u8>, revision: u64) {
    d.store
        .rows
        .lock()
        .unwrap()
        .insert(key.to_vec(), (body, revision));
}

// ---- records.commit: ALLOW ------------------------------------------------------------------------------------------

/// ALLOW: a draft insert-if-absent and its compare-and-set; the counter's first number and its next; then a
/// finalization's invoice CAS and counter CAS in ONE batch, both committed in one transaction.
#[test]
fn s420_p3_allow_route_invoice_and_counter_writes_and_one_finalize_batch() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11, invoice_state::DRAFT);
    let r = route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&ix), Some((draft, 1)));
    let finalizing = ix_body(own(), 0x11, invoice_state::FINALIZING);
    let r = route_commit(&d, vec![ix_write(&ix, &finalizing, "replace", Some(1))]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&ix), Some((finalizing, 2)));
    let c = ctr_key();
    let r = route_commit(
        &d,
        vec![ctr_write(&c, &ctr_body(&own_prefix(), 1), "insert", None)],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = route_commit(
        &d,
        vec![ctr_write(
            &c,
            &ctr_body(&own_prefix(), 2),
            "replace",
            Some(1),
        )],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let before = d.counts().2;
    let finalized = ix_body(own(), 0x11, invoice_state::FINALIZED);
    let r = route_commit(
        &d,
        vec![
            ix_write(&ix, &finalized, "replace", Some(2)),
            ctr_write(&c, &ctr_body(&own_prefix(), 3), "replace", Some(2)),
        ],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: CommitAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(a.written, 2);
    assert_eq!(d.counts().2, before + 1, "one transaction");
    assert_eq!(d.raw(&ix), Some((finalized, 3)));
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 3), 3)));
}

// ---- records.commit: DENY -------------------------------------------------------------------------------------------

/// DENY: a stale compare-and-set on the invoice or the counter is `MD_CONFLICT` and writes nothing; inside a finalize
/// batch a stale counter CAS fails the invoice CAS with it. Of two counter CASes at one revision exactly one commits.
#[test]
fn s420_p3_deny_a_stale_cas_and_only_one_of_two_counter_cases_wins() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let c = ctr_key();
    let draft = ix_body(own(), 0x11, invoice_state::DRAFT);
    assert_eq!(
        route_commit(
            &d,
            vec![
                ix_write(&ix, &draft, "insert", None),
                ctr_write(&c, &ctr_body(&own_prefix(), 1), "insert", None),
            ]
        )
        .status,
        200
    );
    let finalized = ix_body(own(), 0x11, invoice_state::FINALIZED);
    let r = route_commit(&d, vec![ix_write(&ix, &finalized, "replace", Some(7))]);
    assert_eq!(detail_code(&r), "MD_CONFLICT", "a stale invoice CAS");
    let r = route_commit(
        &d,
        vec![ctr_write(
            &c,
            &ctr_body(&own_prefix(), 2),
            "replace",
            Some(7),
        )],
    );
    assert_eq!(detail_code(&r), "MD_CONFLICT", "a stale counter CAS");
    let r = route_commit(
        &d,
        vec![
            ix_write(&ix, &finalized, "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 2), "replace", Some(7)),
        ],
    );
    assert_eq!(
        detail_code(&r),
        "MD_CONFLICT",
        "a batch with a stale counter"
    );
    assert_eq!(
        d.raw(&ix),
        Some((draft.clone(), 1)),
        "the invoice CAS not applied"
    );
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 1), 1)));
    let r = route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]);
    assert_eq!(detail_code(&r), "MD_CONFLICT", "a second draft insert");
    // two finalizations racing for the next number: both CAS revision 1, exactly one commits
    let first = route_commit(
        &d,
        vec![ctr_write(
            &c,
            &ctr_body(&own_prefix(), 2),
            "replace",
            Some(1),
        )],
    );
    let second = route_commit(
        &d,
        vec![ctr_write(
            &c,
            &ctr_body(&own_prefix(), 2),
            "replace",
            Some(1),
        )],
    );
    let won = [&first, &second].iter().filter(|r| r.status == 200).count();
    assert_eq!(won, 1);
    assert_eq!(detail_code(&second), "MD_CONFLICT");
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 2), 2)));
}

/// DENY: another tenant. A caller homed elsewhere, a chain naming another tenant, a key under another tenant's header
/// (or an invoice under the system header, a counter under a tenant's) are concealed; a value naming another tenant,
/// invoice ID or counter key is `MD_OWNERSHIP_MISMATCH`. Nothing is written. ALLOW: the matching write still commits.
#[test]
fn s420_p3_deny_a_route_write_of_another_tenant() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11, invoice_state::DRAFT);
    let body = commit_body(vec![ix_write(&ix, &draft, "insert", None)], None);
    let r = route_commit_as(&d, &cp023(), ns(), Some(FOREIGN), &body);
    assert_eq!(r, concealed(), "a caller of another tenant");
    let foreign = NamespaceScope {
        tenant: TenantId::from_bytes(FOREIGN).unwrap(),
        namespace: ns().namespace,
    };
    let fk = ix_key(FOREIGN, 0x11);
    let fbody = commit_body(
        vec![ix_write(&fk, &ix_body(FOREIGN, 0x11, 1), "insert", None)],
        None,
    );
    let r = route_commit_as(&d, &cp023(), foreign, None, &fbody);
    assert_eq!(r, concealed(), "a chain naming another tenant");
    for (key, b, what) in [
        (
            fk.clone(),
            ix_body(FOREIGN, 0x11, 1),
            "another tenant's key",
        ),
        (
            ix_key_in(AdminScope::System, 0x11),
            ix_body(own(), 0x11, 1),
            "an invoice under the system header",
        ),
    ] {
        let r = route_commit(&d, vec![ix_write(&key, &b, "insert", None)]);
        assert_eq!(r, concealed(), "{what}");
    }
    let tc = ctr_key_in(AdminScope::Tenant(own()), &own_prefix());
    let r = route_commit(
        &d,
        vec![ctr_write(&tc, &ctr_body(&own_prefix(), 1), "insert", None)],
    );
    assert_eq!(r, concealed(), "a counter under a tenant header");
    for (b, what) in [
        (ix_body(FOREIGN, 0x11, 1), "a value naming another tenant"),
        (ix_body(own(), 0x12, 1), "a value naming another invoice"),
    ] {
        let r = route_commit(&d, vec![ix_write(&ix, &b, "insert", None)]);
        assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH", "{what}");
    }
    let r = route_commit(
        &d,
        vec![ctr_write(
            &ctr_key(),
            &ctr_body(&prefix_of(own(), b"OTHER"), 1),
            "insert",
            None,
        )],
    );
    assert_eq!(
        detail_code(&r),
        "MD_OWNERSHIP_MISMATCH",
        "a counter naming another prefix"
    );
    assert_eq!(d.counts().2, 0, "nothing committed");
    assert_eq!(
        (d.raw(&ix), d.raw(&fk), d.raw(&ctr_key())),
        (None, None, None)
    );
    assert_eq!(
        route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]).status,
        200
    );
}

/// DENY (XO tenancy ruling of 23 November 2026): the system-scope counter is bound to the dispatch chain's tenant at the
/// gate. A route acting in the own tenant (homed there, or with no tenant home) cannot insert, compare-and-set or read
/// by key a counter whose prefix names another tenant, is shorter than a tenant ID, or is untenanted: each is the
/// concealed not-found 0x1C's cross-tenant keys answer, no transaction reaches the store and nothing is written; a
/// batch carrying one such write alongside an own one writes neither; the other tenant's stored counter is unchanged.
/// ALLOW: the same callers insert, compare-and-set and read by key their own tenant's counters, the bare 16-byte
/// tenant ID being the shortest prefix.
#[test]
fn s420_p3_deny_a_counter_of_another_tenant_and_allow_the_own_one() {
    let d = Deps::new();
    let foreign_prefix = prefix_of(FOREIGN, b"INV-2026");
    let fk = ctr_key_in(AdminScope::System, &foreign_prefix);
    let fbody = ctr_body(&foreign_prefix, 5);
    // tenant B's counter, as tenant B's own route would have committed it
    seed_raw(&d, &fk, fbody.clone(), 1);
    let sk = ctr_key_in(AdminScope::System, &own()[..15]);
    let uk = ctr_key_in(AdminScope::System, b"INV-2026");
    let before = d.counts();
    for home in [Some(own()), None] {
        for (key, body, what) in [
            (&fk, ctr_body(&foreign_prefix, 6), "another tenant's prefix"),
            (
                &sk,
                ctr_body(&own_prefix(), 1),
                "a prefix shorter than a tenant id",
            ),
            (&uk, ctr_body(&own_prefix(), 1), "an untenanted prefix"),
        ] {
            let insert = commit_body(vec![ctr_write(key, &body, "insert", None)], None);
            let r = route_commit_as(&d, &cp023(), ns(), home, &insert);
            assert_eq!(r, concealed(), "insert, {what}, home {home:?}");
            let cas = commit_body(vec![ctr_write(key, &body, "replace", Some(1))], None);
            let r = route_commit_as(&d, &cp023(), ns(), home, &cas);
            assert_eq!(r, concealed(), "compare-and-set, {what}, home {home:?}");
            let r = route_read_as(&d, home, &keys_body(0x1F, &[suffix(key)]));
            assert_eq!(r, concealed(), "read by key, {what}, home {home:?}");
            assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&fbody)));
        }
        // one foreign counter in a finalize batch fails the own counter's write with it
        let batch = commit_body(
            vec![
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
                ctr_write(&fk, &ctr_body(&foreign_prefix, 6), "replace", Some(1)),
            ],
            None,
        );
        let r = route_commit_as(&d, &cp023(), ns(), home, &batch);
        assert_eq!(
            r,
            concealed(),
            "a batch with a foreign counter, home {home:?}"
        );
    }
    assert_eq!(
        (d.counts().1, d.counts().2),
        (before.1, before.2),
        "no transaction reached the store"
    );
    assert_eq!(d.raw(&fk), Some((fbody, 1)), "tenant B's counter unchanged");
    assert_eq!(
        (d.raw(&sk), d.raw(&uk), d.raw(&ctr_key())),
        (None, None, None)
    );
    // ALLOW: the own tenant's counters, by a caller homed there and by one with no tenant home
    for (home, p) in [(Some(own()), own_prefix()), (None, own().to_vec())] {
        let k = ctr_key_in(AdminScope::System, &p);
        let r = route_commit_as(
            &d,
            &cp023(),
            ns(),
            home,
            &commit_body(vec![ctr_write(&k, &ctr_body(&p, 1), "insert", None)], None),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let r = route_commit_as(
            &d,
            &cp023(),
            ns(),
            home,
            &commit_body(
                vec![ctr_write(&k, &ctr_body(&p, 2), "replace", Some(1))],
                None,
            ),
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(d.raw(&k), Some((ctr_body(&p, 2), 2)));
        let got = answer(&route_read_as(&d, home, &keys_body(0x1F, &[suffix(&k)])));
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0].key, suffix(&k));
        assert_eq!(got.rows[0].value, hex(&ctr_body(&p, 2)));
        assert_eq!(got.rows[0].revision, 2);
    }
    assert_eq!(d.raw(&fk), Some((ctr_body(&foreign_prefix, 5), 1)));
}

/// DENY: a stored counter under the own tenant's key whose value is not that tenant's is never released (the value's
/// tenant is checked on read too).
#[test]
fn s420_p3_deny_a_stored_counter_whose_value_names_another_tenant() {
    let d = Deps::new();
    let k = ctr_key();
    // a value naming tenant B (its own prefix and tenant_id), seeded under tenant A's key
    let foreign = ctr_body(&prefix_of(FOREIGN, b"INV-2026"), 3);
    seed_raw(&d, &k, foreign.clone(), 1);
    let r = route_read_as(&d, Some(own()), &keys_body(0x1F, &[suffix(&k)]));
    assert_ne!(r.status, 200, "a value naming another tenant");
    assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&foreign)));
    // ALLOW: the own value under the same key is released
    seed_raw(&d, &k, ctr_body(&own_prefix(), 3), 2);
    let got = answer(&route_read_as(
        &d,
        Some(own()),
        &keys_body(0x1F, &[suffix(&k)]),
    ));
    assert_eq!(got.rows[0].value, hex(&ctr_body(&own_prefix(), 3)));
}

fn ix_key_in(scope: AdminScope, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1C).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

/// DENY: the write kinds and callers. A delete or a plain put of an invoice, and an ack, from the route; the route's
/// write of any tick family (0x14..0x1B); the tick's write of 0x1C or 0x1F; another provider's route write of either.
/// Nothing is written. ALLOW: the tick still writes its own family.
#[test]
fn s420_p3_deny_route_kinds_cross_caller_families_and_another_provider() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11, invoice_state::DRAFT);
    for (kind, rev) in [("delete", None), ("delete", Some(1)), ("put", None)] {
        let r = route_commit(&d, vec![ix_write(&ix, &draft, kind, rev)]);
        assert_ne!(r.status, 200, "{kind} {rev:?}");
    }
    let r = route_commit_as(
        &d,
        &cp023(),
        ns(),
        Some(own()),
        &commit_body(
            vec![ix_write(&ix, &draft, "insert", None)],
            Some(ack_body(CONSUMER, 3)),
        ),
    );
    assert_eq!(r, concealed(), "an ack from the route");
    // the route writes none of the tick's families, each well formed and in the dispatch's namespace
    let gap = gap_key(0xA1);
    let r = route_commit(
        &d,
        vec![write(
            0x1A,
            &gap,
            &value(
                &gap,
                nv_stx_billing::records::GAP_RECORD_SCHEMA_ID,
                &gap_body(),
            ),
            "insert",
            None,
        )],
    );
    assert_eq!(r, concealed(), "a route GapRecord");
    let r = route_commit(&d, vec![insert_cursor(b"route", 1)]);
    assert_eq!(r, concealed(), "a route IntakeCursor");
    for f in [0x14u8, 0x15, 0x16, 0x17, 0x18, 0x1A, 0x1B] {
        assert!(
            FAMILIES
                .iter()
                .any(|r| r.family == f && r.writer == Caller::Tick)
        );
        assert!(!families_of("cp-023", Caller::Route).contains(&f));
    }
    // the tick writes neither invoice family
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![ix_write(&ix, &draft, "insert", None)], None),
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "a tick Invoice");
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(
            vec![ctr_write(
                &ctr_key(),
                &ctr_body(&own_prefix(), 1),
                "insert",
                None,
            )],
            None,
        ),
    );
    assert_eq!(
        detail_code(&r),
        "MD_SCOPE_VIOLATION",
        "a tick BillingSystem"
    );
    // another provider, as a route: neither family is its
    let cp005 = provider(HOST_METHOD_METADATA_DISPATCH, "cp-005");
    let r = route_commit_as(
        &d,
        &cp005,
        ns(),
        Some(own()),
        &commit_body(vec![ix_write(&ix, &draft, "insert", None)], None),
    );
    assert_eq!(r, concealed(), "cp-005's Invoice");
    assert_eq!(d.counts().2, 0, "nothing committed");
    assert_eq!(
        (d.raw(&ix), d.raw(&gap), d.raw(&ctr_key())),
        (None, None, None)
    );
    let r = call(
        &d,
        &cp023(),
        OP_RECORDS_COMMIT,
        ns(),
        &commit_body(vec![insert_cursor(b"tick", 1)], None),
    );
    assert_eq!(r.status, 200, "the tick's own family");
}

// ---- records.read ---------------------------------------------------------------------------------------------------

/// ALLOW: the route (its own tenant's caller and a system-homed one) reads its tenant's invoice by key, the tenant's
/// whole family as an empty prefix (paged by an own-key cursor), and the counter by key.
#[test]
fn s420_p3_allow_route_reads_of_its_invoices_and_the_counter() {
    let d = Deps::new();
    let (a, b) = (ix_key(own(), 0x11), ix_key(own(), 0x22));
    assert_eq!(
        route_commit(
            &d,
            vec![
                ix_write(&a, &ix_body(own(), 0x11, 1), "insert", None),
                ix_write(&b, &ix_body(own(), 0x22, 3), "insert", None),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 4), "insert", None),
            ]
        )
        .status,
        200
    );
    for home in [Some(own()), None] {
        let got = answer(&route_read_as(&d, home, &keys_body(0x1C, &[suffix(&a)])));
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0].key, suffix(&a));
        assert_eq!(got.rows[0].value, hex(&ix_body(own(), 0x11, 1)));
        let all = answer(&route_read_as(&d, home, &prefix_body(0x1C, &[], None)));
        let keys: Vec<&str> = all.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, [suffix(&a).as_str(), suffix(&b).as_str()]);
        let rest = answer(&route_read_as(
            &d,
            home,
            &prefix_body(0x1C, &[], Some(suffix(&a))),
        ));
        assert_eq!(rest.rows.len(), 1);
        assert_eq!(rest.rows[0].key, suffix(&b));
        let ctr = answer(&route_read_as(
            &d,
            home,
            &keys_body(0x1F, &[suffix(&ctr_key())]),
        ));
        assert_eq!(ctr.rows.len(), 1);
        assert_eq!(ctr.rows[0].value, hex(&ctr_body(&own_prefix(), 4)));
        assert_eq!(ctr.rows[0].revision, 1);
    }
}

/// DENY: a caller homed in another tenant reads nothing (concealed); a stored invoice whose value names another tenant
/// is never released; a non-empty invoice prefix and any counter range are refused (concealed) before any read.
#[test]
fn s420_p3_deny_route_reads_of_another_tenant_or_off_shape() {
    let d = Deps::new();
    let a = ix_key(own(), 0x11);
    assert_eq!(
        route_commit(
            &d,
            vec![ix_write(&a, &ix_body(own(), 0x11, 1), "insert", None)]
        )
        .status,
        200
    );
    let before = d.counts().1;
    let r = route_read_as(&d, Some(FOREIGN), &keys_body(0x1C, &[suffix(&a)]));
    assert_eq!(r, concealed(), "a caller of another tenant");
    let r = route_read_as(&d, Some(FOREIGN), &prefix_body(0x1C, &[], None));
    assert_eq!(r, concealed(), "a list by a caller of another tenant");
    let r = route_read_as(&d, Some(own()), &prefix_body(0x1C, &[0x11], None));
    assert_eq!(r, concealed(), "a narrower invoice prefix");
    let r = route_read_as(&d, Some(own()), &prefix_body(0x1F, &[1], None));
    assert_eq!(r, concealed(), "a counter range");
    assert_eq!(d.counts().1, before, "no read reached the store");
    // a stored row under the own key whose value names another tenant: refused, never released
    let b = ix_key(own(), 0x22);
    seed_raw(&d, &b, ix_body(FOREIGN, 0x22, 1), 1);
    let r = route_read_as(&d, Some(own()), &keys_body(0x1C, &[suffix(&b)]));
    assert_ne!(r.status, 200, "a value naming another tenant");
    assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&ix_body(FOREIGN, 0x22, 1))));
}
