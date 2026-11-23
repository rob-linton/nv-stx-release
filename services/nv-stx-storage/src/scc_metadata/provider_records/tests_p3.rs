//! S4.20 P3 prerequisite (XO ruling of 23 November 2026; SEAM-03 co-owner read: nv-stx5), over the same in-memory store
//! with the real `ScopeGate` and the kernel's real mints: ROUTE-origin `records.commit` of CP-023's Invoice `0x1C`
//! (tenant scope, key `01 20 01 ‖ tenant ‖ 0x1C ‖ invoice_id`) and BillingSystem `0x1F` (system scope, key
//! `01 20 00 ‖ 0x1F ‖ kind ‖ key`), and the route's reads of them. Security-relevant (tenancy, a gap-free counter):
//! every refusal is paired with the allowed case it must not break.
//!
//! (S4.20 P3) Every route commit here is an audited one ([`route_audit`]): it carries the dispatch's principal (field
//! 4) and a binding (field 9), a distinct key fingerprint per logical request ([`fresh`]); its one Invoice write is a
//! Draft insert at revision 1 (with no counter write) or a compare-and-set to Finalized bound to the dispatch's
//! principal and fingerprint, with exactly one counter write: the tenant's counter of the finalization's number prefix
//! at its sequence. The shapes that are no longer an audited transition (a counter write alone, a draft carrying a
//! counter write, a compare-and-set to Finalizing, two invoice writes) are refused, concealed, and write nothing.
//!
//! - ALLOW: a route inserts its own tenant's draft invoice and compare-and-sets it to Finalized; inserts and
//!   compare-and-sets the counter beside an invoice write; a finalization's invoice CAS and counter CAS in one batch
//!   commit together; the route reads its tenant's invoice by key and as the tenant's whole family, and the counter by
//!   key.
//! - DENY: a route of another tenant (by its home, through the chain, by the key's header or by the value) is
//!   concealed or refused and writes nothing; a stored invoice naming another tenant is never released; a stale CAS on
//!   either family is `MD_CONFLICT` and writes nothing, also inside the batch (the other write is not applied); of two
//!   counter CASes at one revision exactly one wins; the route still cannot write `0x14`..`0x1B`; the tick cannot write
//!   `0x1C`/`0x1F`; a delete, a plain put or an ack from the route is refused; a non-CP-023 provider writes neither.
//! - (XO tenancy ruling of 23 November 2026) The counter's prefix begins with its tenant's 16 id bytes: a route acting
//!   in tenant A inserts, compare-and-sets and reads by key only a counter whose prefix begins with A's id; one naming
//!   tenant B, shorter than a tenant ID or untenanted is concealed, unread and unwritten; a stored counter whose value
//!   names B is never released.

use std::sync::atomic::AtomicU64;

use nv_stx_billing::records::{
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingSystem,
    INVOICE_INPUT_PAGE_SCHEMA_ID, INVOICE_SCHEMA_ID, Invoice, InvoiceFinalization,
    InvoiceInputPage, encode_billing_system, encode_invoice, encode_invoice_input_page,
    invoice_state,
};
use nv_stx_mgmt_api::provider_records::{RecordsReadAnswer, hex};
use nv_stx_types::id::TenantId;

use super::*;

const FOREIGN: [u8; 16] = [0x99; 16];

/// The route caller's principal (`route_principal`'s), the finalization's actor.
pub(super) const PRINCIPAL: [u8; 16] = [0x73; 16];

/// The SEAM-18 `idempotency_digest` the agent fills (field 9's third member), copied into the event.
pub(super) const ACTOR_KEY_DIGEST: [u8; 32] = [0xA7; 32];

/// An invoice's billing period, Unix ms.
pub(super) const PERIOD: (i64, i64) = (1_798_761_600_000, 1_801_440_000_000);

pub(super) fn own() -> [u8; 16] {
    *ns().tenant.as_bytes()
}

/// A route dispatch's field 9: its key fingerprint and binding digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) fp: [u8; 8],
    pub(super) digest: [u8; 32],
}

impl Binding {
    /// The fingerprint's lowercase hex (the FinalizationRecord's `idempotency_key`), computed here, not by the product.
    pub(super) fn key_hex(&self) -> String {
        format!("{:016x}", u64::from_be_bytes(self.fp))
    }

    /// The same key fingerprint bound to another request (another binding digest).
    pub(super) fn other_digest(self) -> Self {
        let mut b = self;
        b.digest[31] ^= 0xFF;
        b
    }
}

/// A fresh logical request's binding: a fingerprint no other call of this process uses, and its own digest. The
/// fingerprint's high bytes are `ab cd`, so its hex always has letters (its upper case differs from its lower case).
pub(super) fn fresh() -> Binding {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let fp = (0xABCD_0000_0000_0000 | n).to_be_bytes();
    let mut digest = [0xD1; 32];
    digest[..8].copy_from_slice(&fp);
    Binding { fp, digest }
}

/// A number prefix bound to `tenant` (XO tenancy ruling of 23 November 2026): its 16 id bytes, then `rest`.
pub(super) fn prefix_of(tenant: [u8; 16], rest: &[u8]) -> Vec<u8> {
    [&tenant[..], rest].concat()
}

/// The FinalizationRecord's number prefix in these tests.
pub(super) const NUMBER_PREFIX: &str = "INV";

/// The own tenant's counter key prefix: the tenant's 16 bytes, then [`NUMBER_PREFIX`] (the counter a finalization of
/// that prefix moves).
pub(super) fn own_prefix() -> Vec<u8> {
    prefix_of(own(), NUMBER_PREFIX.as_bytes())
}

pub(super) fn ix_key(tenant: [u8; 16], id: u8) -> Vec<u8> {
    ix_key_in(AdminScope::Tenant(tenant), id)
}

/// A Draft of `tenant`'s invoice `id` at revision 1 in the dispatch's namespace: the create route's insert.
pub(super) fn draft_of(tenant: [u8; 16], id: u8) -> Invoice {
    Invoice {
        tenant_id: tenant.to_vec(),
        invoice_id: vec![id; 16],
        state: invoice_state::DRAFT,
        revision: 1,
        period_start_ms: PERIOD.0,
        period_end_ms: PERIOD.1,
        namespace_id: ns().namespace.as_bytes().to_vec(),
        ..Invoice::default()
    }
}

/// The draft's Finalized revision 2, its FinalizationRecord bound to the route's principal and `b`'s fingerprint, the
/// number's sequence `seq` under [`NUMBER_PREFIX`]: the finalize route's compare-and-set.
pub(super) fn finalized_of(tenant: [u8; 16], id: u8, b: &Binding, seq: u64) -> Invoice {
    finalized_with(tenant, id, b, NUMBER_PREFIX, seq)
}

/// [`finalized_of`] under the number prefix `prefix`.
pub(super) fn finalized_with(
    tenant: [u8; 16],
    id: u8,
    b: &Binding,
    prefix: &str,
    seq: u64,
) -> Invoice {
    Invoice {
        state: invoice_state::FINALIZED,
        revision: 2,
        // (S4.20 P4b2, #4091 L2) a line count of 1 (the line itself is not in the fixture), so a credit note may cite
        // line 0 only
        line_count: 1,
        finalization: Some(InvoiceFinalization {
            prefix: prefix.into(),
            seq,
            number: format!("{prefix}-2026-{seq:06}"),
            finalized_at_ms: PERIOD.1 + 1,
            time_quality: 1,
            inputs_digest: vec![0x5D; 32],
            idempotency_key: b.key_hex(),
            actor: PRINCIPAL.to_vec(),
            operation: vec![0x0E; 16],
            // (S4.20 P4b2, #4091 M1) a finalization writes at least one input page: this fixture's one, [`page0_write`]
            // (the P3 shape's `input_pages = 0` is now refused, `s420p4b2_deny_a_finalize_without_its_pages`)
            input_pages: 1,
        }),
        ..draft_of(tenant, id)
    }
}

pub(super) fn enc(i: &Invoice) -> Vec<u8> {
    encode_invoice(i).unwrap()
}

/// The encoded [`draft_of`].
pub(super) fn ix_body(tenant: [u8; 16], id: u8) -> Vec<u8> {
    enc(&draft_of(tenant, id))
}

/// The encoded [`finalized_of`].
pub(super) fn fin_body(tenant: [u8; 16], id: u8, b: &Binding, seq: u64) -> Vec<u8> {
    enc(&finalized_of(tenant, id, b, seq))
}

/// (S4.20 P4b2, #4091 M1) The one input page a finalization of the own invoice `id` writes beside its compare-and-set
/// ([`finalized_with`] names `input_pages = 1`; the draft fixture has no lines, so the page holds none): page 0's insert.
pub(super) fn page0_write(id: u8) -> serde_json::Value {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(own()), 0x1D).unwrap();
    k.id(&[id; 16]).unwrap().u32(0);
    let key = k.finish().unwrap();
    let body = encode_invoice_input_page(&InvoiceInputPage {
        tenant_id: own().to_vec(),
        invoice_id: vec![id; 16],
        page: 0,
        ..InvoiceInputPage::default()
    })
    .unwrap();
    write(
        0x1D,
        &key,
        &val(&key, INVOICE_INPUT_PAGE_SCHEMA_ID, &body),
        "insert",
        None,
    )
}

pub(super) fn ctr_key_in(scope: AdminScope, prefix: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1F).unwrap();
    k.u8(1).esc(prefix);
    k.finish().unwrap()
}

pub(super) fn ctr_key() -> Vec<u8> {
    ctr_key_in(AdminScope::System, &own_prefix())
}

/// A counter body under `prefix`, naming the tenant the prefix begins with.
pub(super) fn ctr_body(prefix: &[u8], n: u64) -> Vec<u8> {
    encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: prefix.to_vec(),
        last_number: n,
        tenant_id: prefix[..16].to_vec(),
        correction: None,
    })
    .unwrap()
}

/// The whole SEAM-03 value of `body` under `key`, owned as the key's (a tenant key: the tenant; a system key: nobody).
pub(super) fn val(key: &[u8], schema_id: u16, body: &[u8]) -> Vec<u8> {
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

pub(super) fn ix_write(key: &[u8], body: &[u8], kind: &str, rev: Option<u64>) -> serde_json::Value {
    write(0x1C, key, &val(key, INVOICE_SCHEMA_ID, body), kind, rev)
}

pub(super) fn ctr_write(
    key: &[u8],
    body: &[u8],
    kind: &str,
    rev: Option<u64>,
) -> serde_json::Value {
    write(
        0x1F,
        key,
        &val(key, BILLING_SYSTEM_SCHEMA_ID, body),
        kind,
        rev,
    )
}

/// `r` as the agent relays an audited route dispatch: the route principal with its SEAM-02 authority (so
/// `to_domain` holds) and, when `b` is given, field 9 bound to it.
pub(super) fn audited(mut r: DispatchRequest, b: Option<Binding>) -> DispatchRequest {
    if let Some(p) = r.principal.as_mut() {
        p.authority = Some(dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Node as i32,
            id: vec![0x6E; 16],
        });
    }
    r.idempotency = b.map(|b| dispatch::IdempotencyBinding {
        key_fingerprint: b.fp.to_vec(),
        binding_digest: b.digest.to_vec(),
        actor_key_digest: ACTOR_KEY_DIGEST.to_vec(),
    });
    r
}

/// The route `records.commit` request of a caller homed in `home`, through the chain `scope`, under `b`.
pub(super) fn route_request(
    scope: NamespaceScope,
    home: Option<[u8; 16]>,
    body: &serde_json::Value,
    b: Option<Binding>,
) -> DispatchRequest {
    audited(as_route(request(OP_RECORDS_COMMIT, scope, body), home), b)
}

/// `req` answered from `origin`, relayed inside the invoice route its writes belong to, as the agent's relay names it
/// (S4.20 P4a): an Invoice insert inside `invoices.create`, anything else inside `invoices.finalize` (the P3 tests'
/// shapes; a transition outside its route is `tests_p4a.rs`'s, through [`send_as`]).
pub(super) fn send(d: &Deps, origin: &Origin, req: &DispatchRequest) -> DispatchResponse {
    let create =
        serde_json::from_slice::<nv_stx_mgmt_api::provider_records::RecordsCommit>(&req.body)
            .is_ok_and(|c| {
                c.writes
                    .iter()
                    .any(|w| w.family == 0x1C && w.kind == WriteKind::Insert)
            });
    send_as(
        d,
        origin,
        Some(if create {
            route_audit::CREATE_OPERATION
        } else {
            route_audit::FINALIZE_OPERATION
        }),
        req,
    )
}

/// `req` answered from `origin`, relayed inside the outer route operation `route` (S4.20 P4a; `None`: no route named).
pub(super) fn send_as(
    d: &Deps,
    origin: &Origin,
    route: Option<&str>,
    req: &DispatchRequest,
) -> DispatchResponse {
    answer_commit(d, origin, route, &RID, req, clock(T0, 0))
}

/// A route `records.commit` of a caller homed in `home`, through the chain `scope`, from `origin`, under `b`.
pub(super) fn route_commit_with(
    d: &Deps,
    origin: &Origin,
    scope: NamespaceScope,
    home: Option<[u8; 16]>,
    body: &serde_json::Value,
    b: Option<Binding>,
) -> DispatchResponse {
    send(d, origin, &route_request(scope, home, body, b))
}

/// A route `records.commit` of a caller homed in `home`, through the chain `scope`, from `origin`: a fresh request.
fn route_commit_as(
    d: &Deps,
    origin: &Origin,
    scope: NamespaceScope,
    home: Option<[u8; 16]>,
    body: &serde_json::Value,
) -> DispatchResponse {
    route_commit_with(d, origin, scope, home, body, Some(fresh()))
}

/// A route `records.commit` of `writes` by its own tenant's caller under `b`.
pub(super) fn route_commit_b(
    d: &Deps,
    b: Binding,
    writes: Vec<serde_json::Value>,
) -> DispatchResponse {
    route_commit_with(
        d,
        &cp023(),
        ns(),
        Some(own()),
        &commit_body(writes, None),
        Some(b),
    )
}

/// A route `records.commit` of `writes` by its own tenant's caller: a fresh request.
pub(super) fn route_commit(d: &Deps, writes: Vec<serde_json::Value>) -> DispatchResponse {
    route_commit_b(d, fresh(), writes)
}

fn route_read_as(d: &Deps, home: Option<[u8; 16]>, body: &serde_json::Value) -> DispatchResponse {
    let req = as_route(request(OP_RECORDS_READ, ns(), body), home);
    answer_records_read(d, &cp023(), &RID, &req, clock(T0, 0))
}

fn answer(r: &DispatchResponse) -> RecordsReadAnswer {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    serde_json::from_slice(&r.body).unwrap()
}

/// The commit's answer, asserting a 200.
pub(super) fn committed(r: &DispatchResponse) -> CommitAnswer {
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
pub(super) fn seed_raw(d: &Deps, key: &[u8], body: Vec<u8>, revision: u64) {
    d.store
        .rows
        .lock()
        .unwrap()
        .insert(key.to_vec(), (body, revision));
}

// ---- records.commit: ALLOW ------------------------------------------------------------------------------------------

/// ALLOW: a draft insert-if-absent; the first finalization's invoice CAS with the counter's first number in ONE batch;
/// a second invoice's finalization with the counter's compare-and-set to the next number in ONE batch, both writes of
/// each committed in one transaction. DENY (S4.20 P3): the compare-and-set to Finalizing and a counter insert alone
/// are no audited transition: concealed, nothing written.
#[test]
fn s420_p3_allow_route_invoice_and_counter_writes_and_one_finalize_batch() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11);
    let r = route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d.raw(&ix), Some((draft.clone(), 1)));
    let c = ctr_key();
    // DENY: the shapes P3 no longer audits, each concealed before any transaction
    let begins = d.counts().1;
    let finalizing = enc(&Invoice {
        state: invoice_state::FINALIZING,
        revision: 2,
        ..draft_of(own(), 0x11)
    });
    let r = route_commit(&d, vec![ix_write(&ix, &finalizing, "replace", Some(1))]);
    assert_eq!(r, concealed(), "a compare-and-set to Finalizing");
    let r = route_commit(
        &d,
        vec![ctr_write(&c, &ctr_body(&own_prefix(), 1), "insert", None)],
    );
    assert_eq!(r, concealed(), "a counter insert with no invoice write");
    assert_eq!(d.counts().1, begins, "no transaction reached the store");
    assert_eq!(
        (d.raw(&ix), d.raw(&c)),
        (Some((draft.clone(), 1)), None),
        "nothing written"
    );
    // ALLOW: the first finalization, the invoice CAS and the counter's first number in one batch
    let b = fresh();
    let fin = fin_body(own(), 0x11, &b, 1);
    let before = d.counts().2;
    let r = route_commit_b(
        &d,
        b,
        vec![
            ix_write(&ix, &fin, "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x11),
        ],
    );
    // (S4.20 P4b2, #4091 M1) and its one input page
    assert_eq!(committed(&r).written, 3);
    assert_eq!(d.counts().2, before + 1, "one transaction");
    assert_eq!(d.raw(&ix), Some((fin, 2)));
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 1), 1)));
    // ALLOW: a second invoice, its finalization compare-and-setting the counter to the next number in one batch
    let ix2 = ix_key(own(), 0x22);
    let r = route_commit(
        &d,
        vec![ix_write(&ix2, &ix_body(own(), 0x22), "insert", None)],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let b2 = fresh();
    let fin2 = fin_body(own(), 0x22, &b2, 2);
    let before = d.counts().2;
    let r = route_commit_b(
        &d,
        b2,
        vec![
            ix_write(&ix2, &fin2, "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 2), "replace", Some(1)),
            page0_write(0x22),
        ],
    );
    assert_eq!(committed(&r).written, 3);
    assert_eq!(d.counts().2, before + 1, "one transaction");
    assert_eq!(d.raw(&ix2), Some((fin2, 2)));
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 2), 2)));
}

// ---- records.commit: DENY -------------------------------------------------------------------------------------------

/// DENY: a stale compare-and-set on the invoice or the counter is `MD_CONFLICT` and writes nothing: inside a finalize
/// batch a stale invoice CAS fails the counter CAS with it, and a stale counter CAS (or a counter insert over the
/// stored counter) fails the invoice CAS with it. Of two finalizations CASing the counter at one revision exactly one
/// commits, the loser's invoice CAS not applied. (S4.20 P3) A stale counter CAS alone, and a draft carrying a counter
/// write, are no audited transition: concealed before any transaction.
#[test]
fn s420_p3_deny_a_stale_cas_and_only_one_of_two_counter_cases_wins() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let c = ctr_key();
    let draft = ix_body(own(), 0x11);
    // the counter's first number, by a first invoice's finalization; then the draft these CASes target
    let ix0 = ix_key(own(), 0x10);
    assert_eq!(
        route_commit(
            &d,
            vec![ix_write(&ix0, &ix_body(own(), 0x10), "insert", None)]
        )
        .status,
        200
    );
    let b0 = fresh();
    let r = route_commit_b(
        &d,
        b0,
        vec![
            ix_write(&ix0, &fin_body(own(), 0x10, &b0, 1), "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x10),
        ],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]).status,
        200
    );
    // DENY (S4.20 P3): the former seed, a draft with the counter's number beside it, and a stale counter CAS with no
    // invoice write: each refused before any transaction
    let begins = d.counts().1;
    let ix3 = ix_key(own(), 0x33);
    let r = route_commit(
        &d,
        vec![
            ix_write(&ix3, &ix_body(own(), 0x33), "insert", None),
            ctr_write(&c, &ctr_body(&own_prefix(), 2), "replace", Some(1)),
        ],
    );
    assert_eq!(r, concealed(), "a draft carrying a counter write");
    let r = route_commit(
        &d,
        vec![ctr_write(
            &c,
            &ctr_body(&own_prefix(), 2),
            "replace",
            Some(7),
        )],
    );
    assert_eq!(r, concealed(), "a counter CAS alone");
    assert_eq!(d.counts().1, begins);
    assert_eq!(d.raw(&ix3), None);
    let stale = |inv: Option<u64>, ctr_kind: &str, ctr: Option<u64>| {
        let b = fresh();
        route_commit_b(
            &d,
            b,
            vec![
                ix_write(&ix, &fin_body(own(), 0x11, &b, 2), "replace", inv),
                ctr_write(&c, &ctr_body(&own_prefix(), 2), ctr_kind, ctr),
                page0_write(0x11),
            ],
        )
    };
    for (r, what) in [
        (stale(Some(7), "replace", Some(1)), "a stale invoice CAS"),
        (stale(Some(1), "replace", Some(7)), "a stale counter CAS"),
        (
            stale(Some(1), "insert", None),
            "a counter insert over the stored one",
        ),
    ] {
        assert_eq!(detail_code(&r), "MD_CONFLICT", "{what}");
        assert_eq!(
            d.raw(&ix),
            Some((draft.clone(), 1)),
            "{what}: the invoice CAS not applied"
        );
        assert_eq!(
            d.raw(&c),
            Some((ctr_body(&own_prefix(), 1), 1)),
            "{what}: the counter write not applied"
        );
    }
    let r = route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]);
    assert_eq!(detail_code(&r), "MD_CONFLICT", "a second draft insert");
    // two finalizations racing for the next number: both CAS the counter at revision 1, exactly one commits
    let ix2 = ix_key(own(), 0x22);
    let draft2 = ix_body(own(), 0x22);
    assert_eq!(
        route_commit(&d, vec![ix_write(&ix2, &draft2, "insert", None)]).status,
        200
    );
    let (b1, b2) = (fresh(), fresh());
    let fin1 = fin_body(own(), 0x11, &b1, 2);
    let first = route_commit_b(
        &d,
        b1,
        vec![
            ix_write(&ix, &fin1, "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 2), "replace", Some(1)),
            page0_write(0x11),
        ],
    );
    let second = route_commit_b(
        &d,
        b2,
        vec![
            ix_write(&ix2, &fin_body(own(), 0x22, &b2, 2), "replace", Some(1)),
            ctr_write(&c, &ctr_body(&own_prefix(), 2), "replace", Some(1)),
            page0_write(0x22),
        ],
    );
    let won = [&first, &second].iter().filter(|r| r.status == 200).count();
    assert_eq!(won, 1);
    assert_eq!(detail_code(&second), "MD_CONFLICT");
    assert_eq!(d.raw(&c), Some((ctr_body(&own_prefix(), 2), 2)));
    assert_eq!(d.raw(&ix), Some((fin1, 2)));
    assert_eq!(
        d.raw(&ix2),
        Some((draft2, 1)),
        "the loser's invoice CAS not applied"
    );
}

/// DENY: another tenant. A caller homed elsewhere, a chain naming another tenant, a key under another tenant's header
/// (or an invoice under the system header, a counter under a tenant's in an own finalization) are concealed; a value
/// naming another tenant, invoice ID or counter key is `MD_OWNERSHIP_MISMATCH`. Nothing is written. ALLOW: the
/// matching write still commits.
#[test]
fn s420_p3_deny_a_route_write_of_another_tenant() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11);
    let body = commit_body(vec![ix_write(&ix, &draft, "insert", None)], None);
    let r = route_commit_as(&d, &cp023(), ns(), Some(FOREIGN), &body);
    assert_eq!(r, concealed(), "a caller of another tenant");
    let foreign = NamespaceScope {
        tenant: TenantId::from_bytes(FOREIGN).unwrap(),
        namespace: ns().namespace,
    };
    let fk = ix_key(FOREIGN, 0x11);
    let fbody = commit_body(
        vec![ix_write(&fk, &ix_body(FOREIGN, 0x11), "insert", None)],
        None,
    );
    let r = route_commit_as(&d, &cp023(), foreign, None, &fbody);
    assert_eq!(r, concealed(), "a chain naming another tenant");
    for (key, b, what) in [
        (fk.clone(), ix_body(FOREIGN, 0x11), "another tenant's key"),
        (
            ix_key_in(AdminScope::System, 0x11),
            ix_body(own(), 0x11),
            "an invoice under the system header",
        ),
    ] {
        let r = route_commit(&d, vec![ix_write(&key, &b, "insert", None)]);
        assert_eq!(r, concealed(), "{what}");
    }
    // the counter writes below ride a finalization they match (its prefix and sequence), so only the named fault is
    // wrong
    let tc = ctr_key_in(AdminScope::Tenant(own()), &own_prefix());
    let b = fresh();
    let r = route_commit_b(
        &d,
        b,
        vec![
            ix_write(&ix, &fin_body(own(), 0x11, &b, 1), "replace", Some(1)),
            ctr_write(&tc, &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x11),
        ],
    );
    assert_eq!(r, concealed(), "a counter under a tenant header");
    for (b, what) in [
        (ix_body(FOREIGN, 0x11), "a value naming another tenant"),
        (ix_body(own(), 0x12), "a value naming another invoice"),
    ] {
        let r = route_commit(&d, vec![ix_write(&ix, &b, "insert", None)]);
        assert_eq!(detail_code(&r), "MD_OWNERSHIP_MISMATCH", "{what}");
    }
    // a finalization of number prefix OTHER, its counter's value naming OTHER, under the INV counter's key
    let b = fresh();
    let r = route_commit_b(
        &d,
        b,
        vec![
            ix_write(
                &ix,
                &enc(&finalized_with(own(), 0x11, &b, "OTHER", 1)),
                "replace",
                Some(1),
            ),
            ctr_write(
                &ctr_key(),
                &ctr_body(&prefix_of(own(), b"OTHER"), 1),
                "insert",
                None,
            ),
            page0_write(0x11),
        ],
    );
    assert_eq!(
        detail_code(&r),
        "MD_OWNERSHIP_MISMATCH",
        "a counter naming another prefix"
    );
    assert_eq!(d.counts().2, 0, "nothing committed");
    assert_eq!(
        (d.raw(&ix), d.raw(&fk), d.raw(&ctr_key()), d.raw(&tc)),
        (None, None, None, None)
    );
    assert_eq!(
        route_commit(&d, vec![ix_write(&ix, &draft, "insert", None)]).status,
        200
    );
}

/// DENY (XO tenancy ruling of 23 November 2026): the system-scope counter is bound to the dispatch chain's tenant at the
/// gate. A route acting in the own tenant (homed there, or with no tenant home) cannot insert, compare-and-set or read
/// by key a counter whose prefix names another tenant, is shorter than a tenant ID, or is untenanted, even in an own
/// finalization of the counter's sequence: each is the concealed not-found 0x1C's cross-tenant keys answer, no
/// transaction reaches the store and nothing is written; a batch carrying one such write alongside own ones writes
/// none; the other tenant's stored counter is unchanged. ALLOW: the same callers insert (in a first finalization),
/// compare-and-set (in a second one) and read by key their own tenant's counters, the bare 16-byte tenant ID (a
/// finalization of the empty number prefix) being the shortest prefix.
#[test]
fn s420_p3_deny_a_counter_of_another_tenant_and_allow_the_own_one() {
    let d = Deps::new();
    let foreign_prefix = prefix_of(FOREIGN, NUMBER_PREFIX.as_bytes());
    let fk = ctr_key_in(AdminScope::System, &foreign_prefix);
    let fbody = ctr_body(&foreign_prefix, 5);
    // tenant B's counter, as tenant B's own route would have committed it
    seed_raw(&d, &fk, fbody.clone(), 1);
    let sk = ctr_key_in(AdminScope::System, &own()[..15]);
    let uk = ctr_key_in(AdminScope::System, b"INV-2026");
    // the own finalization each refused commit carries, at the counter write's sequence
    let dk = ix_key(own(), 0x51);
    let own_fin =
        |b: &Binding, seq: u64| ix_write(&dk, &fin_body(own(), 0x51, b, seq), "replace", Some(1));
    let before = d.counts();
    for home in [Some(own()), None] {
        for (key, body, seq, what) in [
            (
                &fk,
                ctr_body(&foreign_prefix, 6),
                6,
                "another tenant's prefix",
            ),
            (
                &sk,
                ctr_body(&own_prefix(), 1),
                1,
                "a prefix shorter than a tenant id",
            ),
            (&uk, ctr_body(&own_prefix(), 1), 1, "an untenanted prefix"),
        ] {
            let b = fresh();
            let insert = commit_body(
                vec![
                    own_fin(&b, seq),
                    ctr_write(key, &body, "insert", None),
                    page0_write(0x51),
                ],
                None,
            );
            let r = route_commit_with(&d, &cp023(), ns(), home, &insert, Some(b));
            assert_eq!(r, concealed(), "insert, {what}, home {home:?}");
            let b = fresh();
            let cas = commit_body(
                vec![
                    own_fin(&b, seq),
                    ctr_write(key, &body, "replace", Some(1)),
                    page0_write(0x51),
                ],
                None,
            );
            let r = route_commit_with(&d, &cp023(), ns(), home, &cas, Some(b));
            assert_eq!(r, concealed(), "compare-and-set, {what}, home {home:?}");
            let r = route_read_as(&d, home, &keys_body(0x1F, &[suffix(key)]));
            assert_eq!(r, concealed(), "read by key, {what}, home {home:?}");
            assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&fbody)));
        }
        // one foreign counter in a batch fails the own finalization's and the own counter's writes with it
        let b = fresh();
        let batch = commit_body(
            vec![
                own_fin(&b, 1),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
                ctr_write(&fk, &ctr_body(&foreign_prefix, 6), "replace", Some(1)),
                page0_write(0x51),
            ],
            None,
        );
        let r = route_commit_with(&d, &cp023(), ns(), home, &batch, Some(b));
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
        (d.raw(&sk), d.raw(&uk), d.raw(&ctr_key()), d.raw(&dk)),
        (None, None, None, None)
    );
    // ALLOW: the own tenant's counters, by a caller homed there and by one with no tenant home
    for (home, number_prefix, ids) in [
        (Some(own()), NUMBER_PREFIX, (0x41, 0x43)),
        // (S4.20 P4a) a second invoice prefix, of CP-023's `A-Z0-9` form (an empty prefix is no invoice prefix: storage
        // refuses it, so a finalization never moves another counter, the credit notes' `INV-CN` included)
        (None, "B2", (0x42, 0x44)),
    ] {
        let p = prefix_of(own(), number_prefix.as_bytes());
        let k = ctr_key_in(AdminScope::System, &p);
        // two drafts, the first finalization inserting the counter, the second compare-and-setting it
        for (seq, id, ctr_kind, ctr_rev) in
            [(1, ids.0, "insert", None), (2, ids.1, "replace", Some(1))]
        {
            let ix = ix_key(own(), id);
            let r = route_commit_as(
                &d,
                &cp023(),
                ns(),
                home,
                &commit_body(
                    vec![ix_write(&ix, &ix_body(own(), id), "insert", None)],
                    None,
                ),
            );
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            let b = fresh();
            let fin = enc(&finalized_with(own(), id, &b, number_prefix, seq));
            let r = route_commit_with(
                &d,
                &cp023(),
                ns(),
                home,
                &commit_body(
                    vec![
                        ix_write(&ix, &fin, "replace", Some(1)),
                        ctr_write(&k, &ctr_body(&p, seq), ctr_kind, ctr_rev),
                        page0_write(id),
                    ],
                    None,
                ),
                Some(b),
            );
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        }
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

pub(super) fn ix_key_in(scope: AdminScope, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x1C).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

/// DENY: the write kinds and callers. A delete or a plain put of an invoice, and an ack, from the route; the route's
/// write of any tick family (0x14..0x1B), also beside an own draft that alone would commit; the tick's write of 0x1C
/// or 0x1F; another provider's route write of either. Nothing is written. ALLOW: the tick still writes its own family.
#[test]
fn s420_p3_deny_route_kinds_cross_caller_families_and_another_provider() {
    let d = Deps::new();
    let ix = ix_key(own(), 0x11);
    let draft = ix_body(own(), 0x11);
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
    // the route writes none of the tick's families, each well formed and in the dispatch's namespace, beside its draft
    let gap = gap_key(0xA1);
    let r = route_commit(
        &d,
        vec![
            ix_write(&ix, &draft, "insert", None),
            write(
                0x1A,
                &gap,
                &value(
                    &gap,
                    nv_stx_billing::records::GAP_RECORD_SCHEMA_ID,
                    &gap_body(),
                ),
                "insert",
                None,
            ),
        ],
    );
    assert_eq!(r, concealed(), "a route GapRecord");
    let r = route_commit(
        &d,
        vec![
            ix_write(&ix, &draft, "insert", None),
            insert_cursor(b"route", 1),
        ],
    );
    assert_eq!(r, concealed(), "a route IntakeCursor");
    // (S4.20 P4b2) 0x1B is now also a route family (reconciliation accept only; its route-side rules are
    // route_audit's accept rules, tested in tests_p4b2), so it leaves the not-route list
    for f in [0x14u8, 0x15, 0x16, 0x17, 0x18, 0x1A] {
        assert!(
            FAMILIES
                .iter()
                .any(|r| r.family == f && r.writers.contains(&Caller::Tick))
        );
        assert!(!families_of("cp-023", Caller::Route).contains(&f));
    }
    assert!(
        FAMILIES
            .iter()
            .any(|r| r.family == 0x1B && r.writers.contains(&Caller::Tick))
    );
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
/// whole family as an empty prefix (paged by an own-key cursor), and the counter by key. (S4.20 P3) The rows are seeded
/// by two audited drafts and the second's finalization, which inserts the counter at its number; the former seeds (both
/// invoices and the counter in one commit, a draft with the counter beside it) are refused.
#[test]
fn s420_p3_allow_route_reads_of_its_invoices_and_the_counter() {
    let d = Deps::new();
    let (a, b) = (ix_key(own(), 0x11), ix_key(own(), 0x22));
    // DENY (S4.20 P3): two invoice writes in one commit, and a draft carrying a counter write, are no audited
    // transition
    for (writes, what) in [
        (
            vec![
                ix_write(&a, &ix_body(own(), 0x11), "insert", None),
                ix_write(&b, &ix_body(own(), 0x22), "insert", None),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 4), "insert", None),
            ],
            "two invoice writes in one commit",
        ),
        (
            vec![
                ix_write(&a, &ix_body(own(), 0x11), "insert", None),
                ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 4), "insert", None),
            ],
            "a draft carrying a counter write",
        ),
    ] {
        assert_eq!(route_commit(&d, writes), concealed(), "{what}");
    }
    assert_eq!(
        (d.raw(&a), d.raw(&b), d.raw(&ctr_key()), d.counts().2),
        (None, None, None, 0)
    );
    for (k, id) in [(&a, 0x11), (&b, 0x22)] {
        assert_eq!(
            route_commit(&d, vec![ix_write(k, &ix_body(own(), id), "insert", None)]).status,
            200
        );
    }
    let fb = fresh();
    let r = route_commit_b(
        &d,
        fb,
        vec![
            // (S4.20 P4a, P3's storage MED (b)) a first counter is inserted at 1 (it was 4: storage now reads the
            // stored counter and refuses any other first number)
            ix_write(&b, &fin_body(own(), 0x22, &fb, 1), "replace", Some(1)),
            ctr_write(&ctr_key(), &ctr_body(&own_prefix(), 1), "insert", None),
            page0_write(0x22),
        ],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    for home in [Some(own()), None] {
        let got = answer(&route_read_as(&d, home, &keys_body(0x1C, &[suffix(&a)])));
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0].key, suffix(&a));
        assert_eq!(got.rows[0].value, hex(&ix_body(own(), 0x11)));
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
        assert_eq!(ctr.rows[0].value, hex(&ctr_body(&own_prefix(), 1)));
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
            vec![ix_write(&a, &ix_body(own(), 0x11), "insert", None)]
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
    seed_raw(&d, &b, ix_body(FOREIGN, 0x22), 1);
    let r = route_read_as(&d, Some(own()), &keys_body(0x1C, &[suffix(&b)]));
    assert_ne!(r.status, 200, "a value naming another tenant");
    assert!(!String::from_utf8_lossy(&r.body).contains(&hex(&ix_body(FOREIGN, 0x22))));
}
