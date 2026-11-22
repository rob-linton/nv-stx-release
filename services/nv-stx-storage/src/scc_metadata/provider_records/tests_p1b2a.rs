//! S4.20 P1b-2a over the same in-memory store (it enforces the real purpose gate and compare-and-set at commit) and the
//! kernel's real mint, under the product feature set (this module builds only with `provider-cp-019` and `data-path`,
//! never from the bed configuration):
//!
//! - the product start's registration (`consumer_register::register_at_product_start`, what `serve.rs` runs), purpose
//!   49: ALLOW the first registration; DENY a namespace outside the assignment, a consumer outside the static table, a
//!   plain put, an overwrite, a cursor advance and another consumer's row; PRESERVE a cursor acked to N across a second
//!   registration (a second start leaves every row as it was); no assignment registers nothing and the start goes on;
//!   a transient store error is retried, past its retries or a permanent refusal refuses the start with nothing served.
//! - `outbox.consumer_namespaces`: DENY another origin and another consumer, a limit of 257; ALLOW exactly the
//!   registered served pairs in byte order, paged one by one; an empty list on a node serving none.
//! - C1: DENY a read or an ack in a namespace not served, and a read in a served namespace without the consumer's row,
//!   alike concealed; ALLOW a read in a namespace from the list.
#![allow(clippy::too_many_lines)]

use std::time::Instant;

use nv_stx_mgmt_api::provider_records::{NamespacePair, NamespacesAnswer};
use nv_stx_types::id::TenantId;

use super::*;
use crate::scc_metadata::consumer_register::{
    REGISTER_ATTEMPTS, Refused, RegisterDeps, register_assigned, register_at_product_start,
};

/// The registration's deps over `d`: its store and instance, and a live view in which `active` are Active.
struct Reg<'a> {
    d: &'a Deps,
    active: Vec<NamespaceScope>,
}

impl RegisterDeps for Reg<'_> {
    type Authority = Store;
    type Live = ProfileLive;
    fn authority(&self) -> &Store {
        &self.d.store
    }
    fn local(&self) -> &LocalService {
        &self.d.local
    }
    fn live(
        &self,
        scope: NamespaceScope,
    ) -> impl Future<Output = Result<ProfileLive, ErrorCode>> + Send {
        let live = active_live(&self.active, scope);
        async move { Ok(live) }
    }
    fn commit_id(&self) -> Result<CommitId, ErrorCode> {
        Ok(CommitId::from_bytes([0x49; 16]).unwrap())
    }
}

fn active_live(active: &[NamespaceScope], scope: NamespaceScope) -> ProfileLive {
    if active.contains(&scope) {
        ProfileLive {
            scope,
            ..admitted_live(grant_scope())
        }
    } else {
        admitted_live(scope)
    }
}

/// A namespace of tenant `t` named `n`.
fn nsp(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// A purpose-49 scope for `consumer` in `scope`, from the kernel's real mint over `assigned`.
fn register_scope(
    scope: NamespaceScope,
    consumer: &str,
    assigned: &[NamespaceScope],
) -> MetadataScope {
    let g = nv_stx_kernel::authority::mint_outbox_consumer_register_grant(
        &active_live(assigned, scope),
        &grant_local(),
        assigned,
        consumer,
        scope,
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
    .unwrap();
    MetadataScope::for_outbox_consumer_register(g, CommitId::from_bytes([0x49; 16]).unwrap())
        .unwrap()
}

/// `consumer`'s row of `partition` in `scope`: (`acked_order`, revision).
fn row_in(d: &Deps, scope: NamespaceScope, consumer: &str, partition: u16) -> Option<(u64, u64)> {
    let key = OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition,
    }
    .encode(&register_scope(scope, CONSUMER, &[scope]))
    .unwrap();
    d.raw(&key).map(|(b, r)| {
        let c = OutboxConsumer::decode_body(&b, OutboxConsumer::SCHEMA_VERSION).unwrap();
        assert_eq!(
            c.consumer_id, consumer,
            "a row's value names another consumer"
        );
        (c.acked_order, r)
    })
}

/// How many partitions of `scope` hold a row of `consumer`.
fn rows_in(d: &Deps, scope: NamespaceScope, consumer: &str) -> usize {
    (0..OUTBOX_PARTITIONS)
        .filter(|p| row_in(d, scope, consumer, *p).is_some())
        .count()
}

fn snapshot(d: &Deps) -> BTreeMap<Vec<u8>, Row> {
    d.store.rows.lock().unwrap().clone()
}

fn list_request(body: &serde_json::Value) -> DispatchRequest {
    let mut r = request(OP_CONSUMER_NAMESPACES, ns(), body);
    r.target_chain.clear();
    r
}

fn list(served: &ServedNamespaces, origin: &Origin, body: &serde_json::Value) -> DispatchResponse {
    answer_namespaces(served, origin, &RID, &list_request(body))
}

fn pair_of(s: NamespaceScope) -> NamespacePair {
    NamespacePair {
        tenant_id: hex(s.tenant.as_bytes()),
        namespace_id: hex(s.namespace.as_bytes()),
    }
}

// ---- the registration ------------------------------------------------------------------------------------------------

/// ALLOW the first registration: every partition of an assigned namespace gets a fresh row of the pinned consumer
/// (`acked_order` 0, its value naming it), the namespace is served, and nothing else is written.
#[test]
fn p1b2a_allow_the_first_registration() {
    let d = Deps::new();
    let r = Reg {
        d: &d,
        active: vec![other_ns()],
    };
    let served =
        d.rt.block_on(register_at_product_start(&r, &[other_ns()], far(), 1))
            .unwrap();
    assert!(served.serves(CONSUMER, &other_ns()));
    assert_eq!(served.len(), 1);
    assert_eq!(
        rows_in(&d, other_ns(), CONSUMER),
        usize::from(OUTBOX_PARTITIONS)
    );
    assert_eq!(row_in(&d, other_ns(), CONSUMER, 0), Some((0, 1)));
    assert_eq!(rows_in(&d, other_ns(), OTHER_CONSUMER), 0);
    // two transactions of 128 partitions, each committed under its own grant
    assert_eq!(d.counts().2, 2);
}

/// DENY a namespace outside the node's assignment (the kernel's mint, concealed; nothing is written there) and a
/// consumer outside the static table (refused before any transaction). ALLOW the assigned namespace beside it.
#[test]
fn p1b2a_deny_an_unassigned_namespace_and_an_unpinned_consumer() {
    let d = Deps::new();
    let deadline = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let both = [ns(), other_ns()];
    assert_eq!(
        nv_stx_kernel::authority::mint_outbox_consumer_register_grant(
            &active_live(&both, other_ns()),
            &grant_local(),
            &[ns()],
            CONSUMER,
            other_ns(),
            deadline(),
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
    // an empty assignment is no wildcard
    assert_eq!(
        nv_stx_kernel::authority::mint_outbox_consumer_register_grant(
            &active_live(&both, ns()),
            &grant_local(),
            &[],
            CONSUMER,
            ns(),
            deadline(),
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
    // the start registers its assignment only, though the live view knows the other namespace
    let r = Reg {
        d: &d,
        active: both.to_vec(),
    };
    let served =
        d.rt.block_on(register_at_product_start(&r, &[ns()], far(), 1))
            .unwrap();
    assert!(served.serves(CONSUMER, &ns()));
    assert!(!served.serves(CONSUMER, &other_ns()));
    assert_eq!(rows_in(&d, other_ns(), CONSUMER), 0);
    // a consumer outside the static table: refused before any transaction
    let before = d.counts().1;
    for consumer in [OTHER_CONSUMER, "cp023.other"] {
        assert_eq!(
            d.rt.block_on(register_assigned(&r, &[ns()], consumer, far(), 1)),
            Err(Refused::NotPinned),
            "{consumer}"
        );
    }
    assert_eq!(d.counts().1, before);
    assert_eq!(rows_in(&d, ns(), OTHER_CONSUMER), 1, "only the seeded row");
}

/// DENY (SEAM-01 condition (d), R1) under a purpose-49 scope from the kernel's mint, through the store: a plain put, an
/// overwrite at a revision, a cursor advance (by compare-and-set, or as a fresh row past order 0), another consumer's
/// row and a value naming another consumer. ALLOW the insert-if-absent of a fresh row of its own consumer.
#[test]
fn p1b2a_deny_a_plain_put_an_overwrite_or_another_consumer() {
    let d = Deps::new();
    let scope = register_scope(ns(), CONSUMER, &[ns()]);
    let key = |consumer: &str, partition: u16| OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition,
    };
    let fresh = |consumer: &str, acked: u64| OutboxConsumer {
        consumer_id: consumer.into(),
        mandatory: true,
        class_filter: vec!["metering.evidence".into()],
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    };
    d.rt.block_on(async {
        let mut t = d
            .store
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await
            .unwrap();
        let stored = t
            .get_for_update::<OutboxConsumer>(&key(CONSUMER, PARTITION))
            .await
            .unwrap()
            .unwrap();
        for (what, r) in [
            (
                "a plain put",
                t.put(&key(CONSUMER, PARTITION), &fresh(CONSUMER, 0)),
            ),
            (
                "an overwrite",
                t.put_if_revision(
                    &key(CONSUMER, PARTITION),
                    &fresh(CONSUMER, 0),
                    Some(stored.revision),
                ),
            ),
            (
                "a cursor advance",
                t.put_if_revision(
                    &key(CONSUMER, PARTITION),
                    &OutboxConsumer {
                        acked_order: ACKED + 1,
                        ..stored.record.clone()
                    },
                    Some(stored.revision),
                ),
            ),
            (
                "a fresh row past order 0",
                t.put_if_revision(&key(CONSUMER, 9), &fresh(CONSUMER, 4), None),
            ),
            (
                "another consumer's row",
                t.put_if_revision(&key(OTHER_CONSUMER, 9), &fresh(OTHER_CONSUMER, 0), None),
            ),
            (
                "a value naming another consumer",
                t.put_if_revision(&key(CONSUMER, 9), &fresh(OTHER_CONSUMER, 0), None),
            ),
        ] {
            assert_eq!(r.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{what}");
        }
        assert_eq!(
            t.get::<OutboxConsumer>(&key(OTHER_CONSUMER, PARTITION))
                .await
                .unwrap_err()
                .code(),
            md::MD_SCOPE_VIOLATION
        );
        // ALLOW
        t.put_if_revision(&key(CONSUMER, 9), &fresh(CONSUMER, 0), None)
            .unwrap();
        t.commit(None).await.unwrap();
    });
    assert_eq!(row_in(&d, ns(), CONSUMER, 9), Some((0, 1)));
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
    assert_eq!(d.cursor(OTHER_CONSUMER), (ACKED, 3));
}

/// PRESERVE (R1; SEAM-19 conditions (3), (4)): register, ack to N, register again: `acked_order` is still N at the
/// same revision, and the second start leaves every row (both consumers', every cursor) byte for byte as it was.
#[test]
fn p1b2a_preserve_a_cursor_across_a_second_start() {
    let d = Deps::new();
    let r = Reg {
        d: &d,
        active: vec![ns()],
    };
    let served =
        d.rt.block_on(register_at_product_start(&r, &[ns()], far(), 1))
            .unwrap();
    // the seeded row of the same classes is kept, the other 255 inserted
    assert_eq!(rows_in(&d, ns(), CONSUMER), usize::from(OUTBOX_PARTITIONS));
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
    let d = d.serving(&[ns()]);
    assert!(served.serves(CONSUMER, &ns()));
    let n = NEXT_ORDER - 1;
    let a = call(&d, &cp023(), OP_CONSUMER_ACK, ns(), &ack_body(CONSUMER, n));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(d.cursor(CONSUMER), (n, CURSOR_REVISION + 1));
    let before = snapshot(&d);
    let commits = d.counts().2;
    let r = Reg {
        d: &d,
        active: vec![ns()],
    };
    let again =
        d.rt.block_on(register_at_product_start(&r, &[ns()], far(), 99))
            .unwrap();
    assert_eq!(again, served);
    assert_eq!(
        d.cursor(CONSUMER),
        (n, CURSOR_REVISION + 1),
        "the cursor moved"
    );
    assert_eq!(d.cursor(OTHER_CONSUMER), (ACKED, 3));
    assert_eq!(snapshot(&d), before, "a second start changed a row");
    assert_eq!(d.counts().2, commits, "a second start committed");
}

/// No assignment: no rows, no transaction, an empty served set, and the start continues (an empty list answers).
#[test]
fn p1b2a_no_assignment_registers_nothing_and_the_start_continues() {
    let d = Deps::new();
    let before = snapshot(&d);
    let r = Reg {
        d: &d,
        active: vec![ns()],
    };
    let served =
        d.rt.block_on(register_at_product_start(&r, &[], far(), 1))
            .unwrap();
    assert_eq!(served.len(), 0);
    assert_eq!(d.counts().1, 0, "a transaction began");
    assert_eq!(snapshot(&d), before);
    let a = list(
        &served,
        &cp023(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 10}),
    );
    assert_eq!(a.status, 200);
    assert_eq!(String::from_utf8(a.body).unwrap(), r#"{"namespaces":[]}"#);
}

/// R2, SEAM-19 conditions (1), (4): a transient store error is retried within the deadline (ALLOW: it succeeds on the
/// last attempt); past its retries, or at once for a permanent refusal (a stored registration of other classes), the
/// start is refused and nothing is served or written.
#[test]
fn p1b2a_a_failed_registration_refuses_the_start() {
    // transient, then through on the last attempt
    let d = Deps::new();
    let r = Reg {
        d: &d,
        active: vec![other_ns()],
    };
    d.store.fail_begins.store(
        usize::try_from(REGISTER_ATTEMPTS - 1).unwrap(),
        Ordering::SeqCst,
    );
    let served =
        d.rt.block_on(register_at_product_start(&r, &[other_ns()], far(), 1))
            .unwrap();
    assert!(served.serves(CONSUMER, &other_ns()));
    // transient past its retries: refused, nothing written
    let d = Deps::new();
    let r = Reg {
        d: &d,
        active: vec![other_ns()],
    };
    let before = snapshot(&d);
    d.store.fail_begins.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(
        d.rt.block_on(register_at_product_start(&r, &[other_ns()], far(), 1)),
        Err(Refused::Transient(other_ns(), md::MD_QUORUM_UNAVAILABLE))
    );
    assert_eq!(snapshot(&d), before);
    // a deadline already spent: refused before any transaction
    d.store.fail_begins.store(0, Ordering::SeqCst);
    assert!(matches!(
        d.rt.block_on(register_at_product_start(
            &r,
            &[other_ns()],
            Instant::now(),
            1
        )),
        Err(Refused::Transient(..))
    ));
    assert_eq!(snapshot(&d), before);
    // permanent: the seeded cursor of the other consumer's classes stands in for a stored registration of other classes
    let d = Deps::new();
    d.put_row(
        &OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition: 200,
        },
        &OutboxConsumer {
            consumer_id: CONSUMER.into(),
            mandatory: true,
            class_filter: vec!["object.committed".into()],
            max_evidence_version: 0,
            acked_order: 0,
            consumer_fence: 1,
            updated_ns: 1,
            bytes_acked: None,
        },
        1,
    );
    let before = snapshot(&d);
    let r = Reg {
        d: &d,
        active: vec![ns()],
    };
    assert_eq!(
        d.rt.block_on(register_at_product_start(&r, &[ns()], far(), 1)),
        Err(Refused::Permanent(ns(), md::MD_CONFLICT))
    );
    assert_eq!(d.counts().1, 2, "a permanent refusal was retried");
    // the first 128 partitions committed before the refusal are fresh rows only; no stored row changed
    let after = snapshot(&d);
    assert!(before.iter().all(|(k, v)| after.get(k) == Some(v)));
    assert_eq!(d.cursor(CONSUMER), (ACKED, CURSOR_REVISION));
}

// ---- outbox.consumer_namespaces ----------------------------------------------------------------------------------------

/// DENY another origin (another provider, cp-023 under another host method, the host) and another consumer, nothing
/// listed; a limit of 0 or 257 (refused, never clamped), a malformed cursor and a non-empty chain. ALLOW cp-023's own,
/// at the 256 bound.
#[test]
fn p1b2a_deny_another_origin_or_consumer_and_a_limit_past_256() {
    assert!(allowed(&cp023(), OP_CONSUMER_NAMESPACES));
    assert!(!allowed(
        &provider(HOST_METHOD_METADATA_DISPATCH, "cp-005"),
        OP_CONSUMER_NAMESPACES
    ));
    assert!(!allowed(
        &provider(0x0102, "cp-023"),
        OP_CONSUMER_NAMESPACES
    ));
    assert!(!allowed(&Origin::Host, OP_CONSUMER_NAMESPACES));
    let served = ServedNamespaces::of(CONSUMER, &[ns()]);
    let body = serde_json::json!({"consumer": CONSUMER, "limit": 10});
    let r = list(
        &served,
        &provider(HOST_METHOD_METADATA_DISPATCH, "cp-005"),
        &body,
    );
    assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION");
    assert_eq!(
        list(&served, &provider(0x0102, "cp-023"), &body),
        concealed()
    );
    assert_eq!(list(&served, &Origin::Host, &body), concealed());
    for consumer in [OTHER_CONSUMER, "cp023.other"] {
        let r = list(
            &served,
            &cp023(),
            &serde_json::json!({"consumer": consumer, "limit": 10}),
        );
        assert_eq!(detail_code(&r), "MD_SCOPE_VIOLATION", "{consumer}");
    }
    for limit in [0u32, 257, u32::MAX] {
        let r = list(
            &served,
            &cp023(),
            &serde_json::json!({"consumer": CONSUMER, "limit": limit}),
        );
        assert_eq!(detail_code(&r), "ERR_LIMIT_EXCEEDED", "{limit}");
    }
    let r = list(
        &served,
        &cp023(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 1, "after": {"tenant_id": "00", "namespace_id": "00"}}),
    );
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE");
    let r = answer_namespaces(
        &served,
        &cp023(),
        &RID,
        &request(OP_CONSUMER_NAMESPACES, ns(), &body),
    );
    assert_eq!(detail_code(&r), "ERR_MALFORMED_MESSAGE", "a target chain");
    let r = list(
        &served,
        &cp023(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 256}),
    );
    let a: NamespacesAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((a.namespaces, a.next), (vec![pair_of(ns())], None));
}

/// ALLOW: the list is exactly the registered served pairs (an assigned namespace that is not Active is refused at the
/// start instead), in the byte order of `(tenant_id, namespace_id)`, ids only; limit 1 over 3 pairs is three pages, the
/// cursor exclusive, then no `next`. A read in a namespace from the list is answered (C1 ALLOW).
#[test]
fn p1b2a_allow_the_registered_served_pairs_paged() {
    let d = Deps::new();
    // assignment order differs from byte order; ns() is tenant 0x61
    let a = nsp(0x70, 0x01);
    let b = nsp(0x61, 0x95);
    let assigned = [a, b, ns()];
    let r = Reg {
        d: &d,
        active: assigned.to_vec(),
    };
    let served =
        d.rt.block_on(register_at_product_start(&r, &assigned, far(), 1))
            .unwrap();
    let mut pages = Vec::new();
    let mut after: Option<NamespacePair> = None;
    loop {
        let mut body = serde_json::json!({"consumer": CONSUMER, "limit": 1});
        if let Some(p) = &after {
            body["after"] = serde_json::to_value(p).unwrap();
        }
        let r = list(&served, &cp023(), &body);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let text = String::from_utf8(r.body.clone()).unwrap();
        assert!(
            !text.contains("name\""),
            "the answer carries the two ids only"
        );
        let page: NamespacesAnswer = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(page.namespaces.len(), 1);
        pages.push(page.namespaces[0].clone());
        match page.next {
            Some(n) => {
                assert_eq!(&n, &page.namespaces[0], "next is the page's last pair");
                after = Some(n);
            }
            None => break,
        }
        assert!(pages.len() <= 3, "a fourth page");
    }
    assert_eq!(pages, vec![pair_of(ns()), pair_of(b), pair_of(a)]);
    // one page of all of them: the same order and no next
    let r = list(
        &served,
        &cp023(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 3}),
    );
    let all: NamespacesAnswer = serde_json::from_slice(&r.body).unwrap();
    assert_eq!((all.namespaces, all.next), (pages, None));
    // C1 ALLOW: a read in a namespace from the list
    let d = d.serving(&[a, b, ns()]);
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 100));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let a: ConsumerReadAnswer = serde_json::from_slice(&r.body).unwrap();
    let orders: Vec<u64> = a
        .partitions
        .iter()
        .flat_map(|p| p.events.iter().map(|e| e.commit_order))
        .collect();
    assert_eq!(orders, [3, 5]);
}

/// An empty list on a node serving none, not an error.
#[test]
fn p1b2a_an_empty_list_on_a_node_serving_none() {
    let none = ServedNamespaces::none(CONSUMER);
    let r = list(
        &none,
        &cp023(),
        &serde_json::json!({"consumer": CONSUMER, "limit": 5}),
    );
    assert_eq!(r.status, 200);
    let a: NamespacesAnswer = serde_json::from_slice(&r.body).unwrap();
    assert!(a.namespaces.is_empty() && a.next.is_none());
}

// ---- C1 ----------------------------------------------------------------------------------------------------------------

/// C1 DENY: a read or an ack in a namespace this node does not serve (refused before any live view or store read) and a
/// read in a served namespace without the consumer's row answer the same concealed not-found. ALLOW: the served
/// namespace with its row.
#[test]
fn p1b2a_deny_a_read_or_ack_of_a_namespace_not_served_or_not_registered() {
    let d = Deps::new().serving(&[ns(), other_ns()]);
    let not_served = nsp(0x61, 0x99);
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        not_served,
        &read_body(&[], 10),
    );
    assert_eq!(r, concealed());
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_ACK,
        not_served,
        &ack_body(CONSUMER, 3),
    );
    assert_eq!(r, concealed());
    // ns() is live but not served by this node: still refused before anything is read
    let narrow = Deps::new().serving(&[other_ns()]);
    let r = call(
        &narrow,
        &cp023(),
        OP_CONSUMER_READ,
        ns(),
        &read_body(&[], 10),
    );
    assert_eq!(r, concealed());
    assert_eq!(
        narrow.counts(),
        (0, 0, 0),
        "a namespace not served was read"
    );
    assert_eq!(d.counts(), (0, 0, 0), "a namespace not served was read");
    // served, but the consumer has no row there: the store's answer, concealed the same way
    let r = call(
        &d,
        &cp023(),
        OP_CONSUMER_READ,
        other_ns(),
        &read_body(&[], 10),
    );
    assert_eq!(r, concealed());
    assert_eq!(d.counts().2, 0);
    // ALLOW
    let r = call(&d, &cp023(), OP_CONSUMER_READ, ns(), &read_body(&[], 10));
    assert_eq!(r.status, 200);
}
