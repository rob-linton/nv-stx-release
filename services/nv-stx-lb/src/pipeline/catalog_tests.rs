//! S1.23 P11: the S3 front end over an endpoint directory built from a root-signed metadata catalog
//! (`catalog_door::accept` and `EndpointDirectory::from_catalog`), on the same real session and storage double as the
//! rest of CT-S3-50. nv-stx8's conditions on the catalog-fed directory, each with both halves:
//! - F1 (SEAM-08 §3.4): the directory's values fill only the advisory envelope of the C2 calls; the EXEC envelope
//!   carries `PolicyStateAnswer.namespace_authority` (field 6), never the directory's;
//! - F2 (SEAM-07 INV-S3-01/-03): the alias picks the endpoint and the credential must confirm it;
//! - F3 (SEAM-07 §3.5, INV-S3-04): only `active` serves, and Host is checked against the SNI;
//! - the XO's uncovered-alias pair: a row whose alias this lb's certificate does not serve is never bound.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use super::*;
use crate::admission::product_tests::World;
use crate::pipeline::catalog_door::tests::{Row, directory_of};

/// The bed fixture's binding (`endpoint_file`), as a catalog row: `NAME` → namespace A, endpoint EP, in `state`.
fn row(state: &str) -> Row<'_> {
    Row {
        alias: NAME,
        endpoint: EP,
        namespace: A,
        state,
    }
}

/// Another lb's endpoint in namespace B, an alias this lb's certificate does not serve.
const OTHER_ALIAS: &str = "other.bed.invalid";

fn other_row() -> Row<'static> {
    Row {
        alias: OTHER_ALIAS,
        endpoint: [0x32; 16],
        namespace: B,
        state: "active",
    }
}

/// The directory of `rows` for this lb's certificate alias, `NAME`.
fn catalog_directory(tag: &str, rows: &[Row<'_>]) -> EndpointDirectory {
    directory_of(&World::new(tag), rows, NAME).0
}

/// F2 DENY: namespace B's key on A's alias (the owner's active key that exists only in B) is 403 with no detail,
/// rendered as an unknown key, and every lookup ran under A, the namespace the alias picked, never B's (the C2 lookup
/// is keyed by the endpoint's namespace, `signing.rs` "Answer integrity", and CP-021 `verify` checks the grant's
/// namespace against the endpoint's after the signature, INV-S3-03). ALLOW: A's key on A's alias is authorized.
#[test]
fn f2_namespace_bs_key_on_as_alias_is_403_and_as_key_is_authorized() {
    let dir = catalog_directory("f2", &[row("active"), other_row()]);
    let foreign = signed_at("GET", NAME, "/own/k", &[], FOREIGN_KEY, SECRET, 0);
    let (a, d) = answers(
        "p-cat-f2",
        world(),
        dir,
        true,
        vec![(NAME, foreign), (NAME, get_own())],
    );
    assert_refused(&a[0], 403, "InvalidAccessKeyId", "B's key on A's alias");
    assert_eq!(a[0].stage, Stage::Authn);
    // SEAM-07 INV-S3-14: no detail: no exposed error code and no nv-stx detail element
    assert!(
        !a[0]
            .response
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("x-nv-stx-error-code")),
        "no x-nv-stx-error-code"
    );
    assert!(
        !holds(&a[0].response.body, b"NvStxDetail"),
        "no detail element"
    );
    assert_authorized(&a[1], "A's key on A's alias");
    assert!(
        d.namespaces().iter().all(|n| n.as_slice() == A),
        "every lookup was made under the alias's namespace A"
    );
}

/// F3: only `active` binds an SNI to service. DENY: `pending` and `retired` are 421 `MisdirectedRequest` and
/// `suspended` is 403 `AccessDenied` (`S3_ENDPOINT_SUSPENDED`), SEAM-07 §3.5 step 5, each at `parse_head` with no META
/// call (no default namespace is ever looked in). ALLOW: the same row `active` is authorized.
#[test]
fn f3_only_an_active_row_serves() {
    for (state, status, code) in [
        ("pending", 421, "MisdirectedRequest"),
        ("retired", 421, "MisdirectedRequest"),
        ("suspended", 403, "AccessDenied"),
    ] {
        let dir = catalog_directory(&format!("f3-{state}"), &[row(state)]);
        let (a, d) = answers(
            &format!("p-cat-f3-{state}"),
            world(),
            dir,
            true,
            vec![(NAME, get_own())],
        );
        assert_refused(&a[0], status, code, state);
        assert_eq!(a[0].stage, Stage::Parse, "{state}");
        if state == "suspended" {
            assert_eq!(a[0].code, nv_stx_errors::s3::S3_ENDPOINT_SUSPENDED);
        }
        assert!(d.seen.lock().unwrap().is_empty(), "{state}: no META call");
    }
    let dir = catalog_directory("f3-active", &[row("active")]);
    let (a, _) = answers(
        "p-cat-f3-active",
        world(),
        dir,
        true,
        vec![(NAME, get_own())],
    );
    assert_authorized(&a[0], "an active row");
}

/// F3 (INV-S3-04): Host is checked against the SNI on every request. DENY: a Host other than the SNI on a
/// catalog-bound alias is 421, before any lookup. ALLOW: Host equal to the SNI, on the same connection.
#[test]
fn f3_host_other_than_the_sni_is_421() {
    let dir = catalog_directory("f3-host", &[row("active"), other_row()]);
    // the other row's alias as Host, on this alias's SNI: never the other namespace
    let other = signed_at("GET", OTHER_ALIAS, "/own/k", &[], OWNER_KEY, SECRET, 0);
    let (a, d) = answers(
        "p-cat-f3-host",
        world(),
        dir,
        true,
        vec![(NAME, other), (NAME, get_own())],
    );
    assert_refused(&a[0], 421, "MisdirectedRequest", "Host other than SNI");
    assert_eq!(a[0].stage, Stage::Parse);
    assert_authorized(&a[1], "Host equal to SNI");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        1,
        "only the good request looked up"
    );
}

/// The XO's uncovered-alias pair at the front end. ALLOW: in a catalog with two `front` rows, the one this lb's
/// certificate covers resolves and is authorized. DENY: an SNI for the uncovered row is 421 at the endpoint stage with
/// no META call (it is not bound; the TLS resolver would not have served it either).
#[test]
fn an_uncovered_alias_is_421_and_the_covered_one_serves() {
    let dir = catalog_directory("uncovered", &[row("active"), other_row()]);
    let other = signed_at("GET", OTHER_ALIAS, "/own/k", &[], OWNER_KEY, SECRET, 0);
    let (a, d) = answers(
        "p-cat-uncovered",
        world(),
        dir,
        true,
        vec![(OTHER_ALIAS, other), (NAME, get_own())],
    );
    assert_refused(&a[0], 421, "MisdirectedRequest", "an uncovered alias");
    assert_eq!(a[0].stage, Stage::Endpoint);
    assert_authorized(&a[1], "the covered alias");
    assert_eq!(
        d.calls(double::LOOKUP_CREDENTIAL),
        1,
        "only the covered alias looked up"
    );
}

/// F1 (SEAM-08 §3.4): the directory's scope is advisory. The catalog row's `policy_generation` and its namespace row's
/// `profile_id`, `profile_version`, `namespace_epoch` and `storage_format_version` all differ from the
/// `namespace_authority` (field 6) of the storage double's `PolicyStateAnswer` (the SEAM-03 golden answer). The C2
/// calls (LookupCredential, ReadPolicyState) carry the directory's values; every EXEC envelope (ReserveCredits and the
/// Dispatch) of the owner's CreateDestinationGrant carries field 6's, never the directory's.
#[test]
fn f1_the_exec_envelope_carries_field_6_and_never_the_directory_scope() {
    use nv_stx_metadata::lb_adapter::wire;
    use nv_stx_rpc::proto;
    use prost::Message as _;
    let dir = catalog_directory("f1", &[row("active")]);
    let advisory = dir.lookup(NAME).expect("bound").scope.clone();
    // the oracle: the golden answer's view, decoded by SEAM-03's own decoder
    let golden_req =
        wire::decode_read_policy_state(&double::md_golden("read-policy-state")).unwrap();
    let view = wire::decode_policy_state_answer(
        &double::md_golden("policy-state-answer-owners"),
        &golden_req,
    )
    .unwrap()
    .namespace_authority;
    let field_6 = proto::EnvelopeScope {
        tenant: T.to_vec(),
        namespace: A.to_vec(),
        profile_id: view.profile_id.as_bytes().to_vec(),
        profile_version: view.profile_version.get(),
        policy_generation: view.policy_generation.get(),
        namespace_epoch: view.namespace_epoch.get(),
        storage_format_version: u32::from(view.storage_format_version.get()),
    };
    // harness: every generation differs, so an envelope names its source
    assert!(
        advisory.profile_id != field_6.profile_id
            && advisory.profile_version != field_6.profile_version
            && advisory.policy_generation != field_6.policy_generation
            && advisory.namespace_epoch != field_6.namespace_epoch
            && advisory.storage_format_version != field_6.storage_format_version,
        "harness: the fixture's values must all differ from the golden view: {advisory:?} {field_6:?}"
    );
    let d = Arc::new(world());
    let exec_seen: ExecSeen = Arc::default();
    let meta_seen: ExecSeen = Arc::default();
    let (c, storage) = case("p-cat-f1");
    let mut sc = grant_script(&storage, &d, [0xD8; 16], Arc::clone(&exec_seen));
    let inner = sc
        .responder
        .take()
        .expect("harness: grant_script's responder");
    let rec = Arc::clone(&meta_seen);
    sc.responder = Some(Arc::new(
        move |m: &crate::session::tests::acceptor::MetaSeen, i| {
            let e = proto::Envelope::decode(m.envelope.as_slice()).expect("harness: an Envelope");
            if e.service != nv_stx_rpc::exec::service::EXEC {
                rec.lock().unwrap().push(e);
            }
            inner(m, i)
        },
    ));
    let create = signed_query_at(
        "POST",
        NAME,
        "/own",
        &format!("x-nv-stx-destination-grants={}", "d1".repeat(32)),
        &[("content-length", "0")],
        OWNER_KEY,
        SECRET,
        0,
    );
    let (a, held, _) =
        crate::session::tests::with_exec_streams(&c, storage, sc, async move |client, peer| {
            let mut p = pipeline(dir, true, client.clone());
            p.exec = super::super::exec::ExecPool::new(vec![super::super::exec::ExecClient::new(
                client, peer,
            )]);
            let mut conn = tokio::io::join(tokio::io::empty(), Vec::new());
            let deadline = Deadline::after(Instant::now(), Duration::from_secs(5));
            Box::pin(p.answer(
                &facts(NAME),
                &create,
                Root::unsampled(mint()),
                deadline,
                false,
                &mut conn,
            ))
            .await
        });
    assert_eq!(held, crate::session::Held::Stopped, "the session stayed up");
    assert_eq!(
        (a.response.status, a.stage),
        (200, Stage::Served),
        "harness: the owner's create is served: {:?} {}",
        a.code.name(),
        s3_code(&a)
    );
    // ALLOW: the EXEC envelopes carry field 6
    let exec = exec_seen.lock().unwrap();
    assert_eq!(
        exec.iter().map(|e| e.method).collect::<Vec<_>>(),
        vec![
            nv_stx_rpc::exec::method::RESERVE_CREDITS,
            nv_stx_rpc::exec::method::DISPATCH
        ],
        "harness: the reservation and one Dispatch"
    );
    for e in exec.iter() {
        let s = e.scope.as_ref().expect("an EXEC scope");
        assert_eq!(
            s, &field_6,
            "SEAM-08 §3.4: EXEC carries namespace_authority (field 6)"
        );
        // DENY: never the directory's advisory values
        assert_ne!(s, &advisory, "EXEC never carries the directory's scope");
    }
    // PRESERVE: the C2 calls carry the directory's advisory scope (the namespace the alias picked)
    let meta = meta_seen.lock().unwrap();
    assert!(!meta.is_empty(), "harness: the C2 calls were seen");
    for e in meta.iter() {
        assert_eq!(e.scope.as_ref(), Some(&advisory), "C2 method {}", e.method);
    }
}
