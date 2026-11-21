//! S4.3 slices (a)+(b): `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap` through the real listener
//! (`respond` on a duplex, [`Authority::Cluster`]), the real cluster session check, a real CP-023 session (its own
//! `serve_one`, so the `keys_rewrap` handler runs as shipped) and the parent module's stand-in storage.
//!
//! Storage's relayed side is a double ([`rewrap_storage`]) that models CP-019's grant: it runs a step only for a chain
//! whose tenant owns the namespace ([`HOME_TENANT`]) and answers the concealed 404 to any other, as CP-019 does; the
//! key-admin decision itself is CP-019's and is proved in its own tests. The agent builds the chain from the session's
//! home tenant only, never from the target, so another tenant's principal reaches CP-019 with its own tenant and is
//! refused there with nothing rewrapped; a system principal is refused by the agent with nothing sent to CP-023.

use nv_stx_types::id::{KeyId, NamespaceId, TenantId};

use super::*;

/// The namespace the requests name (owned by [`HOME_TENANT`]).
const NS_TEXT: &str = "ns_01h00000000000000000000035";
/// The key the requests name.
const KEY_BYTES: [u8; 16] = [0x4b; 16];
/// The tenant root and a principal holding `namespace.key-admin` on the namespace, both of [`HOME_TENANT`].
const ROOT: [u8; 16] = [0xa1; 16];
const KEY_ADMIN: [u8; 16] = [0xa2; 16];
/// A principal of another tenant.
const FOREIGN: [u8; 16] = [0xc1; 16];
const FOREIGN_TENANT: [u8; 16] = [0x33; 16];
/// The stand-in storage answers a step for this version without its audit reference.
const UNAUDITED_VERSION: u64 = 99;
/// A second client `Idempotency-Key`.
const KEY2: &str = "ik_0123456789ABCDEFGHJKMNPQRW";

fn key_text() -> String {
    KeyId::from_bytes(KEY_BYTES).unwrap().to_text()
}

fn rewrap_path(key: &str) -> String {
    format!("/v1/namespaces/{NS_TEXT}/keys/{key}/rewrap")
}

/// A rewrap `POST` of `body` for `key` with `bearer` and the `Idempotency-Key` `idem` (none: `None`).
fn rewrap_post(key: &str, bearer: &str, idem: Option<&str>, body: &str) -> Vec<u8> {
    let idem = idem.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "POST {} HTTP/1.1\r\nhost: node\r\nauthorization: {bearer}\r\n{idem}content-type: application/json\r\n\
         content-length: {}\r\n\r\n{body}",
        rewrap_path(key),
        body.len()
    )
    .into_bytes()
}

/// One session the stand-in storage resolves: its token, its principal and its home tenant (`None`: the system).
type Session<'a> = (&'a IssuedToken, [u8; 16], Option<[u8; 16]>);
/// The steps the stand-in CP-019 ran.
type Ran = Arc<Mutex<Vec<DispatchRequest>>>;

/// Stand-in storage resolving each `(token, principal, home)` as an `Active` session of cluster 9 (`home` `None`: a
/// system principal), and every other hash as not found.
fn sessions(list: &[Session<'_>]) -> Answer {
    let found: Vec<(Vec<u8>, Vec<u8>)> = list
        .iter()
        .map(|(tok, principal, home)| {
            let mut rec = record(tok, 9);
            rec.principal_id = PrincipalId::from_bytes(*principal).unwrap();
            let (kind, home) = match home {
                Some(t) => (
                    nv_stx_types::principal::PrincipalKind::LocalUser,
                    nv_stx_types::principal::PrincipalHome::Tenant(
                        TenantId::from_bytes(*t).unwrap(),
                    ),
                ),
                None => (
                    nv_stx_types::principal::PrincipalKind::ServiceAccount,
                    nv_stx_types::principal::PrincipalHome::System,
                ),
            };
            let resolved = ResolvedSession {
                record: rec,
                standing: Some(ClusterStanding {
                    state_generation: PrincipalStateGeneration::new(3).unwrap(),
                    kind,
                    home,
                }),
            };
            (
                tok.hash().as_bytes().to_vec(),
                wire::encode_found(&resolved, cluster(9), &served()),
            )
        })
        .collect();
    let miss = wire::encode_not_found(&served());
    Arc::new(move |req: &DispatchRequest| {
        found
            .iter()
            .find(|(hash, _)| req.body == *hash)
            .map_or_else(|| ok(miss.clone()), |(_, body)| ok(body.clone()))
    })
}

/// CP-019's side of the step, as a double: it records every step it ran, runs one only on a `[HOME_TENANT, NS]`
/// chain (the concealed 404 otherwise, nothing run), and answers the rendered counts with this namespace's T1 audit
/// reference (none for [`UNAUDITED_VERSION`]).
fn rewrap_storage(ran: Ran) -> Answer {
    let ns = NamespaceId::parse_text(NS_TEXT).unwrap();
    Arc::new(move |req: &DispatchRequest| {
        let id = <[u8; 16]>::try_from(req.request_id.as_slice()).unwrap();
        let ours = req.target_chain.len() == 2
            && req.target_chain[0].id == HOME_TENANT
            && req.target_chain[1].id == ns.as_bytes();
        if req.operation != "metadata.namespace_key.rewrap" || !ours {
            return nv_stx_mgmt_api::dispatch::problem_response(
                nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND,
                &id,
            )
            .unwrap();
        }
        ran.lock().unwrap().push(req.clone());
        let key = KeyId::from_bytes(<[u8; 16]>::try_from(&req.body[..16]).unwrap()).unwrap();
        let to_version = u64::from_be_bytes(<[u8; 8]>::try_from(&req.body[16..]).unwrap());
        let body = serde_json::json!({
            "key_id": key.to_text(),
            "to_version": to_version,
            "rewrapped": 4,
            "refused": {},
            "outstanding": 0,
            "complete": true,
        });
        DispatchResponse {
            status: 200,
            body: body.to_string().into_bytes(),
            etag_revision: None,
            audit_ref: if to_version == UNAUDITED_VERSION {
                Vec::new()
            } else {
                t1_audit_ref(&req.target_chain[0].id, &req.target_chain[1].id)
            },
        }
    })
}

/// A routed host whose resolve is `resolve` and whose relayed requests reach [`rewrap_storage`]; the steps it ran.
fn host(tag: &str, last: u8, resolve: Answer) -> (TmpDir, Arc<ClaimHost>, Arc<Seen>, Ran) {
    let d = tmp(tag);
    let ran = Arc::new(Mutex::new(Vec::new()));
    let (h, seen) = routed_host_on(&d.0, last, resolve, rewrap_storage(Arc::clone(&ran)));
    (d, h, seen, ran)
}

/// Only the session resolves reached storage.
fn only_resolves(seen: &Seen) -> bool {
    seen.dispatches
        .lock()
        .unwrap()
        .iter()
        .all(|(_, _, r)| r.operation == OP_SESSION_RESOLVE)
}

/// DENY: a principal of another tenant naming this tenant's namespace. The agent builds its chain from the session's
/// own home tenant (never the target), so the step reaches CP-019 as `[its tenant, the namespace]` and CP-019's grant
/// refuses it: the concealed 404 with no step run. PRESERVE: the tenant root's same request runs one step.
#[test]
fn s43_rewrap_another_tenants_principal_rewraps_nothing() {
    let foreign = access();
    let root = access();
    let (_d, h, seen, ran) = host(
        "s43-rewrap-foreign",
        60,
        sessions(&[
            (&foreign, FOREIGN, Some(FOREIGN_TENANT)),
            (&root, ROOT, Some(HOME_TENANT)),
        ]),
    );
    let body = r#"{"to_version":2}"#;
    let (status, _, answer) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(
            &key_text(),
            &format!("Bearer {}", foreign.text()),
            Some(KEY),
            body,
        ),
    );
    assert_eq!(status, 404, "{answer}");
    assert!(ran.lock().unwrap().is_empty(), "no step ran");
    {
        let d = seen.dispatches.lock().unwrap();
        let relayed: Vec<_> = d
            .iter()
            .filter(|(_, _, r)| r.operation != OP_SESSION_RESOLVE)
            .collect();
        let [(_, _, inner)] = relayed.as_slice() else {
            panic!("one relayed step")
        };
        assert_eq!(
            inner.target_chain[0].id,
            FOREIGN_TENANT.to_vec(),
            "the chain is the caller's own tenant, never inferred from the target"
        );
    }
    let (status, _, answer) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(
            &key_text(),
            &format!("Bearer {}", root.text()),
            Some(KEY2),
            body,
        ),
    );
    assert_eq!(status, 200, "{answer}");
    assert_eq!(ran.lock().unwrap().len(), 1);
}

/// DENY: a verified session whose principal is homed in the system has no tenant to act in: 403 `AUZ_DENIED` with
/// nothing dispatched to CP-023 or relayed to storage (only the resolve).
#[test]
fn s43_rewrap_a_system_principal_is_denied_before_any_dispatch() {
    let tok = access();
    let (_d, h, seen, ran) = host("s43-rewrap-system", 61, sessions(&[(&tok, ROOT, None)]));
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(
            &key_text(),
            &format!("Bearer {}", tok.text()),
            Some(KEY),
            r#"{"to_version":2}"#,
        ),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (403, "AUZ_DENIED"),
        "{body}"
    );
    assert!(ran.lock().unwrap().is_empty());
    assert!(only_resolves(&seen), "only the resolve");
}

/// ALLOW: the step reaches storage as the inner `metadata.namespace_key.rewrap` under CP-023's origin, on the chain
/// `[home tenant, the path's namespace]`, with the session's principal, the idempotency binding, the session's state
/// generation, no field 3, no If-Match, no path parameter, and the 24-byte body (the key's bytes, then `to_version`
/// big-endian); the answer is storage's rendered counts with status 200. DENY: a 200 without the namespace's T1
/// audit reference is `ERR_OUTCOME_UNKNOWN`, never a success. DENY: a `key_id` that is no `KeyId` is the concealed
/// 404 before any dispatch.
#[test]
fn s43_rewrap_the_route_forwards_the_inner_op_and_needs_its_t1_audit() {
    let tok = access();
    let (_d, h, seen, ran) = host(
        "s43-rewrap-forward",
        62,
        sessions(&[(&tok, ROOT, Some(HOME_TENANT))]),
    );
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(&key_text(), &bearer, Some(KEY), r#"{"to_version":258}"#),
    );
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "key_id": key_text(),
            "to_version": 258,
            "rewrapped": 4,
            "refused": {},
            "outstanding": 0,
            "complete": true,
        })
    );
    {
        let d = seen.dispatches.lock().unwrap();
        let (role, origin, inner) = d
            .iter()
            .find(|(_, _, r)| r.operation != OP_SESSION_RESOLVE)
            .unwrap();
        assert_eq!(role, HandlerRole::Metadata.wire());
        assert_eq!(
            *origin,
            Origin::Provider {
                code: 0x0101,
                provider: "cp-023".to_owned(),
                release_digest: CP023_DIGEST,
            }
        );
        assert_eq!(inner.operation, "metadata.namespace_key.rewrap");
        let ns = NamespaceId::parse_text(NS_TEXT).unwrap();
        assert_eq!(
            inner
                .target_chain
                .iter()
                .map(|s| s.id.clone())
                .collect::<Vec<_>>(),
            vec![HOME_TENANT.to_vec(), ns.as_bytes().to_vec()]
        );
        let mut want = KEY_BYTES.to_vec();
        want.extend_from_slice(&258u64.to_be_bytes());
        assert_eq!(inner.body, want);
        assert_eq!(inner.body.len(), 24);
        assert!(inner.authority.is_none(), "the provider adds no authority");
        assert!(inner.if_match.is_none() && inner.path_params.is_empty() && inner.query.is_empty());
        assert!(inner.idempotency.is_some());
        assert_eq!(inner.principal_state_generation, 3);
        let p = inner.principal.as_ref().unwrap().to_domain().unwrap();
        assert_eq!(p.principal, PrincipalId::from_bytes(ROOT).unwrap());
    }
    assert_eq!(ran.lock().unwrap().len(), 1);
    // a 200 without the namespace's T1 audit reference
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(
            &key_text(),
            &bearer,
            Some(KEY2),
            &format!(r#"{{"to_version":{UNAUDITED_VERSION}}}"#),
        ),
    );
    assert_eq!(detail(&body), "ERR_OUTCOME_UNKNOWN", "{status} {body}");
    assert_ne!(status / 100, 2);
    // a key_id that is no KeyId: the concealed 404, nothing relayed
    let relayed_before = seen.dispatches.lock().unwrap().len();
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(
            "ky_nope",
            &bearer,
            Some("ik_0123456789ABCDEFGHJKMNPQRX"),
            r#"{"to_version":2}"#,
        ),
    );
    assert_eq!(status, 404, "{body}");
    let d = seen.dispatches.lock().unwrap();
    assert!(
        d[relayed_before..]
            .iter()
            .all(|(_, _, r)| r.operation == OP_SESSION_RESOLVE),
        "nothing relayed for a malformed key_id"
    );
}

/// ALLOW: the tenant root and a principal of the same tenant holding `namespace.key-admin` are both forwarded to
/// storage, each as itself (field 4); the decision between them is CP-019's (`namespace.key-admin` action), proved in
/// its own tests.
#[test]
fn s43_rewrap_the_tenant_root_and_a_key_admin_are_forwarded() {
    let root = access();
    let admin = access();
    let (_d, h, _seen, ran) = host(
        "s43-rewrap-both",
        63,
        sessions(&[
            (&root, ROOT, Some(HOME_TENANT)),
            (&admin, KEY_ADMIN, Some(HOME_TENANT)),
        ]),
    );
    for (tok, idem) in [(&root, KEY), (&admin, KEY2)] {
        let (status, _, body) = ask_on(
            &h,
            Authority::Cluster,
            &rewrap_post(
                &key_text(),
                &format!("Bearer {}", tok.text()),
                Some(idem),
                r#"{"to_version":2}"#,
            ),
        );
        assert_eq!(status, 200, "{body}");
    }
    let ran = ran.lock().unwrap();
    let who: Vec<_> = ran
        .iter()
        .map(|r| r.principal.as_ref().unwrap().to_domain().unwrap().principal)
        .collect();
    assert_eq!(
        who,
        vec![
            PrincipalId::from_bytes(ROOT).unwrap(),
            PrincipalId::from_bytes(KEY_ADMIN).unwrap()
        ]
    );
}

/// DENY: a body over the row's 256 bytes is 413 `ERR_LIMIT_EXCEEDED` with nothing dispatched to CP-023 or relayed to
/// storage. PRESERVE: the same request with a body of exactly 256 bytes runs its step.
#[test]
fn s43_rewrap_an_oversize_body_is_refused_before_dispatch() {
    let tok = access();
    let (_d, h, seen, ran) = host(
        "s43-rewrap-oversize",
        64,
        sessions(&[(&tok, ROOT, Some(HOME_TENANT))]),
    );
    let bearer = format!("Bearer {}", tok.text());
    // `{"to_version":2}` is 16 bytes; JSON whitespace pads it to the bound
    let exact = format!(r#"{{"to_version":2{}}}"#, " ".repeat(240));
    assert_eq!(exact.len(), 256);
    let over = format!("{exact} ");
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(&key_text(), &bearer, Some(KEY), &over),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (413, "ERR_LIMIT_EXCEEDED"),
        "{body}"
    );
    assert!(ran.lock().unwrap().is_empty());
    assert!(only_resolves(&seen), "nothing dispatched");
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(&key_text(), &bearer, Some(KEY2), &exact),
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(ran.lock().unwrap().len(), 1);
}

/// DENY: a request without an `Idempotency-Key` is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED` with nothing dispatched.
/// PRESERVE: the same request with a key runs its step.
#[test]
fn s43_rewrap_without_an_idempotency_key_is_refused() {
    let tok = access();
    let (_d, h, seen, ran) = host(
        "s43-rewrap-nokey",
        65,
        sessions(&[(&tok, ROOT, Some(HOME_TENANT))]),
    );
    let bearer = format!("Bearer {}", tok.text());
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(&key_text(), &bearer, None, r#"{"to_version":2}"#),
    );
    assert_eq!(
        (status, detail(&body).as_str()),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED"),
        "{body}"
    );
    assert!(ran.lock().unwrap().is_empty());
    assert!(only_resolves(&seen), "nothing dispatched");
    let (status, _, body) = ask_on(
        &h,
        Authority::Cluster,
        &rewrap_post(&key_text(), &bearer, Some(KEY), r#"{"to_version":2}"#),
    );
    assert_eq!(status, 200, "{body}");
}
