//! `GET /v1/recovery/evidence` (WP-D1-18 slice 2, rulings D118c-E1..E9), end to end through
//! `recovery::socket::respond` over a real host journal, on the slice 1b test bed ([`super::login_tests`]). Each DENY
//! is paired with the ALLOW on the same fixture.

use std::path::Path;
use std::sync::Arc;

use nv_stx_auth::session::RECOVERY_MS;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_mgmt_api::recovery::{self as rp, RECOVERY_EVIDENCE_PATH, b64url_encode};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{NodeId, PrincipalId};

use super::login_tests::{
    Kp, NODE_BYTES, challenge, detail, get, host, json, local, mgmt, rec, session_req, set_policy,
    tmp, token,
};
use crate::mgmt::local::{ClaimHost, Factor};

/// The body's six top-level sections, in body order (the seventh section object is `pending_operations.core_upgrade`).
const SECTIONS: [&str; 6] = [
    "journal",
    "identity",
    "floors",
    "providers",
    "pending_operations",
    "last_admission",
];

/// The registered management status of `code` (SEAM-20 §3.21).
fn registered_status(code: &str) -> u16 {
    let e = nv_stx_errors::registry::lookup_name(code)
        .unwrap_or_else(|| panic!("{code} is not a registered code"));
    nv_stx_errors::map::problem::http_status_for(e)
}

/// E9: a refusal renders its registered status with a non-empty problem body naming `want`.
pub(super) fn assert_refused(case: &str, (s, head, body): &(u16, String, String), want: &str) {
    assert!(!body.is_empty(), "{case}: an empty answer");
    assert!(
        head.contains("content-type: application/problem+json"),
        "{case}: {head}"
    );
    assert_eq!(detail(body), want, "{case}: {body}");
    assert_eq!(*s, registered_status(want), "{case}: {body}");
}

/// E2: every section is present, `available` a bool, a value only when available and a registered, active reason only
/// when not.
fn assert_sections(v: &serde_json::Value) {
    let core_upgrade = (v["pending_operations"]["available"] == true).then(|| {
        (
            "pending_operations.core_upgrade",
            &v["pending_operations"]["value"]["core_upgrade"],
        )
    });
    for (name, s) in SECTIONS.iter().map(|n| (*n, &v[*n])).chain(core_upgrade) {
        let available = s["available"]
            .as_bool()
            .unwrap_or_else(|| panic!("{name}: no boolean `available`: {s}"));
        let members = s.as_object().unwrap();
        assert_eq!(members.len(), 2, "{name}: {s}");
        if available {
            assert!(s["value"].is_object(), "{name}: {s}");
            assert!(s.get("reason").is_none(), "{name}: {s}");
        } else {
            assert!(s.get("value").is_none(), "{name}: {s}");
            let reason = s["reason"].as_str().unwrap();
            let e = nv_stx_errors::registry::lookup_name(reason)
                .unwrap_or_else(|| panic!("{name}: {reason} is not registered"));
            assert_eq!(
                e.status(),
                nv_stx_errors::registry::CodeStatus::Active,
                "{name}"
            );
        }
    }
    assert_eq!(
        v.as_object().unwrap().len(),
        SECTIONS.len() + 3,
        "node_id, collected_at, session and the six sections: {v}"
    );
}

pub(super) fn node_text(bytes: [u8; 16]) -> String {
    NodeId::from_bytes(bytes).unwrap().to_text()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// E7: no 16-byte run of `bytes` appears in `body` raw, as lowercase or uppercase hex, or as unpadded base64url at any
/// of the three byte alignments.
pub(super) fn assert_no_material(body: &str, bytes: &[u8], what: &str) {
    let lower = body.to_ascii_lowercase();
    for w in bytes.windows(16) {
        assert!(
            !body.as_bytes().windows(16).any(|b| b == w),
            "{what}: raw bytes in the body"
        );
        assert!(!lower.contains(&hex(w)), "{what}: hex in the body");
    }
    for skip in 0..3 {
        let enc = b64url_encode(bytes.get(skip..).unwrap_or_default());
        let chars: Vec<char> = enc.chars().collect();
        for w in chars.windows(22) {
            let w: String = w.iter().collect();
            assert!(!body.contains(&w), "{what}: base64url in the body");
        }
    }
}

/// Every regular file under `dir`, recursively.
fn files_under(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else if p.is_file() {
            out.push(p);
        }
    }
    out
}

/// The node's local claim by uid 0 on `agent.mgmt.local`: the claim session's `nvx1a_` access token, a live node
/// session of a principal that holds an account.
pub(super) fn claimed_token(h: &Arc<ClaimHost>) -> String {
    let body = r#"{"admin":"admin","password":"correct horse battery staple"}"#;
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (s, _, b) = local(h, 0, req.as_bytes());
    assert_eq!(s, 201, "{b}");
    json(&b)["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A claim host over an activated development card's journal (its `MK`, identity floors and mode state machine).
pub(super) fn card_host(d: &Path) -> (Arc<ClaimHost>, crate::devmode::tests::DevCard) {
    let c = crate::devmode::tests::dev_card(d, true);
    let node = NodeId::from_bytes(crate::devmode::tests::NODE).unwrap();
    let (h, _) = ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000).unwrap();
    (Arc::new(h.with_devmode(Some(Arc::clone(&c.dev)))), c)
}

/// ALLOW (E2, E3, E4, E6): this node's recovery session on the recovery socket gets 200 with all seven sections. On an
/// activated card, journal, identity (`production`, epoch 1) and floors are read; the packages store is not attached,
/// so `providers` and `pending_operations` are `available: false` `ERR_DEPENDENCY_UNAVAILABLE` (a source that cannot be read,
/// and the answer is still 200); `last_admission` is `ERR_FEATURE_PLANNED`. The read writes no frame. `GET
/// /v1/recovery` now lists `recovery.evidence.get` possible (with `recovery.resume`, live since slice 3, and
/// `recovery.providers.create`, live since slice 4, `recovery.bundles.create`, live since slice 5, and
/// `recovery.journal.rebuild`, live since S2.18) and the one other §3.19 row planned.
/// E7: the body holds none of the bed's secrets (the recovery public key, the session token, every token prefix, the
/// challenge nonce, the `MK` public key and every byte run of the key store's files, the bed's paths); positive
/// control: it holds the key_id and the node_id.
#[test]
fn recovery_evidence_serves_every_section_without_secret_material() {
    let d = tmp("evidence");
    let (h, c) = card_host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    // the login by hand, to keep the nonce
    let ch = challenge(&h, 1000, &a.key_id());
    let nonce = ch["challenge"].as_str().unwrap().to_owned();
    let sig = a.sign(ch["audience"].as_str().unwrap(), &nonce);
    let (s, _, b) = rec(&h, 1000, &session_req(&a.key_id(), &nonce, &sig));
    assert_eq!(s, 201, "{b}");
    let tok = json(&b)["recovery_token"].as_str().unwrap().to_owned();
    let before = c.frames().len();
    let (s, head, body) = rec(&h, 1000, &get(RECOVERY_EVIDENCE_PATH, Some(&tok)));
    assert_eq!(s, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert_eq!(
        c.frames().len(),
        before,
        "E4: the read wrote to the journal"
    );
    let v = json(&body);
    assert_sections(&v);
    let node = node_text(crate::devmode::tests::NODE);
    assert_eq!(v["node_id"], node.as_str());
    assert!(v["collected_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(v["session"]["key_id"], a.key_id());
    // journal
    let j = &v["journal"]["value"];
    assert_eq!(v["journal"]["available"], true, "{v}");
    assert_eq!(j["writable"], true);
    // the card bed's journal is a test double that reports no audit tier (the gate test's real store does)
    assert_eq!(j["audit_tier"], "unknown");
    assert!(j["state_share"]["budget_bytes"].is_string(), "{j}");
    let last: u64 = j["last_seq"].as_str().unwrap().parse().unwrap();
    assert!(last >= 1, "{j}");
    assert!(j["live_records"].as_str().unwrap().parse::<u64>().unwrap() >= 1);
    // identity and floors: an activated card that never entered development
    assert_eq!(v["identity"]["available"], true, "{v}");
    assert_eq!(v["identity"]["value"]["node_id"], node.as_str());
    assert_eq!(v["identity"]["value"]["mode"], "production");
    assert_eq!(v["identity"]["value"]["development_epoch"], "1");
    assert_eq!(v["floors"]["available"], true, "{v}");
    let f = &v["floors"]["value"];
    // the floors' own node_id, as the bed's activation wrote it (the bed's journal node is a fixed stand-in)
    let floors = c.dev.floors().unwrap();
    assert_eq!(f["node_id"], floors.node_id.to_text());
    assert_eq!(f["key_epoch"], "1");
    assert_eq!(f["mode"], "production");
    assert_eq!(f["development_epoch"], "1");
    assert!(f["cluster_id"].is_null() && f["role_admission"] == serde_json::json!([]));
    assert_eq!(f["mk_fingerprint"], floors.mk_fingerprint.to_string());
    // providers: their installation records are read through the packages store, which this host does not attach, so
    // the section is unavailable, never an empty list (the records' half: mgmt::package::tests::recovery_evidence)
    assert_eq!(
        v["providers"],
        serde_json::json!({"available": false, "reason": "ERR_DEPENDENCY_UNAVAILABLE"})
    );
    // a source that cannot be read: no packages store on this host
    assert_eq!(
        v["pending_operations"],
        serde_json::json!({"available": false, "reason": "ERR_DEPENDENCY_UNAVAILABLE"})
    );
    assert_eq!(
        v["last_admission"],
        serde_json::json!({"available": false, "reason": "ERR_FEATURE_PLANNED"})
    );
    // E6: the status lists the evidence row possible (and resume, live since slice 3, providers, since slice 4,
    // bundles, since slice 5, and journal rebuild, since S2.18), control-state planned
    let (s, _, st) = rec(&h, 1000, &get(rp::RECOVERY_PATH, Some(&tok)));
    assert_eq!(s, 200, "{st}");
    let ops = json(&st)["operations"].as_array().unwrap().clone();
    assert_eq!(ops.len(), 7, "{ops:?}");
    let possible: Vec<&str> = ops
        .iter()
        .filter(|o| o["possible"] == true)
        .map(|o| o["operation"].as_str().unwrap())
        .collect();
    assert_eq!(
        possible,
        [
            "recovery.get",
            "recovery.evidence.get",
            "recovery.bundles.create",
            "recovery.providers.create",
            "recovery.journal.rebuild",
            "recovery.resume"
        ]
    );
    let planned = ops
        .iter()
        .filter(|o| o["possible"] == false && o["reason"] == "ERR_FEATURE_PLANNED")
        .count();
    assert_eq!(planned, 1, "{ops:?}");
    // E7: the positive control first, so the absence checks below can fail
    assert!(body.contains(&a.key_id()) && body.contains(&node));
    assert_no_material(&body, &a.pk(), "the recovery public key");
    assert!(!body.contains(&b64url_encode(&a.pk())));
    assert!(!body.contains(&tok), "the session token");
    for prefix in ["nvx1v_", "nvx1a_", "nvx1c_", "nvx1r_", "nvx1s_"] {
        assert!(!body.contains(prefix), "{prefix}");
    }
    assert!(!body.contains(&nonce), "the challenge nonce");
    assert_no_material(&body, &rp::b64url_decode(&nonce).unwrap(), "the nonce");
    let keys_dir = d.0.join("keys");
    let mk_spki = FileKeyStore::open(&keys_dir)
        .unwrap()
        .public_key_spki(MK_KEY_NAME)
        .unwrap();
    assert_no_material(&body, &mk_spki, "the MK public key");
    let key_files = files_under(&keys_dir);
    assert!(!key_files.is_empty(), "the bed holds no key file");
    for p in key_files
        .iter()
        .chain(files_under(&d.0.join("dev-identity")).iter())
    {
        assert_no_material(&body, &std::fs::read(p).unwrap(), &p.display().to_string());
        assert!(!body.contains(p.to_str().unwrap()));
    }
    assert!(!body.contains(d.0.to_str().unwrap()), "a bed path");
    assert!(
        !body.contains("/keys") && !body.contains("journal/"),
        "a path"
    );
}

/// The gate (E5, E9; CT-MGT-33 unit part). DENY, each with its registered status and a non-empty problem: no token
/// from uid 0 and from uid 1000, this node's `nvx1a_`, a console-shaped access token and an `nvx1c_` claim secret, 401
/// `AUZ_TOKEN_INVALID` on the recovery socket; the recovery token on `agent.mgmt`, 401; a node session asking for the
/// evidence on `agent.mgmt`, 421 `MGT_AUTHORITY_MISMATCH`. ALLOW: this node's recovery session on the recovery socket,
/// 200; on this bed no development state machine is attached, so identity and floors are `available: false`
/// `ERR_DEPENDENCY_UNAVAILABLE` and the answer is still 200.
#[test]
fn recovery_evidence_needs_this_nodes_recovery_session() {
    let d = tmp("evgate");
    let h = host(&d.0);
    let a = Kp::new();
    set_policy(&h, &[a.pk()], None);
    let tok = token(&h, 1000, &a);
    let principal = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let node_token = h
        .issue_session(
            &principal,
            &nv_stx_auth::local::LoginName::new("admin").unwrap(),
            CredentialGeneration::FIRST,
            nv_stx_auth::session::Restriction::None,
            Factor::Password,
        )
        .unwrap()
        .access_token
        .expose()
        .to_owned();
    let console_like = nv_stx_auth::token::issue(nv_stx_auth::token::TokenKind::Access)
        .unwrap()
        .text()
        .to_owned();
    let claim = nv_stx_auth::token::issue_claim_secret()
        .unwrap()
        .text()
        .to_owned();
    for (case, uid, bearer) in [
        ("no token (node-root)", 0, None),
        ("no token (uid 1000)", 1000, None),
        ("node nvx1a_", 1000, Some(node_token.as_str())),
        ("console token", 1000, Some(console_like.as_str())),
        ("claim secret", 1000, Some(claim.as_str())),
    ] {
        let r = rec(&h, uid, &get(RECOVERY_EVIDENCE_PATH, bearer));
        assert_refused(case, &r, "AUZ_TOKEN_INVALID");
        assert!(r.1.contains("www-authenticate: Bearer"), "{case}");
    }
    let r = mgmt(&h, &get(RECOVERY_EVIDENCE_PATH, Some(&tok)));
    assert_refused("the recovery token on agent.mgmt", &r, "AUZ_TOKEN_INVALID");
    // DENY (XO-raised HIGH): an nvx1a_ whose principal holds no account, on agent.mgmt, gets the 401 problem, never an
    // empty answer (route-local until the general refusal rule after #1499)
    let r = mgmt(&h, &get(RECOVERY_EVIDENCE_PATH, Some(&node_token)));
    assert_refused(
        "a node token without an account on agent.mgmt",
        &r,
        "AUZ_TOKEN_INVALID",
    );
    assert!(r.1.contains("www-authenticate: Bearer"), "{}", r.1);
    let admin = claimed_token(&h);
    let r = mgmt(&h, &get(RECOVERY_EVIDENCE_PATH, Some(&admin)));
    assert_refused("a node session on agent.mgmt", &r, "MGT_AUTHORITY_MISMATCH");
    // ALLOW
    let (s, _, body) = rec(&h, 1000, &get(RECOVERY_EVIDENCE_PATH, Some(&tok)));
    assert_eq!(s, 200, "{body}");
    let v = json(&body);
    assert_sections(&v);
    assert_eq!(v["node_id"], node_text(NODE_BYTES).as_str());
    for name in ["identity", "floors"] {
        assert_eq!(
            v[name],
            serde_json::json!({"available": false, "reason": "ERR_DEPENDENCY_UNAVAILABLE"}),
            "{name}"
        );
    }
    // the real store reports its tier and state share
    let j = &v["journal"]["value"];
    assert_eq!(v["journal"]["available"], true);
    assert_eq!(j["audit_tier"], "normal");
    let used: u64 = j["state_share"]["used_bytes"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let budget: u64 = j["state_share"]["budget_bytes"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(used >= 1 && used <= budget, "{j}");
}

/// Standing at every use (E5): re-setting the policy ends a session with `AUZ_SESSION_REVOKED`; removing the
/// session's key gives `AUZ_PRINCIPAL_INACTIVE` at its registered status (403, kind `permission_denied`); ten minutes
/// after login the session is `AUZ_TOKEN_EXPIRED`. Each refusal has a non-empty problem body and is paired with a fresh
/// session that still reads the evidence.
#[test]
fn recovery_evidence_follows_the_policy_and_the_ten_minutes() {
    let d = tmp("evstanding");
    let h = host(&d.0);
    let (a, b) = (Kp::new(), Kp::new());
    set_policy(&h, &[a.pk(), b.pk()], None);
    let ev = |t: &str| rec(&h, 1000, &get(RECOVERY_EVIDENCE_PATH, Some(t)));
    let t1 = token(&h, 1000, &a);
    assert_eq!(ev(&t1).0, 200);
    set_policy(&h, &[a.pk(), b.pk()], Some(1));
    assert_refused("policy re-set", &ev(&t1), "AUZ_SESSION_REVOKED");
    let t2 = token(&h, 1000, &a);
    assert_eq!(ev(&t2).0, 200);
    set_policy(&h, &[b.pk()], Some(2));
    assert_refused("key removed", &ev(&t2), "AUZ_PRINCIPAL_INACTIVE");
    assert_eq!(registered_status("AUZ_PRINCIPAL_INACTIVE"), 403);
    let t3 = token(&h, 1000, &b);
    assert_eq!(ev(&t3).0, 200);
    h.recovery.login.advance(RECOVERY_MS);
    assert_refused("ten minutes", &ev(&t3), "AUZ_TOKEN_EXPIRED");
    let t4 = token(&h, 1000, &b);
    assert_eq!(ev(&t4).0, 200);
}
