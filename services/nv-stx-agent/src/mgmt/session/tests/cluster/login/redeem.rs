//! S4.10 P2 (c): the pre-auth `POST /v1/auth/credential-resets/redeem` on `agent.mgmt.cluster`, through the real
//! listener (`respond`, [`Authority::Cluster`]) and the product realm's own `ProductLogin` (`set_password` under
//! `ChangeProof::Reset`), against the parent module's stand-in storage role on the real SCC codec. The stand redeems
//! a reset as CP-019's transaction decides (the locator, the hash and a still-live reset); the store's own deny and
//! allow cases, the racing issues and the issue -> redeem -> login -> PATCH chain over the real transactions are
//! CP-019's `p2c_*` tests. Every DENY is paired with its ALLOW on the same fixture.

use nv_stx_auth::token::{ResetLocator, ResetSecret};

use super::*;

const TENANT: [u8; 16] = [0x7a; 16];
const NEW_PW: &str = "a brand new passphrase 7";

impl Stand {
    /// Storage's redeem: the reset whose locator and hash the request names, still live, sets the account's verifier
    /// at the next credential and state generation (`[1] ‖ generation`); anything else is `[0]` and writes nothing.
    pub(super) fn redeem(&self, req: &DispatchRequest) -> DispatchResponse {
        self.redeems.fetch_add(1, Ordering::SeqCst);
        if !self.trusted.load(Ordering::SeqCst) {
            return Self::untrusted(req);
        }
        let ask = issue_wire::decode_redeem_request(&req.body)
            .expect("the locator, hash and verifier only");
        let mut resets = self.resets.lock().unwrap();
        let live = resets
            .iter_mut()
            .find(|(l, h, live)| *live && *l == ask.locator && h.ct_eq(&ask.token_hash));
        let body = match live {
            Some(r) => {
                r.2 = false;
                let mut a = self.account.lock().unwrap();
                a.phc = ask.verifier.as_str().to_owned();
                a.generation += 1;
                a.state_generation += 1;
                issue_wire::encode_redeem_result(Some(a.generation))
            }
            None => issue_wire::encode_redeem_result(None),
        };
        ok(body)
    }
}

fn locator(principal: [u8; 16]) -> ResetLocator {
    ResetLocator {
        tenant: TENANT,
        principal,
        credential: CREDENTIAL,
    }
}

/// A reset of the root's credential that storage holds (live or not), and its token text.
fn reset(f: &Fixture, live: bool) -> String {
    let secret = ResetSecret::draw().unwrap();
    f.stand
        .resets
        .lock()
        .unwrap()
        .push((locator(PRINCIPAL), secret.hash(), live));
    secret.token(&locator(PRINCIPAL)).as_str().to_owned()
}

fn redeem_request(token: &str, new_password: &str) -> Vec<u8> {
    let body = format!(r#"{{"token":"{token}","new_password":"{new_password}"}}"#);
    format!(
        "POST /v1/auth/credential-resets/redeem HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

impl Fixture {
    fn redeem(&self, token: &str, new_password: &str) -> (u16, String, String) {
        ask_on(
            &self.h,
            Authority::Cluster,
            &redeem_request(token, new_password),
        )
    }
}

/// ALLOW (end to end as far as the agent's harness goes): a super administrator's reset token redeems once on the
/// cluster listener with no session (`204`, no body), exactly one Argon2id and one redeem call carrying the locator,
/// the token's hash and the new verifier, never the token or the password; then the normal login with the new
/// password is `201` and its session PATCHes the security profile (owner-only, through CP-023 and storage). DENY on the
/// same fixture: the old password no longer logs in, and a second redeem of the same token is refused.
#[test]
fn p2c_a_reset_redeems_once_then_the_root_logs_in_and_patches() {
    let f = fixture("redeem-allow", 72, root(&phc()));
    let token = reset(&f, true);
    let (status, _, body) = f.redeem(&token, NEW_PW);
    assert_eq!((status, body.as_str()), (204, ""), "{body}");
    assert_eq!(f.product.computed(), 1, "one hash");
    {
        let d = f.seen.dispatches.lock().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(
            d[0].2.operation,
            crate::mgmt::cluster_login::OP_CREDENTIAL_RESET_REDEEM
        );
        let ask = issue_wire::decode_redeem_request(&d[0].2.body).unwrap();
        assert_eq!(ask.locator, locator(PRINCIPAL));
        assert!(ask.token_hash.ct_eq(&f.stand.resets.lock().unwrap()[0].1));
        let raw = &d[0].2.body;
        for secret in [token.as_bytes(), NEW_PW.as_bytes()] {
            assert!(!raw.windows(secret.len()).any(|w| w == secret));
        }
    }
    let (status, _, body) = f.login(USER, PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (401, "AUZ_LOGIN_FAILED"),
        "the old password"
    );
    let (status, _, body) = f.login(USER, NEW_PW);
    assert_eq!(status, 201, "{body}");
    let access = json(&body)["access_token"].as_str().unwrap().to_owned();
    let (status, _, body) = patch_with(&f.h, &format!("Bearer {access}"), "\"r1\"");
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = f.redeem(&token, "yet another passphrase 9");
    assert_eq!((status, detail(&body).as_str()), (401, "AUZ_TOKEN_INVALID"));
}

/// DENY (SEAM-14 INV-AUZ-41): an unknown token, an expired (no longer live) one, principal A's secret under B's
/// locator and a used one are one `401 AUZ_TOKEN_INVALID`, byte for byte apart from the request ID, each after the same
/// one hash and one redeem call; a malformed token is the same answer with nothing done; no answer names the token.
/// ALLOW: the live token afterwards.
#[test]
fn p2c_unknown_expired_used_and_other_principals_tokens_are_one_answer() {
    let f = fixture("redeem-deny", 73, root(&phc()));
    let live = reset(&f, true);
    let expired = reset(&f, false);
    let unknown = ResetSecret::draw()
        .unwrap()
        .token(&locator(PRINCIPAL))
        .as_str()
        .to_owned();
    // A's secret half under B's locator: the store finds no reset of B with that hash
    let secret_half = &live[live.len() - 43..];
    let b = ResetSecret::draw().unwrap().token(&locator([0xb1; 16]));
    let for_b = format!("{}{secret_half}", &b.as_str()[..b.len() - 43]);
    let mut answers = Vec::new();
    for (n, t) in [&unknown, &expired, &for_b].into_iter().enumerate() {
        let (status, _, body) = f.redeem(t, NEW_PW);
        assert_eq!(
            (status, detail(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
        assert!(!body.contains(t.as_str()) && !body.contains(NEW_PW));
        assert_eq!(f.product.computed(), n as u64 + 1, "one hash each");
        answers.push(
            json(&body)
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| *k != "instance" && *k != "request_id")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Vec<_>>(),
        );
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "{answers:?}");
    assert_eq!(f.stand.redeems.load(Ordering::SeqCst), 3);
    let (status, _, body) = f.redeem("nvx1p_short", NEW_PW);
    assert_eq!((status, detail(&body).as_str()), (401, "AUZ_TOKEN_INVALID"));
    assert_eq!(
        f.stand.redeems.load(Ordering::SeqCst),
        3,
        "malformed: no call"
    );
    assert_eq!(f.redeem(&live, NEW_PW).0, 204);
}

/// DENY (§3.5.1, nv-stx7's L2): after the free failures of one (principal, source), the next redeem from that source
/// is `429 AUZ_RATE_LIMITED` with `Retry-After`, before any hash or store call, even with the right token; a new
/// password outside 15-256 bytes is `422` on `new_password` before anything; on `agent.mgmt` the route is no
/// pre-auth route (`401`, no store call). ALLOW: the same token from another source.
#[test]
fn p2c_the_redeem_is_throttled_under_the_login_throttle() {
    let f = fixture("redeem-throttle", 74, root(&phc()));
    let live = reset(&f, true);
    let wrong = ResetSecret::draw()
        .unwrap()
        .token(&locator(PRINCIPAL))
        .as_str()
        .to_owned();
    for _ in 0..nv_stx_auth::local::limiter::PAIR_FREE {
        assert_eq!(f.redeem(&wrong, NEW_PW).0, 401);
    }
    let (hashes, calls) = (f.product.computed(), f.stand.redeems.load(Ordering::SeqCst));
    let (status, head, body) = f.redeem(&live, NEW_PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (429, "AUZ_RATE_LIMITED"),
        "{body}"
    );
    assert!(
        head.to_ascii_lowercase().contains("retry-after: "),
        "{head}"
    );
    assert_eq!(f.product.computed(), hashes, "no hash");
    assert_eq!(
        f.stand.redeems.load(Ordering::SeqCst),
        calls,
        "no store call"
    );
    let (status, _, body) = f.redeem(&live, "too short");
    assert_eq!(
        (status, detail(&body).as_str()),
        (422, "MGT_FIELD_INVALID"),
        "{body}"
    );
    let (status, _, _) = ask_on(&f.h, Authority::Node, &redeem_request(&live, NEW_PW));
    assert_eq!(status, 401);
    assert_eq!(
        f.stand.redeems.load(Ordering::SeqCst),
        calls,
        "no store call"
    );
    let r = f.product.redeem_reset(
        &live,
        &SecretBytes::new_password(NEW_PW.as_bytes()).unwrap(),
        &[4, 203, 0, 113, 5],
    );
    assert_eq!(r, Ok(()));
}

/// DENY (§3.5.1 budget): with [`LOGIN_QUEUE`] logins in flight (their lookups held at storage), a redeem is `429
/// ADM_PREAUTH_BUDGET` before any hash or store call: the redeem and the login share one pre-authentication budget.
/// ALLOW: once storage answers, the redeem passes.
#[test]
fn p2c_the_redeem_shares_the_logins_preauth_budget() {
    use std::time::{Duration, Instant};
    let f = Arc::new(fixture("redeem-queue", 75, root(&phc())));
    let live = reset(&f, true);
    *f.stand.hold.lock().unwrap() = true;
    let (tx, rx) = std::sync::mpsc::channel::<u16>();
    for i in 0..LOGIN_QUEUE {
        let (f, tx) = (Arc::clone(&f), tx.clone());
        drop(std::thread::spawn(move || {
            let _ = tx.send(f.login(&format!("queued-{i}"), PW).0);
        }));
    }
    drop(tx);
    let start = Instant::now();
    while f.product.queued() < LOGIN_QUEUE {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "harness: queue never filled"
        );
        std::thread::yield_now();
    }
    let hashes = f.product.computed();
    let (status, _, body) = f.redeem(&live, NEW_PW);
    assert_eq!(
        (status, detail(&body).as_str()),
        (429, "ADM_PREAUTH_BUDGET"),
        "{body}"
    );
    assert_eq!(f.stand.redeems.load(Ordering::SeqCst), 0, "no store call");
    assert_eq!(f.product.computed(), hashes, "no hash");
    f.stand.release();
    for _ in 0..LOGIN_QUEUE {
        let status = rx
            .recv_timeout(Duration::from_secs(120))
            .expect("harness: a queued login never answered");
        assert_eq!(status, 401);
    }
    assert_eq!(f.redeem(&live, NEW_PW).0, 204);
}
