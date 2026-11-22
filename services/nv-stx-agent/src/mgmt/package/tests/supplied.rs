//! SEAM-19 §3.15 step 7's "or supplied" on the agent's staging path (rulings R1 and R2): a dependency counts as
//! supplied only through a `verified` upload session of the requesting principal, at the exact pinned digest, not
//! expired and bound to the node's current mode and development epoch. Driven through the upload routes on a
//! development card (epoch 2) with the card facts, over the reference's v13 goldens: `dependency-supplied-plugin` (D)
//! and `dependency-supplied-profile`, which pins D.
//!
//! DENY, each with the profile `failed` `DEP_DEPENDENCY_MISSING` at step 7 and nothing staged for it: the dependency
//! failed; open (one chunk, then every byte but never completed); verified at another digest; verified by another
//! principal (driven through the store's own reserve and complete, since the harness has no second HTTP account);
//! deleted before the profile completes; expired (its expiry set to now, and a real two-second expiry); verified under
//! an earlier development epoch. The completing dependency: the route refuses the profile's complete with
//! `ERR_RESERVE_EXHAUSTED` and stages nothing, and the filter table proves `completing` never counts.
//! ALLOW: the same principal's verified session at D, so the profile is verified and staged, while the node's installed
//! basis stays empty. PRESERVE: an artifact with no dependencies verifies identically with and without an unrelated
//! verified session. Race: a dependency deleted after the verifier ran is caught by the re-check under the lock, and the
//! tree that verification created is removed.

use super::*;
use crate::devmode::tests::DevCard;

/// `dependency-supplied-plugin.nvx` (reference v13): the dependency the profile pins.
const DEP_DIGEST: &str = "sha256:226881f4908add033b0b3f358cf16ec3be7df24bd773261c5d4d90d0e783e1f1";
/// `dependency-supplied-profile.nvx` (reference v13): a profile pinning [`DEP_DIGEST`].
const PROFILE_DIGEST: &str =
    "sha256:52f813e6221c1253ba76954219381da8f054d3a2dba389bef387e091b3c941ca";
const DEP_RELEASE: &str = "fixture-dep-plugin-0.3.0";
const PROFILE_RELEASE: &str = "fixture-dep-profile-0.3.0";

/// A reservation bound (step 1) to `kind`, `name` and `release_id`, version 0.3.0.
fn reservation_of(kind: &str, name: &str, release_id: &str, digest: &str, size: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact_kind": kind,
        "release": {"package_id": name, "release_id": release_id, "version": "0.3.0"},
        "expected_digest": digest,
        "total_size": size,
    }))
    .unwrap()
}

fn dep_reservation() -> Vec<u8> {
    let a = fixture("dependency-supplied-plugin.nvx");
    reservation_of("plugin", "nv-stx-fixture", DEP_RELEASE, DEP_DIGEST, a.len())
}

/// A development card (epoch 2) with the card facts, its claim host and the administrator's token.
fn card(tag: &str) -> (TmpDir, Arc<ClaimHost>, DevCard, String) {
    let d = tmp(tag);
    let (h, c) = dev_pkg_host_with(&d.0, card_facts());
    let (_, admin) = tokens(&h);
    dev_enable(&c);
    (d, h, c, admin)
}

fn packages(h: &Arc<ClaimHost>) -> Arc<PackageHost> {
    Arc::clone(h.packages.as_ref().unwrap())
}

/// Uploads the dependency at D for the administrator; returns its settled session.
fn upload_dep(h: &Arc<ClaimHost>, admin: &str, key: &str) -> serde_json::Value {
    upload(
        h,
        admin,
        key,
        &dep_reservation(),
        &fixture("dependency-supplied-plugin.nvx"),
    )
}

/// Uploads the profile for the administrator; returns its settled session.
fn upload_profile(h: &Arc<ClaimHost>, admin: &str, key: &str) -> serde_json::Value {
    let a = fixture("dependency-supplied-profile.nvx");
    let body = reservation_of(
        "profile",
        "nv-stx-fixture",
        PROFILE_RELEASE,
        PROFILE_DIGEST,
        a.len(),
    );
    upload(h, admin, key, &body, &a)
}

/// The profile is refused at step 7 and nothing is staged for it.
fn assert_missing(d: &TmpDir, v: &serde_json::Value) {
    assert_eq!(
        (
            v["state"].as_str(),
            v["failure"]["code"].as_str(),
            v["failure"]["step"].as_u64()
        ),
        (Some("failed"), Some("DEP_DEPENDENCY_MISSING"), Some(7)),
        "{v}"
    );
    assert!(
        !staged(&d.0).contains(&PROFILE_DIGEST.to_owned()),
        "{:?}",
        staged(&d.0)
    );
}

/// The session `id`'s owner, from the store.
fn owner_of(p: &PackageHost, id: &str) -> PrincipalId {
    p.lock().sessions.get(id).unwrap().owner
}

fn upload_id(v: &serde_json::Value) -> String {
    v["upload_id"].as_str().unwrap().to_owned()
}

/// ALLOW: the administrator's own verified session at D supplies the profile's dependency; the profile is verified
/// and staged under its digest, and the node's installed basis (`platform().installed_dependencies`) stays empty.
#[test]
fn a_verified_same_principal_dependency_supplies_the_profile() {
    let (d, h, _c, admin) = card("supplied-allow");
    let v = upload_dep(&h, &admin, "ik_supdep_allow_01234");
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["artifact_digest"], DEP_DIGEST);
    let v = upload_profile(&h, &admin, "ik_supprof_allow_0123");
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(v["verification"]["artifact_digest"], PROFILE_DIGEST);
    assert_eq!(
        staged(&d.0),
        vec![DEP_DIGEST.to_owned(), PROFILE_DIGEST.to_owned()]
    );
    assert!(packages(&h).platform().installed_dependencies.is_empty());
}

/// DENY: with no session of D at all the profile is refused at step 7 (the paired control of every DENY below).
#[test]
fn a_profile_without_its_dependency_is_refused_at_step_7() {
    let (d, h, _c, admin) = card("supplied-none");
    let v = upload_profile(&h, &admin, "ik_supprof_none_01234");
    assert_missing(&d, &v);
}

/// DENY: a failed session of D (reserved at D, one byte of the manifest corrupted) supplies nothing.
#[test]
fn a_failed_dependency_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-failed");
    let mut bad = fixture("dependency-supplied-plugin.nvx");
    // manifest.json's data starts at 1536 (nvx-layout's header and data block, then manifest.json's header)
    bad[1536 + 10] ^= 0x01;
    let v = upload(
        &h,
        &admin,
        "ik_supdep_failed_0123",
        &dep_reservation(),
        &bad,
    );
    assert_eq!(v["state"], "failed", "{v}");
    let v = upload_profile(&h, &admin, "ik_supprof_failed_012");
    assert_missing(&d, &v);
}

/// DENY: an open session of D supplies nothing, with one chunk received and with every byte received but never
/// completed.
#[test]
fn an_open_dependency_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-open");
    let a = fixture("dependency-supplied-plugin.nvx");
    let id = reserved(&h, &admin, "ik_supdep_open_012345", &dep_reservation());
    let half = a.len() / 2;
    assert_eq!(put(&h, &admin, &id, 0, &a[..half], None).0, 200);
    let v = upload_profile(&h, &admin, "ik_supprof_open1_0123");
    assert_missing(&d, &v);
    let (s, b) = put(&h, &admin, &id, half, &a[half..], None);
    assert_eq!(s, 200, "{b}");
    assert_eq!(json(&get(&h, &admin, &id).1)["state"], "open");
    let v = upload_profile(&h, &admin, "ik_supprof_open2_0123");
    assert_missing(&d, &v);
}

/// DENY (F4): a completing session of D. The busy guard refuses the profile's complete with
/// `ERR_RESERVE_EXHAUSTED` and nothing is staged for it; the profile stays open.
#[test]
fn a_completing_dependency_refuses_the_profiles_complete() {
    let (d, h, _c, admin) = card("supplied-completing");
    let p = packages(&h);
    let a = fixture("dependency-supplied-plugin.nvx");
    let id = reserved(&h, &admin, "ik_supdep_compl_01234", &dep_reservation());
    assert_eq!(put(&h, &admin, &id, 0, &a, None).0, 200);
    p.lock().sessions.get_mut(&id).unwrap().state = UploadState::Completing;
    let pa = fixture("dependency-supplied-profile.nvx");
    let body = reservation_of(
        "profile",
        "nv-stx-fixture",
        PROFILE_RELEASE,
        PROFILE_DIGEST,
        pa.len(),
    );
    let pid = reserved(&h, &admin, "ik_supprof_compl_0123", &body);
    assert_eq!(put(&h, &admin, &pid, 0, &pa, None).0, 200);
    let (s, b) = complete(&h, &admin, &pid);
    assert!(!(200..300).contains(&s), "{s} {b}");
    assert_eq!(detail(&b), "ERR_RESERVE_EXHAUSTED", "{s} {b}");
    // DoD-2 EX-D0-04: the refusal names the exhausted budget, the one-at-a-time verification slot
    assert_eq!(json(&b)["params"]["budget"], "busy", "{b}");
    assert_eq!(json(&get(&h, &admin, &pid).1)["state"], "open");
    assert!(!staged(&d.0).contains(&PROFILE_DIGEST.to_owned()));
}

/// DENY: a verified same-principal session of another artifact (`plugin-v10-v12-pass`, not D) supplies nothing.
#[test]
fn a_dependency_verified_at_another_digest_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-other-digest");
    let a = fixture("plugin-v10-v12-pass.nvx");
    let v = upload(
        &h,
        &admin,
        "ik_supdep_odig_012345",
        &reservation("plugin", "0.3.0", PLUGIN_DIGEST, a.len()),
        &a,
    );
    assert_eq!(v["state"], "verified", "{v}");
    assert_ne!(PLUGIN_DIGEST, DEP_DIGEST);
    let v = upload_profile(&h, &admin, "ik_supprof_odig_01234");
    assert_missing(&d, &v);
}

/// DENY (R2): D verified by another principal, through the calls `route()` makes after authorization:
/// `PackageHost::reserve` and `complete` (the chunk's bytes go through `write_chunk`, the call its handler makes
/// once the range is claimed). The profile of the administrator is refused at step 7; the other principal's session
/// stays verified at D.
#[test]
fn a_dependency_verified_by_another_principal_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-other-principal");
    let p = packages(&h);
    let other = PrincipalId::from_bytes([0x5a; 16]).unwrap();
    let a = fixture("dependency-supplied-plugin.nvx");
    let id = match p.reserve(other, "ik_supdep_other_01234", &dep_reservation()) {
        Answer::Json(201, b) => json(std::str::from_utf8(&b).unwrap())["upload_id"]
            .as_str()
            .unwrap()
            .to_owned(),
        _ => panic!("the other principal's reservation was refused"),
    };
    {
        let mut inner = p.lock();
        let u = inner.sessions.get_mut(&id).unwrap();
        assert!(write_chunk(u.file.as_ref().unwrap(), 0, &a, &[]).is_ok());
        u.received = vec![ByteRange {
            start: 0,
            end: u64::try_from(a.len()).unwrap(),
        }];
    }
    assert!(matches!(
        p.complete(other, &id, "ik_supdep_other_compl"),
        Answer::Located(202, ..)
    ));
    let mut settled_state = UploadState::Completing;
    for _ in 0..500 {
        settled_state = p.lock().sessions.get(&id).unwrap().state;
        if settled_state != UploadState::Completing {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(settled_state, UploadState::Verified);
    assert_eq!(owner_of(&p, &id), other);
    let v = upload_profile(&h, &admin, "ik_supprof_other_0123");
    assert_missing(&d, &v);
    assert_ne!(owner_of(&p, &upload_id(&v)), other);
}

/// DENY: D verified, then deleted (`DELETE` aborts the verified session) before the profile is uploaded.
#[test]
fn a_deleted_dependency_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-deleted");
    let v = upload_dep(&h, &admin, "ik_supdep_del_0123456");
    assert_eq!(v["state"], "verified", "{v}");
    assert_eq!(delete(&h, &admin, &upload_id(&v)), 204);
    let v = upload_profile(&h, &admin, "ik_supprof_del_012345");
    assert_missing(&d, &v);
}

/// DENY (F5): an expired verified session of D, which stays in the store until it is forgotten. First its expiry set
/// to now in the harness; then, on a fresh card, a real two-second expiry passing on the monotonic clock.
#[test]
fn an_expired_dependency_is_not_supplied() {
    let (d, h, _c, admin) = card("supplied-expired");
    let p = packages(&h);
    let v = upload_dep(&h, &admin, "ik_supdep_exp_0123456");
    assert_eq!(v["state"], "verified", "{v}");
    let id = upload_id(&v);
    {
        let now = p.now_ms();
        p.lock().sessions.get_mut(&id).unwrap().expires_ms = now;
    }
    let v = upload_profile(&h, &admin, "ik_supprof_exp_012345");
    assert_missing(&d, &v);
    assert_eq!(
        p.lock().sessions.get(&id).unwrap().state,
        UploadState::Verified
    );
    // a real expiry: reserved for two seconds, verified, then left to expire
    let (d, h, _c, admin) = card("supplied-expired-real");
    let a = fixture("dependency-supplied-plugin.nvx");
    let mut body: serde_json::Value = serde_json::from_slice(&dep_reservation()).unwrap();
    body["expires_in_s"] = serde_json::json!(2);
    let started = std::time::Instant::now();
    let v = upload(
        &h,
        &admin,
        "ik_supdep_exp2_012345",
        &serde_json::to_vec(&body).unwrap(),
        &a,
    );
    assert_eq!(v["state"], "verified", "{v}");
    let wait = std::time::Duration::from_millis(2200).saturating_sub(started.elapsed());
    std::thread::sleep(wait);
    let v = upload_profile(&h, &admin, "ik_supprof_exp2_01234");
    assert_missing(&d, &v);
}

/// DENY (R1): D verified under development epoch 2; after a disable and a fresh enable (epoch 4) the profile is
/// refused at step 7. PRESERVE: D verified again in epoch 4 supplies it.
#[test]
fn a_dependency_verified_under_an_earlier_epoch_is_not_supplied() {
    let (d, h, c, admin) = card("supplied-epoch");
    let v = upload_dep(&h, &admin, "ik_supdep_ep2_0123456");
    assert_eq!(v["state"], "verified", "{v}");
    c.dev.disable(crate::devmode::tests::ROOT, "done").unwrap();
    let now = dev_enable(&c);
    assert_eq!(now.epoch.get(), 4);
    let v = upload_profile(&h, &admin, "ik_supprof_ep4_012345");
    assert_missing(&d, &v);
    // PRESERVE: the same dependency verified in the current epoch
    let v = upload_dep(&h, &admin, "ik_supdep_ep4_0123456");
    assert_eq!(v["state"], "verified", "{v}");
    let v = upload_profile(&h, &admin, "ik_supprof_ep4b_01234");
    assert_eq!(v["state"], "verified", "{v}");
}

/// PRESERVE: an artifact with no dependencies (`plugin-v10-v12-pass`) verifies identically on a card with no other
/// session and on one where an unrelated session (D) is verified.
#[test]
fn an_artifact_without_dependencies_is_unchanged() {
    let a = fixture("plugin-v10-v12-pass.nvx");
    let body = reservation("plugin", "0.3.0", PLUGIN_DIGEST, a.len());
    let (_d1, h1, _c1, admin1) = card("supplied-preserve-alone");
    let alone = upload(&h1, &admin1, "ik_suppres_alone_0123", &body, &a);
    let (_d2, h2, _c2, admin2) = card("supplied-preserve-beside");
    let v = upload_dep(&h2, &admin2, "ik_suppres_dep_012345");
    assert_eq!(v["state"], "verified", "{v}");
    let beside = upload(&h2, &admin2, "ik_suppres_beside_012", &body, &a);
    assert_eq!(alone["state"], "verified", "{alone}");
    assert_eq!(alone["verification"], beside["verification"]);
    assert_eq!(alone["failure"], beside["failure"]);
}

/// The filter (rulings R1, R2), over one real verified session of D whose fields the harness sets: only a live,
/// same-owner `verified` session yields D; open, completing, failed, aborted and expired never do, nor another owner,
/// nor an expiry that has passed, nor the session named by `except`.
#[test]
fn only_a_live_same_owner_verified_session_is_supplied() {
    let (_d, h, _c, admin) = card("supplied-filter");
    let p = packages(&h);
    let v = upload_dep(&h, &admin, "ik_supdep_table_01234");
    assert_eq!(v["state"], "verified", "{v}");
    let id = upload_id(&v);
    let me = owner_of(&p, &id);
    let other = PrincipalId::from_bytes([0x5a; 16]).unwrap();
    let digest = ArtifactDigest::from_str(DEP_DIGEST).unwrap();
    let (state0, expires0) = {
        let inner = p.lock();
        let u = inner.sessions.get(&id).unwrap();
        (u.state, u.expires_ms)
    };
    let mut rows = 0;
    for state in [
        UploadState::Open,
        UploadState::Completing,
        UploadState::Verified,
        UploadState::Failed,
        UploadState::Aborted,
        UploadState::Expired,
    ] {
        for owner in [me, other] {
            for live in [true, false] {
                let mut inner = p.lock();
                let u = inner.sessions.get_mut(&id).unwrap();
                u.state = state;
                u.owner = owner;
                u.expires_ms = if live { expires0 } else { p.now_ms() };
                let got = p.supplied_dependencies(&inner, me, "no-such-session");
                let want = if state == UploadState::Verified && owner == me && live {
                    vec![digest]
                } else {
                    Vec::new()
                };
                assert_eq!(got, want, "{state:?} owner {owner:?} live {live}");
                rows += 1;
            }
        }
    }
    assert_eq!(rows, 24);
    let mut inner = p.lock();
    let u = inner.sessions.get_mut(&id).unwrap();
    u.state = state0;
    u.owner = me;
    u.expires_ms = expires0;
    assert_eq!(
        p.supplied_dependencies(&inner, me, "no-such-session"),
        vec![digest]
    );
    assert!(p.supplied_dependencies(&inner, me, &id).is_empty());
}

/// Check, then use: the verifier runs without the lock, so D can be deleted between the supplied set it ran with and
/// the journalling. DENY: the profile staged with D supplied, then D deleted; the re-check under the lock is
/// `DEP_DEPENDENCY_MISSING` at step 7 and the tree this verification created is removed. PRESERVE: with D still
/// verified the re-check passes and the outcome journals.
#[test]
fn a_dependency_deleted_while_the_verifier_runs_is_caught_under_the_lock() {
    let (d, h, _c, admin) = card("supplied-race");
    let p = packages(&h);
    let v = upload_dep(&h, &admin, "ik_supdep_race_012345");
    assert_eq!(v["state"], "verified", "{v}");
    let pa = fixture("dependency-supplied-profile.nvx");
    let body = reservation_of(
        "profile",
        "nv-stx-fixture",
        PROFILE_RELEASE,
        PROFILE_DIGEST,
        pa.len(),
    );
    let received = |key: &str| {
        let id = reserved(&h, &admin, key, &body);
        assert_eq!(put(&h, &admin, &id, 0, &pa, None).0, 200);
        let (r, supplied) = {
            let inner = p.lock();
            let u = inner.sessions.get(&id).unwrap();
            (
                u.reservation.clone(),
                p.supplied_dependencies(&inner, u.owner, &id),
            )
        };
        assert_eq!(
            supplied,
            vec![ArtifactDigest::from_str(DEP_DIGEST).unwrap()]
        );
        let s = p.stage_with(&id, &r, &supplied).unwrap();
        assert!(s.created);
        (id, s)
    };
    // PRESERVE first (its tree stays staged), on a second session the DENY then cannot reuse
    let (id, s) = received("ik_supprof_race1_0123");
    {
        let mut inner = p.lock();
        let owner = inner.sessions.get(&id).unwrap().owner;
        let now = p.supplied_dependencies(&inner, owner, &id);
        let Inner {
            sessions,
            staged: st,
            ops,
            ..
        } = &mut *inner;
        let s = p.recheck_supplied(s, &now, &*st).unwrap();
        p.journal_verified(sessions.get(&id).unwrap(), st, ops, s)
            .unwrap();
    }
    assert!(staged(&d.0).contains(&PROFILE_DIGEST.to_owned()));
    // DENY: a fresh card, so the profile's tree does not exist yet and this verification creates it
    let (d, h, _c, admin) = card("supplied-race-deny");
    let p = packages(&h);
    let v = upload_dep(&h, &admin, "ik_supdep_race2_01234");
    assert_eq!(v["state"], "verified", "{v}");
    let dep2 = upload_id(&v);
    let id = reserved(&h, &admin, "ik_supprof_race2_0123", &body);
    assert_eq!(put(&h, &admin, &id, 0, &pa, None).0, 200);
    let (r, owner, supplied) = {
        let inner = p.lock();
        let u = inner.sessions.get(&id).unwrap();
        (
            u.reservation.clone(),
            u.owner,
            p.supplied_dependencies(&inner, u.owner, &id),
        )
    };
    let s = p.stage_with(&id, &r, &supplied).unwrap();
    assert!(s.created);
    assert!(staged(&d.0).contains(&PROFILE_DIGEST.to_owned()));
    // the DELETE lands after the verifier ran, before the journalling
    assert_eq!(delete(&h, &admin, &dep2), 204);
    let inner = p.lock();
    let now = p.supplied_dependencies(&inner, owner, &id);
    assert!(now.is_empty());
    let Err(f) = p.recheck_supplied(s, &now, &inner.staged) else {
        panic!("the re-check passed with the dependency deleted");
    };
    drop(inner);
    assert_eq!(
        (f.code.as_str(), f.step, f.detail.as_str()),
        ("DEP_DEPENDENCY_MISSING", Some(7), "nv-stx-fixture")
    );
    assert!(
        !staged(&d.0).contains(&PROFILE_DIGEST.to_owned()),
        "{:?}",
        staged(&d.0)
    );
}
