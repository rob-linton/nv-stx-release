//! WP-D3-29: `console packages cache evict <sha256:hex>` over a scripted console (the `devices remove` pattern).

use super::*;

const D: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EVICTED: &str = r#"{"artifact":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","evicted":true}"#;
const PINNED: &str = "{\"type\":\"urn:nv-stx:problem:state_conflict\",\"title\":\"Conflict\",\"status\":409,\
\"code\":\"state_conflict\",\"detail_code\":\"CON_TARGET_INELIGIBLE\",\"detail\":\"Pinned.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"after_change\"},\"effect\":\"none\"}";

/// ALLOW: `evict` is a `DELETE` of the entry's path with the bearer and no body, and prints the answer;
/// `console packages cache` still lists with a `GET`. DENY: a read-only administrator's `AUZ_DENIED` is 4, a pinned
/// entry's refusal is not 0, a lost answer is 12 (`outcome_unknown`), a wrong pin sends no byte (13), and a digest
/// that is not `sha256:` plus 64 lowercase hex digits, an extra word or a `--reason` is refused before any
/// connection.
#[test]
fn packages_cache_evict_deletes_the_entry_by_digest_and_a_bad_digest_never_connects() {
    let f = Fixture::new("cevict");
    let evict = ["console", "packages", "cache", "evict", D];

    let got = serve_script(&f.l, &f.cfg, vec![(200, EVICTED)]);
    let (code, out, err) = f.call(&f.pin, &evict);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{EVICTED}\n"));
    let req = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        req.starts_with(&format!("DELETE /v1/system/package-cache/{D} HTTP/1.1\r\n")),
        "{req}"
    );
    assert!(
        req.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{req}"
    );
    assert!(
        req.ends_with("\r\n\r\n") && !req.to_ascii_lowercase().contains("content-length"),
        "{req}"
    );

    let got = serve_script(&f.l, &f.cfg, vec![(200, r#"{"items":[]}"#)]);
    let (code, _, err) = f.call(&f.pin, &["console", "packages", "cache"]);
    assert_eq!(code, 0, "{err}");
    let req = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        req.starts_with("GET /v1/system/package-cache HTTP/1.1\r\n"),
        "{req}"
    );

    let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, _, err) = f.call(&f.pin, &evict);
    assert_eq!(code, 4, "{err}");
    let _ = got.recv().unwrap();

    let got = serve_script(&f.l, &f.cfg, vec![(409, PINNED)]);
    let (code, _, err) = f.call(&f.pin, &evict);
    assert!(code != 0 && code != 12 && code != 13, "{code}: {err}");
    assert!(err.contains("HTTP 409"), "{err}");
    let _ = got.recv().unwrap();

    let got = serve_script(&f.l, &f.cfg, vec![(0, "")]);
    let (code, _, err) = f.call(&f.pin, &evict);
    assert_eq!(
        code, 12,
        "a lost answer to an eviction is outcome_unknown: {err}"
    );
    assert!(!got.recv().unwrap().is_empty());

    let mut other = f.pin;
    other[9] ^= 1;
    let got = serve_script(&f.l, &f.cfg, vec![(200, EVICTED)]);
    let (code, _, err) = f.call(&other, &evict);
    assert_eq!(code, 13, "{err}");
    assert!(
        got.recv().unwrap().is_empty(),
        "a wrong pin must send no request byte"
    );

    let upper = D.to_ascii_uppercase().replace("SHA256", "sha256");
    for bad in [
        vec!["console", "packages", "cache", "evict", upper.as_str()],
        vec!["console", "packages", "cache", "evict", &D[..D.len() - 1]],
        vec![
            "console",
            "packages",
            "cache",
            "evict",
            &D["sha256:".len()..],
        ],
        vec!["console", "packages", "cache", "evict", "sha256:../uploads"],
        vec!["console", "packages", "cache", "evict"],
        vec!["console", "packages", "cache", "evict", D, D],
        vec!["console", "packages", "cache", "evict", D, "--reason", "x"],
    ] {
        let (code, _, err) = f.call(&f.pin, &bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
