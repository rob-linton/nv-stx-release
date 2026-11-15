//! The unit's environment (SEAM-19 §3.5): ALLOW a complete one; DENY each missing or malformed variable and an agent
//! uid equal to the host uid, each naming the variable and never the value (exit 78).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<String> {
    let owned: Vec<(&'static str, String)> =
        pairs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
    move |k| owned.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
}

#[test]
fn a_complete_environment_is_read_and_announces_the_two_families() {
    let cfg = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
        (ENV_AGENT_UID, "1002"),
    ]))
    .unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(cfg.agent_uid, 1002);
    assert_eq!(cfg.release_digest[0], 0x01);
    assert_eq!(
        cfg.hello().families,
        vec![("nv-stx.recovery.v1".to_owned(), 1, 0)]
    );
    assert_eq!(
        cfg.mgmt_hello().families,
        vec![("nv-stx.mgmt-handler.v1".to_owned(), 1, 0)]
    );
}

#[test]
fn a_missing_or_malformed_variable_or_one_account_for_both_is_refused() {
    let ok = [
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
        (ENV_AGENT_UID, "1002"),
    ];
    for (i, (var, _)) in ok.iter().enumerate() {
        let mut less = ok.to_vec();
        less.remove(i);
        let e = ProviderConfig::from_env(env(&less)).unwrap_err();
        assert_eq!(e.variable, *var);
        assert_eq!(e.exit_code(), 78);
    }
    for (var, bad) in [
        (ENV_RELEASE_DIGEST, "0123"),
        (ENV_RELEASE_DIGEST, &"0".repeat(64)[..]),
        (ENV_RELEASE_DIGEST, &DIGEST_HEX.to_uppercase()[..]),
        (ENV_HOST_UID, "-1"),
        (ENV_HOST_UID, "4294967296"),
        (ENV_AGENT_UID, " 1002"),
    ] {
        let mut pairs = ok.to_vec();
        for p in &mut pairs {
            if p.0 == var {
                p.1 = bad;
            }
        }
        let e = ProviderConfig::from_env(env(&pairs)).unwrap_err();
        assert_eq!(e.variable, var, "{bad}");
        assert!(!e.to_string().contains(bad), "the value leaked");
    }
    let e = ProviderConfig::from_env(env(&[
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "4242"),
        (ENV_AGENT_UID, "4242"),
    ]))
    .unwrap_err();
    assert_eq!(e.variable, ENV_AGENT_UID);
}
