//! The closed provider-fragment grammar (S2.2 task 5d-b): every DENY names its rule, every ALLOW is the cp-023 form.
//! The expected rules are written out here, not read from the parser. The drain-queue halves (sysusers never invoked
//! on a refusal; invoked with exactly the release-tree path on the allow) are in `install_tests.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // tests; SEAM-01 §3.11

use super::{FragmentError, Rule, fragment_path, parse};
use nv_stx_package::ArtifactDigest;

const ACCT: &str = "nvstx-cp023";
const DIR: &str = "/var/lib/nv-stx/releases/abab";
const ALLOW: &str =
    "# the cp-023 service account\nu nvstx-cp023 - - /nonexistent /usr/sbin/nologin\n";

fn rule(text: &str) -> Rule {
    parse(text.as_bytes(), ACCT, DIR)
        .expect_err(&format!("{text:?} was accepted"))
        .rule
}

#[test]
fn provider_fragment_allow_the_cp023_account() {
    assert_eq!(parse(ALLOW.as_bytes(), ACCT, DIR), Ok(()));
    for ok in [
        "u nvstx-cp023 - - - /usr/sbin/nologin",
        "u\tnvstx-cp023\t-\t-\t/var/lib/nv-stx/releases/abab\t/sbin/nologin\n",
        "\n  u nvstx-cp023 - - /var/lib/nv-stx/releases/abab/share/home /usr/sbin/nologin  \n# end\n",
    ] {
        assert_eq!(parse(ok.as_bytes(), ACCT, DIR), Ok(()), "{ok:?}");
    }
}

#[test]
fn provider_fragment_deny_reserved_core_and_agent_group_names_even_if_absent() {
    for name in [
        "nvstx-agent",
        "nvstx-verifier",
        "nvstx-kms",
        "nvstx-lb",
        "nvstx-storage",
        "nvstx-console",
        "nvstx-helper",
        "nvstx-admin",
        "nvstx-recovery",
        "nvstx-mdadmin",
        "root",
    ] {
        assert_eq!(
            rule(&format!("u {name} - - - /usr/sbin/nologin\n")),
            Rule::ReservedName,
            "{name}"
        );
    }
}

#[test]
fn provider_fragment_deny_foreign_names() {
    for name in ["nvstx-cp020", "daemon", "nvstx-cp0233", "nvstx-cp02"] {
        assert_eq!(
            rule(&format!("u {name} - - - /usr/sbin/nologin\n")),
            Rule::ForeignName,
            "{name}"
        );
    }
    // a declared account outside the provider namespace, or a reserved one, is refused whatever the fragment says
    for acct in ["daemon", "nvstx-agent", "nvstx-admin"] {
        let text = format!("u {acct} - - - /usr/sbin/nologin\n");
        assert_eq!(
            parse(text.as_bytes(), acct, DIR),
            Err(FragmentError {
                line: 0,
                rule: Rule::ForeignName
            })
        );
    }
}

#[test]
fn provider_fragment_deny_uid_zero_and_any_fixed_id() {
    for id in ["0", "0:0", "989:0", "0:989"] {
        assert_eq!(
            rule(&format!("u nvstx-cp023 {id} - - /usr/sbin/nologin\n")),
            Rule::UidZero,
            "{id}"
        );
    }
    for id in ["989", "989:989", "60000", "/var/lib/nv-stx", "nvstx-agent"] {
        assert_eq!(
            rule(&format!("u nvstx-cp023 {id} - - /usr/sbin/nologin\n")),
            Rule::FixedId,
            "{id}"
        );
    }
}

#[test]
fn provider_fragment_deny_group_member_range_and_second_user_lines() {
    let u = "u nvstx-cp023 - - - /usr/sbin/nologin\n";
    assert_eq!(
        rule(&format!("{u}m nvstx-cp023 nvstx-admin\n")),
        Rule::ExtraGroup
    );
    assert_eq!(
        rule(&format!("{u}m nvstx-cp023 nvstx-cp023\n")),
        Rule::ExtraGroup
    );
    assert_eq!(rule(&format!("{u}g nvstx-extra -\n")), Rule::GroupLine);
    assert_eq!(rule(&format!("g nvstx-cp023 -\n{u}")), Rule::GroupLine);
    assert_eq!(rule(&format!("{u}r - 500-900\n")), Rule::Range);
    assert_eq!(rule(&format!("{u}{u}")), Rule::SecondUser);
    assert_eq!(
        rule(&format!("{u}u nvstx-cp023x - - - /usr/sbin/nologin\n")),
        Rule::SecondUser
    );
    assert_eq!(rule(&format!("{u}x nvstx-cp023 -\n")), Rule::LineType);
    assert_eq!(rule("# only a comment\n"), Rule::UserMissing);
    assert_eq!(rule(""), Rule::UserMissing);
}

#[test]
fn provider_fragment_deny_specifiers_escapes_and_quotes_in_any_field() {
    for text in [
        "u nvstx-cp%i - - - /usr/sbin/nologin\n",
        "u nvstx-cp023 - - /var/%h /usr/sbin/nologin\n",
        "u nvstx-cp023 - - %h /usr/sbin/nologin\n",
        "u nvstx-cp023 - \"nv-stx cp-023\" - /usr/sbin/nologin\n",
        "u nvstx-cp023 - 'x' - /usr/sbin/nologin\n",
        "u nvstx-cp023 - - - /usr/sbin/nolog\\x69n\n",
        "u nvstx-cp023 - - - /usr/sbin/nologin\n# a 100% comment\n",
        "u nvstx-cp023 - `x` - /usr/sbin/nologin\n",
    ] {
        assert_eq!(rule(text), Rule::Specifier, "{text:?}");
    }
    // the line is named
    assert_eq!(
        parse(
            b"# ok\nu nvstx-cp023 - - /x%y /usr/sbin/nologin\n",
            ACCT,
            DIR
        ),
        Err(FragmentError {
            line: 2,
            rule: Rule::Specifier
        })
    );
}

#[test]
fn provider_fragment_deny_login_shell_foreign_home_gecos_and_shape() {
    for shell in [
        "/bin/bash",
        "/bin/sh",
        "-",
        "/usr/bin/false",
        "/usr/sbin/nologin2",
    ] {
        assert_eq!(
            rule(&format!("u nvstx-cp023 - - - {shell}\n")),
            Rule::Shell,
            "{shell}"
        );
    }
    for home in [
        "/root",
        "/var/lib/nv-stx/agent",
        "/var/lib/nv-stx/releases/abab/../agent",
        "/var/lib/nv-stx/releases/ababx",
        "/var/lib/nv-stx/releases/abab/",
        "/var/lib/nv-stx/releases/abab//x",
        "relative",
    ] {
        assert_eq!(
            rule(&format!("u nvstx-cp023 - - {home} /usr/sbin/nologin\n")),
            Rule::Home,
            "{home}"
        );
    }
    assert_eq!(
        rule("u nvstx-cp023 - cp023 - /usr/sbin/nologin\n"),
        Rule::Gecos
    );
    assert_eq!(rule("u nvstx-cp023 - - -\n"), Rule::Fields);
    assert_eq!(
        rule("u nvstx-cp023 - - - /usr/sbin/nologin extra\n"),
        Rule::Fields
    );
    assert_eq!(
        rule("u nvstx-cp023 - - - /usr/sbin/nologin\r\n"),
        Rule::Encoding
    );
    assert_eq!(
        rule("u nvstx-cp023 - - - /usr/sbin/nologin\0"),
        Rule::Encoding
    );
    assert_eq!(
        rule(&format!(
            "{}\nu nvstx-cp023 - - - /usr/sbin/nologin\n",
            "#".repeat(5000)
        )),
        Rule::Encoding
    );
}

#[test]
fn provider_fragment_path_is_the_release_tree_file() {
    let d = ArtifactDigest([0xab; 32]);
    assert_eq!(
        fragment_path(&d, ACCT),
        format!(
            "/var/lib/nv-stx/releases/{}/sysusers.d/nvstx-cp023.conf",
            "ab".repeat(32)
        )
    );
}
