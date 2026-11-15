//! Unit tests of the §3.12 trust-domain rule and `svc-uri` grammar (`names.rs`), both halves. The certificate half
//! (`svc_uri_of`, `VerifiedLeaf`, `require_dev`) is `tests/names_svc_uri.rs`.

use super::*;

fn cl() -> String {
    ClusterId::from_bytes([0x11; 16]).unwrap().to_text()
}

fn nd() -> String {
    NodeId::from_bytes([0x22; 16]).unwrap().to_text()
}

fn uri(domain: &str, role: &str, q: Option<&str>) -> String {
    let mut s = format!("nvstx://{domain}/{}/node/{}/role/{role}", cl(), nd());
    if let Some(q) = q {
        s.push_str("/q/");
        s.push_str(q);
    }
    s
}

/// The text form these tests rely on is SEAM-02's: prefix, `_`, 26 lowercase Crockford digits.
#[test]
fn fixtures_use_the_seam02_text_form() {
    assert!(cl().starts_with("cl_") && cl().len() == 29);
    assert!(nd().starts_with("nd_") && nd().len() == 29);
}

/// PRESERVE: `prod` and `dev-<1..16 lowercase/digit>`. DENY: every other spelling, including the ones the bed
/// signers file refused before the rule moved here (bare `dev`, `dev-`, a `-` in the id, 17 characters, uppercase).
#[test]
fn trust_domain_rule_matches_the_abnf() {
    for ok in ["dev-a1", "dev-0", "dev-z", "dev-abcdefghij012345"] {
        assert!(is_dev_trust_domain(ok), "{ok}");
        assert!(is_trust_domain(ok), "{ok}");
        assert!(!is_prod_trust_domain(ok), "{ok}");
    }
    assert!(
        is_prod_trust_domain("prod") && is_trust_domain("prod") && !is_dev_trust_domain("prod")
    );
    for bad in [
        "",
        "dev",
        "dev-",
        "dev-a-b",
        "dev-abcdefghij0123456", // 17
        "Dev-a1",
        "DEV-a1",
        "dev-A1",
        "dev_a1",
        "dev-a1 ",
        "dev-é",
        "Prod",
        "PROD",
        "prod ",
        "production",
    ] {
        assert!(!is_trust_domain(bad), "{bad:?}");
        assert!(!is_dev_trust_domain(bad), "{bad:?}");
    }
    assert_eq!("dev-abcdefghij012345".len() - 4, MAX_DEV_ID_LEN);
}

/// PRESERVE: the accepted shapes parse, every accessor returns the parsed part, and `Display` writes the input back.
#[test]
fn parse_svc_uri_accepts_the_grammar() {
    let cases = [
        uri("prod", "storage", None),
        uri("dev-a1", "lb", None),
        uri("dev-t1", "storage", Some("cp-019.run1")),
        uri("dev-abcdefghij012345", "agent", None),
        uri(
            "prod",
            "plugin-worker",
            Some("ig_0123456789abcdefghjkmnpqrs"),
        ),
        uri("prod", "frontend", Some(&"a".repeat(63))),
        uri("prod", "metadata-tikv", Some("x")),
    ];
    for s in &cases {
        let u = parse_svc_uri(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(&u.to_string(), s);
    }
    let u = parse_svc_uri(&uri("dev-t1", "storage", Some("cp-019.run1"))).unwrap();
    assert_eq!(u.trust_domain(), "dev-t1");
    assert!(u.is_dev() && !u.is_prod());
    assert_eq!(u.cluster().to_text(), cl());
    assert_eq!(u.node().to_text(), nd());
    assert_eq!(u.role(), ServiceRole::Storage);
    assert_eq!(u.qualifier(), Some("cp-019.run1"));
    let p = parse_svc_uri(&uri("prod", "kms", None)).unwrap();
    assert!(p.is_prod() && !p.is_dev());
    assert_eq!(p.qualifier(), None);
}

/// Every SEAM-02 role has a token, and each token parses back to its role (a new role fails to compile in
/// `role_token`; a renamed token fails here).
#[test]
fn role_tokens_cover_every_role() {
    let tokens: Vec<&str> = ServiceRole::ALL.iter().map(|r| role_token(*r)).collect();
    assert_eq!(
        tokens,
        [
            "agent",
            "lb",
            "storage",
            "kms",
            "console",
            "verifier",
            "plugin-worker",
            "metadata-tikv",
            "metadata-pd",
            "frontend"
        ]
    );
    for r in ServiceRole::ALL {
        assert_eq!(parse_role(role_token(r)), Some(r));
    }
}

/// DENY: each refusal is `ID_TRUST_DOMAIN_MISMATCH` (§3.15 check 3, "SAN URI parses").
#[test]
fn parse_svc_uri_refuses_everything_else() {
    let good = uri("prod", "storage", Some("cp-019"));
    assert!(parse_svc_uri(&good).is_ok());
    let upper_cl = format!("cl_{}", cl()[3..].to_ascii_uppercase());
    let upper_nd = format!("nd_{}", nd()[3..].to_ascii_uppercase());
    let bad = vec![
        // domains
        uri("dev", "storage", None),
        uri("dev-", "storage", None),
        uri("dev-a-b", "storage", None),
        uri("dev-abcdefghij0123456", "storage", None),
        uri("Dev-a1", "storage", None),
        uri("DEV-a1", "storage", None),
        uri("PROD", "storage", None),
        uri("", "storage", None),
        // structure
        format!("{good}/extra"),
        format!("{}/", uri("prod", "storage", None)),
        format!("{good}/"),
        format!("{}/q/", uri("prod", "storage", None)),
        format!("{}/x/cp-019", uri("prod", "storage", None)),
        format!("{}?a=b", uri("prod", "storage", None)),
        format!("{good}?a=b"),
        format!("{good}#frag"),
        format!("{}#f", uri("prod", "storage", None)),
        good.replacen("/node/", "/Node/", 1),
        good.replacen("/role/", "/ROLE/", 1),
        good.replacen("/node/", "//node/", 1),
        good.replacen("/node/", "/nodes/", 1),
        good.replacen("/q/", "/Q/", 1),
        format!("nvstx://prod/{}/role/storage/node/{}", cl(), nd()),
        // scheme
        good.replacen("nvstx://", "https://", 1),
        good.replacen("nvstx://", "NVSTX://", 1),
        good.replacen("nvstx://", "nvstx:/", 1),
        good.replacen("nvstx://", "nvstx:///", 1),
        good.replacen("nvstx://", " nvstx://", 1),
        good.replacen("nvstx://", "spiffe://", 1),
        format!("{good} "),
        // ids: uppercase base32, wrong length, wrong prefix, all zero, a letter outside Crockford's alphabet
        good.replacen(&cl(), &upper_cl, 1),
        good.replacen(&nd(), &upper_nd, 1),
        good.replacen(&cl(), &cl()[..28], 1),
        good.replacen(&cl(), &format!("{}0", cl()), 1),
        good.replacen(&nd(), &nd()[..28], 1),
        good.replacen(&nd(), &format!("{}0", nd()), 1),
        good.replacen(&cl(), &nd(), 1),
        good.replacen(&nd(), &cl(), 1),
        good.replacen(&cl(), &format!("cl_{}", "0".repeat(26)), 1),
        good.replacen(&nd(), &format!("nd_{}u{}", &nd()[3..4], &nd()[5..]), 1),
        good.replacen(&cl(), &format!("cl_8{}", &cl()[4..]), 1),
        good.replacen(&nd(), "nd_%30", 1),
        // roles
        uri("prod", "Storage", None),
        uri("prod", "admin", None),
        uri("prod", "plugin_worker", None),
        uri("prod", "", None),
        // qualifiers
        uri("prod", "storage", Some(&"a".repeat(64))),
        uri("prod", "storage", Some("CP-019")),
        uri("prod", "storage", Some("cp 019")),
        uri("prod", "storage", Some("cp%2f019")),
        uri("prod", "storage", Some("cp/019")),
        // the admission URI is not an identity URI
        format!("nvstx://prod/{}/admission/ad_{}", cl(), &nd()[3..]),
        String::new(),
    ];
    for s in &bad {
        assert_eq!(
            parse_svc_uri(s),
            Err(IdCode::TrustDomainMismatch),
            "accepted {s:?}"
        );
    }
}

/// The admission URI parser accepts SAN URI 2 and nothing else.
#[test]
fn adm_uri_grammar() {
    let ad = format!("ad_{}", &nd()[3..]);
    let good = format!("nvstx://dev-t1/{}/admission/{ad}", cl());
    let (d, c, a) = parse_adm(&good).unwrap();
    assert_eq!(d, "dev-t1");
    assert_eq!(c.to_text(), cl());
    assert_eq!(a.to_text(), ad);
    for bad in [
        format!("{good}/"),
        format!("nvstx://dev/{}/admission/{ad}", cl()),
        format!("nvstx://prod/{}/admission/{}", cl(), nd()),
        format!("nvstx://prod/{}/Admission/{ad}", cl()),
        format!("nvstx://prod/{}/admission/{ad}/x", cl()),
        uri("prod", "storage", None),
    ] {
        assert!(parse_adm(&bad).is_none(), "{bad}");
    }
}

#[test]
fn nvstx_scheme_detection_ignores_case() {
    assert!(has_nvstx_scheme("nvstx://prod"));
    assert!(has_nvstx_scheme("NVSTX://prod"));
    assert!(has_nvstx_scheme("NvStX:x"));
    assert!(!has_nvstx_scheme("https://nvstx"));
    assert!(!has_nvstx_scheme("nvstx"));
    assert!(!has_nvstx_scheme("spiffe://nvstx/x"));
}

/// An expired chain maps to `ID_CERT_EXPIRED`, a not-yet-valid one to `ID_TIME_UNTRUSTED` (the XO's SEAM-13 ruling of 14
/// November 2026), every other chain error to `ID_CERT_CHAIN_INVALID`.
#[test]
fn chain_error_mapping() {
    let t = UnixTime::since_unix_epoch(core::time::Duration::from_secs(10));
    assert_eq!(
        chain_error(webpki::Error::CertExpired {
            time: t,
            not_after: t
        }),
        IdCode::CertExpired
    );
    assert_eq!(
        chain_error(webpki::Error::CertNotValidYet {
            time: t,
            not_before: t
        }),
        IdCode::TimeUntrusted
    );
    assert_eq!(
        chain_error(webpki::Error::UnknownIssuer),
        IdCode::CertChainInvalid
    );
    assert_eq!(
        chain_error(webpki::Error::InvalidSignatureForPublicKey),
        IdCode::CertChainInvalid
    );
}
