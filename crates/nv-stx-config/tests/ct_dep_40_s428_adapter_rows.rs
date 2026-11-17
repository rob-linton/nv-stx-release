//! S4.28 R2b (SEAM-19 §3.2, §3.4, §3.6; SEAM-26 §3.14): the helper's compiled rows for the two hosted NVIDIA
//! integration adapters, and the writer of the BMC adapter's node.toml settings into its service drop-in.
//!
//! The oracle of the rows is the §3.2 naming rule written out here (`nv-stx-provider@<i>.socket`, `nvstx-` and the
//! instance without its dashes), not the table itself.

use nv_stx_config::bootstrap::{
    Bmc, INTERIM_PROVIDER_UNITS, NodeBootstrap, NodeEnvError, check_bmc_base_url,
    check_bmc_tls_pin, interim_provider_account_groups, interim_provider_entrypoint,
    interim_provider_service_account, interim_provider_unit,
};

const PIN: &str = "spki-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn bmc(url: &str, pin: &str) -> Bmc {
    Bmc {
        base_url: Some(url.to_owned()),
        tls_pin: Some(pin.to_owned()),
    }
}

/// ALLOW: each adapter has a unit row naming its own socket, service, entrypoint, account and `nvstx-agent` as the
/// socket group, a service account (user = group) and no supplementary group. DENY: an instance outside the table
/// (another NVIDIA adapter number, a near spelling) gets no unit, no account and no group ceiling.
#[test]
fn ct_dep_40_s428_the_adapter_rows_name_their_own_unit_and_account() {
    for (instance, entrypoint, account) in [
        ("nvi-06-dts", "nv-stx-nvi-06-dts", "nvstx-nvi06dts"),
        ("nvi-11-bmc", "nv-stx-nvi-11-bmc", "nvstx-nvi11bmc"),
    ] {
        let socket = format!("nv-stx-provider@{instance}.socket");
        let row =
            interim_provider_unit(&socket).unwrap_or_else(|| panic!("{instance}: no unit row"));
        assert_eq!(row.instance, instance);
        assert_eq!(row.service, format!("nv-stx-provider@{instance}.service"));
        assert_eq!(row.entrypoint, entrypoint);
        assert_eq!(interim_provider_entrypoint(instance), Some(entrypoint));
        assert_eq!(row.socket_user, account);
        assert_eq!(row.socket_group, "nvstx-agent");
        assert!(row.environment.is_empty(), "{instance}");
        assert!(
            row.mgmt.is_none() && row.helper_account.is_none(),
            "{instance}"
        );
        assert_eq!(account, format!("nvstx-{}", instance.replace('-', "")));
        assert_eq!(
            interim_provider_service_account(instance),
            Some((account, account))
        );
        assert_eq!(interim_provider_account_groups(instance), Some(&[][..]));
    }
    for unknown in [
        "nvi-07-flow",
        "nvi-11",
        "nvi-12-bmc",
        "NVI-11-BMC",
        "nvi-11-bmc ",
    ] {
        assert!(
            interim_provider_unit(&format!("nv-stx-provider@{unknown}.socket")).is_none(),
            "{unknown}"
        );
        assert_eq!(interim_provider_service_account(unknown), None, "{unknown}");
        assert_eq!(interim_provider_account_groups(unknown), None, "{unknown}");
    }
    // only the BMC adapter's row reads node.toml settings
    let with_settings: Vec<&str> = INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|r| !r.node_environment.is_empty())
        .map(|r| r.instance)
        .collect();
    assert_eq!(with_settings, ["nvi-11-bmc"]);
}

/// S4.28 R2b (XO q134): only the BMC adapter's row has a credential directory for the helper to create, and it is
/// `/etc/nv-stx/providers/<instance>` written out here, the parent of the adapter's default credential reference
/// (`/etc/nv-stx/providers/nvi-11-bmc/bmc-credential`, spelled out, not read from the adapter crate). DENY: the DTS
/// adapter (no credential) and every other row get none.
#[test]
fn ct_dep_40_s428_only_the_bmc_row_names_a_credential_directory() {
    let with_dir: Vec<(&str, &str)> = INTERIM_PROVIDER_UNITS
        .iter()
        .filter_map(|r| r.credential_dir.map(|d| (r.instance, d)))
        .collect();
    assert_eq!(
        with_dir,
        [("nvi-11-bmc", "/etc/nv-stx/providers/nvi-11-bmc")]
    );
    assert_eq!(
        std::path::Path::new("/etc/nv-stx/providers/nvi-11-bmc/bmc-credential")
            .parent()
            .and_then(std::path::Path::to_str),
        with_dir.first().map(|&(_, d)| d)
    );
    let dts = interim_provider_unit("nv-stx-provider@nvi-06-dts.socket").map(|r| r.credential_dir);
    assert_eq!(dts, Some(None));
}

/// ALLOW: the BMC adapter's writer renders exactly its two lines (IPv4 and bracketed IPv6, with or without `:443` or a
/// trailing `/`; both pin kinds), and every other row's writes nothing, whatever `[bmc]` holds.
#[test]
fn ct_dep_40_s428_the_bmc_env_writer_writes_exactly_the_two_settings() {
    let row = interim_provider_unit("nv-stx-provider@nvi-11-bmc.socket").unwrap();
    for url in [
        "https://192.0.2.10",
        "https://192.0.2.10/",
        "https://192.0.2.10:443",
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:443/",
    ] {
        for pin in [PIN.to_owned(), PIN.replace("spki-", "cert-")] {
            assert_eq!(
                row.node_environment(&bmc(url, &pin)),
                Ok(format!(
                    "Environment=NVSTX_NVI11BMC_BASE_URL={url}\nEnvironment=NVSTX_NVI11BMC_TLS_PIN={pin}\n"
                )),
                "{url}"
            );
        }
    }
    for other in INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|r| r.instance != "nvi-11-bmc")
    {
        assert_eq!(
            other.node_environment(&bmc("https://192.0.2.10", PIN)),
            Ok(String::new())
        );
        assert_eq!(other.node_environment(&Bmc::default()), Ok(String::new()));
    }
}

/// DENY: the writer refuses, writing nothing, a non-https URL, a port other than 443, a name, a userinfo credential, a
/// path or query, a line break or a systemd specifier smuggled into the value, a non-unicast address, and a pin that is
/// not `spki-sha256:`/`cert-sha256:` with 64 lowercase hex digits; an absent setting is `Missing`. It never writes a
/// credential: no row's setting is one, and a URL carrying one is refused.
#[test]
fn ct_dep_40_s428_the_bmc_env_writer_refuses_bad_values_and_never_writes_a_credential() {
    let row = interim_provider_unit("nv-stx-provider@nvi-11-bmc.socket").unwrap();
    for url in [
        "http://192.0.2.10",
        "HTTPS://192.0.2.10",
        "https://192.0.2.10:8443",
        "https://192.0.2.10:80",
        "https://192.0.2.10:0443",
        "https://192.0.2.10:",
        "https://[2001:db8::1]:8443",
        "https://[2001:db8::1]443",
        "https://bmc.example",
        "https://user:pw@192.0.2.10",
        "https://192.0.2.10/bmc/v1/",
        "https://192.0.2.10?x=1",
        "https://192.0.2.10\nEnvironment=LD_PRELOAD=/tmp/x",
        "https://192.0.2.10 ",
        "https://%H",
        "https://2001:db8::1",
        "https://[192.0.2.10]",
        "https://0.0.0.0",
        "https://224.0.0.1",
        "https://",
        "",
    ] {
        let e = row.node_environment(&bmc(url, PIN)).unwrap_err();
        assert!(
            matches!(
                e,
                NodeEnvError::Invalid {
                    path: "bmc.base_url",
                    ..
                }
            ),
            "{url:?}: {e:?}"
        );
        assert!(check_bmc_base_url(url).is_err(), "{url:?}");
        // the refusal never carries the value (a bare scheme is part of the rule's own text)
        assert!(
            url.len() <= "https://".len() || !e.to_string().contains(url),
            "{e}"
        );
    }
    let upper = PIN.to_uppercase();
    let short = &PIN[..PIN.len() - 1];
    let long = format!("{PIN}0");
    let newline = format!("{PIN}\nEnvironment=X=1");
    for pin in [
        upper.as_str(),
        short,
        long.as_str(),
        newline.as_str(),
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "spki-sha256:",
        "",
    ] {
        let e = row
            .node_environment(&bmc("https://192.0.2.10", pin))
            .unwrap_err();
        assert!(
            matches!(
                e,
                NodeEnvError::Invalid {
                    path: "bmc.tls_pin",
                    ..
                }
            ),
            "{pin:?}: {e:?}"
        );
        assert!(check_bmc_tls_pin(pin).is_err(), "{pin:?}");
    }
    assert_eq!(
        row.node_environment(&Bmc::default()),
        Err(NodeEnvError::Missing("bmc.base_url"))
    );
    assert_eq!(
        row.node_environment(&Bmc {
            base_url: Some("https://192.0.2.10".into()),
            tls_pin: None
        }),
        Err(NodeEnvError::Missing("bmc.tls_pin"))
    );
    // the variables the row may write: the two settings only, never a credential or its path
    let vars: Vec<&str> = row.node_environment.iter().map(|(v, _)| *v).collect();
    assert_eq!(vars, ["NVSTX_NVI11BMC_BASE_URL", "NVSTX_NVI11BMC_TLS_PIN"]);
}

/// node.toml's `[bmc]`: ALLOW valid values parse into `NodeBootstrap::bmc`, an absent table sets nothing. DENY: an
/// invalid value refuses the file (`Invalid` at its path), an unknown key is `UnknownKey`, a non-string is `Invalid`.
#[test]
fn ct_dep_40_s428_node_toml_bmc_table_is_checked_at_parse() {
    let base = "schema = \"nv-stx.node-bootstrap.v1\"\ninstance_id = \"bf-1\"\n[management]\nbind = [\"10.9.1.2:7443\"]\ninterface = \"oob_net0\"\n";
    let b = NodeBootstrap::parse(base).unwrap();
    assert_eq!(b.bmc, Bmc::default());
    let b = NodeBootstrap::parse(&format!(
        "{base}[bmc]\nbase_url = \"https://192.0.2.10\"\ntls_pin = \"{PIN}\"\n"
    ))
    .unwrap();
    assert_eq!(b.bmc, bmc("https://192.0.2.10", PIN));
    for (table, path) in [
        ("[bmc]\nbase_url = \"http://192.0.2.10\"\n", "bmc.base_url"),
        (
            "[bmc]\nbase_url = \"https://192.0.2.10:8443\"\n",
            "bmc.base_url",
        ),
        ("[bmc]\ntls_pin = \"spki-sha256:00\"\n", "bmc.tls_pin"),
        ("[bmc]\ntls_pin = 7\n", "bmc.tls_pin"),
    ] {
        let e = NodeBootstrap::parse(&format!("{base}{table}")).unwrap_err();
        assert!(
            matches!(&e, nv_stx_config::bootstrap::BootstrapError::Invalid { path: p, .. } if p == path),
            "{table}: {e:?}"
        );
    }
    let e = NodeBootstrap::parse(&format!("{base}[bmc]\npassword = \"x\"\n")).unwrap_err();
    assert_eq!(
        e,
        nv_stx_config::bootstrap::BootstrapError::UnknownKey {
            path: "bmc.password".into()
        }
    );
}
