//! `console devices list [--label <key>:<value>]... [--group gp_…]...` (WP-D1-14) through the console harness of
//! [`super`]: the filters go into the query in argv order, no filter sends today's bare path, and every malformed
//! filter, or a filter on another verb, is refused before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const GP: &str = "gp_00000000000000000000000001";

/// The request line and the head a request sent.
fn head(got: &[u8]) -> String {
    String::from_utf8(got.to_vec()).unwrap()
}

/// Two labels and a group are sent as `label=…&group=…&label=…`, in argv order, with the bearer; an empty label value
/// (the console's 0-63) is sent as `label=<key>:`.
#[test]
fn devices_list_sends_the_label_and_group_filters_in_argv_order() {
    let f = Fixture::new("dlist-filters");
    for (verb, line) in [
        (
            vec![
                "console",
                "devices",
                "list",
                "--label",
                "env:lab",
                "--group",
                GP,
                "--label",
                "rack/row.a_b-c:R-1.x_2",
            ],
            format!(
                "GET /v1/system/registered-devices?label=env:lab&group={GP}&label=rack/row.a_b-c:R-1.x_2 HTTP/1.1\r\n"
            ),
        ),
        (
            vec!["console", "devices", "list", "--label", "env:"],
            "GET /v1/system/registered-devices?label=env: HTTP/1.1\r\n".to_owned(),
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, r#"{"items":[]}"#)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        let h = head(&got.recv().unwrap());
        assert!(h.starts_with(&line), "{h}");
        assert!(
            h.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
            "{h}"
        );
        assert_eq!(out, "{\"items\":[]}\n");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// No filter: exactly the request line `devices list` sent before the filters existed.
#[test]
fn devices_list_without_a_filter_sends_todays_exact_path() {
    let f = Fixture::new("dlist-bare");
    let got = serve_script(&f.l, &f.cfg, vec![(200, r#"{"items":[]}"#)]);
    let (code, _, err) = f.call(&f.pin, &["console", "devices", "list"]);
    assert_eq!(code, 0, "{err}");
    let h = head(&got.recv().unwrap());
    let (line, _) = h.split_once("\r\n").unwrap();
    assert_eq!(line, "GET /v1/system/registered-devices HTTP/1.1");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// A bad key, a bad value, a value carrying `&` (an injection attempt), a bad group, a label without `:`, and the
/// flags on another verb: each is exit 2 with nothing printed and no connection made.
#[test]
fn devices_list_filters_are_refused_before_any_connection() {
    let f = Fixture::new("dlist-refuse");
    let long_key = format!("{}:v", "k".repeat(64));
    let injected_group = format!("{GP}&label=env:lab");
    let list = |flag: &'static str, v: &str| {
        vec![
            "console".to_owned(),
            "devices".to_owned(),
            "list".to_owned(),
            flag.to_owned(),
            v.to_owned(),
        ]
    };
    let mut bad: Vec<(Vec<String>, &str)> = vec![
        // a bad key: uppercase, empty, too long
        (list("--label", "Env:lab"), "--label is <key>:<value>"),
        (list("--label", ":lab"), "--label is <key>:<value>"),
        (list("--label", &long_key), "--label is <key>:<value>"),
        // a bad value: a byte outside [A-Za-z0-9._-], a second `:`, a space
        (list("--label", "env:l@b"), "--label is <key>:<value>"),
        (list("--label", "env:a:b"), "--label is <key>:<value>"),
        (list("--label", "env:a b"), "--label is <key>:<value>"),
        // a value carrying `&`, `=`, `%` or `#`: never a second query item
        (
            list("--label", "env:lab&group=gp_x"),
            "--label is <key>:<value>",
        ),
        (list("--label", "env:%26"), "--label is <key>:<value>"),
        (list("--label", "env:lab#x"), "--label is <key>:<value>"),
        // a bad group, and a group carrying a second item
        (list("--group", "gp_x"), "--group is a device group ID"),
        (list("--group", "env:lab"), "--group is a device group ID"),
        (
            list("--group", &injected_group),
            "--group is a device group ID",
        ),
        // a label without `:`
        (list("--label", "envlab"), "--label is <key>:<value>"),
    ];
    // the flags on another verb
    for (verb, flag, v) in [
        (["console", "authorizations", "list"], "--label", "env:lab"),
        (["console", "groups", "list"], "--group", GP),
        (["console", "devices", "show"], "--label", "env:lab"),
    ] {
        let mut a: Vec<String> = verb.iter().map(|w| (*w).to_owned()).collect();
        if verb[2] == "show" {
            a.push("nd_00000000000000000000000001".to_owned());
        }
        a.extend([flag.to_owned(), v.to_owned()]);
        bad.push((a, "belong to `console devices list` only"));
    }
    for (verb, why) in bad {
        let v: Vec<&str> = verb.iter().map(String::as_str).collect();
        let (code, out, err) = f.call(&f.pin, &v);
        assert_eq!(code, EXIT_USAGE, "{v:?}: {err}");
        assert!(err.contains(why), "{v:?}: {err}");
        assert!(out.is_empty(), "{v:?}");
        assert!(no_connection(&f.l), "{v:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
