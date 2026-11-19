use super::*;

const OP: &str = "op_00000000000000000000000001";
const DS: &str = "ds_0123456789abcdefghjkmnpqrs";
const ND1: &str = "nd_00000000000000000000000001";
const ND2: &str = "nd_7zzzzzzzzzzzzzzzzzzzzzzzzz";

/// A create request that passes every check; each refusal case changes one member of it.
fn create_ok() -> Value {
    json!({"cards": [ND1], "workspace": "ws-1", "operations": ["deploy.plugin"]})
}

/// `create_ok` with `key` set to `v`.
fn create_with(key: &str, v: Value) -> Value {
    let mut a = create_ok();
    if let Some(m) = a.as_object_mut() {
        m.insert(key.to_owned(), v);
    }
    a
}

/// ALLOW: the exact argv of every tool, with and without a profile, and `wait_s` as the last single token.
#[test]
fn each_tool_builds_its_exact_argv() {
    let cases: &[(&str, Value, &[&str])] = &[
        (
            "capabilities_show",
            json!({}),
            &["--output", "json", "capabilities", "show"],
        ),
        (
            "backup_status",
            json!({"profile": "fsp01"}),
            &["--output", "json", "--profile", "fsp01", "backup", "status"],
        ),
        (
            "billing_status",
            json!({}),
            &["--output", "json", "billing", "status"],
        ),
        (
            "platform_status",
            json!({"profile": "a_b-9"}),
            &[
                "--output",
                "json",
                "--profile",
                "a_b-9",
                "platform",
                "status",
            ],
        ),
        (
            "operations_show",
            json!({"op_id": OP}),
            &["--output", "json", "operations", "show", OP],
        ),
        (
            "operations_show",
            json!({"op_id": OP, "wait_s": 3600, "profile": "p"}),
            &[
                "--output",
                "json",
                "--profile",
                "p",
                "operations",
                "show",
                OP,
                "--wait=3600",
            ],
        ),
    ];
    for (name, args, want) in cases {
        let (argv, _) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, *want, "{name} {args}");
    }
    assert!(find("capabilities_show").unwrap().argv(None).is_ok());
}

/// ALLOW: the four dev-session tools build exactly the `console dev sessions` argv of #1584's CLI, `--output json` and
/// `--profile` before the console words, each create option's value as the one word after it.
#[test]
fn each_dev_session_tool_builds_its_exact_argv() {
    let cases: &[(&str, Value, &[&str])] = &[
        (
            "dev_sessions_list",
            json!({}),
            &["--output", "json", "console", "dev", "sessions", "list"],
        ),
        (
            "dev_sessions_list",
            json!({"profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "list",
            ],
        ),
        (
            "dev_sessions_show",
            json!({"session_id": DS}),
            &["--output", "json", "console", "dev", "sessions", "show", DS],
        ),
        (
            "dev_sessions_readiness",
            json!({"session_id": DS, "profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "readiness",
                DS,
            ],
        ),
        (
            "dev_sessions_reset",
            json!({"session_id": DS}),
            &[
                "--output", "json", "console", "dev", "sessions", "reset", DS,
            ],
        ),
        (
            "dev_sessions_start",
            json!({"session_id": DS}),
            &[
                "--output", "json", "console", "dev", "sessions", "start", DS,
            ],
        ),
        (
            "dev_sessions_reseed",
            json!({"session_id": DS, "profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "reseed",
                DS,
            ],
        ),
        (
            "dev_sessions_stop",
            json!({"session_id": DS, "profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "stop",
                DS,
            ],
        ),
        (
            "dev_sessions_create",
            create_ok(),
            &[
                "--output",
                "json",
                "console",
                "dev",
                "sessions",
                "create",
                "--card",
                ND1,
                "--workspace",
                "ws-1",
                "--operations",
                "deploy.plugin",
            ],
        ),
        (
            "dev_sessions_create",
            json!({
                "profile": "pdk",
                "cards": [ND2, ND1],
                "workspace": "a.b_c",
                "operations": ["one", "two_2", "3.x-y"],
                "endpoints": ["https://example.test:8443/x?y=1", "10.0.0.1:9000"],
                "ttl_s": 86400,
            }),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "create",
                "--card",
                ND2,
                "--card",
                ND1,
                "--workspace",
                "a.b_c",
                "--operations",
                "one,two_2,3.x-y",
                "--endpoint-allow",
                "https://example.test:8443/x?y=1",
                "--endpoint-allow",
                "10.0.0.1:9000",
                "--ttl",
                "86400",
            ],
        ),
        (
            "dev_sessions_create",
            json!({"cards": [ND1], "workspace": "w", "operations": ["o"], "endpoints": [], "ttl_s": 60}),
            &[
                "--output",
                "json",
                "console",
                "dev",
                "sessions",
                "create",
                "--card",
                ND1,
                "--workspace",
                "w",
                "--operations",
                "o",
                "--ttl",
                "60",
            ],
        ),
    ];
    for (name, args, want) in cases {
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, *want, "{name} {args}");
        assert_eq!(wait, None, "{name}");
    }
    // the bounds themselves pass: 16 cards, 64 operations of 64 bytes, 16 endpoints of 256 bytes
    let cards: Vec<String> = (1..=16).map(|n| format!("nd_{n:026}")).collect();
    let ops: Vec<String> = (0..64)
        .map(|n| format!("{n:02}{}", "o".repeat(62)))
        .collect();
    let eps: Vec<String> = (0..16).map(|_| "e".repeat(256)).collect();
    let (argv, _) = find("dev_sessions_create")
        .unwrap()
        .argv(Some(&json!({
            "cards": cards,
            "workspace": "w".repeat(64),
            "operations": ops,
            "endpoints": eps,
        })))
        .unwrap();
    assert_eq!(argv.iter().filter(|a| *a == "--card").count(), 16);
    assert_eq!(argv.iter().filter(|a| *a == "--endpoint-allow").count(), 16);
    assert!(argv.contains(&ops.join(",")));
}

/// Every value the dev-session tools pass is one word that cannot start with `-`: no value can become an option.
#[test]
fn no_dev_session_value_can_be_an_option() {
    let (argv, _) = find("dev_sessions_create")
        .unwrap()
        .argv(Some(&json!({
            "cards": [ND1, ND2],
            "workspace": "_w",
            "operations": [".o", "p-"],
            "endpoints": ["!x", "~"],
            "ttl_s": 600,
        })))
        .unwrap();
    // after the six fixed words, options and values alternate: every value is the word after its option
    let tail = &argv[6..];
    assert_eq!(tail.len() % 2, 0, "{argv:?}");
    for pair in tail.chunks(2) {
        assert!(pair[0].starts_with("--"), "{pair:?}");
        assert!(!pair[1].starts_with('-'), "{pair:?}");
    }
}

/// DENY: an op_id that is an option, a shell sequence, another kind, upper case, the wrong length, all zeros or
/// not a string; a bad wait_s; a bad profile; an extra property; non-object arguments. Paired with the ALLOW above.
#[test]
fn injected_or_malformed_arguments_are_refused() {
    let op = find("operations_show").unwrap();
    for id in [
        json!("--profile x"),
        json!("a;b"),
        json!("op_0000000000000000000000000"),
        json!("op_000000000000000000000000001"),
        json!("op_00000000000000000000000000"),
        json!("op_80000000000000000000000001"),
        json!("OP_00000000000000000000000001"),
        json!("op_0000000000000000000000000I"),
        json!("nd_00000000000000000000000001"),
        json!(format!("{OP}\n--wait")),
        json!(1),
        json!(null),
    ] {
        assert!(op.argv(Some(&json!({"op_id": id}))).is_err(), "{id}");
    }
    assert!(op.argv(Some(&json!({}))).is_err());
    for w in [
        json!(0),
        json!(3601),
        json!(-1),
        json!(5.5),
        json!("5"),
        json!(null),
    ] {
        assert!(
            op.argv(Some(&json!({"op_id": OP, "wait_s": w}))).is_err(),
            "{w}"
        );
    }
    let caps = find("capabilities_show").unwrap();
    for p in [
        json!("--endpoint"),
        json!("-x"),
        json!(""),
        json!("Upper"),
        json!("a b"),
        json!("_a"),
        json!("a".repeat(33)),
        json!(7),
    ] {
        assert!(caps.argv(Some(&json!({"profile": p}))).is_err(), "{p}");
    }
    assert!(caps.argv(Some(&json!({"extra": 1}))).is_err());
    assert!(caps.argv(Some(&json!({"op_id": OP}))).is_err());
    assert!(caps.argv(Some(&json!([1]))).is_err());
    assert!(caps.argv(Some(&json!("x"))).is_err());
}

/// DENY: a session ID that is an option, reshapes the path, is another kind, upper case, the wrong length, all zeros,
/// missing or not a string, for show, readiness, start, stop, reset and reseed alike. Paired with the ALLOW of the same
/// tools above.
#[test]
fn bad_session_ids_are_refused() {
    for name in [
        "dev_sessions_show",
        "dev_sessions_readiness",
        "dev_sessions_start",
        "dev_sessions_stop",
        "dev_sessions_reset",
        "dev_sessions_reseed",
    ] {
        let t = find(name).unwrap();
        for id in [
            json!("-ds_0123456789abcdefghjkmnpqrs"),
            json!("--profile"),
            json!(format!("{DS}/../../v1/system")),
            json!(format!("../{DS}")),
            json!(format!("{DS}/stop")),
            json!(format!("{DS}?x=1")),
            json!("ds_0123456789abcdefghjkmnpqr"),
            json!("ds_0123456789abcdefghjkmnpqrst"),
            json!("ds_00000000000000000000000000"),
            json!("ds_8123456789abcdefghjkmnpqrs"),
            json!("DS_0123456789abcdefghjkmnpqrs"),
            json!("ds_0123456789ABCDEFGHJKMNPQRS"),
            json!("ds_0123456789abcdefghjkmnpqru"),
            json!("op_0123456789abcdefghjkmnpqrs"),
            json!(format!("{DS}\n")),
            json!(1),
            json!(null),
        ] {
            assert!(
                t.argv(Some(&json!({"session_id": id}))).is_err(),
                "{name} {id}"
            );
        }
        assert!(t.argv(Some(&json!({}))).is_err(), "{name}");
        assert!(t.argv(None).is_err(), "{name}");
        assert!(
            t.argv(Some(&json!({"session_id": DS, "op_id": OP})))
                .is_err(),
            "{name}"
        );
        assert!(t.argv(Some(&json!({"session_id": DS}))).is_ok(), "{name}");
    }
    // list takes no session ID
    let list = find("dev_sessions_list").unwrap();
    assert!(list.argv(Some(&json!({"session_id": DS}))).is_err());
}

/// ALLOW: the two card-read tools build exactly `console dev sessions capabilities|state <ds> <nd>`, `--output json`
/// and `--profile` before the console words; they are read-only (read-only, not destructive, idempotent), their
/// schema requires exactly `session_id` and `card`, and they are the last two tools served.
#[test]
fn each_card_read_tool_builds_its_exact_argv() {
    let cases: &[(&str, Value, &[&str])] = &[
        (
            "dev_cards_capabilities_show",
            json!({"session_id": DS, "card": ND1}),
            &[
                "--output",
                "json",
                "console",
                "dev",
                "sessions",
                "capabilities",
                DS,
                ND1,
            ],
        ),
        (
            "dev_cards_state_show",
            json!({"session_id": DS, "card": ND2, "profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "sessions",
                "state",
                DS,
                ND2,
            ],
        ),
        (
            "dev_cards_dumps_list",
            json!({"session_id": DS, "card": ND1}),
            &[
                "--output", "json", "console", "dev", "sessions", "dumps", "list", DS, ND1,
            ],
        ),
    ];
    for (name, args, want) in cases {
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, *want, "{name}");
        assert_eq!(wait, None, "{name}");
    }
    for name in [
        "dev_cards_capabilities_show",
        "dev_cards_state_show",
        "dev_cards_dumps_list",
    ] {
        let t = find(name).unwrap();
        assert!(!t.writes(), "{name}");
        let l = t.listing();
        assert_eq!(
            l["annotations"],
            json!({"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}),
            "{name}"
        );
        assert_eq!(l["inputSchema"]["required"], json!(["session_id", "card"]));
        assert_eq!(
            l["inputSchema"]["properties"]["card"]["pattern"],
            json!(format!("^nd_{ID_DIGITS_PATTERN}"))
        );
        let d = l["description"].as_str().unwrap();
        assert!(d.contains("Read-only."), "{name}");
        assert!(d.contains("over its channel"), "{name}");
    }
    assert_eq!(
        NAMES[36..],
        [
            "dev_cards_capabilities_show",
            "dev_cards_state_show",
            "dev_cards_dumps_list"
        ]
    );
    // S2.11 (WP-D1-11 task 7): MCP gets dump metadata only; no tool captures or fetches a dump
    assert!(
        find("dev_cards_dumps_list")
            .unwrap()
            .description
            .contains("No core byte is returned")
    );
    assert!(
        TOOLS
            .iter()
            .all(|t| !t.words.contains(&"capture") && !t.words.contains(&"fetch"))
    );
}

/// DENY: a session ID or a card that is an option, reshapes the path, is the other or another kind, upper case, the
/// wrong length, all zeros, missing or not a string, and any extra property, for both card-read tools. Paired with
/// the ALLOW above.
#[test]
fn bad_card_read_arguments_are_refused() {
    let bad_ids = |id: &str| {
        [
            json!(format!("-{id}")),
            json!("--profile"),
            json!(format!("{id}/state")),
            json!(format!("../{id}")),
            json!(format!("{id}?x=1")),
            json!(format!("{id}\n")),
            json!(id.to_uppercase()),
            json!(&id[..id.len() - 1]),
            json!(format!("{id}0")),
            json!(format!("{}_00000000000000000000000000", &id[..2])),
            json!(1),
            json!(null),
        ]
    };
    for name in [
        "dev_cards_capabilities_show",
        "dev_cards_state_show",
        "dev_cards_dumps_list",
    ] {
        let t = find(name).unwrap();
        for v in bad_ids(DS) {
            assert!(
                t.argv(Some(&json!({"session_id": v, "card": ND1})))
                    .is_err(),
                "{name} {v}"
            );
        }
        for v in bad_ids(ND1) {
            assert!(
                t.argv(Some(&json!({"session_id": DS, "card": v}))).is_err(),
                "{name} {v}"
            );
        }
        // the kinds swapped, one missing, an extra property, no arguments
        for args in [
            json!({"session_id": ND1, "card": DS}),
            json!({"session_id": DS}),
            json!({"card": ND1}),
            json!({"session_id": DS, "card": ND1, "seq": 1}),
            json!({"session_id": DS, "card": ND1, "cards": [ND1]}),
            json!({}),
        ] {
            assert!(t.argv(Some(&args)).is_err(), "{name} {args}");
        }
        assert!(t.argv(None).is_err(), "{name}");
        assert!(
            t.argv(Some(&json!({"session_id": DS, "card": ND1})))
                .is_ok(),
            "{name}"
        );
    }
}

/// DENY: every create bound of the CLI, each case one change to a request that passes. Paired with `create_ok`.
#[test]
fn bad_create_arguments_are_refused() {
    let t = find("dev_sessions_create").unwrap();
    assert!(t.argv(Some(&create_ok())).is_ok());
    let seventeen: Vec<String> = (1..=17).map(|n| format!("nd_{n:026}")).collect();
    let sixty_five: Vec<String> = (0..65).map(|n| format!("o{n}")).collect();
    let seventeen_eps: Vec<String> = (0..17).map(|n| format!("e{n}")).collect();
    let cases: &[(&str, Value)] = &[
        // cards: none, 17, a bad one, a duplicate, not an array
        ("cards", json!([])),
        ("cards", json!(seventeen)),
        ("cards", json!(["nd_0000000000000000000000000"])),
        ("cards", json!(["nd_00000000000000000000000000"])),
        ("cards", json!(["-nd_00000000000000000000000001"])),
        ("cards", json!(["--card"])),
        ("cards", json!([OP])),
        ("cards", json!(["ND_00000000000000000000000001"])),
        ("cards", json!([ND1, ND2, ND1])),
        ("cards", json!(ND1)),
        ("cards", json!([1])),
        ("cards", json!(null)),
        // workspace: empty, too long, a leading `-`, a bad byte, not a string
        ("workspace", json!("")),
        ("workspace", json!("w".repeat(65))),
        ("workspace", json!("-w")),
        ("workspace", json!("--profile")),
        ("workspace", json!("W")),
        ("workspace", json!("a b")),
        ("workspace", json!("a/b")),
        ("workspace", json!("a,b")),
        ("workspace", json!("é")),
        ("workspace", json!(1)),
        ("workspace", json!(null)),
        // operations: empty list, 65, a bad name, a leading `-`, a comma inside one, not an array of strings
        ("operations", json!([])),
        ("operations", json!(sixty_five)),
        ("operations", json!([""])),
        ("operations", json!(["o".repeat(65)])),
        ("operations", json!(["-o"])),
        ("operations", json!(["ok", "--ttl"])),
        ("operations", json!(["a,b"])),
        ("operations", json!(["Deploy"])),
        ("operations", json!(["a b"])),
        ("operations", json!("a,b")),
        ("operations", json!([1])),
        ("operations", json!(null)),
        // endpoints: too long, non-graphic, a leading `-`, 17, not an array of strings
        ("endpoints", json!(["e".repeat(257)])),
        ("endpoints", json!([""])),
        ("endpoints", json!(["a b"])),
        ("endpoints", json!(["a\tb"])),
        ("endpoints", json!(["a\nb"])),
        ("endpoints", json!(["\u{7f}"])),
        ("endpoints", json!(["é"])),
        ("endpoints", json!(["-x"])),
        ("endpoints", json!(["--profile"])),
        ("endpoints", json!(seventeen_eps)),
        ("endpoints", json!("https://x")),
        ("endpoints", json!([1])),
        ("endpoints", json!(null)),
        // ttl: 59, 86401, negative, fractional, a string
        ("ttl_s", json!(59)),
        ("ttl_s", json!(86_401)),
        ("ttl_s", json!(0)),
        ("ttl_s", json!(-60)),
        ("ttl_s", json!(60.5)),
        ("ttl_s", json!("60")),
        ("ttl_s", json!(null)),
        // properties the tool does not take
        ("ttl", json!(60)),
        ("card", json!(ND1)),
        ("session_id", json!(DS)),
        ("permitted_operations", json!(["o"])),
    ];
    for (key, v) in cases {
        assert!(
            t.argv(Some(&create_with(key, v.clone()))).is_err(),
            "{key} {v}"
        );
    }
    // each required member missing
    for key in ["cards", "workspace", "operations"] {
        let mut a = create_ok();
        a.as_object_mut().unwrap().remove(key);
        assert!(t.argv(Some(&a)).is_err(), "{key}");
    }
    assert!(t.argv(None).is_err());
}

/// A report request that passes every check; each refusal case changes one member of it.
fn report_ok() -> Value {
    json!({"session_id": DS, "card": ND1, "action": "restart", "unit": "nv-stx-agent.service"})
}

/// `report_ok` with `key` set to `v`.
fn report_with(key: &str, v: Value) -> Value {
    let mut a = report_ok();
    if let Some(m) = a.as_object_mut() {
        m.insert(key.to_owned(), v);
    }
    a
}

/// ALLOW: the two OS-action tools build exactly #1590's `console dev os-actions` argv, `--output json` and `--profile`
/// before the console words, the session ID as the one positional word and each report option's value as the one word
/// after it; the unit's bounds and every byte of its set pass.
#[test]
fn each_dev_os_action_tool_builds_its_exact_argv() {
    let cases: &[(&str, Value, &[&str])] = &[
        (
            "dev_os_actions_list",
            json!({"session_id": DS}),
            &[
                "--output",
                "json",
                "console",
                "dev",
                "os-actions",
                "list",
                DS,
            ],
        ),
        (
            "dev_os_actions_list",
            json!({"session_id": DS, "profile": "pdk"}),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "os-actions",
                "list",
                DS,
            ],
        ),
        (
            "dev_os_actions_report",
            report_ok(),
            &[
                "--output",
                "json",
                "console",
                "dev",
                "os-actions",
                "report",
                DS,
                "--card",
                ND1,
                "--action",
                "restart",
                "--unit",
                "nv-stx-agent.service",
            ],
        ),
        (
            "dev_os_actions_report",
            json!({
                "profile": "pdk",
                "session_id": DS,
                "card": ND2,
                "action": "inspect",
                "unit": "getty@tty1.service",
            }),
            &[
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "os-actions",
                "report",
                DS,
                "--card",
                ND2,
                "--action",
                "inspect",
                "--unit",
                "getty@tty1.service",
            ],
        ),
    ];
    for (name, args, want) in cases {
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, *want, "{name} {args}");
        assert_eq!(wait, None, "{name}");
    }
    let t = find("dev_os_actions_report").unwrap();
    for unit in [
        "u".to_owned(),
        "u".repeat(256),
        r"AZaz09:_.@\-".to_owned(),
        "a-".to_owned(),
        "sys-devices-pci0000:00.device".to_owned(),
        // the console's and the CLI's `\`, for systemd's escapes
        r"dev-disk-by\x2duuid-1.device".to_owned(),
        r"\x2dleading.service".to_owned(),
        r"\".to_owned(),
    ] {
        let (argv, _) = t
            .argv(Some(&report_with("unit", json!(unit))))
            .unwrap_or_else(|e| panic!("{unit}: {e}"));
        assert_eq!(argv.last(), Some(&unit));
    }
}

/// Every value the report tool passes is one word that cannot start with `-`: no value can become an option.
#[test]
fn no_dev_os_action_value_can_be_an_option() {
    let (argv, _) = find("dev_os_actions_report")
        .unwrap()
        .argv(Some(&report_with("unit", json!("_x-"))))
        .unwrap();
    // after the six fixed words: the session ID, then options and values alternating
    assert_eq!(argv[6], DS);
    assert!(!argv[6].starts_with('-'));
    let tail = &argv[7..];
    assert_eq!(tail.len(), 6, "{argv:?}");
    for pair in tail.chunks(2) {
        assert!(pair[0].starts_with("--"), "{pair:?}");
        assert!(!pair[1].starts_with('-'), "{pair:?}");
    }
    let (argv, _) = find("dev_os_actions_list")
        .unwrap()
        .argv(Some(&json!({"session_id": DS})))
        .unwrap();
    assert_eq!(argv.last().map(String::as_str), Some(DS));
}

/// DENY: a bad session ID, card, action or unit (empty, 257 bytes, `/`, a space, a leading `-`, a byte outside the
/// set), a missing member and a property the tool does not take; list takes only `session_id`. Each case is one change
/// to a request that passes. Paired with `report_ok` and the ALLOW above.
#[test]
fn bad_dev_os_action_arguments_are_refused() {
    let t = find("dev_os_actions_report").unwrap();
    assert!(t.argv(Some(&report_ok())).is_ok());
    let cases: &[(&str, Value)] = &[
        // session_id: an option, a path, another kind, the wrong length, upper case, all zeros, not a string
        ("session_id", json!("-ds_0123456789abcdefghjkmnpqrs")),
        ("session_id", json!("--card")),
        ("session_id", json!(format!("{DS}/../../v1/system"))),
        ("session_id", json!(format!("{DS}/os-actions"))),
        ("session_id", json!("ds_0123456789abcdefghjkmnpqr")),
        ("session_id", json!("DS_0123456789abcdefghjkmnpqrs")),
        ("session_id", json!("ds_00000000000000000000000000")),
        ("session_id", json!(ND1)),
        ("session_id", json!(1)),
        ("session_id", json!(null)),
        // card: an option, another kind, the wrong length, upper case, all zeros, a list, not a string
        ("card", json!("-nd_00000000000000000000000001")),
        ("card", json!("--unit")),
        ("card", json!(DS)),
        ("card", json!("nd_0000000000000000000000001")),
        ("card", json!("ND_00000000000000000000000001")),
        ("card", json!("nd_00000000000000000000000000")),
        ("card", json!(format!("{ND1}/x"))),
        ("card", json!([ND1])),
        ("card", json!(null)),
        // action: not one of the two names
        ("action", json!("")),
        ("action", json!("Restart")),
        ("action", json!("stop")),
        ("action", json!("restart ")),
        ("action", json!("-restart")),
        ("action", json!("--unit")),
        ("action", json!(["restart"])),
        ("action", json!(1)),
        ("action", json!(null)),
        // unit: empty, 257 bytes, `/`, a space, a leading `-`, bytes outside the set, not a string
        ("unit", json!("")),
        ("unit", json!("u".repeat(257))),
        ("unit", json!("a/b")),
        ("unit", json!("../x.service")),
        ("unit", json!("a b")),
        ("unit", json!(" a")),
        ("unit", json!("-a")),
        ("unit", json!("--profile")),
        ("unit", json!("-")),
        ("unit", json!("a\nb")),
        ("unit", json!("a\tb")),
        ("unit", json!("a;b")),
        ("unit", json!("a,b")),
        ("unit", json!(r"-\x2db")),
        ("unit", json!("é.service")),
        ("unit", json!(["a"])),
        ("unit", json!(1)),
        ("unit", json!(null)),
        // properties the tool does not take
        ("units", json!("a")),
        ("cards", json!([ND1])),
        ("ds", json!(DS)),
        ("op_id", json!("op_00000000000000000000000001")),
    ];
    for (key, v) in cases {
        assert!(
            t.argv(Some(&report_with(key, v.clone()))).is_err(),
            "{key} {v}"
        );
    }
    for key in ["session_id", "card", "action", "unit"] {
        let mut a = report_ok();
        a.as_object_mut().unwrap().remove(key);
        assert!(t.argv(Some(&a)).is_err(), "{key}");
    }
    assert!(t.argv(None).is_err());
    let list = find("dev_os_actions_list").unwrap();
    assert!(list.argv(Some(&json!({"session_id": DS}))).is_ok());
    for args in [
        json!({}),
        json!({"session_id": "-evil"}),
        json!({"session_id": format!("{DS}/x")}),
        json!({"session_id": DS, "card": ND1}),
        json!({"session_id": DS, "unit": "u"}),
    ] {
        assert!(list.argv(Some(&args)).is_err(), "{args}");
    }
    assert!(list.argv(None).is_err());
}

/// The 39 tool names, in `tools/list` order.
const NAMES: [&str; 39] = [
    "capabilities_show",
    "operations_show",
    "backup_status",
    "billing_status",
    "platform_status",
    "dev_sessions_list",
    "dev_sessions_show",
    "dev_sessions_create",
    "dev_sessions_stop",
    "dev_os_actions_list",
    "dev_os_actions_report",
    "dev_artifacts_record",
    "dev_artifacts_list",
    "dev_artifacts_show",
    "dev_bundles_create",
    "dev_bundles_list",
    "dev_bundles_show",
    "dev_core_bootstraps_record",
    "dev_core_bootstraps_list",
    "dev_core_bootstraps_show",
    "dev_builds_request",
    "dev_builds_list",
    "dev_builds_show",
    "dev_builds_cancel",
    "dev_runs_submit",
    "dev_runs_list",
    "dev_runs_show",
    "dev_runs_cancel",
    "dev_faults_create",
    "dev_faults_list",
    "dev_faults_show",
    "dev_faults_remove",
    "dev_sessions_readiness",
    "dev_sessions_reset",
    "dev_sessions_reseed",
    "dev_sessions_start",
    "dev_cards_capabilities_show",
    "dev_cards_state_show",
    "dev_cards_dumps_list",
];

/// The fifteen writing tools, in `tools/list` order.
const WRITERS: [&str; 15] = [
    "dev_sessions_create",
    "dev_sessions_stop",
    "dev_os_actions_report",
    "dev_artifacts_record",
    "dev_bundles_create",
    "dev_core_bootstraps_record",
    "dev_builds_request",
    "dev_builds_cancel",
    "dev_runs_submit",
    "dev_runs_cancel",
    "dev_faults_create",
    "dev_faults_remove",
    "dev_sessions_reset",
    "dev_sessions_reseed",
    "dev_sessions_start",
];

/// The listing is exactly 39 tools with closed schemas: 24 read-only and the fifteen dev writes, which are the only
/// ones not read-only; no tool name or word logs in, logs out, changes mode, delivers or reaches SSH.
#[test]
fn listing_is_closed_and_only_the_fifteen_dev_tools_write() {
    assert_eq!((TOOLS.len(), WRITERS.len()), (39, 15));
    assert_eq!(TOOLS.iter().filter(|t| !t.writes()).count(), 24);
    let names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
    assert_eq!(names, NAMES);
    let writers: Vec<&str> = TOOLS
        .iter()
        .filter(|t| t.listing()["annotations"]["readOnlyHint"] != json!(true))
        .map(|t| t.name)
        .collect();
    assert_eq!(writers, WRITERS);
    let write_flags: Vec<&str> = TOOLS
        .iter()
        .filter(|t| t.writes())
        .map(|t| t.name)
        .collect();
    assert_eq!(write_flags, writers);
    for t in TOOLS {
        let l = t.listing();
        assert_eq!(l["inputSchema"]["additionalProperties"], json!(false));
        assert_eq!(l["inputSchema"]["type"], json!("object"));
        assert_eq!(l["annotations"]["openWorldHint"], json!(false));
        let writes = t.effect != Effect::Read;
        assert_eq!(
            l["description"].as_str().unwrap().starts_with("WRITES."),
            writes,
            "{}",
            t.name
        );
        for w in t.words {
            assert!(
                ![
                    "login",
                    "logout",
                    "development",
                    "core",
                    "upload",
                    "update",
                    "delete",
                    "ssh",
                    "deploy",
                    "enable",
                    "disable",
                    "trust",
                ]
                .contains(w),
                "{w}"
            );
        }
    }
    let create = find("dev_sessions_create").unwrap().listing();
    assert_eq!(create["annotations"]["idempotentHint"], json!(false));
    assert_eq!(create["annotations"]["destructiveHint"], json!(false));
    let stop = find("dev_sessions_stop").unwrap().listing();
    assert_eq!(stop["annotations"]["idempotentHint"], json!(true));
    assert_eq!(stop["annotations"]["destructiveHint"], json!(true));
    // a start pins the cards' epochs in the console and sends the cards nothing; a repeat answers the active session
    // unchanged: a write, not destructive, idempotent, and it never claims to reach a card
    let start = find("dev_sessions_start").unwrap().listing();
    assert_eq!(start["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(start["annotations"]["destructiveHint"], json!(false));
    assert_eq!(start["annotations"]["idempotentHint"], json!(true));
    let text = start["description"].as_str().unwrap();
    assert!(text.starts_with("WRITES. Runs"), "{text}");
    assert!(text.contains("nothing is sent to the cards"), "{text}");
    // a reset or reseed replaces the session's workspace on its cards and drops the session's faults there
    // (console reset_workspace relays dev.workspace.*; the card's workspace() clears the session's faults):
    // destructive, and each call is another generation
    for name in ["dev_sessions_reset", "dev_sessions_reseed"] {
        let l = find(name).unwrap().listing();
        assert_eq!(l["annotations"]["readOnlyHint"], json!(false), "{name}");
        assert_eq!(l["annotations"]["destructiveHint"], json!(true), "{name}");
        assert_eq!(l["annotations"]["idempotentHint"], json!(false), "{name}");
        let text = l["description"].as_str().unwrap();
        assert!(text.starts_with("WRITES. REACHES THE CARDS."), "{text}");
        assert!(
            text.contains("DROPS every fault the session armed"),
            "{text}"
        );
    }
    // each report appends a record, and it destroys nothing
    let report = find("dev_os_actions_report").unwrap().listing();
    assert_eq!(report["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(report["annotations"]["destructiveHint"], json!(false));
    assert_eq!(report["annotations"]["idempotentHint"], json!(false));
    let text = report["description"].as_str().unwrap();
    assert!(text.contains("RECORDS"), "{text}");
    assert!(text.contains("performs nothing on the card"), "{text}");
}

const DG1: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DG2: &str = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const HEX: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const HK: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJ+/01234";

/// A request of `tool` that passes every check; each refusal case changes one member of it.
fn record_ok(tool: &str) -> Value {
    match tool {
        "dev_artifacts_record" => json!({
            "session_id": DS, "artifact_digest": DG1, "package": "nv-stx-agent",
            "target": "aarch64-unknown-linux-gnu", "abi": "nvstx-core-1",
        }),
        "dev_artifacts_show" => json!({"session_id": DS, "artifact_digest": DG1}),
        "dev_bundles_create" => json!({"session_id": DS, "label": "repro-1"}),
        "dev_core_bootstraps_record" => json!({
            "session_id": DS, "host_key_fingerprint": HK, "account": "ubuntu",
            "artifact_digest": DG1, "verification": "not_required_development",
        }),
        "dev_builds_request" => {
            json!({"session_id": DS, "package": "nv-stx-agent", "build_profile": "release"})
        }
        "dev_bundles_show"
        | "dev_core_bootstraps_show"
        | "dev_builds_show"
        | "dev_builds_cancel" => json!({"session_id": DS, "seq": 1}),
        _ => json!({"session_id": DS}),
    }
}

/// `record_ok(tool)` with `key` set to `v`.
fn record_with(tool: &str, key: &str, v: Value) -> Value {
    let mut a = record_ok(tool);
    if let Some(m) = a.as_object_mut() {
        m.insert(key.to_owned(), v);
    }
    a
}

/// The fixtures are the forms they claim to be.
#[test]
fn record_fixtures_have_their_canonical_lengths() {
    assert_eq!((DG1.len(), DG2.len(), HEX.len()), (71, 71, 64));
    assert_eq!(HK.len(), "SHA256:".len() + 43);
}

/// ALLOW: the 13 record tools build exactly the CLI's `console dev artifacts|bundles|core-bootstraps|builds` argv,
/// `--output json` and `--profile` before the console words, the session ID (and a seq or digest) as the positional
/// words and each option's value as the one word after it.
#[test]
fn each_record_tool_builds_its_exact_argv() {
    let pre = ["--output", "json", "console", "dev"];
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "dev_artifacts_record",
            record_ok("dev_artifacts_record"),
            vec![
                "artifacts",
                "record",
                DS,
                "--artifact-digest",
                DG1,
                "--package",
                "nv-stx-agent",
                "--artifact-target",
                "aarch64-unknown-linux-gnu",
                "--abi",
                "nvstx-core-1",
            ],
        ),
        (
            "dev_artifacts_record",
            json!({
                "session_id": DS, "artifact_digest": DG2, "package": "A_b-9", "target": "x86_64-unknown-linux-gnu",
                "abi": "a.b_c", "source_digest": HEX, "symbol_digest": HEX, "build_seq": 4_294_967_295_u64,
            }),
            vec![
                "artifacts",
                "record",
                DS,
                "--artifact-digest",
                DG2,
                "--package",
                "A_b-9",
                "--artifact-target",
                "x86_64-unknown-linux-gnu",
                "--abi",
                "a.b_c",
                "--source-digest",
                HEX,
                "--symbol-digest",
                HEX,
                "--build-seq",
                "4294967295",
            ],
        ),
        (
            "dev_artifacts_list",
            record_ok("dev_artifacts_list"),
            vec!["artifacts", "list", DS],
        ),
        (
            "dev_artifacts_show",
            record_ok("dev_artifacts_show"),
            vec!["artifacts", "show", DS, DG1],
        ),
        (
            "dev_bundles_create",
            record_ok("dev_bundles_create"),
            vec!["bundles", "create", DS, "--bundle-label", "repro-1"],
        ),
        (
            "dev_bundles_create",
            json!({"session_id": DS, "label": "_l", "cards": [ND2, ND1], "artifact_digests": [DG1, DG2]}),
            vec![
                "bundles",
                "create",
                DS,
                "--bundle-label",
                "_l",
                "--bundle-card",
                ND2,
                "--bundle-card",
                ND1,
                "--bundle-artifact",
                DG1,
                "--bundle-artifact",
                DG2,
            ],
        ),
        (
            "dev_bundles_create",
            json!({"session_id": DS, "label": "l", "artifact_digests": []}),
            vec!["bundles", "create", DS, "--bundle-label", "l"],
        ),
        (
            "dev_bundles_list",
            record_ok("dev_bundles_list"),
            vec!["bundles", "list", DS],
        ),
        (
            "dev_bundles_show",
            json!({"session_id": DS, "seq": 4_294_967_295_u64}),
            vec!["bundles", "show", DS, "4294967295"],
        ),
        (
            "dev_core_bootstraps_record",
            record_ok("dev_core_bootstraps_record"),
            vec![
                "core-bootstraps",
                "record",
                DS,
                "--host-key",
                HK,
                "--bootstrap-account",
                "ubuntu",
                "--bootstrap-artifact",
                DG1,
                "--verification",
                "not_required_development",
            ],
        ),
        (
            "dev_core_bootstraps_record",
            json!({
                "session_id": DS, "host_key_fingerprint": HK, "account": "_a-1", "artifact_digest": DG2,
                "verification": "verified", "trust_anchors": ["nv-root.2026", "_b"],
            }),
            vec![
                "core-bootstraps",
                "record",
                DS,
                "--host-key",
                HK,
                "--bootstrap-account",
                "_a-1",
                "--bootstrap-artifact",
                DG2,
                "--verification",
                "verified",
                "--trust-anchor",
                "nv-root.2026",
                "--trust-anchor",
                "_b",
            ],
        ),
        (
            "dev_core_bootstraps_list",
            record_ok("dev_core_bootstraps_list"),
            vec!["core-bootstraps", "list", DS],
        ),
        (
            "dev_core_bootstraps_show",
            json!({"session_id": DS, "seq": 7}),
            vec!["core-bootstraps", "show", DS, "7"],
        ),
        (
            "dev_builds_request",
            record_ok("dev_builds_request"),
            vec![
                "builds",
                "request",
                DS,
                "--build-package",
                "nv-stx-agent",
                "--build-profile",
                "release",
            ],
        ),
        (
            "dev_builds_request",
            json!({"session_id": DS, "package": "p", "build_profile": "dev"}),
            vec![
                "builds",
                "request",
                DS,
                "--build-package",
                "p",
                "--build-profile",
                "dev",
            ],
        ),
        (
            "dev_builds_list",
            record_ok("dev_builds_list"),
            vec!["builds", "list", DS],
        ),
        (
            "dev_builds_show",
            json!({"session_id": DS, "seq": 12}),
            vec!["builds", "show", DS, "12"],
        ),
        (
            "dev_builds_cancel",
            record_ok("dev_builds_cancel"),
            vec!["builds", "cancel", DS, "1"],
        ),
    ];
    for (name, args, words) in &cases {
        let want: Vec<&str> = pre.iter().chain(words).copied().collect();
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, want, "{name} {args}");
        assert_eq!(wait, None, "{name}");
    }
    // with a profile, `--profile` comes before the console words for every tool
    for name in &NAMES[11..24] {
        let (argv, _) = find(name)
            .unwrap()
            .argv(Some(&record_with(name, "profile", json!("pdk"))))
            .unwrap();
        assert_eq!(
            argv[..6],
            ["--output", "json", "--profile", "pdk", "console", "dev"],
            "{name}"
        );
    }
    // every name served here has an exact-argv case above
    for name in &NAMES[11..24] {
        assert!(cases.iter().any(|(n, _, _)| n == name), "{name}");
    }
}

/// The bounds themselves pass: 16 bundle cards, 64-byte labels and names, 8 trust anchors, and as many artifact digests
/// as fit the console's 16 KiB body; one more digest than fits is refused, before anything runs.
#[test]
fn record_tool_bounds_pass_and_the_bundle_body_bound_binds() {
    let cards: Vec<String> = (1..=16).map(|n| format!("nd_{n:026}")).collect();
    let digests =
        |n: usize| -> Vec<String> { (0..n).map(|i| format!("sha256:{i:064x}")).collect() };
    let t = find("dev_bundles_create").unwrap();
    let body = |label: &str, cards: &[String], d: &[String]| {
        json!({"label": label, "cards": cards, "artifact_digests": d})
            .to_string()
            .len()
    };
    // the largest digest count whose body fits, by the same measure the CLI uses
    let label = "l".repeat(64);
    let fit = (0..=256)
        .take_while(|n| body(&label, &cards, &digests(*n)) <= 16 * 1024)
        .count()
        - 1;
    assert!((200..256).contains(&fit), "{fit}");
    let (argv, _) = t
        .argv(Some(&json!({"session_id": DS, "label": label, "cards": cards, "artifact_digests": digests(fit)})))
        .unwrap();
    assert_eq!(argv.iter().filter(|a| *a == "--bundle-card").count(), 16);
    assert_eq!(
        argv.iter().filter(|a| *a == "--bundle-artifact").count(),
        fit
    );
    assert!(
        t.argv(Some(&json!({"session_id": DS, "label": label, "cards": cards, "artifact_digests": digests(fit + 1)})))
            .is_err()
    );
    // without cards the body is shorter, but 256 digests still exceed it, and 257 exceed the count bound
    assert!(
        t.argv(Some(
            &json!({"session_id": DS, "label": "l", "artifact_digests": digests(256)})
        ))
        .is_err()
    );
    assert!(
        t.argv(Some(
            &json!({"session_id": DS, "label": "l", "artifact_digests": digests(257)})
        ))
        .is_err()
    );
    let anchors: Vec<String> = (0..8).map(|n| format!("{n}{}", "a".repeat(63))).collect();
    let (argv, _) = find("dev_core_bootstraps_record")
        .unwrap()
        .argv(Some(&json!({
            "session_id": DS, "host_key_fingerprint": HK, "account": format!("a{}", "b".repeat(31)),
            "artifact_digest": DG1, "verification": "verified", "trust_anchors": anchors,
        })))
        .unwrap();
    assert_eq!(argv.iter().filter(|a| *a == "--trust-anchor").count(), 8);
    let (argv, _) = find("dev_artifacts_record")
        .unwrap()
        .argv(Some(&json!({
            "session_id": DS, "artifact_digest": DG1, "package": format!("P{}", "-".repeat(63)),
            "target": "t".repeat(64), "abi": ".".repeat(64), "build_seq": 1,
        })))
        .unwrap();
    assert_eq!(argv.last().map(String::as_str), Some("1"));
}

/// Every value the record tools pass is one word that cannot start with `-`: after the six fixed words come the
/// positional words, then options and values alternating, each option the CLI's own and each value not `-`-led.
#[test]
fn no_record_tool_value_can_be_an_option() {
    let flags = [
        "--artifact-digest",
        "--package",
        "--artifact-target",
        "--abi",
        "--source-digest",
        "--symbol-digest",
        "--build-seq",
        "--bundle-label",
        "--bundle-card",
        "--bundle-artifact",
        "--host-key",
        "--bootstrap-account",
        "--bootstrap-artifact",
        "--verification",
        "--trust-anchor",
        "--build-package",
        "--build-profile",
    ];
    let full: Vec<(&str, Value, usize)> = vec![
        (
            "dev_artifacts_record",
            json!({
                "session_id": DS, "artifact_digest": DG1, "package": "p", "target": "_t", "abi": ".a",
                "source_digest": HEX, "symbol_digest": HEX, "build_seq": 9,
            }),
            1,
        ),
        ("dev_artifacts_show", record_ok("dev_artifacts_show"), 2),
        (
            "dev_bundles_create",
            json!({"session_id": DS, "label": ".l-", "cards": [ND1], "artifact_digests": [DG1]}),
            1,
        ),
        (
            "dev_core_bootstraps_record",
            json!({
                "session_id": DS, "host_key_fingerprint": HK, "account": "_", "artifact_digest": DG1,
                "verification": "verified", "trust_anchors": ["_x", ".y"],
            }),
            1,
        ),
        ("dev_builds_request", record_ok("dev_builds_request"), 1),
        ("dev_bundles_show", record_ok("dev_bundles_show"), 2),
        (
            "dev_core_bootstraps_show",
            record_ok("dev_core_bootstraps_show"),
            2,
        ),
        ("dev_builds_show", record_ok("dev_builds_show"), 2),
        ("dev_builds_cancel", record_ok("dev_builds_cancel"), 2),
        ("dev_artifacts_list", record_ok("dev_artifacts_list"), 1),
        ("dev_bundles_list", record_ok("dev_bundles_list"), 1),
        (
            "dev_core_bootstraps_list",
            record_ok("dev_core_bootstraps_list"),
            1,
        ),
        ("dev_builds_list", record_ok("dev_builds_list"), 1),
    ];
    assert_eq!(full.len(), 13);
    for (name, args, positional) in &full {
        let (argv, _) = find(name).unwrap().argv(Some(args)).unwrap();
        let tail = &argv[6..];
        assert_eq!(tail[0], DS, "{name}");
        for w in &tail[..*positional] {
            assert!(!w.starts_with('-'), "{name} {w}");
        }
        let opts = &tail[*positional..];
        assert_eq!(opts.len() % 2, 0, "{name} {argv:?}");
        for pair in opts.chunks(2) {
            assert!(flags.contains(&pair[0].as_str()), "{name} {pair:?}");
            assert!(!pair[1].starts_with('-'), "{name} {pair:?}");
        }
    }
}

/// DENY: per tool, every bound of the CLI, each case one change to a request that passes: bad session IDs, seqs,
/// digests, packages, targets, ABIs, labels, cards, host keys, accounts, verification values with or without anchors,
/// build profiles, and properties the tool does not take; each required member missing. Paired with `record_ok`.
#[test]
fn bad_record_tool_arguments_are_refused() {
    let bad_ds = [
        json!("-ds_0123456789abcdefghjkmnpqrs"),
        json!("--build-seq"),
        json!(format!("{DS}/../../v1/system")),
        json!(format!("{DS}/builds")),
        json!("ds_0123456789abcdefghjkmnpqr"),
        json!("DS_0123456789abcdefghjkmnpqrs"),
        json!("ds_00000000000000000000000000"),
        json!(ND1),
        json!(1),
        json!(null),
    ];
    let bad_seq = [
        json!(0),
        json!(-1),
        json!(4_294_967_296_u64),
        json!(1.5),
        json!(1.0),
        json!("1"),
        json!("01"),
        json!("-1"),
        json!([1]),
        json!(null),
    ];
    let bad_digest = [
        json!(""),
        json!("sha256:"),
        json!(&DG1[..70]),
        json!(format!("{DG1}0")),
        json!(DG1.to_uppercase()),
        json!(DG1.replace("sha256:", "SHA256:")),
        json!(DG1.replace("sha256:", "sha512:")),
        json!(format!("-{DG1}")),
        json!(format!("{DG1}/x")),
        json!(format!("sha256:{}g", &HEX[..63])),
        json!(HEX),
        json!([DG1]),
        json!(1),
        json!(null),
    ];
    let bad_hex = [
        json!(""),
        json!(&HEX[..63]),
        json!(format!("{HEX}0")),
        json!(HEX.to_uppercase()),
        json!(DG1),
        json!(format!("-{}", &HEX[1..])),
        json!(1),
        json!(null),
    ];
    let bad_package = [
        json!(""),
        json!("p".repeat(65)),
        json!("-p"),
        json!("--package"),
        json!("_p"),
        json!("9p"),
        json!("p.q"),
        json!("p q"),
        json!("p/q"),
        json!("é"),
        json!(1),
        json!(null),
    ];
    let bad_name = [
        json!(""),
        json!("n".repeat(65)),
        json!("-n"),
        json!("--abi"),
        json!("N"),
        json!("a b"),
        json!("a/b"),
        json!("a,b"),
        json!("é"),
        json!(1),
        json!(null),
    ];
    let mut cases: Vec<(&str, &str, Value)> = Vec::new();
    let mut add = |tool: &'static str, key: &'static str, vs: &[Value]| {
        for v in vs {
            cases.push((tool, key, v.clone()));
        }
    };
    for tool in NAMES[11..24].iter().copied() {
        add(tool, "session_id", &bad_ds);
        // a property no tool takes, and the other tools' members
        add(tool, "evil", &[json!(true)]);
        add(tool, "token", &[json!("t")]);
        add(tool, "password", &[json!("p")]);
        add(tool, "private_key", &[json!("k")]);
    }
    for tool in [
        "dev_bundles_show",
        "dev_core_bootstraps_show",
        "dev_builds_show",
        "dev_builds_cancel",
    ] {
        add(tool, "seq", &bad_seq);
        add(tool, "artifact_digest", &[json!(DG1)]);
    }
    for tool in [
        "dev_artifacts_list",
        "dev_bundles_list",
        "dev_core_bootstraps_list",
        "dev_builds_list",
    ] {
        add(tool, "seq", &[json!(1)]);
        add(tool, "artifact_digest", &[json!(DG1)]);
    }
    add("dev_artifacts_show", "artifact_digest", &bad_digest);
    add("dev_artifacts_show", "seq", &[json!(1)]);
    // artifacts record
    let ar = "dev_artifacts_record";
    add(ar, "artifact_digest", &bad_digest);
    add(ar, "package", &bad_package);
    add(ar, "target", &bad_name);
    add(ar, "abi", &bad_name);
    add(ar, "source_digest", &bad_hex);
    add(ar, "symbol_digest", &bad_hex);
    add(ar, "build_seq", &bad_seq);
    add(ar, "artifact_target", &[json!("t")]);
    add(ar, "seq", &[json!(1)]);
    // bundles create
    let seventeen: Vec<String> = (1..=17).map(|n| format!("nd_{n:026}")).collect();
    let bc = "dev_bundles_create";
    add(bc, "label", &bad_name);
    add(
        bc,
        "cards",
        &[
            json!([]),
            json!(seventeen),
            json!([ND1, ND1]),
            json!(["nd_0000000000000000000000000"]),
            json!(["-nd_00000000000000000000000001"]),
            json!(["--bundle-card"]),
            json!([DS]),
            json!(ND1),
            json!([1]),
            json!(null),
        ],
    );
    add(
        bc,
        "artifact_digests",
        &[
            json!([DG1, DG1]),
            json!([DG1.to_uppercase()]),
            json!([format!("-{DG1}")]),
            json!(["--bundle-artifact"]),
            json!([HEX]),
            json!(DG1),
            json!([1]),
            json!(null),
        ],
    );
    add(bc, "card", &[json!(ND1)]);
    add(bc, "bundle_label", &[json!("l")]);
    // core-bootstraps record
    let cb = "dev_core_bootstraps_record";
    add(
        cb,
        "host_key_fingerprint",
        &[
            json!(""),
            json!(&HK[..HK.len() - 1]),
            json!(format!("{HK}A")),
            json!(format!("{HK}=")),
            json!(HK.replace("SHA256:", "sha256:")),
            json!(HK.replace("SHA256:", "MD5:")),
            json!(HK.replace('+', "-")),
            json!(HK.replace('/', "_")),
            json!(format!("-{HK}")),
            json!("--host-key"),
            json!(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
            ),
            json!(1),
            json!(null),
        ],
    );
    add(
        cb,
        "account",
        &[
            json!(""),
            json!("a".repeat(33)),
            json!("-a"),
            json!("--bootstrap-account"),
            json!("9a"),
            json!("Root"),
            json!("a.b"),
            json!("a b"),
            json!("a@b"),
            json!(1),
            json!(null),
        ],
    );
    add(cb, "artifact_digest", &bad_digest);
    add(
        cb,
        "verification",
        &[
            json!(""),
            json!("Verified"),
            json!("none"),
            json!("not_required"),
            json!("-verified"),
            json!(["verified"]),
            json!(1),
            json!(null),
        ],
    );
    // a development core takes no anchors (every anchor case below is refused for it, valid ones included)
    add(
        cb,
        "trust_anchors",
        &[
            json!(["nv-root"]),
            json!(["a", "a"]),
            json!(["-a"]),
            json!("nv-root"),
            json!([1]),
            json!(null),
        ],
    );
    for key in [
        "key",
        "ssh_key",
        "secret",
        "host_key",
        "bootstrap_account",
        "binding",
    ] {
        add(cb, key, &[json!("x")]);
    }
    // builds request
    let br = "dev_builds_request";
    add(br, "package", &bad_package);
    add(
        br,
        "build_profile",
        &[
            json!(""),
            json!("Dev"),
            json!("debug"),
            json!("test"),
            json!("--release"),
            json!(["dev"]),
            json!(1),
            json!(null),
        ],
    );
    add(br, "build_package", &[json!("p")]);
    for (tool, key, v) in &cases {
        assert!(
            find(tool)
                .unwrap()
                .argv(Some(&record_with(tool, key, v.clone())))
                .is_err(),
            "{tool} {key} {v}"
        );
    }
    // a verified core needs 1 to 8 distinct, well-formed anchors
    let verified = |anchors: Value| {
        let mut a = record_with(cb, "verification", json!("verified"));
        a.as_object_mut()
            .unwrap()
            .insert("trust_anchors".to_owned(), anchors);
        a
    };
    let nine: Vec<String> = (0..9).map(|n| format!("a{n}")).collect();
    for anchors in [
        json!([]),
        json!(nine),
        json!(["a", "a"]),
        json!([""]),
        json!(["a".repeat(65)]),
        json!(["-a"]),
        json!(["--trust-anchor"]),
        json!(["A"]),
        json!(["a b"]),
        json!([1]),
    ] {
        assert!(
            find(cb)
                .unwrap()
                .argv(Some(&verified(anchors.clone())))
                .is_err(),
            "{anchors}"
        );
    }
    let mut no_anchors = record_with(cb, "verification", json!("verified"));
    no_anchors.as_object_mut().unwrap().remove("trust_anchors");
    assert!(find(cb).unwrap().argv(Some(&no_anchors)).is_err());
    assert!(
        find(cb)
            .unwrap()
            .argv(Some(&verified(json!(["a"]))))
            .is_ok()
    );
    // each required member missing
    for tool in &NAMES[11..24] {
        let ok = record_ok(tool);
        assert!(find(tool).unwrap().argv(Some(&ok)).is_ok(), "{tool}");
        for key in ok.as_object().unwrap().keys() {
            let mut a = ok.clone();
            a.as_object_mut().unwrap().remove(key);
            assert!(
                find(tool).unwrap().argv(Some(&a)).is_err(),
                "{tool} without {key}"
            );
        }
        assert!(find(tool).unwrap().argv(None).is_err(), "{tool}");
        assert!(
            find(tool).unwrap().argv(Some(&json!([DS]))).is_err(),
            "{tool}"
        );
    }
}

/// The record tools' annotations and descriptions: `dev_artifacts_record` is idempotent (a repeated digest answers
/// the first record and writes nothing); the bundle, core-bootstrap and build-request writes each record another, so
/// they are not; `dev_builds_cancel` is destructive and idempotent. Every record write says it only RECORDS, and
/// `dev_core_bootstraps_record` takes no credential-named property.
#[test]
fn record_tool_annotations_and_descriptions() {
    let hints = |n: &str| {
        let l = find(n).unwrap().listing();
        let a = &l["annotations"];
        (
            a["readOnlyHint"].as_bool().unwrap(),
            a["destructiveHint"].as_bool().unwrap(),
            a["idempotentHint"].as_bool().unwrap(),
        )
    };
    assert_eq!(hints("dev_artifacts_record"), (false, false, true));
    for n in [
        "dev_bundles_create",
        "dev_core_bootstraps_record",
        "dev_builds_request",
    ] {
        assert_eq!(hints(n), (false, false, false), "{n}");
    }
    assert_eq!(hints("dev_builds_cancel"), (false, true, true));
    for n in &NAMES[11..24] {
        if !WRITERS.contains(n) {
            assert_eq!(hints(n), (true, false, true), "{n}");
        }
    }
    for n in [
        "dev_artifacts_record",
        "dev_bundles_create",
        "dev_core_bootstraps_record",
        "dev_builds_request",
    ] {
        let l = find(n).unwrap().listing();
        let text = l["description"].as_str().unwrap();
        assert!(text.starts_with("WRITES."), "{n}");
        assert!(text.contains("RECORDS"), "{n}: {text}");
        assert!(text.contains("touches no card"), "{n}: {text}");
    }
    let cb = find("dev_core_bootstraps_record").unwrap().listing();
    assert!(
        cb["description"]
            .as_str()
            .unwrap()
            .contains("no key, password or token argument exists")
    );
    let props: Vec<&String> = cb["inputSchema"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(props.len(), 7, "{props:?}");
    for p in props {
        for word in [
            "password",
            "token",
            "secret",
            "private",
            "credential",
            "passphrase",
        ] {
            assert!(!p.contains(word), "{p}");
        }
        assert!(!p.contains("key") || p == "host_key_fingerprint", "{p}");
    }
}

/// The four `console dev runs` tools, in `tools/list` order.
const RUN_TOOLS: [&str; 4] = [
    "dev_runs_submit",
    "dev_runs_list",
    "dev_runs_show",
    "dev_runs_cancel",
];

/// A request of `tool` that passes every check; each refusal case changes one member of it.
fn run_ok(tool: &str) -> Value {
    match tool {
        "dev_runs_submit" => json!({"session_id": DS, "scenario": "m0/put-get", "seed": 42}),
        "dev_runs_show" | "dev_runs_cancel" => json!({"session_id": DS, "seq": 1}),
        _ => json!({"session_id": DS}),
    }
}

/// `run_ok(tool)` with `key` set to `v`.
fn run_with(tool: &str, key: &str, v: Value) -> Value {
    let mut a = run_ok(tool);
    if let Some(m) = a.as_object_mut() {
        m.insert(key.to_owned(), v);
    }
    a
}

/// ALLOW: the four runs tools build exactly the fixed grammar's `console dev runs` argv: `--output json` and
/// `--profile` before the console words, the session ID (and a seq) as the positional words, then `--scenario`,
/// `--seed`, each `--run-card`, `--heartbeat`, `--heartbeat-timeout` and `--run-cap`, each value as the one word after
/// its option, and an absent optional member sends no option at all.
#[test]
fn each_runs_tool_builds_its_exact_argv() {
    let pre = ["--output", "json", "console", "dev", "runs"];
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "dev_runs_submit",
            run_ok("dev_runs_submit"),
            vec!["submit", DS, "--scenario", "m0/put-get", "--seed", "42"],
        ),
        (
            "dev_runs_submit",
            json!({
                "session_id": DS, "scenario": "_c.1/n_a-me.2", "seed": u64::MAX, "cards": [ND2, ND1],
                "heartbeat": "session", "heartbeat_timeout_s": 1800, "run_cap_s": 1,
            }),
            vec![
                "submit",
                DS,
                "--scenario",
                "_c.1/n_a-me.2",
                "--seed",
                "18446744073709551615",
                "--run-card",
                ND2,
                "--run-card",
                ND1,
                "--heartbeat",
                "session",
                "--heartbeat-timeout",
                "1800",
                "--run-cap",
                "1",
            ],
        ),
        (
            "dev_runs_submit",
            json!({"session_id": DS, "scenario": "0/9", "seed": 0, "heartbeat": "driver"}),
            vec![
                "submit",
                DS,
                "--scenario",
                "0/9",
                "--seed",
                "0",
                "--heartbeat",
                "driver",
            ],
        ),
        (
            "dev_runs_submit",
            json!({
                "session_id": DS, "scenario": "a/b", "seed": 7, "cards": [ND1], "heartbeat_timeout_s": 1,
                "run_cap_s": 1800,
            }),
            vec![
                "submit",
                DS,
                "--scenario",
                "a/b",
                "--seed",
                "7",
                "--run-card",
                ND1,
                "--heartbeat-timeout",
                "1",
                "--run-cap",
                "1800",
            ],
        ),
        ("dev_runs_list", run_ok("dev_runs_list"), vec!["list", DS]),
        (
            "dev_runs_show",
            json!({"session_id": DS, "seq": 4_294_967_295_u64}),
            vec!["show", DS, "4294967295"],
        ),
        (
            "dev_runs_cancel",
            run_ok("dev_runs_cancel"),
            vec!["cancel", DS, "1"],
        ),
    ];
    for (name, args, words) in &cases {
        let want: Vec<&str> = pre.iter().chain(words).copied().collect();
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, want, "{name} {args}");
        assert_eq!(wait, None, "{name}");
    }
    // with a profile, `--profile` comes before the console words for every tool
    for name in RUN_TOOLS {
        let (argv, _) = find(name)
            .unwrap()
            .argv(Some(&run_with(name, "profile", json!("pdk"))))
            .unwrap();
        assert_eq!(
            argv[..7],
            [
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "runs"
            ],
            "{name}"
        );
    }
    // every runs tool has an exact-argv case above, and they are served after the builds tools
    assert_eq!(NAMES[24..28], RUN_TOOLS);
    for name in RUN_TOOLS {
        assert!(cases.iter().any(|(n, _, _)| *n == name), "{name}");
    }
}

/// The bounds themselves pass: a 128-byte scenario, 16 cards, seed 0 and u64::MAX, and 1 and 1800 s; one past each
/// is refused, before anything runs.
#[test]
fn runs_tool_bounds_pass_and_one_past_is_refused() {
    let t = find("dev_runs_submit").unwrap();
    let sixteen: Vec<String> = (1..=16).map(|n| format!("nd_{n:026}")).collect();
    let seventeen: Vec<String> = (1..=17).map(|n| format!("nd_{n:026}")).collect();
    let s128 = format!("{}/{}", "c".repeat(63), "n".repeat(64));
    let s129 = format!("{}/{}", "c".repeat(64), "n".repeat(64));
    assert_eq!((s128.len(), s129.len()), (128, 129));
    let full = |scenario: &str, cards: &[String], t_s: u64, cap: u64| {
        json!({
            "session_id": DS, "scenario": scenario, "seed": 1, "cards": cards,
            "heartbeat_timeout_s": t_s, "run_cap_s": cap,
        })
    };
    let (argv, _) = t.argv(Some(&full(&s128, &sixteen, 1800, 1800))).unwrap();
    assert_eq!(argv.iter().filter(|a| *a == "--run-card").count(), 16);
    assert!(argv.contains(&s128));
    assert!(t.argv(Some(&full(&s129, &sixteen, 1, 1))).is_err());
    assert!(t.argv(Some(&full(&s128, &seventeen, 1, 1))).is_err());
    assert!(t.argv(Some(&full(&s128, &sixteen, 1801, 1))).is_err());
    assert!(t.argv(Some(&full(&s128, &sixteen, 1, 1801))).is_err());
    assert!(t.argv(Some(&full(&s128, &sixteen, 0, 1))).is_err());
    assert!(t.argv(Some(&full(&s128, &sixteen, 1, 0))).is_err());
    for seed in [json!(0), json!(1), json!(u64::MAX)] {
        let (argv, _) = t
            .argv(Some(&run_with("dev_runs_submit", "seed", seed.clone())))
            .unwrap();
        assert_eq!(argv[9..], ["--seed".to_owned(), seed.to_string()], "{seed}");
    }
}

/// The scenario check is the grammar's and the console's `valid_scenario`: `<code>/<name>`, 1-128 of `[a-z0-9._/-]`,
/// exactly one `/`, neither part empty nor starting with `.` or `-`.
#[test]
fn scenario_paths_follow_the_grammar() {
    for ok in [
        "a/b",
        "0/9",
        "_/_",
        "m0/put-get",
        "c.1/n_a-me.2",
        "a-/b.",
        "a../b..",
    ] {
        assert!(valid_scenario(ok), "{ok}");
    }
    for bad in [
        "", "a", "/", "/a", "a/", "a/b/c", "a//b", ".a/b", "a/.b", "../b", "a/..", "-a/b", "a/-b",
        "--seed/b", "A/b", "a/B", "a b/c", "a/b c", "a\\b", "a/b\n", "a/b;c", "é/b",
    ] {
        assert!(!valid_scenario(bad), "{bad:?}");
    }
}

/// Every value the runs tools pass is one word, with no whitespace, that cannot start with `-`: after the six fixed
/// words come the positional words, then options and values alternating, each option the grammar's own and each value
/// not `-`-led.
#[test]
fn no_runs_tool_value_can_be_an_option() {
    let flags = [
        "--scenario",
        "--seed",
        "--run-card",
        "--heartbeat",
        "--heartbeat-timeout",
        "--run-cap",
    ];
    let full: Vec<(&str, Value, usize)> = vec![
        (
            "dev_runs_submit",
            json!({
                "session_id": DS, "scenario": "_a/_b", "seed": 0, "cards": [ND1, ND2], "heartbeat": "driver",
                "heartbeat_timeout_s": 15, "run_cap_s": 600,
            }),
            1,
        ),
        ("dev_runs_list", run_ok("dev_runs_list"), 1),
        ("dev_runs_show", run_ok("dev_runs_show"), 2),
        ("dev_runs_cancel", run_ok("dev_runs_cancel"), 2),
    ];
    for (name, args, positional) in &full {
        let (argv, _) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv[4], "runs", "{name}");
        for w in &argv {
            assert!(
                !w.is_empty() && !w.contains(char::is_whitespace),
                "{name} {w:?}"
            );
        }
        let tail = &argv[6..];
        assert_eq!(tail[0], DS, "{name}");
        for w in &tail[..*positional] {
            assert!(!w.starts_with('-'), "{name} {w}");
        }
        let opts = &tail[*positional..];
        assert_eq!(opts.len() % 2, 0, "{name} {argv:?}");
        for pair in opts.chunks(2) {
            assert!(flags.contains(&pair[0].as_str()), "{name} {pair:?}");
            assert!(!pair[1].starts_with('-'), "{name} {pair:?}");
        }
    }
}

/// DENY: per runs tool, every bound of the grammar, each case one change to a request that passes: a leading `-` in
/// every string argument, bad session IDs, scenarios, seeds (floats, strings, negatives, past u64::MAX), cards,
/// heartbeat sources, timeouts and seqs, the other verbs' members and properties the tool does not take; each required
/// member missing. Paired with `run_ok`.
#[test]
fn bad_runs_tool_arguments_are_refused() {
    let bad_ds = [
        json!("-ds_0123456789abcdefghjkmnpqrs"),
        json!("--seed"),
        json!(format!("{DS}/../../v1/system")),
        json!(format!("{DS}/runs")),
        json!("ds_0123456789abcdefghjkmnpqr"),
        json!(ND1),
        json!(1),
        json!(null),
    ];
    let bad_seq = [
        json!(0),
        json!(-1),
        json!(4_294_967_296_u64),
        json!(1.5),
        json!(1.0),
        json!("1"),
        json!("-1"),
        json!([1]),
        json!(null),
    ];
    let bad_seconds = [
        json!(0),
        json!(1801),
        json!(-1),
        json!(1.5),
        json!(15.0),
        json!("15"),
        json!("-15"),
        json!(null),
    ];
    let mut cases: Vec<(&str, &str, Value)> = Vec::new();
    let mut add = |tool: &'static str, key: &'static str, vs: &[Value]| {
        for v in vs {
            cases.push((tool, key, v.clone()));
        }
    };
    for tool in RUN_TOOLS {
        add(tool, "session_id", &bad_ds);
        add(tool, "profile", &[json!("-p"), json!("--endpoint=x")]);
        add(tool, "evil", &[json!(true)]);
        add(tool, "token", &[json!("t")]);
        // the builds verbs' members
        add(tool, "package", &[json!("p")]);
        add(tool, "build_profile", &[json!("dev")]);
    }
    for tool in ["dev_runs_show", "dev_runs_cancel"] {
        add(tool, "seq", &bad_seq);
        add(tool, "scenario", &[json!("a/b")]);
        add(tool, "seed", &[json!(1)]);
    }
    add("dev_runs_list", "seq", &[json!(1)]);
    add("dev_runs_list", "scenario", &[json!("a/b")]);
    let rs = "dev_runs_submit";
    add(
        rs,
        "scenario",
        &[
            json!(""),
            json!("a"),
            json!("-a/b"),
            json!("--scenario"),
            json!("a/-b"),
            json!(".a/b"),
            json!("a/b/c"),
            json!("A/b"),
            json!(format!("{}/b", "a".repeat(127))),
            json!(["a/b"]),
            json!(1),
            json!(null),
        ],
    );
    add(
        rs,
        "seed",
        &[
            json!(-1),
            json!(-9_223_372_036_854_775_808_i64),
            json!(1.5),
            json!(1.0),
            json!(0.0),
            json!(18_446_744_073_709_551_616.0_f64),
            json!("1"),
            json!("-1"),
            json!("01"),
            json!([1]),
            json!(true),
            json!(null),
        ],
    );
    let seventeen: Vec<String> = (1..=17).map(|n| format!("nd_{n:026}")).collect();
    add(
        rs,
        "cards",
        &[
            json!([]),
            json!(seventeen),
            json!([ND1, ND1]),
            json!(["nd_0000000000000000000000000"]),
            json!(["-nd_00000000000000000000000001"]),
            json!(["--run-card"]),
            json!([DS]),
            json!(ND1),
            json!([1]),
            json!(null),
        ],
    );
    add(
        rs,
        "heartbeat",
        &[
            json!(""),
            json!("Driver"),
            json!("-driver"),
            json!("--heartbeat"),
            json!("card"),
            json!(["driver"]),
            json!(1),
            json!(null),
        ],
    );
    add(rs, "heartbeat_timeout_s", &bad_seconds);
    add(rs, "run_cap_s", &bad_seconds);
    // the grammar's option names and the console's body names are not this tool's members
    for key in [
        "run_card",
        "heartbeat_timeout",
        "run_cap",
        "timeout_s",
        "source",
        "seq",
        "card",
    ] {
        add(rs, key, &[json!(1)]);
    }
    for (tool, key, v) in &cases {
        assert!(
            find(tool)
                .unwrap()
                .argv(Some(&run_with(tool, key, v.clone())))
                .is_err(),
            "{tool} {key} {v}"
        );
    }
    // each required member missing
    for tool in RUN_TOOLS {
        let ok = run_ok(tool);
        assert!(find(tool).unwrap().argv(Some(&ok)).is_ok(), "{tool}");
        for key in ok.as_object().unwrap().keys() {
            let mut a = ok.clone();
            a.as_object_mut().unwrap().remove(key);
            assert!(
                find(tool).unwrap().argv(Some(&a)).is_err(),
                "{tool} without {key}"
            );
        }
        assert!(find(tool).unwrap().argv(None).is_err(), "{tool}");
        assert!(
            find(tool).unwrap().argv(Some(&json!([DS]))).is_err(),
            "{tool}"
        );
    }
}

/// The runs tools' annotations and descriptions: `dev_runs_submit` writes and is not idempotent (each call records
/// another run), says it only RECORDS a run request for the off-card runner and runs nothing; `dev_runs_cancel` is
/// destructive and idempotent, like `dev_builds_cancel`; list and show are read-only.
#[test]
fn runs_tool_annotations_and_descriptions() {
    let hints = |n: &str| {
        let l = find(n).unwrap().listing();
        let a = &l["annotations"];
        (
            a["readOnlyHint"].as_bool().unwrap(),
            a["destructiveHint"].as_bool().unwrap(),
            a["idempotentHint"].as_bool().unwrap(),
        )
    };
    assert_eq!(hints("dev_runs_submit"), (false, false, false));
    assert_eq!(hints("dev_runs_list"), (true, false, true));
    assert_eq!(hints("dev_runs_show"), (true, false, true));
    assert_eq!(hints("dev_runs_cancel"), (false, true, true));
    assert_eq!(hints("dev_runs_cancel"), hints("dev_builds_cancel"));
    assert!(find("dev_runs_submit").unwrap().writes());
    assert!(find("dev_runs_cancel").unwrap().writes());
    assert!(!find("dev_runs_list").unwrap().writes());
    assert!(!find("dev_runs_show").unwrap().writes());
    let submit = find("dev_runs_submit").unwrap().listing();
    let text = submit["description"].as_str().unwrap();
    assert!(text.starts_with("WRITES."), "{text}");
    for needle in [
        "RECORDS a run request",
        "for the off-card runner",
        "runs nothing",
        "touches no card",
        "Each call records another run",
        "outcome_unknown (exit 12)",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let cancel = find("dev_runs_cancel").unwrap().listing();
    let text = cancel["description"].as_str().unwrap();
    assert!(text.starts_with("WRITES."), "{text}");
    assert!(text.contains("conflict (exit 6)"), "{text}");
    for n in ["dev_runs_list", "dev_runs_show"] {
        let l = find(n).unwrap().listing();
        assert!(
            !l["description"].as_str().unwrap().starts_with("WRITES."),
            "{n}"
        );
    }
}

/// The four `console dev faults` tools, in `tools/list` order.
const FAULT_TOOLS: [&str; 4] = [
    "dev_faults_create",
    "dev_faults_list",
    "dev_faults_show",
    "dev_faults_remove",
];

/// A request of `tool` that passes every check; each refusal case changes one member of it.
fn fault_ok(tool: &str) -> Value {
    match tool {
        "dev_faults_create" => json!({
            "session_id": DS, "failpoint": "io.put.stage", "card": ND1, "service": "nv-stx-storage",
            "action": "delay:5", "trigger": "always", "max_hits": 1, "expires_ms": 60000,
        }),
        "dev_faults_show" | "dev_faults_remove" => json!({"session_id": DS, "seq": 1}),
        _ => json!({"session_id": DS}),
    }
}

/// `fault_ok(tool)` with `key` set to `v`.
fn fault_with(tool: &str, key: &str, v: Value) -> Value {
    let mut a = fault_ok(tool);
    if let Some(m) = a.as_object_mut() {
        m.insert(key.to_owned(), v);
    }
    a
}

/// ALLOW: the four faults tools build exactly the CLI's `console dev faults` argv: `--output json` and `--profile`
/// before the console words, the session ID (and a seq) as the positional words, then `--failpoint`, `--fault-card`,
/// `--fault-service`, `--fault-instance`, `--fault-action`, `--fault-trigger`, `--fault-max-hits`, `--fault-expires`
/// and `--fault-cleanup`, each value as the one word after its option; an absent optional member sends no option.
#[test]
fn each_faults_tool_builds_its_exact_argv() {
    let pre = ["--output", "json", "console", "dev", "faults"];
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "dev_faults_create",
            fault_ok("dev_faults_create"),
            vec![
                "create",
                DS,
                "--failpoint",
                "io.put.stage",
                "--fault-card",
                ND1,
                "--fault-service",
                "nv-stx-storage",
                "--fault-action",
                "delay:5",
                "--fault-trigger",
                "always",
                "--fault-max-hits",
                "1",
                "--fault-expires",
                "60000",
            ],
        ),
        (
            "dev_faults_create",
            json!({
                "session_id": DS, "failpoint": "a1.b_2.c", "card": ND2, "service": "svc@1", "instance": "w.0",
                "action": "error:ERR_INTERNAL", "trigger": "probability:0.000001:18446744073709551615",
                "max_hits": 1_000_000, "expires_ms": 3_600_000, "cleanup": "on_session_stop",
            }),
            vec![
                "create",
                DS,
                "--failpoint",
                "a1.b_2.c",
                "--fault-card",
                ND2,
                "--fault-service",
                "svc@1",
                "--fault-instance",
                "w.0",
                "--fault-action",
                "error:ERR_INTERNAL",
                "--fault-trigger",
                "probability:0.000001:18446744073709551615",
                "--fault-max-hits",
                "1000000",
                "--fault-expires",
                "3600000",
                "--fault-cleanup",
                "on_session_stop",
            ],
        ),
        (
            "dev_faults_list",
            fault_ok("dev_faults_list"),
            vec!["list", DS],
        ),
        (
            "dev_faults_show",
            json!({"session_id": DS, "seq": 4_294_967_295_u64}),
            vec!["show", DS, "4294967295"],
        ),
        (
            "dev_faults_remove",
            fault_ok("dev_faults_remove"),
            vec!["remove", DS, "1"],
        ),
    ];
    for (name, args, words) in &cases {
        let want: Vec<&str> = pre.iter().chain(words).copied().collect();
        let (argv, wait) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv, want, "{name} {args}");
        assert_eq!(wait, None, "{name}");
    }
    for name in FAULT_TOOLS {
        let (argv, _) = find(name)
            .unwrap()
            .argv(Some(&fault_with(name, "profile", json!("pdk"))))
            .unwrap();
        assert_eq!(
            argv[..7],
            [
                "--output",
                "json",
                "--profile",
                "pdk",
                "console",
                "dev",
                "faults"
            ],
            "{name}"
        );
    }
    // every faults tool has an exact-argv case above, and they are the four served before dev_sessions_readiness
    assert_eq!(NAMES[28..32], FAULT_TOOLS);
    for name in FAULT_TOOLS {
        assert!(cases.iter().any(|(n, _, _)| *n == name), "{name}");
    }
}

/// The action and trigger words are the CLI's grammar, with the console's bounds: each bound passes and one past it
/// is refused, and every number is canonical decimal.
#[test]
fn fault_action_and_trigger_words_follow_the_cli_grammar() {
    let code63 = format!("error:E{}", "9".repeat(63));
    let code64 = format!("error:E{}", "9".repeat(64));
    let res64 = format!("exhaust_budget:{}", "r".repeat(64));
    let res65 = format!("exhaust_budget:{}", "r".repeat(65));
    let fp64 = format!("{}.b.c", "a".repeat(64));
    let fp65 = format!("{}.b.c", "a".repeat(65));
    let fp130 = format!("{}.{}.c", "a".repeat(64), "b".repeat(64));
    for ok in [
        "delay:1",
        "delay:60000",
        "error:E",
        "error:ERR_LIMIT_EXCEEDED",
        &code63,
        "exhaust_budget:a",
        "exhaust_budget:-x",
        &res64,
        "reorder:1",
        "reorder:1024",
        "kill_process",
        "drop_connection",
        "withhold_destination",
        "crash",
    ] {
        assert!(valid_action(ok), "{ok}");
    }
    for bad in [
        "",
        "delay",
        "delay:",
        "delay:0",
        "delay:60001",
        "delay:01",
        "delay:+5",
        "delay:-5",
        "error:",
        "error:e",
        "error:1E",
        &code64,
        "exhaust_budget:",
        "exhaust_budget:A",
        &res65,
        "reorder:0",
        "reorder:1025",
        "crash:1",
        "Crash",
        "-crash",
        "--fault-action",
        "kill",
    ] {
        assert!(!valid_action(bad), "{bad:?}");
    }
    for ok in [
        "always",
        "nth:1",
        "nth:1000000",
        "probability:1:0",
        "probability:1.000000:1",
        "probability:0.5:42",
        "probability:0.000001:18446744073709551615",
        "after:1",
        "after:3600000",
    ] {
        assert!(valid_trigger(ok), "{ok}");
    }
    for bad in [
        "",
        "Always",
        "always:1",
        "nth:0",
        "nth:1000001",
        "nth:01",
        "probability:0:1",
        "probability:0.0:1",
        "probability:0.0000001:1",
        "probability:1.1:1",
        "probability:1.:1",
        "probability:.5:1",
        "probability:0.5",
        "probability:0.5:",
        "probability:0.5:01",
        "probability:0.5:-1",
        "probability:0.5:18446744073709551616",
        "after:0",
        "after:3600001",
        "-always",
        "--fault-trigger",
    ] {
        assert!(!valid_trigger(bad), "{bad:?}");
    }
    for ok in ["a.b.c", "io.put.stage", "a1_.b_9.c__", &fp64] {
        assert!(valid_failpoint(ok), "{ok}");
    }
    for bad in [
        "", "a.b", "a.b.c.d", "a..c", "1.b.c", "_a.b.c", "A.b.c", "a.b-c.d", "-a.b.c", &fp65,
        &fp130,
    ] {
        assert!(!valid_failpoint(bad), "{bad:?}");
    }
}

/// The integer bounds pass and one past each is refused: max_hits 1-1000000, expires_ms 1-3600000.
#[test]
fn fault_tool_bounds_pass_and_one_past_is_refused() {
    let t = find("dev_faults_create").unwrap();
    for (k, lo, hi) in [("max_hits", 1, 1_000_000), ("expires_ms", 1, 3_600_000)] {
        for n in [lo, hi] {
            let (argv, _) = t
                .argv(Some(&fault_with("dev_faults_create", k, json!(n))))
                .unwrap();
            assert!(argv.contains(&n.to_string()), "{k} {n}");
        }
        for n in [lo - 1, hi + 1] {
            assert!(
                t.argv(Some(&fault_with("dev_faults_create", k, json!(n))))
                    .is_err(),
                "{k} {n}"
            );
        }
    }
}

/// Every value the faults tools pass is one word, with no whitespace, that cannot start with `-`: after the six fixed
/// words come the positional words, then options and values alternating, each option the CLI's own.
#[test]
fn no_faults_tool_value_can_be_an_option() {
    let flags = [
        "--failpoint",
        "--fault-card",
        "--fault-service",
        "--fault-instance",
        "--fault-action",
        "--fault-trigger",
        "--fault-max-hits",
        "--fault-expires",
        "--fault-cleanup",
    ];
    let full: Vec<(&str, Value, usize)> = vec![
        (
            "dev_faults_create",
            json!({
                "session_id": DS, "failpoint": "a.b.c", "card": ND1, "service": "s", "instance": "i-1",
                "action": "exhaust_budget:-r", "trigger": "nth:3", "max_hits": 2, "expires_ms": 5,
                "cleanup": "auto",
            }),
            1,
        ),
        ("dev_faults_list", fault_ok("dev_faults_list"), 1),
        ("dev_faults_show", fault_ok("dev_faults_show"), 2),
        ("dev_faults_remove", fault_ok("dev_faults_remove"), 2),
    ];
    for (name, args, positional) in &full {
        let (argv, _) = find(name).unwrap().argv(Some(args)).unwrap();
        assert_eq!(argv[4], "faults", "{name}");
        for w in &argv {
            assert!(
                !w.is_empty() && !w.contains(char::is_whitespace),
                "{name} {w:?}"
            );
        }
        let tail = &argv[6..];
        assert_eq!(tail[0], DS, "{name}");
        for w in &tail[..*positional] {
            assert!(!w.starts_with('-'), "{name} {w}");
        }
        let opts = &tail[*positional..];
        assert_eq!(opts.len() % 2, 0, "{name} {argv:?}");
        for pair in opts.chunks(2) {
            assert!(flags.contains(&pair[0].as_str()), "{name} {pair:?}");
            assert!(!pair[1].starts_with('-'), "{name} {pair:?}");
        }
    }
}

/// DENY: per faults tool, every rule of the CLI's checks, each case one change to a request that passes: a leading
/// `-` in every string argument, bad session IDs, failpoints, cards, services, instances, actions, triggers, integer
/// bounds (floats, strings, negatives), cleanups and seqs, the CLI's option names and properties the tool does not
/// take; each required member missing. Paired with `fault_ok`.
#[test]
fn bad_faults_tool_arguments_are_refused() {
    let bad_ds = [
        json!("-ds_0123456789abcdefghjkmnpqrs"),
        json!("--failpoint"),
        json!(format!("{DS}/../../v1/system")),
        json!(format!("{DS}/faults")),
        json!(ND1),
        json!(1),
        json!(null),
    ];
    let bad_seq = [
        json!(0),
        json!(-1),
        json!(4_294_967_296_u64),
        json!(1.5),
        json!(1.0),
        json!("1"),
        json!("01"),
        json!(null),
    ];
    let mut cases: Vec<(&str, &str, Value)> = Vec::new();
    let mut add = |tool: &'static str, key: &'static str, vs: &[Value]| {
        for v in vs {
            cases.push((tool, key, v.clone()));
        }
    };
    for tool in FAULT_TOOLS {
        add(tool, "session_id", &bad_ds);
        add(tool, "profile", &[json!("-p"), json!("--endpoint=x")]);
        add(tool, "evil", &[json!(true)]);
        add(tool, "token", &[json!("t")]);
        // the runs verbs' members
        add(tool, "scenario", &[json!("a/b")]);
    }
    for tool in ["dev_faults_show", "dev_faults_remove"] {
        add(tool, "seq", &bad_seq);
        add(tool, "failpoint", &[json!("a.b.c")]);
    }
    add("dev_faults_list", "seq", &[json!(1)]);
    add("dev_faults_list", "action", &[json!("crash")]);
    let fc = "dev_faults_create";
    add(
        fc,
        "failpoint",
        &[
            json!(""),
            json!("-a.b.c"),
            json!("--failpoint"),
            json!("a.b"),
            json!("A.b.c"),
            json!("a.b.c "),
            json!(["a.b.c"]),
            json!(null),
        ],
    );
    add(
        fc,
        "card",
        &[
            json!("-nd_00000000000000000000000001"),
            json!("--fault-card"),
            json!("nd_00000000000000000000000000"),
            json!(DS),
            json!([ND1]),
            json!(null),
        ],
    );
    add(
        fc,
        "service",
        &[
            json!(""),
            json!("-svc"),
            json!("--fault-service"),
            json!("1svc"),
            json!("Svc"),
            json!("s vc"),
            json!("s".repeat(65)),
            json!(1),
        ],
    );
    add(
        fc,
        "instance",
        &[
            json!(""),
            json!("-i"),
            json!("--fault-instance"),
            json!("I"),
            json!("i@1"),
            json!("i".repeat(65)),
            json!(null),
        ],
    );
    add(
        fc,
        "action",
        &[
            json!("-crash"),
            json!("--fault-action"),
            json!("delay:0"),
            json!("delay:60001"),
            json!("error:e"),
            json!("reorder:1025"),
            json!("explode"),
            json!({"delay": {"ms": 5}}),
            json!("crash "),
            json!(null),
        ],
    );
    add(
        fc,
        "trigger",
        &[
            json!("-always"),
            json!("--fault-trigger"),
            json!("nth:0"),
            json!("after:3600001"),
            json!("probability:0:1"),
            json!("probability:0.5:-1"),
            json!("probability:0.5"),
            json!("sometimes"),
            json!({"nth": {"n": 3}}),
            json!(null),
        ],
    );
    for k in ["max_hits", "expires_ms"] {
        add(
            fc,
            k,
            &[
                json!(0),
                json!(-1),
                json!(1.5),
                json!(1.0),
                json!("1"),
                json!("-1"),
                json!(4_294_967_297_u64),
                json!(null),
            ],
        );
    }
    add(
        fc,
        "cleanup",
        &[
            json!(""),
            json!("Auto"),
            json!("-auto"),
            json!("never"),
            json!(["auto"]),
            json!(null),
        ],
    );
    // the CLI's option names and the console's body names are not this tool's members
    for key in [
        "fault_card",
        "fault_service",
        "fault_action",
        "max_hits_s",
        "expires",
        "target",
        "lifetime",
        "node_id",
        "seq",
    ] {
        add(fc, key, &[json!(1)]);
    }
    for (tool, key, v) in &cases {
        assert!(
            find(tool)
                .unwrap()
                .argv(Some(&fault_with(tool, key, v.clone())))
                .is_err(),
            "{tool} {key} {v}"
        );
    }
    // each required member missing
    for tool in FAULT_TOOLS {
        let ok = fault_ok(tool);
        assert!(find(tool).unwrap().argv(Some(&ok)).is_ok(), "{tool}");
        for key in ok.as_object().unwrap().keys() {
            let mut a = ok.clone();
            a.as_object_mut().unwrap().remove(key);
            assert!(
                find(tool).unwrap().argv(Some(&a)).is_err(),
                "{tool} without {key}"
            );
        }
        assert!(find(tool).unwrap().argv(None).is_err(), "{tool}");
    }
}

/// The faults tools' annotations, schema and descriptions: `dev_faults_create` writes, is destructive (an armed fault
/// fails, delays or kills what passes it on the card) and is not idempotent (each call arms another);
/// `dev_faults_remove` is destructive and idempotent, like the cancels; list and show are read-only. The create
/// schema's required set and closed members are the CLI's options.
#[test]
fn faults_tool_annotations_schema_and_descriptions() {
    let hints = |n: &str| {
        let l = find(n).unwrap().listing();
        let a = &l["annotations"];
        (
            a["readOnlyHint"].as_bool().unwrap(),
            a["destructiveHint"].as_bool().unwrap(),
            a["idempotentHint"].as_bool().unwrap(),
        )
    };
    assert_eq!(hints("dev_faults_create"), (false, true, false));
    assert_eq!(hints("dev_faults_list"), (true, false, true));
    assert_eq!(hints("dev_faults_show"), (true, false, true));
    assert_eq!(hints("dev_faults_remove"), (false, true, true));
    assert!(find("dev_faults_create").unwrap().writes());
    assert!(find("dev_faults_remove").unwrap().writes());
    assert!(!find("dev_faults_list").unwrap().writes());
    assert!(!find("dev_faults_show").unwrap().writes());
    let create = find("dev_faults_create").unwrap().listing();
    let schema = &create["inputSchema"];
    assert_eq!(
        schema["required"],
        json!([
            "session_id",
            "failpoint",
            "card",
            "service",
            "action",
            "trigger",
            "max_hits",
            "expires_ms"
        ])
    );
    let mut members: Vec<&str> = schema["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    let mut allowed = Args::FaultCreate.allowed().to_vec();
    allowed.sort_unstable();
    assert_eq!(members, allowed);
    let p = &schema["properties"];
    assert_eq!(
        (&p["max_hits"]["minimum"], &p["max_hits"]["maximum"]),
        (&json!(1), &json!(1_000_000))
    );
    assert_eq!(
        (&p["expires_ms"]["minimum"], &p["expires_ms"]["maximum"]),
        (&json!(1), &json!(3_600_000))
    );
    assert_eq!(p["cleanup"]["enum"], json!(["auto", "on_session_stop"]));
    let text = create["description"].as_str().unwrap();
    assert!(text.starts_with("WRITES."), "{text}");
    for needle in [
        "POST /dev/v1/sessions/{session_id}/faults",
        "ARMS a fault on a card",
        "dev.faults.arm",
        "Each call arms another fault",
        "outcome_unknown (exit 12)",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    let remove = find("dev_faults_remove").unwrap().listing();
    let text = remove["description"].as_str().unwrap();
    assert!(text.starts_with("WRITES."), "{text}");
    for needle in [
        "DELETE /dev/v1/sessions/{session_id}/faults/{seq}",
        "DISARMS a fault",
        "dev.faults.disarm",
        "a repeat answers the same record",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    for (n, route) in [
        (
            "dev_faults_list",
            "GET /dev/v1/sessions/{session_id}/faults ",
        ),
        (
            "dev_faults_show",
            "GET /dev/v1/sessions/{session_id}/faults/{seq}",
        ),
    ] {
        let l = find(n).unwrap().listing();
        let text = l["description"].as_str().unwrap();
        assert!(!text.starts_with("WRITES."), "{n}");
        assert!(text.contains(route), "{n}: {text}");
    }
}
