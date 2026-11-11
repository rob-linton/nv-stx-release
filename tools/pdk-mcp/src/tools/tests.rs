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
/// missing or not a string, for show and stop alike. Paired with the ALLOW of the same tools above.
#[test]
fn bad_session_ids_are_refused() {
    for name in ["dev_sessions_show", "dev_sessions_stop"] {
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

/// The listing is exactly eleven tools with closed schemas. Only the two dev-session writes and the OS-action report
/// are not read-only; no tool name or word logs in, logs out, changes mode, delivers or reaches SSH.
#[test]
fn listing_is_closed_and_only_the_three_dev_tools_write() {
    let names: Vec<&str> = TOOLS.iter().map(|t| t.name).collect();
    assert_eq!(
        names,
        [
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
        ]
    );
    let writers: Vec<&str> = TOOLS
        .iter()
        .filter(|t| t.listing()["annotations"]["readOnlyHint"] != json!(true))
        .map(|t| t.name)
        .collect();
    assert_eq!(
        writers,
        [
            "dev_sessions_create",
            "dev_sessions_stop",
            "dev_os_actions_report"
        ]
    );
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
    // each report appends a record, and it destroys nothing
    let report = find("dev_os_actions_report").unwrap().listing();
    assert_eq!(report["annotations"]["readOnlyHint"], json!(false));
    assert_eq!(report["annotations"]["destructiveHint"], json!(false));
    assert_eq!(report["annotations"]["idempotentHint"], json!(false));
    let text = report["description"].as_str().unwrap();
    assert!(text.contains("RECORDS"), "{text}");
    assert!(text.contains("performs nothing on the card"), "{text}");
}
