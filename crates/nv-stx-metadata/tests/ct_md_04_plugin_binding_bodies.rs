//! SEAM-03 §3.6.11 R22/R23 (WP-D1-07 task 3): the PluginBinding `0x80` bodies v1 and keys, both halves of each rule.
//! The hook table is held to SEAM-16's `ext-hook-catalogue.v1.json`, read here as text (an independent source; the
//! codec's table is hand-written).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_metadata::authority::{NamespaceKey, PluginBindingKey, Record};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, DesiredState, DisableMode, EffectiveState, HOOK_MODES, HookMode, PluginBinding,
    StateReason, Subscription,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BindingId, BucketId, NamespaceId, TenantId};

const PUT_ADMIT: u32 = 1;
const OBJECT_COMMITTED: u32 = 8;

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x33; 16]).unwrap()
}

fn binding_id() -> BindingId {
    BindingId::from_bytes([0x44; 16]).unwrap()
}

fn sub(hook: u32, mode: HookMode, deadline_ms: u32) -> Subscription {
    Subscription {
        hook,
        mode: mode as i32,
        required: true,
        deadline_ms,
    }
}

/// An enabled, active binding of `bucket()` with a `put.admit` gate and an `object.committed` observer.
fn valid() -> PluginBinding {
    PluginBinding {
        binding_id: binding_id().as_bytes().to_vec(),
        generation: 3,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0xAB; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![
            sub(PUT_ADMIT, HookMode::Sync, 2_000),
            Subscription {
                required: false,
                ..sub(OBJECT_COMMITTED, HookMode::Async, 0)
            },
        ],
        order: 1,
        output: None,
        created_by: None,
        settings: None,
    }
}

fn round_trip(b: &PluginBinding) -> Result<PluginBinding, nv_stx_metadata::authority::MdError> {
    let mut out = Vec::new();
    b.encode_body(&mut out)?;
    PluginBinding::decode_body(&out, 1)
}

fn refused(b: &PluginBinding, why: &str) {
    let mut out = Vec::new();
    assert!(b.encode_body(&mut out).is_err(), "encode accepted: {why}");
}

#[test]
fn ct_md_04_a_valid_binding_round_trips_and_names_its_own_key() {
    let b = valid();
    assert_eq!(round_trip(&b).unwrap(), b);
    let k = b.self_key().unwrap().unwrap();
    assert_eq!(
        k,
        PluginBindingKey::binding(bucket(), binding_id(), 3).unwrap()
    );
    assert_eq!(b.subscription(PUT_ADMIT).unwrap().deadline_ms, 2_000);
    assert!(b.subscription(2).is_none());
}

#[test]
fn ct_md_04_a_namespace_level_binding_is_refused_in_v1_and_a_bucket_binding_is_not() {
    // DENY (R22, the XO's MED-4 (a) ruling): no bucket is a namespace-level binding
    let ns_level = PluginBinding {
        bucket_id: Vec::new(),
        ..valid()
    };
    refused(&ns_level, "namespace-level binding");
    assert!(ns_level.bucket().is_err());
    // ALLOW: the same binding with its bucket
    assert_eq!(valid().bucket().unwrap(), bucket());
    assert!(round_trip(&valid()).is_ok());
}

#[test]
fn ct_md_04_states_and_their_couplings() {
    let with = |d: DesiredState, m: i32, e: EffectiveState, r: i32| PluginBinding {
        desired_state: d as i32,
        disable_mode: m,
        effective_state: e as i32,
        reason: r,
        ..valid()
    };
    let (drain, cancel) = (DisableMode::Drain as i32, DisableMode::Cancel as i32);
    let revoked = StateReason::ParentRevoked as i32;
    // ALLOW: every §3.7.3 state with its coupling
    for ok in [
        with(DesiredState::Enabled, 0, EffectiveState::Pending, 0),
        with(DesiredState::Enabled, 0, EffectiveState::Active, 0),
        with(DesiredState::Enabled, 0, EffectiveState::Suspended, revoked),
        // (#2685 L1) a suspended binding the owner disabled keeps its suspension and reason
        with(
            DesiredState::Disabled,
            drain,
            EffectiveState::Suspended,
            revoked,
        ),
        with(DesiredState::Disabled, drain, EffectiveState::Draining, 0),
        with(
            DesiredState::Disabled,
            cancel,
            EffectiveState::Cancelling,
            0,
        ),
        with(DesiredState::Disabled, drain, EffectiveState::Disabled, 0),
    ] {
        assert!(round_trip(&ok).is_ok(), "{ok:?}");
    }
    // DENY: a broken coupling or a zero code is never read with a default
    for (bad, why) in [
        (
            with(DesiredState::Disabled, 0, EffectiveState::Disabled, 0),
            "disabled without a mode",
        ),
        (
            with(DesiredState::Enabled, drain, EffectiveState::Active, 0),
            "a mode while enabled",
        ),
        (
            with(DesiredState::Enabled, 0, EffectiveState::Suspended, 0),
            "suspended without a reason",
        ),
        (
            with(DesiredState::Enabled, 0, EffectiveState::Active, revoked),
            "a reason while active",
        ),
        (
            with(DesiredState::Disabled, cancel, EffectiveState::Draining, 0),
            "draining with cancel",
        ),
        (
            with(
                DesiredState::Disabled,
                cancel,
                EffectiveState::Suspended,
                revoked,
            ),
            "suspended with cancel",
        ),
        (
            with(
                DesiredState::Disabled,
                0,
                EffectiveState::Suspended,
                revoked,
            ),
            "suspended while disabled without a mode",
        ),
        (
            with(DesiredState::Disabled, drain, EffectiveState::Suspended, 0),
            "disabled suspended without a reason",
        ),
        (
            with(DesiredState::Enabled, 0, EffectiveState::Disabled, 0),
            "disabled while enabled",
        ),
        (
            with(DesiredState::Disabled, drain, EffectiveState::Active, 0),
            "active while disabled",
        ),
        (
            with(DesiredState::Unspecified, 0, EffectiveState::Active, 0),
            "desired 0",
        ),
        (
            with(DesiredState::Enabled, 0, EffectiveState::Unspecified, 0),
            "effective 0",
        ),
        (
            PluginBinding {
                reason: 9,
                ..with(DesiredState::Enabled, 0, EffectiveState::Suspended, 0)
            },
            "unlisted reason",
        ),
    ] {
        refused(&bad, why);
    }
}

#[test]
fn ct_md_04_subscriptions_follow_the_hook_catalogue() {
    let with = |subs: Vec<Subscription>| PluginBinding {
        subscriptions: subs,
        ..valid()
    };
    // ALLOW: a streaming gate with its deadline, a job-mode validation, a best-effort observer
    assert!(
        round_trip(&with(vec![
            sub(2, HookMode::Streaming, 100),
            sub(5, HookMode::Job, 0),
            sub(20, HookMode::BestEffort, 0),
        ]))
        .is_ok()
    );
    // DENY
    for (subs, why) in [
        (vec![], "no subscription"),
        (
            vec![sub(PUT_ADMIT, HookMode::Async, 0)],
            "a mode put.admit does not offer",
        ),
        (
            vec![sub(7, HookMode::Sync, 50)],
            "object.commit-check is core only",
        ),
        (vec![sub(28, HookMode::Async, 0)], "no hook 28"),
        (vec![sub(0, HookMode::Async, 0)], "hook 0"),
        (
            vec![sub(PUT_ADMIT, HookMode::Sync, 0)],
            "a sync gate without a deadline",
        ),
        (
            vec![sub(PUT_ADMIT, HookMode::Sync, 30_001)],
            "a deadline above 30 s",
        ),
        (
            vec![sub(OBJECT_COMMITTED, HookMode::Async, 10)],
            "a deadline on an async hook",
        ),
        (
            vec![
                sub(OBJECT_COMMITTED, HookMode::Async, 0),
                sub(PUT_ADMIT, HookMode::Sync, 50),
            ],
            "hooks out of order",
        ),
        (
            vec![
                sub(PUT_ADMIT, HookMode::Sync, 50),
                sub(PUT_ADMIT, HookMode::Sync, 50),
            ],
            "a hook twice",
        ),
        (
            vec![Subscription {
                mode: 0,
                ..sub(PUT_ADMIT, HookMode::Sync, 50)
            }],
            "mode 0",
        ),
    ] {
        refused(&with(subs), why);
    }
}

#[test]
fn ct_md_04_pins_identity_and_order_are_explicit() {
    for (bad, why) in [
        (
            PluginBinding {
                binding_id: vec![0; 16],
                ..valid()
            },
            "zero binding_id",
        ),
        (
            PluginBinding {
                generation: 0,
                ..valid()
            },
            "generation 0",
        ),
        (
            PluginBinding {
                bucket_id: vec![0; 16],
                ..valid()
            },
            "zero bucket_id",
        ),
        (
            PluginBinding {
                installation_id: vec![0x55; 15],
                ..valid()
            },
            "short installation_id",
        ),
        (
            PluginBinding {
                installation_generation: 0,
                ..valid()
            },
            "installation_generation 0",
        ),
        (
            PluginBinding {
                release_digest: vec![0xAB; 31],
                ..valid()
            },
            "short release_digest",
        ),
        (
            PluginBinding {
                schema_digest: Vec::new(),
                ..valid()
            },
            "no schema_digest",
        ),
        (
            PluginBinding {
                order: 0,
                ..valid()
            },
            "order 0",
        ),
    ] {
        refused(&bad, why);
    }
}

#[test]
fn ct_md_04_the_head_row_is_never_generation_0() {
    let mut out = Vec::new();
    assert!(
        BindingSetHead {
            binding_set_generation: 0
        }
        .encode_body(&mut out)
        .is_err()
    );
    let head = BindingSetHead {
        binding_set_generation: 7,
    };
    let mut out = Vec::new();
    head.encode_body(&mut out).unwrap();
    assert_eq!(BindingSetHead::decode_body(&out, 1).unwrap(), head);
    assert!(
        BindingSetHead::decode_body(&out, 2).is_err(),
        "a newer schema version"
    );
}

#[test]
fn ct_md_04_the_head_key_sorts_first_and_only_it_has_generation_0() {
    let head = PluginBindingKey::head(bucket()).encode_in(&ns()).unwrap();
    let first = PluginBindingKey::binding(bucket(), BindingId::from_bytes([0x01; 16]).unwrap(), 1)
        .unwrap()
        .encode_in(&ns())
        .unwrap();
    // ALLOW: both keys are well-formed 0x80 keys, the head first under the bucket
    assert_eq!(validate_key(&head).unwrap().1.tag, 0x80);
    assert!(validate_key(&first).is_ok());
    assert!(
        head < first,
        "the head row sorts before every binding of the bucket"
    );
    // DENY: a binding at generation 0, a zero binding at a generation other than 0
    assert!(PluginBindingKey::binding(bucket(), binding_id(), 0).is_err());
    let mut zero_gen = first.clone();
    let n = zero_gen.len();
    zero_gen[n - 8..].copy_from_slice(&[0xFF; 8]); // inv_u64(0)
    assert!(
        validate_key(&zero_gen).is_err(),
        "a binding at generation 0"
    );
    let mut head_gen = head.clone();
    head_gen[n - 8..].copy_from_slice(&(!1u64).to_be_bytes()); // inv_u64(1)
    assert!(
        validate_key(&head_gen).is_err(),
        "the head row at generation 1"
    );
    assert!(PluginBindingKey::head(bucket()).is_head());
}

#[test]
fn ct_md_04_plugin_binding_catalogue() {
    // the independent source: SEAM-16's catalogue file, read as text
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/records/ext-hook-catalogue.v1.json"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let modes = ["sync", "streaming", "async", "job", "best-effort"];
    let mut seen = 0;
    for line in text
        .lines()
        .filter(|l| l.contains("\"code\":") && l.contains("\"modes\":"))
    {
        let code: usize = line
            .split("\"code\":")
            .nth(1)
            .unwrap()
            .trim_start()
            .split(',')
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let subscribable = line.contains("\"subscribable\": true");
        let list = line.split("\"modes\":").nth(1).unwrap();
        let mut bits = 0u8;
        for (i, m) in modes.iter().enumerate() {
            if list.contains(&format!("\"mode\": \"{m}\"")) {
                bits |= 1 << i;
            }
        }
        let want = if subscribable { bits } else { 0 };
        assert_eq!(HOOK_MODES[code], want, "hook {code}");
        seen += 1;
    }
    assert_eq!(
        seen,
        HOOK_MODES.len() - 1,
        "every catalogue hook is in the table"
    );
}

/// C2 (WP-D1-08 task 2; nv-stx's SEAM-03 ruling of 10 November 2026), field 32 `settings`.
/// - Condition 1: absent ⇒ the body is the field-free body byte for byte and needs no capability; present ⇒ the
///   same bytes plus exactly field 32 (tag 32, wire type 2: `0x82 0x02`, then the length and the bytes), and the
///   capability `md.binding-settings` (0x0004).
/// - Condition 3: a settings body under a configless schema is refused; the same settings under a real schema pass.
/// - Condition 2 (MD half): `Debug` shows the length, never the values.
#[test]
fn c2_settings_field_32_bytes_capability_and_redaction() {
    use nv_stx_metadata::records::binding_settings::{
        BINDING_SETTINGS_CAP, CONFIGLESS_SCHEMA_SHA256, CONFIGLESS_SCOPES_SHA256,
    };
    let plain = valid();
    let mut plain_bytes = Vec::new();
    plain.encode_body(&mut plain_bytes).unwrap();
    assert!(
        Record::required_caps(&plain).is_empty(),
        "no settings, no capability"
    );
    let settings =
        br#"{"max_id_len":64,"mode":"enforce","probe_key":"secret-looking-value"}"#.to_vec();
    let with = PluginBinding {
        settings: Some(settings.clone()),
        ..valid()
    };
    let mut with_bytes = Vec::new();
    with.encode_body(&mut with_bytes).unwrap();
    let mut want = plain_bytes.clone();
    want.extend_from_slice(&[0x82, 0x02, u8::try_from(settings.len()).unwrap()]);
    want.extend_from_slice(&settings);
    assert_eq!(with_bytes, want, "field 32 is appended, nothing else moves");
    assert_eq!(round_trip(&with).unwrap(), with);
    assert_eq!(Record::required_caps(&with), vec![BINDING_SETTINGS_CAP]);
    // DENY (condition 3): the same settings under the configless descriptor's scopes digest (what a configless
    // plugin's binding pins), the configless schema text's digest, or a bed's all-zero digest
    for schema in [
        CONFIGLESS_SCOPES_SHA256.to_vec(),
        CONFIGLESS_SCHEMA_SHA256.to_vec(),
        vec![0; 32],
    ] {
        refused(
            &PluginBinding {
                schema_digest: schema,
                ..with.clone()
            },
            "settings under a configless schema",
        );
    }
    // DENY: not canonical (a space), not an object, empty
    for bad in [&b"{ }"[..], b"[]", b""] {
        refused(
            &PluginBinding {
                settings: Some(bad.to_vec()),
                ..valid()
            },
            "malformed settings",
        );
    }
    // condition 2, MD half: Debug renders the length only
    let shown = format!("{with:?}");
    assert!(shown.contains("settings_len: Some(69)"), "{shown}");
    assert!(!shown.contains("secret-looking-value"), "{shown}");
}

/// The bytes of a lower-case hex string (test input only).
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `valid()`'s body v1, laid by hand (an independent protobuf encoder, not prost): fields 1-8, 10, two field-12
/// subscriptions and 13, nothing else. Fixed before S3.5 (b), so a binding without output keeps its bytes.
const VALID_BODY_HEX: &str = concat!(
    "0a10444444444444444444444444444444441003",
    "1a1033333333333333333333333333333333",
    "22105555555555555555555555555555555528013220",
    "abababababababababababababababababababababababababababababababab",
    "3a20cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
    "40015002620908011001180120d00f6204080810036801",
);

/// S3.5 (b) (the SEAM-03 co-owner's ruling of 18 November 2026), field 17 `output`.
/// - PRESERVE: absent ⇒ the body is the hand-laid v1 body byte for byte and needs no capability.
/// - ALLOW: present ⇒ the same bytes plus exactly field 17 (tag 17, wire type 2: `0x8a 0x01`, length 18, then
///   `BindingOutput` field 1: `0x0a 0x10` and the 16 grant bytes), the capability `md.binding-output` (0x0008), and the
///   grant read back; with settings too, field 17 sits before field 32 and both capabilities are named, ascending.
/// - DENY: an output with an empty, short, long or all-zero grant, and an output carrying the unbuilt `prefix` (field 2,
///   refused by R4 as an unknown field).
#[test]
fn s35b_output_field_17_bytes_capability_and_refusals() {
    use nv_stx_metadata::records::binding_settings::{BINDING_OUTPUT_CAP, BINDING_SETTINGS_CAP};
    use nv_stx_metadata::records::plugin_binding::BindingOutput;
    use nv_stx_types::id::DestinationGrantId;
    let plain = valid();
    let mut plain_bytes = Vec::new();
    plain.encode_body(&mut plain_bytes).unwrap();
    assert_eq!(plain_bytes, unhex(VALID_BODY_HEX), "no field 17: v1 bytes");
    assert!(Record::required_caps(&plain).is_empty());
    let grant = DestinationGrantId::from_bytes([0x6D; 16]).unwrap();
    let with = PluginBinding {
        output: Some(BindingOutput::of(grant)),
        ..valid()
    };
    let mut with_bytes = Vec::new();
    with.encode_body(&mut with_bytes).unwrap();
    let mut want = plain_bytes.clone();
    want.extend_from_slice(&[0x8a, 0x01, 0x12, 0x0a, 0x10]);
    want.extend_from_slice(&[0x6D; 16]);
    assert_eq!(with_bytes, want, "field 17 is appended, nothing else moves");
    let back = round_trip(&with).unwrap();
    assert_eq!(back, with);
    assert_eq!(back.output.unwrap().grant().unwrap(), grant);
    assert_eq!(Record::required_caps(&with), vec![BINDING_OUTPUT_CAP]);
    // with settings: field 17, then field 32; both capabilities
    let settings = br#"{"mode":"observe"}"#.to_vec();
    let both = PluginBinding {
        settings: Some(settings.clone()),
        ..with.clone()
    };
    let mut both_bytes = Vec::new();
    both.encode_body(&mut both_bytes).unwrap();
    let mut want_both = want.clone();
    want_both.extend_from_slice(&[0x82, 0x02, u8::try_from(settings.len()).unwrap()]);
    want_both.extend_from_slice(&settings);
    assert_eq!(both_bytes, want_both);
    assert_eq!(round_trip(&both).unwrap(), both);
    assert_eq!(
        Record::required_caps(&both),
        vec![BINDING_SETTINGS_CAP, BINDING_OUTPUT_CAP]
    );
    // DENY: a grant that is not 16 non-zero bytes
    for g in [vec![], vec![0x6D; 15], vec![0x6D; 17], vec![0; 16]] {
        refused(
            &PluginBinding {
                output: Some(BindingOutput {
                    destination_grant: g.clone(),
                }),
                ..valid()
            },
            &format!("output grant {g:02x?}"),
        );
    }
    // DENY on read: the same bytes with an empty output (`0x8a 0x01 0x00`), and with a field-2 prefix inside it
    let mut empty = plain_bytes.clone();
    empty.extend_from_slice(&[0x8a, 0x01, 0x00]);
    assert!(
        PluginBinding::decode_body(&empty, 1).is_err(),
        "empty output"
    );
    let mut prefixed = plain_bytes.clone();
    prefixed.extend_from_slice(&[0x8a, 0x01, 0x15, 0x0a, 0x10]);
    prefixed.extend_from_slice(&[0x6D; 16]);
    prefixed.extend_from_slice(&[0x12, 0x01, b'p']);
    assert!(
        PluginBinding::decode_body(&prefixed, 1).is_err(),
        "an unbuilt output.prefix"
    );
}

/// Field 30 `created_by`, the binding's creator.
/// - PRESERVE: absent ⇒ the v1 body byte for byte, no capability, no creator.
/// - ALLOW: present ⇒ the same bytes plus exactly field 30 (tag 30, wire type 2: `0xf2 0x01`, length 16, the principal's
///   bytes), the capability `md.binding-created-by` (0x0009), and the creator read back; with output too, field 17 sits
///   before field 30 and both capabilities are named, ascending.
/// - DENY: a creator that is empty, short, long or all zero, on write and on read.
#[test]
fn created_by_field_30_bytes_capability_and_refusals() {
    use nv_stx_metadata::records::binding_settings::{BINDING_CREATED_BY_CAP, BINDING_OUTPUT_CAP};
    use nv_stx_metadata::records::plugin_binding::BindingOutput;
    use nv_stx_types::id::{DestinationGrantId, PrincipalId};
    let plain = valid();
    let mut plain_bytes = Vec::new();
    plain.encode_body(&mut plain_bytes).unwrap();
    assert_eq!(plain_bytes, unhex(VALID_BODY_HEX), "no field 30: v1 bytes");
    assert_eq!(plain.creator().unwrap(), None);
    let who = PrincipalId::from_bytes([0x7A; 16]).unwrap();
    let with = PluginBinding {
        created_by: Some(who.as_bytes().to_vec()),
        ..valid()
    };
    let mut with_bytes = Vec::new();
    with.encode_body(&mut with_bytes).unwrap();
    let mut want = plain_bytes.clone();
    want.extend_from_slice(&[0xf2, 0x01, 0x10]);
    want.extend_from_slice(&[0x7A; 16]);
    assert_eq!(with_bytes, want, "field 30 is appended, nothing else moves");
    let back = round_trip(&with).unwrap();
    assert_eq!(back, with);
    assert_eq!(back.creator().unwrap(), Some(who));
    assert_eq!(Record::required_caps(&with), vec![BINDING_CREATED_BY_CAP]);
    let both = PluginBinding {
        output: Some(BindingOutput::of(
            DestinationGrantId::from_bytes([0x6D; 16]).unwrap(),
        )),
        ..with.clone()
    };
    assert_eq!(round_trip(&both).unwrap(), both);
    assert_eq!(
        Record::required_caps(&both),
        vec![BINDING_OUTPUT_CAP, BINDING_CREATED_BY_CAP]
    );
    // DENY: a creator that is not 16 non-zero bytes, written or read
    for p in [vec![], vec![0x7A; 15], vec![0x7A; 17], vec![0; 16]] {
        refused(
            &PluginBinding {
                created_by: Some(p.clone()),
                ..valid()
            },
            &format!("created_by {p:02x?}"),
        );
        let mut bytes = plain_bytes.clone();
        bytes.extend_from_slice(&[0xf2, 0x01, u8::try_from(p.len()).unwrap()]);
        bytes.extend_from_slice(&p);
        assert!(
            PluginBinding::decode_body(&bytes, 1).is_err(),
            "created_by {p:02x?} read"
        );
    }
}
