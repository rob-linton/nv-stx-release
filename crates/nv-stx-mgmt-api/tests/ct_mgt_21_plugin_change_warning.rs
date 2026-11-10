//! CT-MGT-21 (SEAM-17 §10, INV-MGT-21): the plugin-change warning text is byte-identical to MVP §20 L1456.
//!
//! The oracle is the architecture document itself: the quoted message under "### Plugin changes: administrator
//! responsibility", read from `PLANS/architecture/MVP-ARCHITECTURE.md`, not from this crate. The warning is
//! informational: its JSON carries the code, the text, `change` and `subject`, and nothing a client could confirm.
//!
//! Not covered yet: no plugin or provider change route exists on main (only package uploads), so the "every route"
//! half and the CLI's "no confirmation prompt" half run once those routes and verbs land.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_mgmt_api::warning::{
    ChangeKind, PLUGIN_CHANGE_WARNING_CODE, PLUGIN_CHANGE_WARNING_TEXT, SubjectKind, Warning,
    WarningShapeError, WarningSubject,
};

const MVP: &str = include_str!("../../../PLANS/architecture/MVP-ARCHITECTURE.md");

/// The quoted console message of MVP §20 "Plugin changes: administrator responsibility".
fn mvp_text() -> &'static str {
    let start = MVP
        .find("### Plugin changes: administrator responsibility")
        .expect("the MVP §20 heading");
    MVP[start..]
        .lines()
        .find_map(|l| l.strip_prefix("> "))
        .expect("the quoted warning")
}

fn subject() -> WarningSubject {
    WarningSubject {
        kind: SubjectKind::Binding,
        id: "bd_example".to_owned(),
        release_digest: format!("sha256:{}", "0".repeat(64)),
    }
}

#[test]
fn ct_mgt_21_the_text_is_byte_identical_to_mvp_section_20() {
    assert_eq!(PLUGIN_CHANGE_WARNING_TEXT.as_bytes(), mvp_text().as_bytes());
}

#[test]
fn ct_mgt_21_every_change_kind_carries_the_fixed_code_and_text_and_nothing_to_confirm() {
    for change in [
        ChangeKind::Update,
        ChangeKind::Replace,
        ChangeKind::Reconfigure,
        ChangeKind::Disable,
        ChangeKind::Remove,
    ] {
        let w = Warning::plugin_change(change, subject());
        assert_eq!(w.check_shape(), Ok(()));
        let v = serde_json::to_value(&w).unwrap();
        assert_eq!(v["code"], PLUGIN_CHANGE_WARNING_CODE);
        assert_eq!(
            v["text"].as_str().unwrap().as_bytes(),
            mvp_text().as_bytes()
        );
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["change", "code", "subject", "text"], "{change:?}");
        let back: Warning = serde_json::from_value(v).unwrap();
        assert_eq!(back, w);
    }
}

#[test]
fn ct_mgt_21_a_reworded_or_partial_warning_is_refused() {
    // DENY: the text shortened by one character.
    let mut w = Warning::plugin_change(ChangeKind::Remove, subject());
    w.text.pop();
    assert_eq!(w.check_shape(), Err(WarningShapeError::TextNotCanonical));
    // DENY: no subject.
    let mut w = Warning::plugin_change(ChangeKind::Remove, subject());
    w.subject = None;
    assert_eq!(
        w.check_shape(),
        Err(WarningShapeError::MissingChangeOrSubject)
    );
    // DENY: another warning carrying `change`.
    let w = Warning {
        code: "rollout_incomplete".to_owned(),
        text: "rollout incomplete".to_owned(),
        change: Some(ChangeKind::Update),
        subject: None,
    };
    assert_eq!(
        w.check_shape(),
        Err(WarningShapeError::UnexpectedChangeOrSubject)
    );
    // PRESERVE: another warning without them.
    let w = Warning {
        code: "rollout_incomplete".to_owned(),
        text: "rollout incomplete".to_owned(),
        change: None,
        subject: None,
    };
    assert_eq!(w.check_shape(), Ok(()));
    // An unknown member (a `confirm` flag, say) is refused on decode.
    let v = serde_json::json!({
        "code": PLUGIN_CHANGE_WARNING_CODE, "text": PLUGIN_CHANGE_WARNING_TEXT, "confirm": true
    });
    assert!(serde_json::from_value::<Warning>(v).is_err());
}
