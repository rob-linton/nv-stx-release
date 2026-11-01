//! CT-AUZ-60 (INV-AUZ-61; SEAM-14 0.5 §3.9): the `ActionId` text bounds as seen through this crate's re-export. The
//! full grammar matrix is SEAM-02 CT-DM-29; this test proves `nv_stx_auth::action::ActionId` is that same type.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_auth::action::{ACTION_ID_MAX, ActionId};

#[test]
fn ct_auz_60_reexport_is_the_types_action_id() {
    // PRESERVE: a management, a data-plane and a console action, and the same value through both paths
    for ok in [
        "mgmt:tenants.create",
        "s3:PutObject",
        "console:devices.approve",
    ] {
        let a: ActionId = ok.parse().unwrap();
        let b: nv_stx_types::ActionId = ok.parse().unwrap();
        assert_eq!(a, b);
    }
    assert_eq!(ACTION_ID_MAX, 128);
    // DENY: the retired planes and a bare name never become an action
    for bad in [
        "node:system.users.create",
        "recovery:start",
        "billing.invoice.finalize",
    ] {
        assert!(bad.parse::<ActionId>().is_err(), "{bad}");
    }
}
