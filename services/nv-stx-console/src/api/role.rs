//! The console role's checks (WP-D3-29 task 1a; nv-stx3's SEAM-23 owner rulings D329a-R3..R5, 8 November 2026).
//!
//! The role is the store identity's byte, written once by `init` ([`crate::store::ROLE_PRODUCTION`] or
//! [`crate::store::ROLE_PDK`]), so one store has one role for life. A production console:
//!
//! - serves no `/dev/v1` route: every target under it answers exactly as an unknown path does ([`conceals_dev`],
//!   [`required`]);
//! - delegates no `dev` group: SEAM-23 §3.5's console-role ceiling excludes it, so an approval, a grant or a binding
//!   PATCH naming `dev` is `CON_ACTION_NOT_DELEGATED` with nothing written ([`refuse_dev_on_production`]);
//! - says `production` in its HELLO_ACK ([`wire_role`]), the same role its redeem gave the card.

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_errors::{ErrorCode, con};

use super::{Console, actions};
use crate::store::ROLE_PRODUCTION;

/// The `/dev/v1` prefix every development route lives under (SEAM-17 §3.18.5).
const DEV_PREFIX: &str = "/dev/v1/";

/// Whether this console is production-role.
fn production(console: &Console) -> bool {
    console.store.identity().role == ROLE_PRODUCTION
}

/// Whether `target` is a `/dev/v1` route this console must conceal: on a production console every target under
/// `/dev/v1/` is answered as an unknown path (D329a-R3; OD-CON-25: production consoles never serve `/dev/v1`).
pub(crate) fn conceals_dev(console: &Console, target: &str) -> bool {
    production(console) && (target == "/dev/v1" || target.starts_with(DEV_PREFIX))
}

/// The action the route `method` `target` requires on this console: a concealed `/dev/v1` target requires what an
/// unknown path does ([`actions::Required::Unlisted`]), so a read-only administrator's refusal is also the unknown
/// path's, and a probe cannot tell a production console from a console without the path.
pub(crate) fn required(console: &Console, method: &str, target: &str) -> actions::Required {
    if conceals_dev(console, target) {
        actions::Required::Unlisted
    } else {
        actions::required(method, target)
    }
}

/// `CON_ACTION_NOT_DELEGATED` when this is a production console and `actions` names the `dev` group (D329a-R4,
/// SEAM-23 §3.5: a production console's ceiling excludes `dev`). Called before anything is written, at a human
/// approval, a grant create and a binding PATCH of `delegated_actions`. A pdk console, and a production set without
/// `dev`, pass.
///
/// # Errors
/// `CON_ACTION_NOT_DELEGATED` as above.
pub(crate) fn refuse_dev_on_production<'a>(
    console: &Console,
    actions: impl IntoIterator<Item = &'a str>,
) -> Result<(), ErrorCode> {
    let dev = ActionGroup::Dev.name();
    if production(console) && actions.into_iter().any(|a| a == dev) {
        return Err(con::CON_ACTION_NOT_DELEGATED);
    }
    Ok(())
}

/// The `console_role` this console's HELLO_ACK carries: its stored role (D329a-R5), never a constant. `None` only for
/// a byte the store would not have opened with.
pub(crate) fn wire_role(console: &Console) -> Option<ConsoleRole> {
    ConsoleRole::from_code(u64::from(console.store.identity().role))
}
