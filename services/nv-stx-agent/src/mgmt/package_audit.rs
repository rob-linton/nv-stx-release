//! The J1 records of a package upload session's terminal state (WP-D0-11 (S1.11) residual (1), EX-D0-11): one SEAM-18
//! `ext.package.verified` (0x00080001), `ext.package.rejected` (0x00080002) or `ext.package.upload_aborted`
//! (0x00080003) event, node stream, A1, no details, written by [`crate::mgmt::package`] in the same host-journal batch
//! as the session's terminal `0x0031` record, so the state and its audit record are committed together, by one
//! `fdatasync`, or not at all (SEAM-18 OD-TEL-23, the agent's interim J1 admission).
//!
//! - Stream and target: `Node(<this node>)`, J1; the target names the session (`package_upload`, its upload ID).
//! - Actor: the session's owner as a `local` principal (the only realm the agent's sessions have); claim class
//!   RuntimeObserved; action 4 = `package.upload` (SEAM-17's MGT audit_code, the next free row; XO ruling (a)).
//! - Outcome: verified and aborted succeed; rejected fails with the session's failure code.
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::{
    EXT_PACKAGE_REJECTED, EXT_PACKAGE_UPLOAD_ABORTED, EXT_PACKAGE_VERIFIED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of every package upload event: SEAM-17's MGT audit_code 4, `package.upload`.
pub(crate) const ACTION_PACKAGE_UPLOAD: u32 = 4;
/// The target's `resource_kind`.
const RESOURCE_KIND: &str = "package_upload";
/// The actor's realm: the agent's local accounts.
const REALM: &str = "local";
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// The terminal state an event records.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Terminal<'a> {
    /// Verified and staged.
    Verified,
    /// Rejected, with the session's failure code (a SEAM-20 code name).
    Rejected(&'a str),
    /// Deleted by its owner: an open session, or a verified one it forgets.
    Aborted,
}

/// The failure code a rejected event carries when the session's own is not a code name (an `ErrorCode` the registry
/// does not name renders as `""`): the record still builds, so the session's `Failed` terminal still commits with it.
pub(crate) const FALLBACK_CODE: &str = "ERR_INTERNAL";

/// `code` when it is a SEAM-20 code name (`[A-Z][A-Z0-9_]{0,63}`, the codec's rule), else [`FALLBACK_CODE`].
pub(crate) fn error_code(code: &str) -> &str {
    let b = code.as_bytes();
    let named = b.first().is_some_and(u8::is_ascii_uppercase)
        && b.len() <= 64
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_');
    if named { code } else { FALLBACK_CODE }
}

/// The event of session `upload_id`, owned by `principal`, reaching `t` on `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    upload_id: [u8; 16],
    t: Terminal<'_>,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (kind_code, outcome) = match t {
        Terminal::Verified => (
            EXT_PACKAGE_VERIFIED,
            Outcome::Succeeded(proto::Succeeded {}),
        ),
        Terminal::Rejected(code) => (
            EXT_PACKAGE_REJECTED,
            Outcome::Failed(proto::Failed {
                error_code: error_code(code).into(),
            }),
        ),
        Terminal::Aborted => (
            EXT_PACKAGE_UPLOAD_ABORTED,
            Outcome::Succeeded(proto::Succeeded {}),
        ),
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: REALM.into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: upload_id.to_vec(),
        }),
        action: ACTION_PACKAGE_UPLOAD,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of session `upload_id` reaching `t`,
/// under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    upload_id: [u8; 16],
    t: Terminal<'_>,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        principal,
        upload_id,
        t,
    );
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_telemetry::audit::decode;

    /// The reference's bytes of `case` (tools/fixture-ref/telemetry/audit_ref.py, an independent encoder).
    fn vector(case: &str) -> Vec<u8> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
        );
        let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
        let block = text
            .split(&format!("== {case}\n"))
            .nth(1)
            .and_then(|b| b.split("\n\n").next())
            .expect("harness: the case");
        let hex: String = block
            .lines()
            .filter_map(|l| l.strip_prefix("hex: "))
            .collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("harness: hex"))
            .collect()
    }

    fn id(prefix: [u8; 2], last: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&prefix);
        b[15] = last;
        b
    }

    /// Each terminal state's event is byte-identical to the reference golden built from the same inputs.
    #[test]
    fn terminal_events_match_the_reference_goldens() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let node = id(*b"nd", 1);
        let principal = id(*b"pr", 7);
        let upload = id(*b"pu", 0x0f);
        for (n, t, case) in [
            (25u8, Terminal::Verified, "kind-ext-package-verified"),
            (
                26,
                Terminal::Rejected("DEP_SIGNATURE_REQUIRED"),
                "kind-ext-package-rejected",
            ),
            (27, Terminal::Aborted, "kind-ext-package-upload-aborted"),
        ] {
            let mut eid = [0u8; 16];
            eid[0] = 0xA0;
            eid[1] = n;
            eid[15] = n;
            let ev = event(eid, node, T0 + i64::from(n), principal, upload, t);
            let bytes = encode(&ev).expect("the codec admits the event");
            assert_eq!(bytes, vector(case), "{case}");
        }
    }

    /// An unregistered failure code (rendered `""`) or any other non-name still gives a record, carrying the fallback, so
    /// the `Failed` terminal it rides with is never lost (XO ruling on #1007 L1); a code name is kept as is.
    #[test]
    fn a_failure_without_a_code_name_still_gives_a_record() {
        for (code, want) in [
            ("", FALLBACK_CODE),
            ("dep signature", FALLBACK_CODE),
            (&"A".repeat(65)[..], FALLBACK_CODE),
            ("DEP_SIGNATURE_REQUIRED", "DEP_SIGNATURE_REQUIRED"),
        ] {
            let r = record(
                id(*b"nd", 1),
                5,
                id(*b"pr", 7),
                id(*b"pu", 1),
                Terminal::Rejected(code),
            )
            .expect("the record builds");
            let ev = decode(&r.2).expect("decode");
            let Some(proto::audit_outcome::Outcome::Failed(f)) =
                &ev.event().outcome.as_ref().expect("outcome").outcome
            else {
                panic!("a failed outcome");
            };
            assert_eq!(f.error_code, want, "{code:?}");
        }
    }

    /// A record is the `0x0100` journal form of a decodable event with a fresh ID; two records differ in their ID.
    #[test]
    fn records_carry_the_exact_event_bytes_under_fresh_ids() {
        let r1 = record(
            id(*b"nd", 1),
            5,
            id(*b"pr", 7),
            id(*b"pu", 1),
            Terminal::Aborted,
        )
        .expect("record");
        let r2 = record(
            id(*b"nd", 1),
            5,
            id(*b"pr", 7),
            id(*b"pu", 1),
            Terminal::Aborted,
        )
        .expect("record");
        assert_eq!((r1.0, r1.1), (AUDIT_RECORD, 1));
        let (d1, d2) = (
            decode(&r1.2).expect("decode"),
            decode(&r2.2).expect("decode"),
        );
        assert_eq!(d1.event().kind_code, EXT_PACKAGE_UPLOAD_ABORTED);
        assert_ne!(d1.event().event_id, d2.event().event_id);
    }
}
