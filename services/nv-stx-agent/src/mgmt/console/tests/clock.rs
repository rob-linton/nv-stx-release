//! CT-NET-37 (SEAM-12 INV-NET-32), the readiness half of bench run 3 of #2385 (agent wall clock 365 days behind:
//! `GET /v1/readiness` still said `management.ready = true` and named no `clock_untrusted`). Each card holds an active
//! binding whose management credential the console issued at [`ISSUED_S`]; only the card's wall clock (the
//! `wall_origin_ms` the agent's console store and claim host are opened with) differs. The monotonic clock is never
//! faked. DENY: a clock a year (and just past the skew) behind the credential's notBefore is management not ready
//! with the reason `clock_untrusted`. ALLOW: the clock at issue, and within `identity.max_clock_skew_s` before it, reports
//! no `clock_untrusted` and management ready.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_config::bootstrap::identity::DEFAULT_MAX_CLOCK_SKEW_S;
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_types::id::ConsoleId;

use super::*;
use crate::mgmt::console_double::{CONSOLE, Pki, mk_store};
use crate::mgmt::session::readiness_body;

const IDENTITY: &str = "127.0.0.1";
const LAST: u8 = 0x37;
const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x37];
/// When the console issued the card's credential (its notBefore), Unix seconds.
const ISSUED_S: u64 = WALL_MS / 1000;

/// A card whose journal holds one active binding (channel disabled: nothing is dialled) with a credential issued at
/// [`ISSUED_S`], and whose wall clock reads `wall_ms` at open. Returns the claim host behind `GET /v1/readiness`.
fn card_at(tag: &str, wall_ms: u64) -> (TmpDir, Arc<ClaimHost>) {
    let d = tmp(tag);
    let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&jdir(&d.0), *node(LAST).as_bytes()).unwrap(),
    ));
    let keys = mk_store(&d.0.join("mk"));
    let pki = Pki::create(&d.0.join("pki"));
    let mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
    let active = ConsoleBinding {
        binding_id: ConsoleBindingId::from_bytes(BINDING).unwrap(),
        console_url: format!("https://{IDENTITY}:8443"),
        console_identity: IDENTITY.to_owned(),
        console_pin: ConsolePin {
            trust: TrustRef::CaSha256([7; 32]),
            spki_sha256: None,
        },
        binding_generation: 1,
        established: Some(Established {
            console_id: ConsoleId::from_bytes(CONSOLE).unwrap(),
            credential_generation: 1,
            key_epoch: KEY_EPOCH,
            credential_chain: pki.issue("ca1", &mk, IDENTITY, &node(LAST), 1, ISSUED_S),
            credential_not_after: ISSUED_S + MGMT_CREDENTIAL_TTL_S,
            delegated_actions: vec![ActionGroup::Observe],
            delegation_revision: 1,
            console_role: ConsoleRole::Production,
            desired_state_key: pki.spki("desired"),
            established_at: 1,
        }),
        card_ceiling: vec![ActionGroup::Observe],
        state: BindingState::Active,
        channel_enabled: false,
        last_desired_revision: None,
        revoked_credential_floor: None,
        reservation: None,
    };
    journal
        .lock()
        .unwrap()
        .append_batch(&[(
            BINDING_RECORD_TYPE,
            PAYLOAD_VERSION,
            binding::encode_binding(&active).unwrap(),
        )])
        .unwrap();
    let console = open_console(
        &journal,
        &keys,
        Arc::new(FixedEpoch(KEY_EPOCH)),
        wall_ms,
        QUIET,
    )
    .unwrap();
    let host = Arc::new(
        ClaimHost::open(journal, node(LAST), wall_ms)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    (d, host)
}

/// `(management.ready, data.reasons, the JSON body)` of the card's `GET /v1/readiness`.
fn readiness_at(host: &ClaimHost) -> (bool, Vec<String>, String) {
    let body = readiness_body(host).unwrap();
    let json = serde_json::to_string(&body).unwrap();
    (body.management.ready, body.data.reasons, json)
}

/// DENY: a wall clock 365 days behind the credential's notBefore (the bench's forced clock), and one just past the
/// skew bound, is `management.ready = false` with the reason `clock_untrusted` (the bench oracle: `management.ready`
/// false and `clock_untrusted` in the body).
#[test]
fn ct_net_37_deny_a_clock_behind_the_credential_is_not_ready_with_clock_untrusted() {
    for (tag, behind_s) in [
        ("ct-net-37-year", 365 * 86_400),
        ("ct-net-37-skew", DEFAULT_MAX_CLOCK_SKEW_S + 10),
    ] {
        let (_d, host) = card_at(tag, WALL_MS - behind_s * 1000);
        let (management, reasons, json) = readiness_at(&host);
        assert!(!management, "{tag}: management must not be ready: {json}");
        assert_eq!(
            reasons
                .iter()
                .filter(|r| r.as_str() == "clock_untrusted")
                .count(),
            1,
            "{tag}: {json}"
        );
    }
}

/// ALLOW: the clock at the credential's issue, and within the skew before it, is management ready and names no
/// `clock_untrusted`.
#[test]
fn ct_net_37_allow_a_clock_inside_the_window_reports_no_clock_untrusted() {
    for (tag, wall_ms) in [
        ("ct-net-37-at-issue", WALL_MS),
        ("ct-net-37-day-after", WALL_MS + 86_400 * 1000),
        (
            "ct-net-37-in-skew",
            WALL_MS - (DEFAULT_MAX_CLOCK_SKEW_S - 10) * 1000,
        ),
    ] {
        let (_d, host) = card_at(tag, wall_ms);
        let (management, _, json) = readiness_at(&host);
        assert!(management, "{tag}: management must be ready: {json}");
        assert!(!json.contains("clock_untrusted"), "{tag}: {json}");
    }
}
