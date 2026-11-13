//! The host-journal record `0x8011` `TrustPolicy` (SEAM-19 §3.15, §3.20; S1.6 rulings S6-R22, S6-R23): the full codec
//! and the start-time fold. The map layer (keys, the 61,440-byte bound, key 3 against key 1) is
//! `nv_stx_config::trust_record`; this module adds the two rules that need the parsed policy: key 1 parses with
//! `TrustPolicy::from_json`, and key 2 equals that parsed policy's generation. Golden vectors:
//! `schemas/formats/fixtures/host-journal/trust-policy-record.v1.vectors.txt`, from
//! `tools/fixture-ref/dep_trust_record_ref.py`.

use nv_stx_config::trust_record::{self as rec, RecordError, TrustRecord};
use nv_stx_journal::frame::Frame;
use nv_stx_package::TrustPolicy;

pub(crate) use nv_stx_config::trust_record::PAYLOAD_VERSION;
pub(crate) use nv_stx_config::trust_record::RECORD_TYPE;

/// `action` of `mgt.trust.updated`: SEAM-17's MGT audit_code 11, `system.trust.update`.
pub(crate) const ACTION_TRUST_UPDATE: u32 = 11;
/// The route's operation name (`details.common.operation_name`).
const OPERATION: &str = "system.trust.update";

/// The wire name of a policy class (the trust view's and the audit record's).
pub(crate) fn class_name(c: nv_stx_package::PolicyClass) -> &'static str {
    match c {
        nv_stx_package::PolicyClass::Production => "production",
        nv_stx_package::PolicyClass::PreRelease => "pre-release",
        nv_stx_package::PolicyClass::Fixture => "fixture",
    }
}

/// The `mgt.trust.updated` event (S1.6 S6-R25) of `principal` replacing generation `from` with `to` (`json` its exact
/// bytes) on `node` at `occurred_unix_ns`, unencoded. Never key bytes.
pub(crate) fn update_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    from: u64,
    to: &TrustPolicy,
    json: &[u8],
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::MGT_TRUST_UPDATED,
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
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "trust_policy".into(),
            resource_id: vec![],
        }),
        action: ACTION_TRUST_UPDATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::MgtTrustUpdated(proto::MgtTrustUpdated {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::HttpNode as i32,
                    operation_name: OPERATION.into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                from_generation: from,
                to_generation: to.generation,
                policy_sha256: nv_stx_package::digest::hex(&nv_stx_package::sha256(json)),
                policy_class: class_name(to.policy_class).into(),
                // F3 of #2150: the sequence now in force; the timestamp's digest is the PUT's to set
                freshness_sequence: Some(to.freshness.sequence),
                timestamp_sha256: None,
            })),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`update_event`], under a fresh event ID,
/// with `timestamp_sha256` (the SHA-256 of the verified trust timestamp envelope, F3 of #2150; never the envelope) when
/// the PUT sent one. The envelope's clock stamp stays `Unqualified`: the agent has no SEAM-06 trusted time.
///
/// # Errors
/// [`crate::mgmt::core_audit::CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn update_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    from: u64,
    to: &TrustPolicy,
    json: &[u8],
    timestamp_sha256: Option<&[u8; 32]>,
) -> Result<(u16, u16, Vec<u8>), crate::mgmt::core_audit::CoreAuditError> {
    use crate::mgmt::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut crate::mgmt::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = update_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        principal,
        from,
        to,
        json,
    );
    if let Some(Details::MgtTrustUpdated(m)) = ev.details.as_mut().and_then(|d| d.details.as_mut())
    {
        m.timestamp_sha256 = timestamp_sha256.map(nv_stx_package::digest::hex);
    }
    crate::mgmt::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// `action` of `mgt.trust.reprovisioned`: MGT audit_code 12, `local.trust.reprovision` (the next free code; the
/// SEAM-17 §3.2 row is owed by the seam owner).
pub(crate) const ACTION_TRUST_REPROVISION: u32 = 12;
/// The reprovision route's operation name.
const REPROVISION_OPERATION: &str = "local.trust.reprovision";

/// What a reprovision replaced (S6-R27 C4).
pub(crate) struct Reprovisioned<'a> {
    /// The highest readable generation, absent when no record was readable.
    pub(crate) from: Option<u64>,
    pub(crate) to: &'a TrustPolicy,
    /// The new policy's exact JSON bytes.
    pub(crate) json: &'a [u8],
    /// The records whose generation could not be read.
    pub(crate) unreadable_skipped: u32,
}

/// The journal record of the `mgt.trust.reprovisioned` event (S6-R27 C4) of node-root `(gid, pid)` on `node`; actor
/// node-root, origin the local socket, never key bytes.
///
/// # Errors
/// [`crate::mgmt::core_audit::CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn reprovision_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    root: (u32, u32),
    r: &Reprovisioned<'_>,
) -> Result<(u16, u16, Vec<u8>), crate::mgmt::core_audit::CoreAuditError> {
    use crate::mgmt::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::proto::{self, actor::Actor as ActorForm, audit_details::Details};
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut crate::mgmt::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    // the update event's envelope, then this route's actor, action, kind and details
    let mut ev = update_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        [0; 16],
        r.from.unwrap_or(0),
        r.to,
        r.json,
    );
    ev.kind_code = nv_stx_telemetry::audit::kinds::MGT_TRUST_REPROVISIONED;
    ev.action = ACTION_TRUST_REPROVISION;
    // SEAM-17 OD-MGT-13: the actor is the kernel's peer, uid 0 = node-root
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::NodeRoot(proto::NodeRootActor {
            uid: 0,
            gid: root.0,
            pid: root.1,
            ..Default::default()
        })),
    });
    ev.details = Some(proto::AuditDetails {
        details: Some(Details::MgtTrustReprovisioned(
            proto::MgtTrustReprovisioned {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::LocalSocket as i32,
                    operation_name: REPROVISION_OPERATION.into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                from_generation: r.from,
                to_generation: r.to.generation,
                policy_sha256: nv_stx_package::digest::hex(&nv_stx_package::sha256(r.json)),
                policy_class: class_name(r.to.policy_class).into(),
                unreadable_skipped: r.unreadable_skipped,
            },
        )),
    });
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// Why a `0x8011` payload is refused, or a policy cannot be recorded. Every refusal makes the record corrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustRecordError {
    /// The map layer refused it.
    Record(RecordError),
    /// Key 1 does not parse with `TrustPolicy::from_json`.
    Json,
    /// Key 2 is not the parsed policy's generation.
    Generation,
}

impl TrustRecordError {
    /// The class name the golden vectors use.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn class(&self) -> &'static str {
        match self {
            TrustRecordError::Record(e) => e.class(),
            TrustRecordError::Json => "Json",
            TrustRecordError::Generation => "Generation",
        }
    }
}

impl std::fmt::Display for TrustRecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrustRecordError::Record(e) => write!(f, "{e}"),
            TrustRecordError::Json => write!(f, "0x8011 payload: policy_json does not parse"),
            TrustRecordError::Generation => {
                write!(
                    f,
                    "0x8011 payload: generation is not the policy's generation"
                )
            }
        }
    }
}

/// The `0x8011` payload of `policy`, whose exact JSON bytes are `json`.
///
/// # Errors
/// `TooLarge` for a `json` over 61,440 bytes; [`TrustRecordError::Json`] when `json` does not parse;
/// [`TrustRecordError::Generation`] when `json` is not `policy` (another generation).
#[cfg_attr(not(test), allow(dead_code))] // S6h-2: the PUT route journals the accepted policy with it
pub(crate) fn encode_trust_record(
    json: &[u8],
    policy: &TrustPolicy,
) -> Result<Vec<u8>, TrustRecordError> {
    if json.len() > rec::MAX_POLICY_JSON {
        return Err(TrustRecordError::Record(RecordError::TooLarge));
    }
    let parsed = TrustPolicy::from_json(json).map_err(|_| TrustRecordError::Json)?;
    if parsed.generation != policy.generation {
        return Err(TrustRecordError::Generation);
    }
    rec::encode(&TrustRecord {
        policy_json: json.to_vec(),
        generation: parsed.generation,
    })
    .map_err(TrustRecordError::Record)
}

/// Decodes a `0x8011` payload of `payload_version`: the policy's exact JSON bytes and the policy they parse to.
///
/// # Errors
/// The map layer's refusal, then [`TrustRecordError::Json`], then [`TrustRecordError::Generation`].
pub(crate) fn decode_trust_record(
    bytes: &[u8],
    payload_version: u16,
) -> Result<(Vec<u8>, TrustPolicy), TrustRecordError> {
    let r = rec::decode(bytes, payload_version).map_err(TrustRecordError::Record)?;
    // S6-R22: parse key 1 once, then compare key 2 with the parsed policy's generation
    let policy = TrustPolicy::from_json(&r.policy_json).map_err(|_| TrustRecordError::Json)?;
    if policy.generation != r.generation {
        return Err(TrustRecordError::Generation);
    }
    Ok((r.policy_json, policy))
}

/// What the journal says about the trust policy (S6-R23): the LATEST `0x8011` record only.
#[derive(Clone, Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one value per packages host, held for the process lifetime"
)]
pub(crate) enum JournalTrust {
    /// No `0x8011` record: the operator file, else the built-in anchors.
    Absent,
    /// The latest record decodes: its policy is the only candidate (admissibility is still checked).
    Policy {
        /// The policy's exact JSON bytes (key 1).
        #[allow(dead_code, reason = "S6h-2's PUT route reads it")]
        json: Vec<u8>,
        policy: TrustPolicy,
        /// The record's journal seq (S6i C5: the GET names it when the policy is inadmissible).
        seq: u64,
    },
    /// The latest record is corrupt: no policy, never an older record or the file. `seq` is the record's journal seq
    /// (`None` when the journal itself could not be read).
    Corrupt { seq: Option<u64> },
}

/// The fold at start (S6-R23): the latest `0x8011` frame decides, alone.
pub(crate) fn fold_trust<'a>(frames: impl IntoIterator<Item = &'a Frame>) -> JournalTrust {
    let Some(f) = frames
        .into_iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .max_by_key(|f| f.seq)
    else {
        return JournalTrust::Absent;
    };
    match decode_trust_record(&f.payload, f.payload_version) {
        Ok((json, policy)) => JournalTrust::Policy {
            json,
            policy,
            seq: f.seq,
        },
        Err(e) => {
            // SEAM-19 INV-DEP-52: a corrupt latest trust record fails closed; nothing older is served
            tracing::error!(
                f.record_type = RECORD_TYPE,
                f.seq = f.seq,
                error = %e,
                "trust policy: the latest 0x8011 record is corrupt; no policy"
            );
            JournalTrust::Corrupt { seq: Some(f.seq) }
        }
    }
}

/// Why the latest `0x8011` record gives no policy (S6i C5; S6-R27 C1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LatestFailure {
    /// It does not decode.
    Unreadable,
    /// It decodes, but this build may not verify under its policy.
    Inadmissible,
}

impl LatestFailure {
    /// The GET's `unavailable_reason` (S6i C5).
    pub(crate) fn reason(self) -> &'static str {
        use nv_stx_mgmt_api::trust::{LATEST_RECORD_INADMISSIBLE, LATEST_RECORD_UNREADABLE};
        match self {
            LatestFailure::Unreadable => LATEST_RECORD_UNREADABLE,
            LatestFailure::Inadmissible => LATEST_RECORD_INADMISSIBLE,
        }
    }
}

/// What ALL the journal's `0x8011` records say (S1.6 S6-R27 C1, C2), for a reprovision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrustHistory {
    /// The highest generation any record gives: a corrupt record whose key 2 decodes counts, at the higher of its
    /// key 2 and its key 1 policy's generation when that policy parses.
    pub(crate) highest: Option<u64>,
    /// The class of the highest-generation record whose policy parses AND whose class this build admits (C2, as
    /// nv-stx ruled on #1249 MED-2: a fixture-class record in a non-bed journal never pins the class).
    pub(crate) class: Option<nv_stx_package::PolicyClass>,
    /// The journal seqs of the records whose generation cannot be read, ascending.
    pub(crate) unreadable: Vec<u64>,
    /// The latest record's seq, and why it gives no policy (`None`: it is an admissible policy).
    pub(crate) latest: Option<(u64, Option<LatestFailure>)>,
}

/// Folds every `0x8011` frame (S6-R27 C1, C2); `admissible` is the agent's admissibility rule for a whole policy
/// (it names the latest record's failure) and `class_admissible` its rule for a class alone, the only filter on C2's
/// class: a record of an inadmissible class, valid or salvaged, never pins it, while C1 still counts its generation.
/// C2 never takes the whole-policy rule, so a future non-class term (an expiry, a key window) can never drop a
/// production record from C2 and open a downgrade (nv-stx's condition 1).
pub(crate) fn fold_history<'a>(
    frames: impl IntoIterator<Item = &'a Frame>,
    admissible: impl Fn(&TrustPolicy) -> bool,
    class_admissible: impl Fn(nv_stx_package::PolicyClass) -> bool,
) -> TrustHistory {
    let mut h = TrustHistory::default();
    // (generation, class) of the highest record whose class is known
    let mut classed: Option<(u64, nv_stx_package::PolicyClass)> = None;
    for f in frames.into_iter().filter(|f| f.record_type == RECORD_TYPE) {
        let (generation, class, failure) = match decode_trust_record(&f.payload, f.payload_version)
        {
            Ok((_, p)) => {
                let failure = (!admissible(&p)).then_some(LatestFailure::Inadmissible);
                (Some(p.generation), Some(p.policy_class), failure)
            }
            Err(_) => match rec::salvage(&f.payload, f.payload_version) {
                Some((g, json)) => {
                    // C1 fails closed: a corrupt record counts at the HIGHER of its key 2 and the generation its
                    // key 1 policy states, so a decayed key 2 can never lower the floor (S6i review HIGH-1); the
                    // class comes from that policy whatever its generation
                    let parsed = json.and_then(|j| TrustPolicy::from_json(&j).ok());
                    let generation = parsed.as_ref().map_or(g, |p| g.max(p.generation));
                    let class = parsed.map(|p| p.policy_class);
                    (Some(generation), class, Some(LatestFailure::Unreadable))
                }
                None => (None, None, Some(LatestFailure::Unreadable)),
            },
        };
        match generation {
            Some(g) => {
                h.highest = Some(h.highest.map_or(g, |x| x.max(g)));
                if let Some(c) = class
                    && class_admissible(c)
                    && classed.is_none_or(|(cg, _)| g >= cg)
                {
                    classed = Some((g, c));
                }
            }
            None => h.unreadable.push(f.seq),
        }
        if h.latest.is_none_or(|(s, _)| f.seq > s) {
            h.latest = Some((f.seq, failure));
        }
    }
    h.unreadable.sort_unstable();
    h.class = classed.map(|(_, c)| c);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/formats/fixtures/host-journal/trust-policy-record.v1.vectors.txt"
    ));

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every vector of the independent reference: each accept vector is reproduced byte for byte and round-trips,
    /// every refuse vector is refused with its class.
    #[test]
    fn the_codec_matches_the_reference_vectors() {
        let (mut accepts, mut classes) = (0, std::collections::BTreeSet::new());
        for line in VECTORS
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "accept" => {
                    let (generation, json, bytes) =
                        (f[2].parse::<u64>().unwrap(), unhex(f[3]), unhex(f[4]));
                    let (got_json, policy) =
                        decode_trust_record(&bytes, 1).unwrap_or_else(|e| panic!("{}: {e}", f[1]));
                    assert_eq!(got_json, json, "{}", f[1]);
                    assert_eq!(policy.generation, generation, "{}", f[1]);
                    assert!(policy.acceptable_on_card(), "{}: admissible", f[1]);
                    let again = encode_trust_record(&json, &policy).unwrap();
                    assert_eq!(again, bytes, "{}: byte for byte", f[1]);
                    assert_eq!(decode_trust_record(&again, 1).unwrap().0, json);
                    accepts += 1;
                }
                "refuse" => {
                    let e = decode_trust_record(&unhex(f[3]), 1).unwrap_err();
                    assert_eq!(e.class(), f[2], "{}", f[1]);
                    classes.insert(f[2].to_owned());
                }
                "refuse-version" => {
                    let v = f[2].parse::<u16>().unwrap();
                    let e = decode_trust_record(&unhex(f[3]), v).unwrap_err();
                    assert_eq!(e.class(), "UnknownPayloadVersion", "{}", f[1]);
                    classes.insert("UnknownPayloadVersion".to_owned());
                }
                "refuse-fill" => {
                    let mut b = unhex(f[3]);
                    let fill = unhex(f[4])[0];
                    b.extend(std::iter::repeat_n(fill, f[5].parse::<usize>().unwrap()));
                    b.extend(unhex(f[6]));
                    let e = decode_trust_record(&b, 1).unwrap_err();
                    assert_eq!(e.class(), f[2], "{}", f[1]);
                    classes.insert(f[2].to_owned());
                }
                other => panic!("unknown vector line {other}"),
            }
        }
        assert!(accepts >= 2, "{accepts} accept vectors");
        for c in [
            "Malformed",
            "UnknownKey",
            "UnknownPayloadVersion",
            "TooLarge",
            "Digest",
            "Json",
            "Generation",
        ] {
            assert!(classes.contains(c), "no {c} refuse vector");
        }
    }

    /// The encoder refuses what a record may not hold: a JSON over 61,440 bytes, a JSON that does not parse, and a JSON
    /// that is not the given policy.
    #[test]
    fn the_encoder_refuses_what_a_record_may_not_hold() {
        let line = VECTORS.lines().find(|l| l.starts_with("accept ")).unwrap();
        let f: Vec<&str> = line.split(' ').collect();
        let (json, policy) = decode_trust_record(&unhex(f[4]), 1).unwrap();
        let big = vec![b' '; rec::MAX_POLICY_JSON + 1];
        assert_eq!(
            encode_trust_record(&big, &policy).unwrap_err().class(),
            "TooLarge"
        );
        assert_eq!(
            encode_trust_record(b"{not json", &policy).unwrap_err(),
            TrustRecordError::Json
        );
        let mut other = policy.clone();
        other.generation += 1;
        assert_eq!(
            encode_trust_record(&json, &other).unwrap_err(),
            TrustRecordError::Generation
        );
    }

    /// The reference vector `name`'s record bytes and decoded policy.
    fn vector(name: &str) -> (Vec<u8>, TrustPolicy) {
        let line = VECTORS
            .lines()
            .find(|l| l.split(' ').nth(1) == Some(name))
            .unwrap();
        let bytes = unhex(line.split(' ').nth(4).unwrap());
        let policy = decode_trust_record(&bytes, 1).unwrap().1;
        (bytes, policy)
    }

    fn frame(seq: u64, record_type: u16, payload: Vec<u8>) -> Frame {
        Frame {
            flags: 0,
            seq,
            record_type,
            payload_version: PAYLOAD_VERSION,
            payload,
        }
    }

    /// #1249 review MED-3: `fold_history` over valid records takes the highest generation and its class, ignores other
    /// record types, and names the latest record (admissible: no failure; inadmissible: `Inadmissible`).
    #[test]
    fn the_history_fold_takes_the_highest_valid_generation_and_names_the_latest() {
        let ((g5, _), (g6, p6)) = (vector("gen-5"), vector("gen-6"));
        let frames = [
            frame(1, RECORD_TYPE, g6.clone()),
            frame(2, 0x0100, b"not a trust record".to_vec()),
            frame(3, RECORD_TYPE, g5),
        ];
        let h = fold_history(&frames, |_| true, |_| true);
        assert_eq!(h.highest, Some(6));
        assert_eq!(h.class, Some(p6.policy_class));
        assert!(h.unreadable.is_empty());
        assert_eq!(h.latest, Some((3, None)));
        let h = fold_history(&frames, |_| false, |_| true);
        assert_eq!(h.latest, Some((3, Some(LatestFailure::Inadmissible))));
        assert_eq!(h.highest, Some(6));
        assert_eq!(
            fold_history(&[], |_| true, |_| true),
            TrustHistory::default()
        );
    }

    /// #1249 review MED-3: a corrupt record whose key 2 decodes counts at its generation (never in `unreadable`); a
    /// record whose generation cannot be read is listed by seq; either as the latest is `Unreadable`.
    #[test]
    fn the_history_fold_salvages_a_readable_generation_and_lists_the_rest() {
        let ((g5, _), (mut g6, p6)) = (vector("gen-5"), vector("gen-6"));
        if let Some(b) = g6.last_mut() {
            *b ^= 0x01; // key 3, the digest: the record no longer decodes, key 2 still reads 6
        }
        assert!(decode_trust_record(&g6, 1).is_err());
        assert_eq!(rec::salvage(&g6, 1).map(|s| s.0), Some(6));
        let frames = [
            frame(1, RECORD_TYPE, g5),
            frame(2, RECORD_TYPE, b"\xff\x00".to_vec()),
            frame(3, RECORD_TYPE, g6),
        ];
        let h = fold_history(&frames, |_| true, |_| true);
        assert_eq!(h.highest, Some(6));
        assert_eq!(h.class, Some(p6.policy_class));
        assert_eq!(h.unreadable, vec![2]);
        assert_eq!(h.latest, Some((3, Some(LatestFailure::Unreadable))));
        // a record whose generation cannot be read as the latest is `Unreadable` too, and adds nothing to `highest`
        let frames = [frame(7, RECORD_TYPE, b"\xa0".to_vec())];
        let h = fold_history(&frames, |_| true, |_| true);
        assert_eq!(
            (h.highest, h.class, h.unreadable, h.latest),
            (
                None,
                None,
                vec![7],
                Some((7, Some(LatestFailure::Unreadable)))
            )
        );
    }

    /// #1249 review HIGH-1 at the fold: a key 2 that decayed BELOW its policy's generation (6 read as 3) counts at the
    /// policy's 6; one that decayed ABOVE (6 read as 9) counts at 9. The floor never goes down.
    #[test]
    fn the_history_fold_counts_a_corrupt_record_at_its_higher_generation() {
        let (g6, p6) = vector("gen-6");
        // key 2 = 6 (`02 06`) followed by key 3's header (`03 58 20`): unique in the record
        let at: Vec<usize> = g6
            .windows(5)
            .enumerate()
            .filter(|(_, w)| *w == [0x02, 0x06, 0x03, 0x58, 0x20])
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "key 2 then key 3 must occur once");
        for (decayed, want) in [(0x03u8, 6u64), (0x09, 9)] {
            let mut bad = g6.clone();
            if let Some(b) = bad.get_mut(at[0] + 1) {
                *b = decayed;
            }
            assert!(decode_trust_record(&bad, 1).is_err());
            let h = fold_history(&[frame(1, RECORD_TYPE, bad)], |_| true, |_| true);
            assert_eq!(h.highest, Some(want), "key 2 read as {decayed}");
            assert_eq!(h.class, Some(p6.policy_class));
            assert!(h.unreadable.is_empty());
        }
    }
}
