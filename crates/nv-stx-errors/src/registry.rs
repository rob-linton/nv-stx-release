//! The code registry (SEAM-20 §3.4): one [`CodeEntry`] per registered code, generated from
//! `schemas/errors/<code>.v1.toml` by `cargo xtask codegen` (generator `errors-registry`).

use crate::code::ErrorCode;
use crate::effect::Effect;
use crate::error::StaticError;
use crate::generated::{DOMAINS, kinds::ErrorKind};
use crate::retry::RetryClass;

/// Lifecycle of a registered code. Retired codes stay listed forever and are never reused (INV-ERR-03).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeStatus {
    /// May be raised.
    Active,
    /// Kept for decoding only; never raised.
    Retired,
}

/// One registered code: the registry fixes its kind and defaults; raise sites choose only within
/// `retry_allowed` and `effect_allowed` (SEAM-20 §3.2, §3.4).
#[derive(Debug)]
pub struct CodeEntry {
    base: StaticError,
    name: &'static str,
    kind: ErrorKind,
    retry_allowed: &'static [RetryClass],
    effect_allowed: &'static [Effect],
    message_id: &'static str,
    message: &'static str,
    status: CodeStatus,
    /// The approved per-code management HTTP status (SEAM-20 §3.21), or 0 for the kind's status. The
    /// `errors-registry` generator sets it only for a row of §3.21's "Approved per-code `http` overrides" table, read
    /// from the seam document (CT-ERR-01).
    http: u16,
    /// The per-code S3 override (SEAM-20 §3.20): the S3 code and its SEAM-07 §3.23 status, or `None` for the kind's
    /// default. The generator sets it only from the fragment's `s3` field, checked against SEAM-07 §3.23 (CT-ERR-01).
    s3: Option<(&'static str, u16)>,
}

impl CodeEntry {
    /// Used by the generated tables only.
    #[allow(clippy::too_many_arguments)] // mirrors the fragment entry, one argument per key
    pub(crate) const fn new(
        code: ErrorCode,
        name: &'static str,
        kind: ErrorKind,
        retry: RetryClass,
        retry_allowed: &'static [RetryClass],
        effect: Effect,
        effect_allowed: &'static [Effect],
        message_id: &'static str,
        message: &'static str,
        status: CodeStatus,
    ) -> Self {
        Self {
            base: StaticError::new(code, retry, effect),
            name,
            kind,
            retry_allowed,
            effect_allowed,
            message_id,
            message,
            status,
            http: 0,
            s3: None,
        }
    }

    /// Used by the generated tables only, for a code whose fragment carries an `s3` override (SEAM-20 §3.20). The
    /// status is the S3 code's SEAM-07 §3.23 catalogue status, which the generator reads from that document.
    pub(crate) const fn with_s3(mut self, code: &'static str, status: u16) -> Self {
        self.s3 = Some((code, status));
        self
    }

    /// The per-code S3 override (SEAM-20 §3.20), or `None` when the code renders its kind's default. Used by
    /// [`crate::map::s3::to_s3`].
    pub const fn s3_override(&self) -> Option<(&'static str, u16)> {
        self.s3
    }

    /// Used by the generated tables only, for a code with a SEAM-20 §3.21 approved `http` override (the generator
    /// emits it for no other code).
    pub(crate) const fn with_http(mut self, status: u16) -> Self {
        self.http = status;
        self
    }

    /// The approved per-code management HTTP status (SEAM-20 §3.21), or `None` when the code renders its kind's
    /// status. It applies to the management problem document only: it never affects S3 (which follows SEAM-20 §3.20,
    /// the kind default or the code's `s3`), RPC or CLI renderings.
    pub const fn http_override(&self) -> Option<u16> {
        if self.http == 0 {
            None
        } else {
            Some(self.http)
        }
    }

    /// The code.
    pub const fn code(&self) -> ErrorCode {
        self.base.code()
    }
    /// Registered name (`ERR_INTERNAL`).
    pub const fn name(&self) -> &'static str {
        self.name
    }
    /// Kind fixed by the registry (never chosen by a raise site).
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
    /// Default retry class.
    pub const fn retry(&self) -> RetryClass {
        self.base.retry()
    }
    /// Retry classes a raise site may choose.
    pub const fn retry_allowed(&self) -> &'static [RetryClass] {
        self.retry_allowed
    }
    /// Default effect.
    pub const fn effect(&self) -> Effect {
        self.base.effect()
    }
    /// Further effects a raise site may set.
    pub const fn effect_allowed(&self) -> &'static [Effect] {
        self.effect_allowed
    }
    /// Stable message template ID.
    pub const fn message_id(&self) -> &'static str {
        self.message_id
    }
    /// English message template.
    pub const fn message(&self) -> &'static str {
        self.message
    }
    /// Active or retired.
    pub const fn status(&self) -> CodeStatus {
        self.status
    }

    /// Whether a raise site may choose `r`.
    pub fn allows_retry(&self, r: RetryClass) -> bool {
        self.retry_allowed.contains(&r)
    }

    /// Whether a raise site may set `e` (the default or one of `effect_allowed`).
    pub fn allows_effect(&self, e: Effect) -> bool {
        e == self.effect() || self.effect_allowed.contains(&e)
    }

    /// The allocation-free error with the registry defaults, or `None` when the default effect needs a
    /// `ReconcileRef` or `PartialOutcome` (INV-ERR-13) or the code is retired.
    pub fn static_error(&'static self) -> Option<&'static StaticError> {
        match (self.status, self.effect()) {
            (CodeStatus::Active, Effect::None | Effect::Committed) => Some(&self.base),
            _ => None,
        }
    }
}

/// Looks up a code in every registered domain.
pub fn lookup(code: ErrorCode) -> Option<&'static CodeEntry> {
    let table = DOMAINS.iter().find(|t| {
        t.first()
            .is_some_and(|e| e.code().domain() == code.domain())
    })?;
    table
        .binary_search_by_key(&code.ordinal(), |e| e.code().ordinal())
        .ok()
        .and_then(|i| table.get(i))
}

/// Looks up a code by its registered name.
pub fn lookup_name(name: &str) -> Option<&'static CodeEntry> {
    entries().find(|e| e.name == name)
}

/// Every registered entry, domain by domain, in ordinal order.
pub fn entries() -> impl Iterator<Item = &'static CodeEntry> {
    DOMAINS.iter().flat_map(|t| t.iter())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::err;

    #[test]
    fn every_err_constant_is_registered() {
        let n = entries().filter(|e| e.code().domain() == 0x14).count();
        assert_eq!(n, 35, "35 active ERR codes (§3.5 minus reserved 19 and 25)");
        for e in entries() {
            assert_eq!(lookup(e.code()).map(CodeEntry::name), Some(e.name()));
            assert_eq!(lookup_name(e.name()).map(CodeEntry::code), Some(e.code()));
            assert!(e.allows_retry(e.retry()), "{}", e.name());
            assert!(
                ErrorCode::from_wire(e.code().get()).is_some(),
                "{}",
                e.name()
            );
        }
    }

    #[test]
    fn reserved_ordinals_are_not_registered() {
        assert_eq!(err::RESERVED, &[19, 25]);
        for o in err::RESERVED {
            let c = ErrorCode::from_wire(0x1400_0000 | u32::from(*o)).expect("valid layout");
            assert!(lookup(c).is_none(), "ordinal {o} must stay unused");
        }
        assert!(lookup_name("ERR_IDEMPOTENCY_IN_PROGRESS").is_none());
        // S3 (SEAM-07 §3.23): ordinal 31 was retired before first use; its name and code are never registered, while
        // the neighbouring ordinals 30 and 32 are
        assert_eq!(crate::s3::RESERVED, &[31]);
        let c = ErrorCode::from_wire(0x0700_001F).expect("valid layout");
        assert!(lookup(c).is_none(), "S3 ordinal 31 must stay unused");
        assert!(lookup_name("S3_PREAUTH_BUDGET_EXHAUSTED").is_none());
        assert!(lookup_name("S3_CUOBJECT_NOT_QUALIFIED").is_some());
        assert!(lookup_name("S3_LIST_SCAN_BUDGET_EXHAUSTED").is_some());
    }

    #[test]
    fn unknown_domain_and_ordinal_miss() {
        assert!(lookup(ErrorCode::from_wire(0x7F00_0001).expect("valid")).is_none());
        assert!(lookup(ErrorCode::from_wire(0x1400_FFFF).expect("valid")).is_none());
        assert!(lookup(err::ERR_LIMIT_EXCEEDED).is_some());
    }

    #[test]
    fn static_errors_only_for_none_or_committed_defaults() {
        let e = lookup(err::ERR_OUTCOME_UNKNOWN).expect("registered");
        assert_eq!(e.effect(), Effect::Unknown);
        assert!(e.static_error().is_none());
        let e = lookup(err::ERR_DEADLINE_EXCEEDED).expect("registered");
        assert!(e.static_error().is_some());
    }

    /// SEAM-20 0.12, the ID fragment: the codes a DEV-0 runner names as expected guards resolve to Active entries with
    /// their SEAM-13 §6.1 kind (PRESERVE), while a code SEAM-13 retired before first use and an invented name resolve
    /// to nothing (DENY), so a negative assertion can never name an unregistered ID code.
    #[test]
    fn ct_err_02_id_codes_resolve() {
        for (name, kind) in [
            ("ID_TIME_UNTRUSTED", "freshness_unavailable"),
            ("ID_CERT_EXPIRED", "unauthenticated"),
            ("ID_ADMISSION_MISSING", "permission_denied"),
            ("ID_EVIDENCE_REPLAY", "payload_invalid"),
        ] {
            let e = lookup_name(name).unwrap_or_else(|| panic!("{name} is not registered"));
            assert_eq!(e.status(), CodeStatus::Active, "{name}");
            assert_eq!(e.kind().public_code(), kind, "{name}");
            assert_eq!(e.code().domain(), 0x0D, "{name}");
        }
        for name in [
            "ID_ENDPOINT_AUTHORITY_MISMATCH",
            "ID_ENDPOINT_UNKNOWN",
            "ID_NOT_A_CODE",
        ] {
            assert!(lookup_name(name).is_none(), "{name} must not resolve");
        }
    }

    /// SEAM-20 0.15, the NET fragment. PRESERVE: every code in the hand-written fixture
    /// schemas/errors/fixtures/net/codes.v1.json (copied from the SEAM-12 0.4 §6 Kind and Retry columns, not from the
    /// fragment) resolves to an Active entry in domain 0x0C with the fixture's kind and default retry class, and the
    /// fixture names every registered NET code. DENY: the row SEAM-12 retired before first use (ordinal 7) and an
    /// invented name resolve to nothing, so a negative assertion can never name an unregistered NET code.
    #[test]
    fn ct_err_02_net_codes_resolve() {
        let fixture = include_str!("../../../schemas/errors/fixtures/net/codes.v1.json");
        let mut seen = 0;
        for line in fixture.lines() {
            let l = line.trim().trim_end_matches(',');
            let Some((k, v)) = l.split_once(": ") else {
                continue;
            };
            let name = k.trim_matches('"');
            if !name.starts_with("NET_") {
                continue;
            }
            let f: Vec<&str> = v.trim_matches('"').split(' ').collect();
            let [_, kind, retry, _] = f[..] else {
                panic!("{name}: want \"<hex> <kind> <retry> <effect>\"");
            };
            let e = lookup_name(name).unwrap_or_else(|| panic!("{name} is not registered"));
            assert_eq!(e.status(), CodeStatus::Active, "{name}");
            assert_eq!(e.code().domain(), 0x0C, "{name}");
            assert_eq!(e.kind().public_code(), kind, "{name} kind");
            assert_eq!(e.retry().name(), retry, "{name} retry");
            seen += 1;
        }
        assert_eq!(
            seen, 27,
            "the 27 live SEAM-12 §6 rows (0.8 adds ordinals 27 and 28)"
        );
        assert_eq!(
            entries().filter(|e| e.code().domain() == 0x0C).count(),
            seen,
            "no registered NET code missing from the fixture"
        );
        assert_eq!(crate::net::RESERVED, &[7]);
        let c = ErrorCode::from_wire(0x0C00_0007).expect("valid layout");
        assert!(lookup(c).is_none(), "NET ordinal 7 must stay unused");
        for name in ["NET_PREAUTH_EXHAUSTED", "NET_NOT_A_CODE"] {
            assert!(lookup_name(name).is_none(), "{name} must not resolve");
        }
    }

    /// SEAM-20 0.21, the IO fragment. PRESERVE: every code in the `codes` object of the hand-written fixture
    /// schemas/errors/fixtures/io/codes.v1.json (copied from the SEAM-05 §6 Kind and Retry columns, 0.4 and 0.5, not from the
    /// fragment) resolves to an Active entry in domain 0x05 with the fixture's value, kind, default retry and default
    /// effect, and the fixture names every registered IO code. DENY: the retired `IO_PERMIT_MISMATCH` (ordinal 7, the
    /// one reserved ordinal), the held `IO_FENCED` (ordinal 10), an ordinal past the table (32, since S4.7 folder ACL
    /// slice B appended `IO_SELECTION_MOVED` as row 31) and an invented name
    /// resolve to nothing, so a raise site or a negative assertion can never name an unregistered IO code.
    #[test]
    fn ct_err_02_io_codes_resolve() {
        let fixture = include_str!("../../../schemas/errors/fixtures/io/codes.v1.json");
        let mut seen = 0;
        for line in fixture.lines() {
            let l = line.trim().trim_end_matches(',');
            let Some((k, v)) = l.split_once(": ") else {
                continue;
            };
            let name = k.trim_matches('"');
            if !name.starts_with("IO_") {
                continue; // `positions` keys start with 0x: ct_err_02_io_no_ordinal_reused reads them
            }
            let f: Vec<&str> = v.trim_matches('"').split(' ').collect();
            let [hex, kind, retry, effect] = f[..] else {
                panic!("{name}: want \"<hex> <kind> <retry> <effect>\"");
            };
            let want = u32::from_str_radix(hex.trim_start_matches("0x"), 16).expect("hex");
            let e = lookup_name(name).unwrap_or_else(|| panic!("{name} is not registered"));
            assert_eq!(e.status(), CodeStatus::Active, "{name}");
            assert_eq!(e.code().domain(), 0x05, "{name}");
            assert_eq!(e.code().get(), want, "{name} value");
            assert_eq!(e.kind().public_code(), kind, "{name} kind");
            assert_eq!(e.retry().name(), retry, "{name} retry");
            assert_eq!(e.retry_allowed(), &[e.retry()], "{name} retry_allowed");
            assert_eq!(e.effect().name(), effect, "{name} effect");
            seen += 1;
        }
        assert_eq!(
            seen, 11,
            "the eleven registered SEAM-05 §6 rows (IO_NOT_RELEASED since 0.5, IO_SELECTION_MOVED since 1.0)"
        );
        assert_eq!(
            entries().filter(|e| e.code().domain() == 0x05).count(),
            seen,
            "no registered IO code missing from the fixture"
        );
        assert_eq!(crate::io::RESERVED, &[7]);
        for wire in [0x0500_0007, 0x0500_000A, 0x0500_0020] {
            let c = ErrorCode::from_wire(wire).expect("valid layout");
            assert!(lookup(c).is_none(), "{wire:#010x} must not resolve");
        }
        for name in ["IO_PERMIT_MISMATCH", "IO_FENCED", "IO_NOT_A_CODE"] {
            assert!(lookup_name(name).is_none(), "{name} must not resolve");
        }
    }

    /// SEAM-20 0.21, the IO retry and effect classes. `decide()` does not exist yet (retry.rs: it arrives with the
    /// backoff slice), so the classification is proven through `CodeEntry`, `Builder` and `map::rpc`.
    /// PRESERVE: `IO_COMMIT_AMBIGUOUS` with `ReconcileRef::Commit` keeps its code, effect `unknown` and retry `reconcile`
    /// through `to_status`/`decode_status`; the problem status is 412 for `IO_PRECONDITION_FAILED` (never for a
    /// conflict, INV-IO-52) and 503 for `IO_PUBLISH_CONFLICT`. DENY: `IO_GENERATION_EXISTS` refuses `client_restart`,
    /// and a peer status claiming it decodes as `no` with a `RetryNotAllowed` defect.
    #[test]
    fn ct_err_02_io_retry_and_effect() {
        use crate::ReconcileRef;
        use crate::io;
        use crate::map::rpc::{Call, PeerDefect, decode_status};

        let commit = ReconcileRef::Commit { commit_id: 0x5EED };
        let e = crate::NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
            .reconcile(commit)
            .build();
        assert_eq!(
            e.code(),
            io::IO_COMMIT_AMBIGUOUS,
            "INV-ERR-13 kept the code"
        );
        assert_eq!(e.effect(), Effect::Unknown);
        assert_eq!(e.retry(), RetryClass::Reconcile);
        assert_eq!(e.reconcile(), Some(&commit));
        let d = decode_status(&e.to_status(), 64, Call::Mutation(None));
        assert_eq!(d.code, io::IO_COMMIT_AMBIGUOUS);
        assert_eq!(d.kind, crate::ErrorKind::OutcomeUnknown);
        assert_eq!(
            (d.retry, d.effect),
            (RetryClass::Reconcile, Effect::Unknown)
        );
        assert_eq!(d.reconcile, Some(commit));
        assert!(d.defects.is_empty(), "{:?}", d.defects);

        // `map::problem` (the §3.21 HTTP table) exists only with the crate's `serde` feature.
        #[cfg(feature = "serde")]
        {
            use crate::map::problem::http_status_for;
            let status = |c: ErrorCode| http_status_for(lookup(c).expect("registered"));
            assert_eq!(status(io::IO_PRECONDITION_FAILED), 412);
            assert_eq!(status(io::IO_PUBLISH_CONFLICT), 503);
            assert_eq!(status(io::IO_GENERATION_EXISTS), 500);
        }

        let g = lookup(io::IO_GENERATION_EXISTS).expect("registered");
        assert!(g.allows_retry(RetryClass::No), "paired positive");
        assert!(!g.allows_retry(RetryClass::ClientRestart), "not retryable");
        let mut s = crate::NvStxError::builder(io::IO_GENERATION_EXISTS)
            .build()
            .to_status();
        let d = decode_status(&s, 64, Call::Mutation(None));
        assert_eq!(d.retry, RetryClass::No);
        assert!(d.defects.is_empty(), "paired positive: {:?}", d.defects);
        let wire = u32::from(RetryClass::ClientRestart.to_wire());
        s.retry = wire;
        let d = decode_status(&s, 64, Call::Mutation(None));
        assert_eq!(d.code, io::IO_GENERATION_EXISTS);
        assert_eq!(d.retry, RetryClass::No, "the peer's retry class is refused");
        assert!(
            d.defects.contains(&PeerDefect::RetryNotAllowed { wire }),
            "{:?}",
            d.defects
        );
    }

    /// S4.7 folder ACL slice B (SEAM-05 §6 row 31, INV-IO-52): `IO_SELECTION_MOVED`, a pinned head that moved, is never
    /// rendered 412 on any surface. DENY: its S3 rendering and (with `serde`) its problem status are not 412, unlike
    /// `IO_PRECONDITION_FAILED`, the client condition's code. ALLOW: it renders 503 `ServiceUnavailable` for every
    /// resource, is the conflict-family `stale_generation`, refreshes once and has no effect (nothing was published).
    #[test]
    fn s47_folder_put_selection_moved_is_never_412() {
        use crate::io;
        use crate::map::s3::{S3Resource, to_s3_entry};
        let moved = lookup(io::IO_SELECTION_MOVED).expect("registered");
        let condition = lookup(io::IO_PRECONDITION_FAILED).expect("registered");
        assert_eq!(moved.code().ordinal(), 31);
        assert_eq!(moved.kind(), crate::ErrorKind::StaleGeneration);
        assert_eq!(moved.retry(), RetryClass::Refresh);
        assert_eq!(moved.effect(), Effect::None);
        for r in S3Resource::ALL {
            let m = to_s3_entry(moved, r);
            assert_ne!(m.http, 412, "{r:?}");
            assert_eq!((m.code, m.http), ("ServiceUnavailable", 503), "{r:?}");
            assert_eq!(
                to_s3_entry(condition, r).http,
                412,
                "paired positive: {r:?}"
            );
        }
        #[cfg(feature = "serde")]
        {
            use crate::map::problem::http_status_for;
            assert_ne!(http_status_for(moved), 412);
            assert_eq!(http_status_for(condition), 412);
        }
    }

    /// SEAM-20 INV-ERR-13 on the IO ambiguous commit, DENY half: an `IO_COMMIT_AMBIGUOUS` without its `ReconcileRef`
    /// is a defect (debug assertion). The PRESERVE half is `ct_err_02_io_retry_and_effect`.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "INV-ERR-13")]
    fn ct_err_02_io_commit_ambiguous_without_reconcile_is_a_defect() {
        let _ = crate::NvStxError::builder(crate::io::IO_COMMIT_AMBIGUOUS).build();
    }

    /// The release half of the same rule: without a `ReconcileRef` the error becomes `ERR_INTERNAL`, keeps the
    /// unknown effect and never suggests a replay.
    #[cfg(not(debug_assertions))]
    #[test]
    fn ct_err_02_io_commit_ambiguous_without_reconcile_is_a_defect() {
        let e = crate::NvStxError::builder(crate::io::IO_COMMIT_AMBIGUOUS).build();
        assert_eq!(e.code(), err::ERR_INTERNAL);
        assert_eq!(e.effect(), Effect::Unknown);
        assert_eq!(e.retry(), RetryClass::No);
    }

    /// MD, PF, DEP, EXT, S3, ID, MGT, NET, ADM, CON, IO and TEL: the generated constants, kinds, default retry classes
    /// and default effects equal the values hand-copied into
    /// schemas/errors/fixtures/{md,pf,dep,ext,s3,id,mgt,net,adm,con,io,tel}/codes.v1.json (from the SEAM-20 §3.6 tables;
    /// for S3 from the SEAM-07 §3.23 kinds and each kind's default; for ID from the SEAM-13 §6.1 table; for MGT from the
    /// SEAM-17 §3.8 table and the SEAM-20 §3.6 MGT registration; for NET from the SEAM-12 §6 table; for CON from the
    /// SEAM-23 §6.1 table and the SEAM-20 §3.6 CON registration; for IO from the SEAM-05 §6 table; for TEL from SEAM-20
    /// §3.6's TEL row and the SEAM-18 owner's ruling S1), and every
    /// registered code of the domain is in the fixture (CT-ERR-02). The name predates the later domains and is kept because committed verification manifests
    /// cite it.
    #[test]
    fn ct_err_02_md_pf_constants_match_golden_fixtures() {
        for (fixture, prefix, domain, count) in [
            (
                include_str!("../../../schemas/errors/fixtures/md/codes.v1.json"),
                "MD_",
                0x03u8,
                // 21 since SEAM-03 0.17 / SEAM-20 0.19 (MD_GUARD_KEY_UNKNOWN); 24 since SEAM-03 0.32 / SEAM-20 0.29
                // (MD_BUCKET_EXISTS, MD_BUCKET_OWNED, MD_BUCKET_NOT_EMPTY); 25 since S4.7 task 3 (MD_SELECTION_MOVED,
                // the ResolveRead pin's refusal; the SEAM-03 §6 and SEAM-20 §3.6 rows are owed in the daily docs PR);
                // 26 since S3.6 slice 1a (MD_TENANT_NAME_TAKEN, POST /v1/tenants' taken name; rows owed likewise); 27
                // since S3.6 slice 1b (MD_NAMESPACE_NAME_TAKEN, a namespace name taken in its tenant; rows owed likewise)
                27usize,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/pf/codes.v1.json"),
                "PF_",
                0x04,
                // the 13 rows of the SEAM-04 §6 table, and PF_REPAIR_NOT_NEEDED (S4.12b R1-S, ordinal 14), then
                // PF_BACKPRESSURE (15), arm main red code first and retired the same day (operator order: no
                // client-visible throttle; the SEAM-04 §6 and SEAM-20 §3.6 rows are owed in the daily docs PR), then
                // the pool adoption route's PF_ADOPT_* refusals (16-25) and PF_POOL_ALREADY_ADOPTED (26), q192 G5
                // PR2 code first (rows owed likewise)
                26,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/dep/codes.v1.json"),
                "DEP_",
                0x13,
                // 1-25, then DEP_HELPER_REFUSED (26) since SEAM-20 0.25, then DEP_MODE_EPOCH_STALE (27), code first,
                // then DEP_GENERATION_CONFLICT (28), S1.7 code first (SEAM-19 owner ruling Q5), then
                // DEP_ROLL_QUORUM_UNSAFE (29), OQ-D0-17 (B) slice 1 code first (XO approval, 20 November 2026)
                29,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/ext/codes.v1.json"),
                "EXT_",
                0x10,
                // 1-5, then EXT_HOOK_DENIED (6), WP-D1-07 slice 2; EXT_HOOK_TIMEOUT (7) and EXT_WORKER_CRASHED (8),
                // WP-D1-07 task 7 slice 2; EXT_BINDING_SUSPENDED (9), EXT_BINDING_REVOKED (10) and
                // EXT_CAPABILITY_DENIED (11), WP-D2-04 slice 5; EXT_PACKAGE_REFERENCED (12), S2.2 task 5c;
                // EXT_INSTALLATION_ACTIVE (13), S2.2 task 5d-a; EXT_HOOK_ERROR (14) and EXT_HOOK_INDETERMINATE (15),
                // WP-D2-02 slice 2 (next free ordinals after main's 12-13); EXT_REVOKE_STOP_PENDING (16), S2.2 M3;
                // EXT_PROVIDER_STOP_FORCED (17), S2.2 task 5d-b-3; EXT_LEASE_FENCED (18), S3.4 slice 1;
                // EXT_LINEAGE_DENIED (19), S3.5 slice 2; EXT_FANOUT_EXCEEDED (20), S3.5 slice 4;
                // EXT_UNSUPPORTED (21), S2.7 3e (its first raise; next free ordinal after main's 20)
                21,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/s3/codes.v1.json"),
                "S3_",
                0x07,
                // ordinals 1-30 and 32-44 (36, S3_CHUNK_FRAMING_INVALID, since SEAM-07 0.6 / C2; 37-39, the multipart
                // completion codes, pilot; 40, S3_LOCATION_CONSTRAINT_INVALID, bucket ops; 41, S3_POLICY_MALFORMED,
                // WP-D0-17 PR-2; 42, S3_COPY_SOURCE_RANGE_INVALID, S4.6; 43, S3_TAG_INVALID, S4.6; 44,
                // S3_FOLDER_LIST_UNSUPPORTED, S4.7 folder ACL slice C)
                43,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/id/codes.v1.json"),
                "ID_",
                0x0D,
                29,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/mgt/codes.v1.json"),
                "MGT_",
                0x11,
                17,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/net/codes.v1.json"),
                "NET_",
                0x0C,
                27,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/adm/codes.v1.json"),
                "ADM_",
                0x15,
                // ordinals 6 and 8, (SEAM-21 slice 1, bucket limits) 14, 15 and 19, (slice 2, quota
                // enforcement) 1 and 12, (WP-D3-19, tenant/namespace limits) 3, and (S4.19 PR-B, ownership
                // transfer) 5
                9,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/con/codes.v1.json"),
                "CON_",
                0x17,
                // all 35 SEAM-23 §6.1 ordinals (32 at SEAM-20 0.17; CON_CLAMP_MAP_FULL, ordinal 33, since 0.28;
                // CON_LAST_ADMIN and CON_LOGIN_TAKEN, 34-35, WP-D1-01 T3)
                35,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/io/codes.v1.json"),
                "IO_",
                0x05,
                // the eleven registered SEAM-05 §6 rows (nine since SEAM-20 0.21, IO_NOT_RELEASED since SEAM-05 0.5,
                // IO_SELECTION_MOVED since S4.7 folder ACL slice B); `positions` keys start with 0x and are skipped
                11,
            ),
            (
                include_str!("../../../schemas/errors/fixtures/tel/codes.v1.json"),
                "TEL_",
                0x12,
                // the two registered TEL codes, ordinals 1 and 3 (TEL_AUDIT_SINK_UNQUALIFIED, WP-D3-22 task 3; oracle:
                // the SEAM-18 owner's ruling S1)
                2,
            ),
        ] {
            let mut seen = 0;
            for line in fixture.lines() {
                let l = line.trim().trim_end_matches(',');
                let Some((k, v)) = l.split_once(": ") else {
                    continue;
                };
                let k = k.trim_matches('"');
                if !k.starts_with(prefix) {
                    continue;
                }
                let f: Vec<&str> = v.trim_matches('"').split(' ').collect();
                let [hex, kind, retry, effect] = f[..] else {
                    panic!("{k}: want \"<hex> <kind> <retry> <effect>\"");
                };
                let want = u32::from_str_radix(hex.trim_start_matches("0x"), 16).expect("hex");
                let e =
                    lookup_name(k).unwrap_or_else(|| panic!("{k} in fixture but not registered"));
                assert_eq!(e.code().get(), want, "{k} value");
                assert_eq!(e.kind().public_code(), kind, "{k} kind");
                assert_eq!(e.retry().name(), retry, "{k} retry");
                assert_eq!(e.effect().name(), effect, "{k} effect");
                assert_eq!(lookup(e.code()).map(CodeEntry::name), Some(k));
                seen += 1;
            }
            assert_eq!(seen, count, "{prefix} fixture count");
            assert_eq!(
                entries().filter(|e| e.code().domain() == domain).count(),
                seen,
                "no registered {prefix} code missing from the fixture"
            );
        }
    }

    /// Golden values hand-written in schemas/errors/fixtures/err/codes.v1.json (independent of the generator).
    #[test]
    fn ct_err_02_constants_match_golden_fixture() {
        let fixture = include_str!("../../../schemas/errors/fixtures/err/codes.v1.json");
        let mut seen = 0;
        for line in fixture.lines() {
            let l = line.trim().trim_end_matches(',');
            let Some((k, v)) = l.split_once(": ") else {
                continue;
            };
            let k = k.trim_matches('"');
            if !k.starts_with("ERR_") {
                continue;
            }
            let hex = v.trim_matches('"').trim_start_matches("0x");
            let want = u32::from_str_radix(hex, 16).expect("hex in fixture");
            let e = lookup_name(k).unwrap_or_else(|| panic!("{k} in fixture but not registered"));
            assert_eq!(e.code().get(), want, "{k}");
            seen += 1;
        }
        assert_eq!(seen, 35, "fixture lists every active ERR code");
        assert_eq!(
            entries().filter(|e| e.code().domain() == 0x14).count(),
            seen,
            "no registered ERR code missing from the fixture"
        );
    }
}
