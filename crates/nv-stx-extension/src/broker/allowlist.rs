//! Host-call method allowlists per `(binding generation, hook)` (SEAM-16 §3.12.4).
//!
//! The allowlist is computed from the effective capability set (§3.14.2). A call outside it is
//! `EXT_CAPABILITY_DENIED` and audited, and the third such call in one session terminates the worker. A method ID the
//! registry does not list (unknown, or remote-only such as 0x0080 `claim`) is denied the same way: default deny.

use std::collections::BTreeSet;

use nv_stx_extension_api::capability::CapabilitySet;
use nv_stx_extension_api::errors::ExtError;

/// What a method needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Needs {
    /// An exact capability name.
    Exact(&'static str),
    /// Any capability with this prefix; the call's argument is a handle that `HandleTable::resolve` checks
    /// (`await_task`).
    Prefix(&'static str),
    /// The capability `prefix + target`, where the target is the op, kind or profile the call names
    /// (`request_native_operation`, `propose_mutation`, `egress_request`).
    Targeted(&'static str),
    /// A job invocation context (no capability; job invocations only).
    JobContext,
}

/// The local-profile method registry of SEAM-16 §3.12.4 (remote-only methods 0x0080/0x0081 are absent).
const METHODS: [(u16, Needs); 20] = [
    (0x0001, Needs::Exact("source.read")),          // read_range
    (0x0002, Needs::Exact("metadata.read")),        // describe
    (0x0003, Needs::Exact("derived.create")),       // begin_output
    (0x0004, Needs::Exact("derived.create")),       // write_output
    (0x0005, Needs::Exact("derived.create")),       // finish_output
    (0x0006, Needs::Exact("state.private")),        // state_get
    (0x0007, Needs::Exact("state.private")),        // state_compare_exchange
    (0x0008, Needs::JobContext),                    // checkpoint
    (0x0009, Needs::JobContext),                    // heartbeat
    (0x000A, Needs::Exact("metric.emit")),          // emit_metric
    (0x000B, Needs::Exact("log.emit")),             // log
    (0x000C, Needs::Targeted("native.op:")),        // request_native_operation
    (0x000D, Needs::Prefix("native.op:")),          // await_task
    (0x000E, Needs::Targeted("mutation.propose:")), // propose_mutation
    (0x000F, Needs::Exact("catalog.list")),         // catalog_list
    (0x0010, Needs::Exact("catalog.snapshot")),     // catalog_snapshot_open/scan/close
    (0x0011, Needs::Targeted("egress:")),           // egress_request
    (0x0040, Needs::Exact("native.map-window")),    // map_window
    (0x0041, Needs::Exact("transfer.remote")),      // submit_transfer
    (0x0042, Needs::Exact("transfer.remote")),      // await_completion
];

/// The methods one `(binding generation, hook)` may call, and the targets of its targeted methods. The default is the
/// empty allowlist, which denies every call (fail closed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowlist {
    methods: BTreeSet<u16>,
    /// Effective capability names that a targeted method can name (`native.op:<op>`, `egress:<profile>`, …).
    targets: BTreeSet<String>,
}

fn needs_of(method: u16) -> Option<Needs> {
    METHODS.iter().find(|(m, _)| *m == method).map(|(_, n)| *n)
}

fn has_prefixed(effective: &CapabilitySet, p: &str) -> bool {
    effective
        .iter()
        .any(|c| c.as_str().starts_with(p) && c.as_str().len() > p.len())
}

impl Allowlist {
    /// Computes the allowlist from the effective capabilities; `job` says whether the invocation is a job.
    pub fn compute(effective: &CapabilitySet, job: bool) -> Allowlist {
        let ok = |n: Needs| match n {
            Needs::Exact(c) => effective.contains(c),
            Needs::Prefix(p) | Needs::Targeted(p) => has_prefixed(effective, p),
            Needs::JobContext => job,
        };
        let methods = METHODS
            .iter()
            .filter(|(_, n)| ok(*n))
            .map(|(m, _)| *m)
            .collect();
        let targets = effective
            .iter()
            .map(|c| c.as_str())
            .filter(|c| {
                METHODS.iter().any(|(_, n)| {
                    matches!(n, Needs::Targeted(p) if c.starts_with(p) && c.len() > p.len())
                })
            })
            .map(str::to_owned)
            .collect();
        Allowlist { methods, targets }
    }

    /// Whether `method` is in the allowlist at all. For a targeted method this is necessary, not sufficient: the
    /// dispatcher must use [`Allowlist::allows_call`] (through [`CallGate::check`]) with the op, kind or profile the
    /// request names.
    pub fn allows(&self, method: u16) -> bool {
        self.methods.contains(&method)
    }

    /// Whether this call is allowed: the method, and for a targeted method the exact `prefix + target` capability.
    /// A targeted method without a target is refused.
    pub fn allows_call(&self, method: u16, target: Option<&str>) -> bool {
        if !self.allows(method) {
            return false;
        }
        match needs_of(method) {
            Some(Needs::Targeted(p)) => target.is_some_and(|t| {
                !t.is_empty() && self.targets.iter().any(|n| n.strip_prefix(p) == Some(t))
            }),
            Some(_) => true,
            None => false,
        }
    }
}

/// Outcome of checking a host call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallDecision {
    /// Dispatch the call.
    Allow,
    /// Answer `EXT_CAPABILITY_DENIED` and audit.
    Deny(ExtError),
    /// Third denial in the session: answer, audit and terminate the worker.
    Terminate(ExtError),
}

/// Denial threshold per session (SEAM-16 §3.12.4).
pub const DENIALS_BEFORE_TERMINATE: u32 = 3;

/// Per-session call gate.
#[derive(Debug, Default)]
pub struct CallGate {
    denials: u32,
}

impl CallGate {
    /// Checks one host call against the invocation's allowlist. `target` is the op, mutation kind or egress profile
    /// a targeted method names (`None` for the other methods); a targeted call is allowed only for a target in the
    /// effective set.
    pub fn check(&mut self, allow: &Allowlist, method: u16, target: Option<&str>) -> CallDecision {
        if allow.allows_call(method, target) {
            return CallDecision::Allow;
        }
        // SEAM-16 INV-EXT-14: a call outside the effective capability set, including a targeted call naming an op,
        // kind or profile the set does not hold, is denied; repeated probing ends the worker.
        self.deny()
    }

    /// Counts one denial the method decided after the allowlist passed, and answers it as [`Self::check`] answers its
    /// own: `EXT_CAPABILITY_DENIED`, the third in the session terminating the worker. `emit_metric` uses it for a name
    /// outside the binding's approved set (WP-D2-02 slice 7), so probing for names ends the worker as probing for
    /// methods does.
    pub fn deny(&mut self) -> CallDecision {
        self.denials = self.denials.saturating_add(1);
        if self.denials >= DENIALS_BEFORE_TERMINATE {
            CallDecision::Terminate(ExtError::CapabilityDenied)
        } else {
            CallDecision::Deny(ExtError::CapabilityDenied)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_extension_api::capability::{CapabilityInputs, CapabilityName, effective};
    use nv_stx_extension_api::hooks::HookId;

    fn set(names: &[&str]) -> CapabilitySet {
        CapabilitySet::from_names(names.iter().map(|n| CapabilityName::new(n).unwrap()))
    }

    #[test]
    fn allowlist_from_effective_capabilities() {
        let a = Allowlist::compute(&set(&["metadata.read", "log.emit"]), false);
        assert!(a.allows(0x0002));
        assert!(a.allows(0x000B));
        assert!(!a.allows(0x0001));
        assert!(!a.allows(0x0008), "job methods need a job invocation");
        let j = Allowlist::compute(
            &set(&["native.op:lz4-decompress", "egress:https-webhook-v1"]),
            true,
        );
        assert!(j.allows(0x000C) && j.allows(0x000D) && j.allows(0x0011) && j.allows(0x0008));
        // a bare prefix is not a capability
        let bare = Allowlist::compute(&set(&["egress:"]), false);
        assert!(!bare.allows(0x0011));
    }

    #[test]
    fn unknown_and_remote_only_methods_are_denied() {
        let all = set(&[
            "metadata.read",
            "source.read",
            "derived.create",
            "state.private",
        ]);
        let a = Allowlist::compute(&all, true);
        let mut g = CallGate::default();
        assert_eq!(g.check(&a, 0x0002, None), CallDecision::Allow);
        assert_eq!(
            g.check(&a, 0x7FFF, None),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x0080, None),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x0041, None),
            CallDecision::Terminate(ExtError::CapabilityDenied)
        );
    }

    /// WP-D2-02 slice 7: a denial the method decides (`deny`) shares the session's count with the allowlist's own, so a
    /// mix of the two still ends the worker at the third.
    #[test]
    fn a_method_denial_counts_with_the_allowlist_denials() {
        let a = Allowlist::compute(&set(&["metric.emit"]), false);
        let mut g = CallGate::default();
        assert_eq!(g.check(&a, 0x000A, None), CallDecision::Allow);
        assert_eq!(g.deny(), CallDecision::Deny(ExtError::CapabilityDenied));
        assert_eq!(
            g.check(&a, 0x000B, None),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.deny(),
            CallDecision::Terminate(ExtError::CapabilityDenied)
        );
    }

    #[test]
    fn targeted_call_checks_its_target() {
        let a = Allowlist::compute(
            &set(&[
                "native.op:lz4-decompress",
                "egress:https-webhook-v1",
                "mutation.propose:tag",
            ]),
            false,
        );
        let cases: [(u16, &str, &str); 3] = [
            (0x000C, "lz4-decompress", "sha256"),
            (0x0011, "https-webhook-v1", "s3-replica-v1"),
            (0x000E, "tag", "delete"),
        ];
        for (m, held, other) in cases {
            // positive: the held target is allowed
            assert!(a.allows_call(m, Some(held)), "{m:#06x} {held}");
            // the method alone does not authorise another target, an empty target or none
            assert!(!a.allows_call(m, Some(other)), "{m:#06x} {other}");
            assert!(!a.allows_call(m, Some("")));
            assert!(!a.allows_call(m, None));
            assert!(a.allows(m), "the method itself stays listed");
        }
        // await_task takes a handle, not a target
        assert!(a.allows_call(0x000D, None));
        // the gate counts a wrong-target call as a denial
        let mut g = CallGate::default();
        assert_eq!(
            g.check(&a, 0x000C, Some("lz4-decompress")),
            CallDecision::Allow
        );
        assert_eq!(
            g.check(&a, 0x000C, Some("sha256")),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x0011, None),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x000E, Some("delete")),
            CallDecision::Terminate(ExtError::CapabilityDenied)
        );
    }

    #[test]
    fn metadata_hook_allowlist_has_no_read_range() {
        let all = set(&["metadata.read", "source.read", "source.range", "log.emit"]);
        let inputs = CapabilityInputs {
            manifest: all.clone(),
            platform: all.clone(),
            tenant_ceiling: all.clone(),
            namespace_policy: all.clone(),
            binding: all,
        };
        let admit = Allowlist::compute(
            &effective(&inputs, HookId::from_name("put.admit").unwrap()),
            false,
        );
        assert!(
            !admit.allows(0x0001),
            "INV-EXT-32: a metadata hook gets no body access"
        );
        assert!(admit.allows(0x0002));
        let inspect = Allowlist::compute(
            &effective(&inputs, HookId::from_name("put.inspect").unwrap()),
            false,
        );
        assert!(inspect.allows(0x0001));
    }
}
