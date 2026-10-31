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
    /// Any capability with this prefix (`native.op:`, `mutation.propose:`, `egress:`).
    Prefix(&'static str),
    /// A job invocation context (no capability; job invocations only).
    JobContext,
}

/// The local-profile method registry of SEAM-16 §3.12.4 (remote-only methods 0x0080/0x0081 are absent).
const METHODS: [(u16, Needs); 20] = [
    (0x0001, Needs::Exact("source.read")),        // read_range
    (0x0002, Needs::Exact("metadata.read")),      // describe
    (0x0003, Needs::Exact("derived.create")),     // begin_output
    (0x0004, Needs::Exact("derived.create")),     // write_output
    (0x0005, Needs::Exact("derived.create")),     // finish_output
    (0x0006, Needs::Exact("state.private")),      // state_get
    (0x0007, Needs::Exact("state.private")),      // state_compare_exchange
    (0x0008, Needs::JobContext),                  // checkpoint
    (0x0009, Needs::JobContext),                  // heartbeat
    (0x000A, Needs::Exact("metric.emit")),        // emit_metric
    (0x000B, Needs::Exact("log.emit")),           // log
    (0x000C, Needs::Prefix("native.op:")),        // request_native_operation
    (0x000D, Needs::Prefix("native.op:")),        // await_task
    (0x000E, Needs::Prefix("mutation.propose:")), // propose_mutation
    (0x000F, Needs::Exact("catalog.list")),       // catalog_list
    (0x0010, Needs::Exact("catalog.snapshot")),   // catalog_snapshot_open/scan/close
    (0x0011, Needs::Prefix("egress:")),           // egress_request
    (0x0040, Needs::Exact("native.map-window")),  // map_window
    (0x0041, Needs::Exact("transfer.remote")),    // submit_transfer
    (0x0042, Needs::Exact("transfer.remote")),    // await_completion
];

/// The methods one `(binding generation, hook)` may call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowlist(BTreeSet<u16>);

impl Allowlist {
    /// Computes the allowlist from the effective capabilities; `job` says whether the invocation is a job.
    pub fn compute(effective: &CapabilitySet, job: bool) -> Allowlist {
        let ok = |n: Needs| match n {
            Needs::Exact(c) => effective.contains(c),
            Needs::Prefix(p) => effective
                .iter()
                .any(|c| c.as_str().starts_with(p) && c.as_str().len() > p.len()),
            Needs::JobContext => job,
        };
        Allowlist(
            METHODS
                .iter()
                .filter(|(_, n)| ok(*n))
                .map(|(m, _)| *m)
                .collect(),
        )
    }

    /// Whether `method` is allowed.
    pub fn allows(&self, method: u16) -> bool {
        self.0.contains(&method)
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
    /// Checks one host call against the invocation's allowlist.
    pub fn check(&mut self, allow: &Allowlist, method: u16) -> CallDecision {
        if allow.allows(method) {
            return CallDecision::Allow;
        }
        // SEAM-16 INV-EXT-14: a call outside the effective capability set is denied; repeated probing ends the
        // worker.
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
        assert_eq!(g.check(&a, 0x0002), CallDecision::Allow);
        assert_eq!(
            g.check(&a, 0x7FFF),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x0080),
            CallDecision::Deny(ExtError::CapabilityDenied)
        );
        assert_eq!(
            g.check(&a, 0x0041),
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
