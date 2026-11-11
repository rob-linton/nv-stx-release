//! The request decision of one hook result under its subscription's failure policy (SEAM-16 0.3 §3.10.4 and the
//! §6.1 rows for `EXT_HOOK_*` and `EXT_WORKER_*`, kind `gate_indeterminate`). Pure: the dispatcher calls it with what
//! `BrokerSession::invoke` returned and acts on the decision. WP-M0-15 F82: a gate whose worker crashed, timed out or
//! could not decide never lets a request through.
//!
//! `Retry` and `Drop` only arise for async hooks and jobs (their policies are not permitted on a synchronous gate);
//! a synchronous caller treats every decision except `Proceed` as "the operation does not proceed now". Plan building
//! already refuses a required gate on an async hook (INV-EXT-24) and a required gate whose policy could fail open
//! (`resolver`, `PlanError`); `decide` still denies in those cases, as defence in depth. Auditing a denied gate
//! (SEAM-18) belongs to the dispatcher that acts on the decision, not to this function.

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, FailurePolicy, GateOutcome};

/// What the operation does after one hook result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// No additional veto (never a grant, INV-EXT-16); a `Restrict` carries its narrowing.
    Proceed {
        /// The narrowing a `Restrict` asked for.
        restriction: Option<BoundedReason>,
    },
    /// The request fails with `code`; nothing is published.
    Deny {
        /// `EXT_HOOK_DENIED` for a veto, otherwise the failure.
        code: ExtError,
        /// The gate's bounded reason, when it gave one.
        reason: Option<BoundedReason>,
    },
    /// `store-then-quarantine`: the version commits with release `Pending` and the job retries.
    Queue {
        /// The failure.
        code: ExtError,
    },
    /// An optional observer failed: skipped, with no veto and no permission.
    Skip {
        /// The failure.
        code: ExtError,
    },
    /// An async hook or job: retried with the `ext.job` backoff profile, then dead-lettered.
    Retry {
        /// The failure.
        code: ExtError,
    },
    /// A best-effort hook: dropped and counted.
    Drop {
        /// The failure.
        code: ExtError,
    },
    /// The gate requires a processing profile; the caller applies the profile rule.
    RequireProfile {
        /// The profile.
        profile: BoundedReason,
    },
}

/// The decision for `result` from a gate that is `required` (or not) under `policy`.
pub fn decide(
    result: Result<GateOutcome, ExtError>,
    required: bool,
    policy: FailurePolicy,
) -> GateDecision {
    let (code, reason) = match result {
        Ok(GateOutcome::Continue) => return GateDecision::Proceed { restriction: None },
        Ok(GateOutcome::Restrict { restriction }) => {
            return GateDecision::Proceed {
                restriction: Some(restriction),
            };
        }
        // a veto is a veto under every policy. SEAM-20 OD-ERR-14: the plugin's code stays in own-scope results; the
        // S3 client sees EXT_HOOK_DENIED whatever the code (WP-D2-02 slice 6)
        Ok(GateOutcome::Deny { reason, .. }) => {
            return GateDecision::Deny {
                code: ExtError::HookDenied,
                reason: Some(reason),
            };
        }
        Ok(GateOutcome::RequireProfile { profile }) => {
            return GateDecision::RequireProfile { profile };
        }
        Ok(GateOutcome::Indeterminate { reason }) => (ExtError::HookIndeterminate, Some(reason)),
        Err(e) => (e, None),
    };
    if required {
        // SEAM-16 INV-EXT-18: a required gate never fails open. Only `queue` changes the outcome; any other policy,
        // including one plan building should already have refused for a required gate, denies.
        return match policy {
            FailurePolicy::Queue => GateDecision::Queue { code },
            _ => GateDecision::Deny { code, reason },
        };
    }
    match policy {
        FailurePolicy::Deny => GateDecision::Deny { code, reason },
        FailurePolicy::Queue => GateDecision::Queue { code },
        // SEAM-16 INV-EXT-16: an optional observer's failure is skipped; the skip grants nothing
        FailurePolicy::SkipOnTimeout => GateDecision::Skip { code },
        FailurePolicy::RetryThenDeadLetter => GateDecision::Retry { code },
        FailurePolicy::BestEffort => GateDecision::Drop { code },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICIES: [FailurePolicy; 5] = [
        FailurePolicy::Deny,
        FailurePolicy::Queue,
        FailurePolicy::SkipOnTimeout,
        FailurePolicy::RetryThenDeadLetter,
        FailurePolicy::BestEffort,
    ];

    /// Every way a gate can fail to decide (§6.1, kind `gate_indeterminate`), plus an `Indeterminate` answer.
    fn failures() -> Vec<Result<GateOutcome, ExtError>> {
        vec![
            Err(ExtError::HookTimeout),
            Err(ExtError::HookError),
            Err(ExtError::HookIndeterminate),
            Err(ExtError::WorkerCrashed),
            Err(ExtError::WorkerResourceExceeded),
            Ok(GateOutcome::Indeterminate {
                reason: BoundedReason::new("cannot tell"),
            }),
        ]
    }

    fn code_of(r: &Result<GateOutcome, ExtError>) -> ExtError {
        match r {
            Err(e) => *e,
            Ok(_) => ExtError::HookIndeterminate,
        }
    }

    #[test]
    fn required_gate_failure_never_proceeds() {
        // F82 / INV-EXT-18: under every policy, every failure of a required gate denies or queues, with its code
        for policy in POLICIES {
            for f in failures() {
                let code = code_of(&f);
                let d = decide(f, true, policy);
                match (policy, &d) {
                    (FailurePolicy::Queue, GateDecision::Queue { code: c }) => assert_eq!(*c, code),
                    (FailurePolicy::Queue, _) => panic!("{policy:?}: {d:?}"),
                    (_, GateDecision::Deny { code: c, .. }) => assert_eq!(*c, code, "{policy:?}"),
                    _ => panic!("required gate under {policy:?} gave {d:?}"),
                }
            }
        }
    }

    #[test]
    fn continue_and_restrict_proceed_under_every_policy() {
        // the paired positive: the same gates let a passing answer through
        for policy in POLICIES {
            for required in [true, false] {
                assert_eq!(
                    decide(Ok(GateOutcome::Continue), required, policy),
                    GateDecision::Proceed { restriction: None }
                );
                let r = BoundedReason::new("read-only");
                assert_eq!(
                    decide(
                        Ok(GateOutcome::Restrict {
                            restriction: r.clone()
                        }),
                        required,
                        policy
                    ),
                    GateDecision::Proceed {
                        restriction: Some(r)
                    }
                );
            }
        }
    }

    #[test]
    fn a_veto_denies_under_every_policy() {
        let reason = BoundedReason::new("dataset-id metadata is required");
        // a plugin code never changes the host's code: EXT_HOOK_DENIED with or without one (OD-ERR-14)
        let codes = [
            None,
            nv_stx_extension_api::hooks::PluginCode::new("missing-dataset-id")
                .map(nv_stx_extension_api::hooks::DenyCode::Declared),
            Some(nv_stx_extension_api::hooks::DenyCode::Undeclared),
        ];
        for policy in POLICIES {
            for required in [true, false] {
                for code in &codes {
                    assert_eq!(
                        decide(
                            Ok(GateOutcome::Deny {
                                reason: reason.clone(),
                                code: code.clone()
                            }),
                            required,
                            policy
                        ),
                        GateDecision::Deny {
                            code: ExtError::HookDenied,
                            reason: Some(reason.clone())
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn optional_gate_failure_follows_its_policy_and_never_proceeds() {
        for f in failures() {
            let code = code_of(&f);
            let got: Vec<GateDecision> = POLICIES
                .iter()
                .map(|p| decide(f.clone(), false, *p))
                .collect();
            assert!(matches!(&got[0], GateDecision::Deny { code: c, .. } if *c == code));
            assert_eq!(got[1], GateDecision::Queue { code });
            assert_eq!(got[2], GateDecision::Skip { code });
            assert_eq!(got[3], GateDecision::Retry { code });
            assert_eq!(got[4], GateDecision::Drop { code });
            assert!(
                !got.iter()
                    .any(|d| matches!(d, GateDecision::Proceed { .. }))
            );
        }
    }

    #[test]
    fn indeterminate_keeps_its_reason_on_a_deny() {
        let reason = BoundedReason::new("cannot tell");
        assert_eq!(
            decide(
                Ok(GateOutcome::Indeterminate {
                    reason: reason.clone()
                }),
                true,
                FailurePolicy::Deny
            ),
            GateDecision::Deny {
                code: ExtError::HookIndeterminate,
                reason: Some(reason)
            }
        );
    }

    #[test]
    fn require_profile_passes_through() {
        let profile = BoundedReason::new("encrypted");
        assert_eq!(
            decide(
                Ok(GateOutcome::RequireProfile {
                    profile: profile.clone()
                }),
                true,
                FailurePolicy::Deny
            ),
            GateDecision::RequireProfile { profile }
        );
    }
}
