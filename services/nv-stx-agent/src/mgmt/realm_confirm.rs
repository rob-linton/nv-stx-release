//! The agent's start-time product realm confirm (S1.18 wiring, WP-D0-18): attaches the cluster realm's
//! [`ProductLogin`] to `agent.mgmt.cluster` once storage has confirmed the cluster's product realm, so a cluster login
//! answers 503 until then and is issued after.
//!
//! - **Sources** (owner rulings of 14 November 2026). The cluster ID is the agent's own: its verified trust bundle's
//!   (`crate::attest::agent_cluster` by `crate::attest::login_cluster`: the cluster the verified bundle names, in every
//!   trust domain; S1.18, the SEAM-13 owner's ruling of 16 November 2026). The realm ID is never the agent's: it asks storage's Authorization role `internal.auz.realm_confirm` with
//!   an empty body, and storage derives the realm from its own verified bootstrap statement and confirms its System
//!   ProductRealm `0x03` row is present and Active under the account lookup's grant (nv-stx5's conditions 1-4). Neither
//!   ID comes from a request, a configuration literal or an environment variable.
//! - **Answer.** Only a 200 whose body is a canonical `RealmConfirmResult` naming a non-zero realm and this agent's
//!   cluster attaches. Another cluster, a malformed body, any non-200 (storage has no qualified time, no statement, no
//!   row, a row not Active) and an SCC failure leave the slot unset.
//! - **Retry.** Storage may start after the agent: the confirm is retried with a bounded backoff ([`backoff`]: 1 s,
//!   doubling, at most [`BACKOFF_CAP`]) until it attaches, for the life of the process. Each attempt is one dispatch on
//!   the blocking pool; the wait is the runtime's timer.
//! - **Attach.** Late and race free: [`ProductLoginSlot`] is a once-set slot the listeners read per login, filled once
//!   and never replaced. The password policy is the node realm's (`ClaimHost::password_policy`, nv-stx7's ruling Q2).
//! - **Logs.** The attach once at `info` (the realm and cluster IDs, which are not secrets); a refusal at `warn` when it
//!   differs from the previous attempt's (the same refusal again at `debug`, so a card whose storage never starts does
//!   not log once a minute forever). No password, verifier, token or login name exists on this path.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_auth::cluster_session::issue_wire;
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_mgmt_api::dispatch::DispatchResponse;
use nv_stx_types::id::{ClusterId, RealmId};

use super::cluster_login::{ProductLogin, send};
use super::cluster_session::StorageScc;
use super::session::{LocalLogin, ProductLoginSlot};

/// The host-internal Authorization-role operation that confirms the product realm (`nv-stx-storage` `scc_issue`).
pub(crate) const OP_REALM_CONFIRM: &str = "internal.auz.realm_confirm";
/// The longest wait between two confirm attempts.
pub(crate) const BACKOFF_CAP: Duration = Duration::from_secs(60);

/// Why one confirm attempt attached nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Storage was not reached over the SCC, or did not answer.
    Unreachable,
    /// Storage answered this status (its problem's code, when it carries one, is logged beside).
    Refused(u32),
    /// A 200 whose body is not a canonical `RealmConfirmResult` with non-zero IDs.
    Malformed,
    /// A 200 naming another cluster than the agent's.
    OtherCluster,
    /// The login could not be built (the dummy verifier or the throttle).
    NoLogin,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Self::Unreachable => "storage was not reached over the SCC",
            Self::Refused(_) => "storage refused the realm confirm",
            Self::Malformed => "storage's realm confirm answer is malformed",
            Self::OtherCluster => "storage confirmed a realm of another cluster",
            Self::NoLogin => "the cluster login could not be built",
        }
    }
}

/// The problem code a refusal carries (`None`: not a problem document).
fn detail_code(a: &DispatchResponse) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    serde_json::from_slice::<P>(&a.body).ok()?.detail_code
}

/// One confirm: the realm storage confirmed for `cluster`, or why not (module docs, "Answer").
///
/// # Errors
/// [`Refusal`]; the problem code of a [`Refusal::Refused`] is returned beside it for the log.
pub(crate) fn confirm(
    scc: &dyn StorageScc,
    cluster: ClusterId,
) -> Result<RealmId, (Refusal, Option<String>)> {
    // SEAM-14 INV-AUZ-07: the request names no realm; storage derives it from its own verified statement
    let answer =
        send(scc, OP_REALM_CONFIRM, Vec::new()).map_err(|_| (Refusal::Unreachable, None))?;
    if answer.status != 200 {
        return Err((Refusal::Refused(answer.status), detail_code(&answer)));
    }
    let (realm, named) =
        issue_wire::decode_realm_confirmed(&answer.body).map_err(|_| (Refusal::Malformed, None))?;
    // SEAM-14 INV-AUZ-07: a realm of another cluster is never pinned as this cluster's login realm
    if named != *cluster.as_bytes() {
        return Err((Refusal::OtherCluster, None));
    }
    RealmId::from_bytes(realm).map_err(|_| (Refusal::Malformed, None))
}

/// One attempt: [`confirm`], then the [`ProductLogin`] over `scc` attached to `slot` (a slot attached already keeps
/// its login; the new one is dropped).
///
/// # Errors
/// [`confirm`]'s, or [`Refusal::NoLogin`].
pub(crate) fn attach(
    slot: &ProductLoginSlot,
    scc: &Arc<dyn StorageScc>,
    cluster: ClusterId,
    policy: PasswordPolicy,
) -> Result<RealmId, (Refusal, Option<String>)> {
    let realm = confirm(scc.as_ref(), cluster)?;
    let login = ProductLogin::new(Arc::clone(scc), realm, cluster, policy)
        .ok_or((Refusal::NoLogin, None))?;
    // the slot is set once: a second attach (never reached by `run`) keeps the first login
    let _ = slot.attach(Arc::new(login) as Arc<dyn LocalLogin>);
    Ok(realm)
}

/// The wait after failed attempt `n` (0-based): 1 s, doubling, at most [`BACKOFF_CAP`].
pub(crate) fn backoff(n: u32) -> Duration {
    Duration::from_secs(1u64.checked_shl(n.min(16)).unwrap_or(u64::MAX)).min(BACKOFF_CAP)
}

/// Confirms and attaches, retrying after `sleep(backoff(n))` until attached (module docs, "Retry"). Returns the realm
/// attached, or `None` if `slot` was attached already.
pub(crate) async fn run<S, F>(
    slot: ProductLoginSlot,
    scc: Arc<dyn StorageScc>,
    cluster: ClusterId,
    policy: PasswordPolicy,
    sleep: S,
) -> Option<RealmId>
where
    S: Fn(Duration) -> F,
    F: Future<Output = ()>,
{
    let mut last: Option<(Refusal, Option<String>)> = None;
    let mut n = 0u32;
    loop {
        if slot.is_attached() {
            return None;
        }
        let (s, c) = (slot.clone(), Arc::clone(&scc));
        let got = tokio::task::spawn_blocking(move || attach(&s, &c, cluster, policy))
            .await
            .unwrap_or(Err((Refusal::Unreachable, None)));
        match got {
            Ok(realm) => {
                tracing::info!(
                    realm = %realm.to_text(),
                    cluster = %cluster.to_text(),
                    attempts = n + 1,
                    "cluster login attached: storage confirmed the product realm"
                );
                return Some(realm);
            }
            Err(r) => {
                let status = match r.0 {
                    Refusal::Refused(s) => s,
                    _ => 0,
                };
                let code = r.1.clone().unwrap_or_default();
                if last.as_ref() == Some(&r) {
                    tracing::debug!(reason = r.0.reason(), status, code = %code, "cluster login not attached yet");
                } else {
                    tracing::warn!(
                        reason = r.0.reason(),
                        status,
                        code = %code,
                        "cluster login not attached: the product realm is not confirmed; retrying"
                    );
                }
                last = Some(r);
            }
        }
        sleep(backoff(n)).await;
        n = n.saturating_add(1);
    }
}

/// (serve.rs) The product login's slot, with the confirm loop spawned on the current runtime when the agent serves
/// `agent.mgmt.cluster` and knows its cluster; otherwise an unset slot (a cluster login answers 503) and one `warn`.
pub(crate) fn start(
    serves_cluster: bool,
    cluster: Result<ClusterId, String>,
    scc: Arc<dyn StorageScc>,
    policy: PasswordPolicy,
) -> ProductLoginSlot {
    let slot = ProductLoginSlot::default();
    if !serves_cluster {
        return slot;
    }
    match cluster {
        Ok(cluster) => {
            let s = slot.clone();
            tokio::spawn(async move {
                run(s, scc, cluster, policy, tokio::time::sleep).await;
            });
        }
        Err(reason) => {
            tracing::warn!(
                reason = %reason,
                "cluster login not attached: the agent's cluster is unknown (no verified trust bundle)"
            );
        }
    }
    slot
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The schedule: 1, 2, 4, ... s, capped at a minute, never overflowing.
    #[test]
    fn s118_backoff_doubles_to_its_cap() {
        let got: Vec<u64> = (0..9).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(got, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(backoff(u32::MAX), BACKOFF_CAP);
    }
}
