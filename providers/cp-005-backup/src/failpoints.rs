//! S4.18 T6-1 (WP-D3-18 task 6, CT-BAK-06): the checkpoint builder's fault points, compiled only with the `failpoints`
//! feature.
//!
//! A `failpoint*` feature makes the build `development_only` (`nv-stx-package::assemble::is_development_only`), and
//! `xtask dist` refuses it outside a development graph, so a production CP-005 never carries code that fails on
//! purpose. Each point is armed for one checkpoint attempt (the `BackupAttemptId` of the kernel's ticket) and a number
//! of hits; with nothing armed every check is a miss and the builder runs exactly as in a build without the feature.
//!
//! The points sit in [`crate::builder`]'s run, in its order:
//! - [`Failpoint::AfterData`] (`bak.builder.after_data`): the snapshot and inventory parts are put, the manifest is not.
//! - [`Failpoint::AfterManifest`] (`bak.builder.after_manifest`): the signed manifest is put, nothing is proposed.
//! - [`Failpoint::AfterPropose`] (`bak.builder.after_propose`): the proposal was sent; its answer is not used yet.
//!
//! What a hit does ([`Action`]):
//! - [`Action::Stop`]: the hook runs (a test shuts the provider's connection there), then the builder sends nothing more
//!   and answers `ERR_DEPENDENCY_UNAVAILABLE` as an unknown outcome, so no `AbandonCheckpoint` goes out: that is what a
//!   killed CP-005 leaves (SEAM-24 INV-BAK-02: `accepted` is the kernel's alone, and a lost builder changes nothing).
//! - [`Action::Continue`]: the hook runs and the build goes on (a test fences the snapshot lease or bumps the builder
//!   fence there, mid-attempt).
//! - [`Action::DropReply`] (after the proposal only; elsewhere a miss): the host's answer is dropped, as on a reply that
//!   never arrives on a standing session (a `RequestError::Timeout`), and the proposal body is kept for
//!   [`take_dropped`]. (S4.18 T6-1b) The builder's lost-answer handling then runs: its identical resend, bounded by
//!   `builder::PROPOSE_RESENDS` (ruling D-2); with every answer dropped it answers `ERR_OUTCOME_UNKNOWN`.
//!
//! The points test the builder's rules; they never change them. Every hit is a `tracing::warn!` naming the point.

use std::sync::{Arc, Mutex};

/// A builder fault point. Names are stable: a retired one is marked, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failpoint {
    /// `bak.builder.after_data`: after the snapshot and inventory parts are put, before the manifest.
    AfterData,
    /// `bak.builder.after_manifest`: after the manifest is put, before the proposal.
    AfterManifest,
    /// `bak.builder.after_propose`: after the proposal is sent, before its answer is used.
    AfterPropose,
}

impl Failpoint {
    /// Every point, in name order.
    pub const ALL: [Failpoint; 3] = [
        Failpoint::AfterData,
        Failpoint::AfterManifest,
        Failpoint::AfterPropose,
    ];

    /// The stable name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Failpoint::AfterData => "bak.builder.after_data",
            Failpoint::AfterManifest => "bak.builder.after_manifest",
            Failpoint::AfterPropose => "bak.builder.after_propose",
        }
    }

    /// The point with this exact name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Failpoint> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }
}

/// A hook a hit runs on the builder's thread before its [`Action`] takes effect.
pub type Hook = Arc<dyn Fn() + Send + Sync>;

/// What a hit does (module docs).
#[derive(Clone)]
pub enum Action {
    /// Run the hook, then send nothing more (an unknown outcome: nothing is abandoned).
    Stop(Hook),
    /// Run the hook and go on.
    Continue(Hook),
    /// Drop the proposal's answer (a lost answer: the builder's bounded resend follows) and keep its body (after the
    /// proposal only).
    DropReply,
}

impl core::fmt::Debug for Action {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Action::Stop(_) => "Stop",
            Action::Continue(_) => "Continue",
            Action::DropReply => "DropReply",
        })
    }
}

/// An armed point: (attempt ID, point, action, hits left).
type Armed = ([u8; 16], Failpoint, Action, u32);
/// Armed points.
static ARMED: Mutex<Vec<Armed>> = Mutex::new(Vec::new());
/// Proposal bodies whose answer [`Action::DropReply`] dropped: (attempt ID, body).
static DROPPED: Mutex<Vec<([u8; 16], Vec<u8>)>> = Mutex::new(Vec::new());

/// Arms `point` for the next `hits` checks of `attempt`, replacing an earlier arming of the same point; `hits = 0`
/// disarms it.
pub fn arm(attempt: [u8; 16], point: Failpoint, action: Action, hits: u32) {
    let Ok(mut a) = ARMED.lock() else {
        return;
    };
    a.retain(|(t, f, _, _)| !(*t == attempt && *f == point));
    if hits > 0 {
        a.push((attempt, point, action, hits));
    }
}

/// Disarms every point of `attempt` and drops its kept proposal.
pub fn disarm(attempt: [u8; 16]) {
    if let Ok(mut a) = ARMED.lock() {
        a.retain(|(t, _, _, _)| *t != attempt);
    }
    if let Ok(mut d) = DROPPED.lock() {
        d.retain(|(t, _)| *t != attempt);
    }
}

/// Hits left for `point` on `attempt` (0 when not armed).
#[must_use]
pub fn remaining(attempt: [u8; 16], point: Failpoint) -> u32 {
    ARMED.lock().map_or(0, |a| {
        a.iter()
            .find(|(t, f, _, _)| *t == attempt && *f == point)
            .map_or(0, |(_, _, _, n)| *n)
    })
}

/// The point's action when it fires now on `attempt`; spends one hit. The caller runs the hook, outside the lock.
pub(crate) fn hit(attempt: &[u8; 16], point: Failpoint) -> Option<Action> {
    let mut a = ARMED.lock().ok()?;
    let i = a
        .iter()
        .position(|(t, f, _, n)| t == attempt && *f == point && *n > 0)?;
    let e = a.get_mut(i)?;
    e.3 = e.3.saturating_sub(1);
    let action = e.2.clone();
    if e.3 == 0 {
        a.swap_remove(i);
    }
    drop(a);
    tracing::warn!(
        provider = "cp-005",
        failpoint = point.name(),
        action = ?action,
        "recovery: a builder failpoint fired (development build)"
    );
    Some(action)
}

/// Keeps `body`, the proposal whose answer was dropped for `attempt`.
pub(crate) fn keep_dropped(attempt: [u8; 16], body: Vec<u8>) {
    if let Ok(mut d) = DROPPED.lock() {
        d.retain(|(t, _)| *t != attempt);
        d.push((attempt, body));
    }
}

/// The proposal body whose answer [`Action::DropReply`] dropped for `attempt`, once.
#[must_use]
pub fn take_dropped(attempt: [u8; 16]) -> Option<Vec<u8>> {
    let mut d = DROPPED.lock().ok()?;
    let i = d.iter().position(|(t, _)| *t == attempt)?;
    Some(d.swap_remove(i).1)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn names_round_trip_and_hits_are_spent_per_attempt() {
        for f in Failpoint::ALL {
            assert_eq!(Failpoint::from_name(f.name()), Some(f));
        }
        assert_eq!(Failpoint::from_name("bak.builder.other"), None);
        let (a, b) = ([0xF1; 16], [0xF2; 16]);
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        let hook: Hook = Arc::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        arm(a, Failpoint::AfterData, Action::Continue(hook), 2);
        // another attempt and another point never fire
        assert!(hit(&b, Failpoint::AfterData).is_none());
        assert!(hit(&a, Failpoint::AfterManifest).is_none());
        assert!(matches!(
            hit(&a, Failpoint::AfterData),
            Some(Action::Continue(_))
        ));
        assert_eq!(remaining(a, Failpoint::AfterData), 1);
        assert!(hit(&a, Failpoint::AfterData).is_some());
        assert!(hit(&a, Failpoint::AfterData).is_none());
        // the hook is the caller's to run: nothing ran it here
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        arm(a, Failpoint::AfterPropose, Action::DropReply, 5);
        keep_dropped(a, b"proposal".to_vec());
        disarm(a);
        assert_eq!(remaining(a, Failpoint::AfterPropose), 0);
        assert_eq!(take_dropped(a), None, "disarm drops the kept proposal");
        keep_dropped(b, b"p".to_vec());
        assert_eq!(take_dropped(b).as_deref(), Some(b"p".as_slice()));
        assert_eq!(take_dropped(b), None, "taken once");
    }
}
