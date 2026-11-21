//! S4.18 T6-1 (WP-D3-18 task 6, CT-BAK-06): `bak.destination.put`, the destination-side fault point of
//! `PutRepositoryObject` (0x0219). Test builds only (`cfg(test)`): no storage artifact carries it.
//!
//! Armed for one checkpoint attempt (the `BackupAttemptId` of the open binding) and a number of hits, it fires after
//! the binding check and before the writer: [`DestPut::Error`] answers that code (nothing is written), and
//! [`DestPut::Slow`] sleeps, then the put goes on. With nothing armed every check is a miss. Every hit is a
//! `tracing::warn!` naming the point.

use std::sync::Mutex;
use std::time::Duration;

use nv_stx_errors::ErrorCode;

/// The point's stable name.
pub(crate) const NAME: &str = "bak.destination.put";

/// What a hit does.
#[derive(Clone, Copy, Debug)]
pub(crate) enum DestPut {
    /// Answer this code; nothing is written.
    Error(ErrorCode),
    /// Sleep, then write.
    Slow(Duration),
}

/// Armed attempts: (attempt ID, action, hits left).
static ARMED: Mutex<Vec<([u8; 16], DestPut, u32)>> = Mutex::new(Vec::new());

/// Arms the point for the next `hits` puts of `attempt`, replacing an earlier arming; `hits = 0` disarms it.
pub(crate) fn arm(attempt: [u8; 16], action: DestPut, hits: u32) {
    let Ok(mut a) = ARMED.lock() else {
        return;
    };
    a.retain(|(t, _, _)| *t != attempt);
    if hits > 0 {
        a.push((attempt, action, hits));
    }
}

/// Disarms the point for `attempt`.
pub(crate) fn disarm(attempt: [u8; 16]) {
    arm(attempt, DestPut::Slow(Duration::ZERO), 0);
}

/// Hits left for `attempt` (0 when not armed).
pub(crate) fn remaining(attempt: [u8; 16]) -> u32 {
    ARMED.lock().map_or(0, |a| {
        a.iter()
            .find(|(t, _, _)| *t == attempt)
            .map_or(0, |(_, _, n)| *n)
    })
}

/// The check at the put: spends one hit of `attempt` and acts on it.
pub(crate) fn destination_put(attempt: &[u8; 16]) -> Result<(), ErrorCode> {
    let action = {
        let Ok(mut a) = ARMED.lock() else {
            return Ok(());
        };
        let Some(i) = a.iter().position(|(t, _, n)| t == attempt && *n > 0) else {
            return Ok(());
        };
        let Some(e) = a.get_mut(i) else {
            return Ok(());
        };
        e.2 = e.2.saturating_sub(1);
        let action = e.1;
        if e.2 == 0 {
            a.swap_remove(i);
        }
        action
    };
    tracing::warn!(
        service = "storage",
        failpoint = NAME,
        action = ?action,
        "recovery: a destination failpoint fired (test build)"
    );
    match action {
        DestPut::Error(code) => Err(code),
        DestPut::Slow(d) => {
            std::thread::sleep(d);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use nv_stx_errors::err;

    use super::*;

    #[test]
    fn arm_hit_disarm_per_attempt() {
        let (a, b) = ([0xC1; 16], [0xC2; 16]);
        assert_eq!(NAME, "bak.destination.put");
        assert_eq!(destination_put(&a), Ok(()), "nothing armed is a miss");
        arm(a, DestPut::Error(err::ERR_DEPENDENCY_UNAVAILABLE), 2);
        assert_eq!(destination_put(&b), Ok(()), "another attempt never fires");
        assert_eq!(destination_put(&a), Err(err::ERR_DEPENDENCY_UNAVAILABLE));
        assert_eq!(remaining(a), 1);
        disarm(a);
        assert_eq!(remaining(a), 0);
        assert_eq!(destination_put(&a), Ok(()), "disarmed");
        arm(b, DestPut::Slow(Duration::from_millis(1)), 1);
        assert_eq!(destination_put(&b), Ok(()), "slow goes on");
        assert_eq!(remaining(b), 0, "spent");
    }
}
