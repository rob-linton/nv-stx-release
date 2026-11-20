//! S5.8 slice 7: `lb.readiness`'s source allowlist (SEAM-12 §3.3 row 0x0012 "plus source allowlist"; §3.13: 7444/tcp
//! in from approved HAProxy frontend addresses only). A connection from any other source is reset at accept, before
//! the pre-auth gate and the TLS acceptor, and the refusal is counted and logged at most once per source key per
//! [`WINDOW`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use nv_stx_net::egress::IpNet;

use crate::serve::gate::SourceKey;

/// The refusal log window: one record per source key per window (SEAM-18 §3.7's refusal fold, 60 s).
pub(crate) const WINDOW: Duration = Duration::from_secs(60);
/// The source keys the fold holds; a refusal from a key it does not hold, when full, folds into the overflow key.
pub(crate) const FOLD_KEYS: usize = 1_024;

/// Whether `ip` is an approved source: an IPv4-mapped IPv6 peer is matched in its IPv4 form.
pub(crate) fn allows(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(ip))
}

/// One key's window: its start, and the refusals folded into it since its record.
#[derive(Clone, Copy, Debug)]
struct Entry {
    since: Instant,
    folded: u64,
}

impl Entry {
    /// Counts a refusal at `now`: the folded count to log when a new window starts, `None` inside the window.
    fn tick(&mut self, now: Instant) -> Option<u64> {
        if now.saturating_duration_since(self.since) < WINDOW {
            self.folded = self.folded.saturating_add(1);
            return None;
        }
        let suppressed = self.folded;
        *self = Entry {
            since: now,
            folded: 0,
        };
        Some(suppressed)
    }
}

/// A due refusal record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// The overflow key's record (the fold was full), not one source's.
    pub(crate) overflow: bool,
    /// The refusals folded into this key since its previous record.
    pub(crate) suppressed: u64,
    /// Every refusal since the listener started, this one included.
    pub(crate) refused_total: u64,
}

/// The refusal fold of one listener: at most [`FOLD_KEYS`] source keys plus one overflow key, owned by the accept loop.
#[derive(Debug, Default)]
pub(crate) struct RefusalFold {
    keys: HashMap<SourceKey, Entry>,
    /// The overflow key's entry (named `spill`: SEAM-13 INV-ID-58's check reserves `.overflow` writes for ProcessIds).
    spill: Option<Entry>,
    refused_total: u64,
}

impl RefusalFold {
    /// Counts a refusal of `ip` at `now`; the record to log when one is due (the key's first refusal in a window).
    pub(crate) fn refused(&mut self, ip: IpAddr, now: Instant) -> Option<Record> {
        self.refused_total = self.refused_total.saturating_add(1);
        let key = SourceKey::of(ip);
        if !self.keys.contains_key(&key) && self.keys.len() >= FOLD_KEYS {
            // keys whose window has passed lose only their per-key summary; refused_total still counts them
            self.keys
                .retain(|_, e| now.saturating_duration_since(e.since) < WINDOW);
        }
        let (overflow, due) = if let Some(e) = self.keys.get_mut(&key) {
            (false, e.tick(now))
        } else if self.keys.len() < FOLD_KEYS {
            self.keys.insert(
                key,
                Entry {
                    since: now,
                    folded: 0,
                },
            );
            (false, Some(0))
        } else if let Some(e) = self.spill.as_mut() {
            (true, e.tick(now))
        } else {
            self.spill = Some(Entry {
                since: now,
                folded: 0,
            });
            (true, Some(0))
        };
        due.map(|suppressed| Record {
            overflow,
            suppressed,
            refused_total: self.refused_total,
        })
    }
}
