//! Per-worker-session handle table (SEAM-16 §3.14.3).
//!
//! Handles are entries in a table the broker holds, like file descriptors: `Handle { slot, gen, kind }`. A handle
//! means something only in the session that received it, is narrowed to one invocation, expires, dies when its
//! invocation ends, and the slot generation increments on every reuse. Expiry compares caller-supplied monotonic
//! instants, never wall-clock time.

use std::time::Instant;

use nv_stx_extension_api::errors::ExtError;

/// What a handle refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleKind {
    /// A granted source version (`read_range`, `describe`).
    Source,
    /// An open derived output.
    Output,
    /// A job context (`checkpoint`, `heartbeat`).
    Job,
    /// A brokered native task.
    Task,
}

/// A handle as the worker sees it: opaque, no address, MR or rkey (INV-EXT-32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    /// Table slot.
    pub slot: u32,
    /// Slot generation at issue.
    pub generation: u32,
    /// Kind.
    pub kind: HandleKind,
}

#[derive(Debug)]
struct Entry {
    kind: HandleKind,
    invocation: u64,
    expires: Instant,
}

#[derive(Debug, Default)]
struct Slot {
    generation: u32,
    entry: Option<Entry>,
}

/// The handle table of one worker session.
#[derive(Debug, Default)]
pub struct HandleTable {
    slots: Vec<Slot>,
    max_slots: usize,
}

impl HandleTable {
    /// A table with room for at most `max_slots` live handles.
    pub fn new(max_slots: usize) -> HandleTable {
        HandleTable {
            slots: Vec::new(),
            max_slots,
        }
    }

    /// Issues a handle of `kind` for `invocation`, valid until `expires`. Fails when the table is full.
    pub fn issue(
        &mut self,
        kind: HandleKind,
        invocation: u64,
        expires: Instant,
    ) -> Result<Handle, ExtError> {
        let entry = Some(Entry {
            kind,
            invocation,
            expires,
        });
        if let Some((i, s)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.entry.is_none())
        {
            s.generation = s.generation.wrapping_add(1);
            s.entry = entry;
            return Ok(Handle {
                slot: u32::try_from(i).map_err(|_| ExtError::WorkerResourceExceeded)?,
                generation: s.generation,
                kind,
            });
        }
        if self.slots.len() >= self.max_slots {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let slot = u32::try_from(self.slots.len()).map_err(|_| ExtError::WorkerResourceExceeded)?;
        self.slots.push(Slot {
            generation: 1,
            entry,
        });
        Ok(Handle {
            slot,
            generation: 1,
            kind,
        })
    }

    /// Resolves a handle presented by the worker in `invocation` at `now`. Any mismatch is `EXT_HANDLE_INVALID`.
    pub fn resolve(
        &self,
        h: Handle,
        expect: HandleKind,
        invocation: u64,
        now: Instant,
    ) -> Result<(), ExtError> {
        // SEAM-16 INV-EXT-32: a handle grants only its operation, scope and lifetime; forged, foreign, expired and
        // revoked handles fail.
        let slot = usize::try_from(h.slot)
            .ok()
            .and_then(|i| self.slots.get(i))
            .ok_or(ExtError::HandleInvalid)?;
        let e = slot.entry.as_ref().ok_or(ExtError::HandleInvalid)?;
        if slot.generation != h.generation
            || e.kind != h.kind
            || e.kind != expect
            || e.invocation != invocation
            || now >= e.expires
        {
            return Err(ExtError::HandleInvalid);
        }
        Ok(())
    }

    /// Releases one handle.
    pub fn release(&mut self, h: Handle) {
        if let Some(s) = usize::try_from(h.slot)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
            && s.generation == h.generation
        {
            s.entry = None;
        }
    }

    /// Ends an invocation: every handle it holds is revoked.
    pub fn end_invocation(&mut self, invocation: u64) {
        for s in &mut self.slots {
            if s.entry.as_ref().is_some_and(|e| e.invocation == invocation) {
                s.entry = None;
            }
        }
    }

    /// Live handles.
    pub fn live(&self) -> usize {
        self.slots.iter().filter(|s| s.entry.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn ct_ext_37_handle_table() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(5);
        let mut t = HandleTable::new(4);
        let h = t.issue(HandleKind::Source, 1, later).unwrap();
        // positive: the valid handle in its own invocation resolves
        assert_eq!(t.resolve(h, HandleKind::Source, 1, t0), Ok(()));
        // forged slot, forged generation, wrong kind, wrong invocation, expired
        let forged_slot = Handle { slot: 9, ..h };
        let forged_gen = Handle {
            generation: h.generation + 1,
            ..h
        };
        assert_eq!(
            t.resolve(forged_slot, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(
            t.resolve(forged_gen, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(
            t.resolve(h, HandleKind::Output, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        let as_output = Handle {
            kind: HandleKind::Output,
            ..h
        };
        assert_eq!(
            t.resolve(as_output, HandleKind::Output, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(
            t.resolve(h, HandleKind::Source, 2, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(
            t.resolve(h, HandleKind::Source, 1, later),
            Err(ExtError::HandleInvalid)
        );
        // a handle from another session's table is meaningless here
        let other = HandleTable::new(4);
        assert_eq!(
            other.resolve(h, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
    }

    #[test]
    fn ct_ext_37_revoked_and_reused_slots() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(5);
        let mut t = HandleTable::new(4);
        let a = t.issue(HandleKind::Source, 1, exp).unwrap();
        let keep = t.issue(HandleKind::Job, 2, exp).unwrap();
        t.end_invocation(1);
        assert_eq!(
            t.resolve(a, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(
            t.resolve(keep, HandleKind::Job, 2, t0),
            Ok(()),
            "other invocation untouched"
        );
        // the slot is reused with a new generation; the old handle stays dead
        let b = t.issue(HandleKind::Source, 3, exp).unwrap();
        assert_eq!(b.slot, a.slot);
        assert_ne!(b.generation, a.generation);
        assert_eq!(
            t.resolve(a, HandleKind::Source, 3, t0),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(t.resolve(b, HandleKind::Source, 3, t0), Ok(()));
        t.release(b);
        assert_eq!(
            t.resolve(b, HandleKind::Source, 3, t0),
            Err(ExtError::HandleInvalid)
        );
    }

    #[test]
    fn table_is_bounded() {
        let exp = Instant::now() + Duration::from_secs(1);
        let mut t = HandleTable::new(2);
        t.issue(HandleKind::Source, 1, exp).unwrap();
        t.issue(HandleKind::Source, 1, exp).unwrap();
        assert_eq!(
            t.issue(HandleKind::Source, 1, exp),
            Err(ExtError::WorkerResourceExceeded)
        );
        assert_eq!(t.live(), 2);
    }
}
