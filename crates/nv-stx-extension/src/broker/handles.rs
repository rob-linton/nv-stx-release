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

/// Where a session's `read_range` (S3.2) reads object bytes from: the host's view of the objects it grants handles for.
/// `read` is asked only for the object the invocation's own Source handle names, within that object's length, so an
/// implementation never needs to authorize; it answers exactly `len` bytes at `offset`, or an error.
pub trait SourceBytes: Send {
    /// `len` bytes of `object` at `offset` (`offset + len` is within `object.size`).
    fn read(
        &self,
        object: &crate::rpc::proto::PermittedMetadata,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ExtError>;
}

/// One object's bytes in memory, as a [`SourceBytes`] (local development's `--body`, and tests). It answers only for
/// the object named at construction: any other bucket or key is `EXT_HANDLE_INVALID`.
#[derive(Clone)]
pub struct MemorySource {
    bucket: String,
    key: String,
    bytes: Vec<u8>,
}

impl MemorySource {
    /// The bytes of `bucket`/`key`.
    pub fn new(bucket: &str, key: &str, bytes: Vec<u8>) -> MemorySource {
        MemorySource {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            bytes,
        }
    }
}

impl std::fmt::Debug for MemorySource {
    // the object's bytes are tenant data: never printed
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySource")
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl SourceBytes for MemorySource {
    fn read(
        &self,
        object: &crate::rpc::proto::PermittedMetadata,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ExtError> {
        if object.bucket != self.bucket || object.key != self.key {
            return Err(ExtError::HandleInvalid);
        }
        let start = usize::try_from(offset).map_err(|_| ExtError::WorkerResourceExceeded)?;
        let end = start
            .checked_add(usize::try_from(len).map_err(|_| ExtError::WorkerResourceExceeded)?)
            .ok_or(ExtError::WorkerResourceExceeded)?;
        self.bytes
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(ExtError::DependencyUnavailable)
    }
}

/// The length of a `HandleRef`, a handle as it travels on `nvwk/1` (S3.2; `worker.proto` `DescribeArgs`).
pub const HANDLE_REF_LEN: usize = 17;

/// A Source handle's kind byte in a `HandleRef`.
const REF_KIND_SOURCE: u8 = 1;
/// A Job handle's kind byte in a `HandleRef` (S3.4: `CommittedInput.job_handle`, `HeartbeatArgs`, `CheckpointArgs`).
const REF_KIND_JOB: u8 = 3;

/// The kind byte a handle of `kind` travels with; `None` for a kind never issued to a worker.
fn ref_kind(kind: HandleKind) -> Option<u8> {
    match kind {
        HandleKind::Source => Some(REF_KIND_SOURCE),
        HandleKind::Job => Some(REF_KIND_JOB),
        HandleKind::Output | HandleKind::Task => None,
    }
}

/// The `HandleRef` of a Source or Job handle `h` issued by the session tagged `session_tag`: kind (1 source, 3 job) |
/// slot (u32 BE) | generation (u32 BE) | session tag (u64 BE). Opaque to the worker: no address, MR or rkey
/// (INV-EXT-32). A kind never issued to a worker travels as kind 0, which names nothing.
pub fn handle_ref(h: Handle, session_tag: u64) -> [u8; HANDLE_REF_LEN] {
    let mut r = [0u8; HANDLE_REF_LEN];
    r[0] = ref_kind(h.kind).unwrap_or(0);
    r[1..5].copy_from_slice(&h.slot.to_be_bytes());
    r[5..9].copy_from_slice(&h.generation.to_be_bytes());
    r[9..17].copy_from_slice(&session_tag.to_be_bytes());
    r
}

/// The handle of kind `kind` a `HandleRef` names in the session tagged `session_tag`; `None` for any other length,
/// kind byte or session tag (a handle of another session never names anything here, and a Source handle never names
/// a Job handle or the reverse). The result still has to resolve ([`HandleTable::resolve`]).
pub fn parse_handle_ref(bytes: &[u8], kind: HandleKind, session_tag: u64) -> Option<Handle> {
    let r: &[u8; HANDLE_REF_LEN] = bytes.try_into().ok()?;
    let word = |a: usize| u32::from_be_bytes([r[a], r[a + 1], r[a + 2], r[a + 3]]);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&r[9..17]);
    (Some(r[0]) == ref_kind(kind) && u64::from_be_bytes(tag) == session_tag).then(|| Handle {
        slot: word(1),
        generation: word(5),
        kind,
    })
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

    /// Issues a handle of `kind` for `invocation`, valid until `expires`; `now` is the caller's monotonic instant.
    /// When the table is full, handles that have expired by `now` are reclaimed first; it fails only when every slot
    /// holds a live handle (or is retired).
    pub fn issue(
        &mut self,
        kind: HandleKind,
        invocation: u64,
        expires: Instant,
        now: Instant,
    ) -> Result<Handle, ExtError> {
        let entry = Entry {
            kind,
            invocation,
            expires,
        };
        if let Some(i) = self.free_slot() {
            return self.fill(i, entry);
        }
        if self.slots.len() < self.max_slots {
            let slot =
                u32::try_from(self.slots.len()).map_err(|_| ExtError::WorkerResourceExceeded)?;
            self.slots.push(Slot {
                generation: 1,
                entry: Some(entry),
            });
            return Ok(Handle {
                slot,
                generation: 1,
                kind,
            });
        }
        // An expired handle no longer resolves, so its slot can be reclaimed; the generation bump on reuse keeps the
        // expired handle dead.
        for s in &mut self.slots {
            if s.entry.as_ref().is_some_and(|e| now >= e.expires) {
                s.entry = None;
            }
        }
        match self.free_slot() {
            Some(i) => self.fill(i, entry),
            None => Err(ExtError::WorkerResourceExceeded),
        }
    }

    /// A free slot that can still be reissued. A slot whose generation reached `u32::MAX` is retired: reusing it
    /// would wrap the generation and let a stale handle resolve again.
    fn free_slot(&self) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.entry.is_none() && s.generation < u32::MAX)
    }

    fn fill(&mut self, i: usize, entry: Entry) -> Result<Handle, ExtError> {
        let slot = u32::try_from(i).map_err(|_| ExtError::WorkerResourceExceeded)?;
        let s = self
            .slots
            .get_mut(i)
            .ok_or(ExtError::WorkerResourceExceeded)?;
        // SEAM-16 INV-EXT-32: the slot generation increments on every reuse and never wraps.
        s.generation = s.generation.saturating_add(1);
        let kind = entry.kind;
        s.entry = Some(entry);
        Ok(Handle {
            slot,
            generation: s.generation,
            kind,
        })
    }

    #[cfg(test)]
    fn set_generation(&mut self, slot: usize, generation: u32) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.generation = generation;
        }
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
        let h = t.issue(HandleKind::Source, 1, later, t0).unwrap();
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
        let a = t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        let keep = t.issue(HandleKind::Job, 2, exp, t0).unwrap();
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
        let b = t.issue(HandleKind::Source, 3, exp, t0).unwrap();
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
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(1);
        let mut t = HandleTable::new(2);
        t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        assert_eq!(
            t.issue(HandleKind::Source, 1, exp, t0),
            Err(ExtError::WorkerResourceExceeded),
            "a full table of live handles refuses"
        );
        assert_eq!(t.live(), 2);
    }

    #[test]
    fn expired_handles_are_reclaimed_when_full() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(1);
        let after = exp + Duration::from_millis(1);
        let mut t = HandleTable::new(2);
        let old = t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        // paired refusal: before expiry the full table refuses
        assert_eq!(
            t.issue(HandleKind::Source, 1, exp, t0),
            Err(ExtError::WorkerResourceExceeded)
        );
        // after expiry the slots are reclaimed and a new handle issues
        let fresh = t
            .issue(HandleKind::Source, 1, after + Duration::from_secs(5), after)
            .unwrap();
        assert_eq!(t.resolve(fresh, HandleKind::Source, 1, after), Ok(()));
        assert_eq!(
            t.resolve(old, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid),
            "the reclaimed handle stays dead even at an earlier instant"
        );
    }

    #[test]
    fn generation_saturates_and_retires_slot() {
        let t0 = Instant::now();
        let exp = t0 + Duration::from_secs(5);
        let mut t = HandleTable::new(4);
        let first = t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        t.release(first);
        t.set_generation(0, u32::MAX - 1);
        let last = t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        assert_eq!((last.slot, last.generation), (0, u32::MAX));
        assert_eq!(t.resolve(last, HandleKind::Source, 1, t0), Ok(()));
        t.release(last);
        // the slot is retired: the next handle uses a new slot, and the old generation never resolves again
        let next = t.issue(HandleKind::Source, 1, exp, t0).unwrap();
        assert_eq!(next.slot, 1);
        assert_eq!(
            t.resolve(last, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
        let stale = Handle {
            generation: 1,
            ..last
        };
        assert_eq!(
            t.resolve(stale, HandleKind::Source, 1, t0),
            Err(ExtError::HandleInvalid)
        );
    }
}
