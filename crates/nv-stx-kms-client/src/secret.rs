//! Secret containers, zeroization and the locked arena of the client (SEAM-15 §3.1 `src/secret.rs`, OD-KEY-07;
//! INV-KEY-12, §3.16).
//!
//! The client keeps key material only in slots of a locked, `MADV_DONTDUMP` arena from `nv-stx-secret-mem`, the one
//! reviewed implementation it shares with `nv-stx-kms-core` (OD-KEY-07 interim ruling (b), M0 freeze 6 November 2026).
//! All `unsafe` stays in that crate; this one is `#![forbid(unsafe_code)]`.
//!
//! The arena is built fail closed. Slice 2a (WP-M0-20 task 4c) lands pool DEKs in it: the session accepts a
//! `SECRET_BODY` frame only as the answer to `IssueDekBatch` or `UnwrapDeks`, and copies each DEK from the wiped frame
//! buffer into a slot it took before the request was sent, handing it out as a [`SingleUseDek`] (write) or [`Dek`]
//! (read), whose bytes reach only a [`KeyImportSink`]. `leased-working-key` stays
//! [`KeyError::ModeNotSupported`](crate::KeyError::ModeNotSupported). A service whose key-consumer set is empty never
//! builds one: [`KeyProviderHandle::Absent`](crate::KeyProviderHandle::Absent) holds no arena pages (SEAM-15 §3.9).

pub use nv_stx_secret_mem::{ArenaError, SecretArena, SecretSlot};

/// Length of one DEK slot: a DEK is 32 bytes (SEAM-15 §3.7 "DEK size").
pub const DEK_LEN: usize = 32;

/// Where a key's bytes go when they are used (SEAM-15 §3.9 `KeyImportSink`): the crypto engine that imports them
/// (CP-011's `aws-lc-rs` wrapper, the SEAM-10 shim key import). It is lent the bytes for the call only; whatever key
/// state it builds from them is its own (SEAM-15 OD-KEY-23).
pub trait KeyImportSink {
    /// Receives the key bytes, read in place from the locked slot.
    fn import(&mut self, key: &[u8]);
}

/// A DEK for reading (SEAM-15 §3.9 `Dek`, the `ReadKey` DEK): in a locked, non-dumpable slot, `!Clone`, redacted
/// `Debug`, zeroized on drop; its bytes reach only a [`KeyImportSink`]. There is no `as_bytes()`.
pub struct Dek {
    slot: SecretSlot,
}

/// A DEK for exactly one record seal (SEAM-15 §3.9 `SingleUseDek`): as [`Dek`], but [`SingleUseDek::expose_once`]
/// consumes it, so it cannot seal twice (SEAM-15 INV-KEY-13).
pub struct SingleUseDek {
    slot: SecretSlot,
}

impl core::fmt::Debug for Dek {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: never a key byte
        f.write_str("Dek(<redacted>)")
    }
}

impl core::fmt::Debug for SingleUseDek {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: never a key byte
        f.write_str("SingleUseDek(<redacted>)")
    }
}

impl Dek {
    /// The DEK in `slot` (a [`DEK_LEN`]-byte slot the session filled).
    pub(crate) fn from_slot(slot: SecretSlot) -> Dek {
        Dek { slot }
    }

    /// Lends the DEK's bytes to `sink`, read in place from the locked slot.
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read.
    pub fn expose_to(&self, sink: &mut dyn KeyImportSink) -> Result<(), crate::KeyError> {
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }
}

impl SingleUseDek {
    /// The DEK in `slot` (a [`DEK_LEN`]-byte slot the session filled).
    pub(crate) fn from_slot(slot: SecretSlot) -> SingleUseDek {
        SingleUseDek { slot }
    }

    /// Lends the DEK's bytes to `sink` once, then wipes it (the slot is zeroized when it drops here).
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read.
    pub fn expose_once(self, sink: &mut dyn KeyImportSink) -> Result<(), crate::KeyError> {
        // SEAM-15 INV-KEY-13: consumed by value; a retry needs a new DEK
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }
}

/// A leased working key (SEAM-15 §3.9 `WorkingKey`, mode 1 `leased-working-key`): exactly its purpose's length
/// (48 bytes for `manifest-auth`) in its own locked, non-dumpable one-slot arena, taken before the request was sent;
/// `!Clone`, redacted `Debug`, zeroized on drop. Its bytes reach only a [`KeyImportSink`]; there is no `as_bytes()`.
/// It is usable only while its [`crate::lease::Lease`] is live: the caller drops it when the lease ends.
pub struct WorkingKey {
    slot: SecretSlot,
}

impl core::fmt::Debug for WorkingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: never a key byte
        f.write_str("WorkingKey(<redacted>)")
    }
}

impl WorkingKey {
    /// Lends the key's bytes to `sink`, read in place from the locked slot.
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read.
    pub fn expose_to(&self, sink: &mut dyn KeyImportSink) -> Result<(), crate::KeyError> {
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }
}

/// A locked slot of exactly `len` bytes for one working key, in its own arena (the DEK arena's slots are 32 bytes).
pub(crate) fn working_key_slot(len: usize) -> Result<SecretSlot, ArenaError> {
    SecretArena::new(len, len)?.alloc()
}

/// Copies a received working key into its slot; `None` if the length differs from the slot's.
pub(crate) fn land_working_key(mut slot: SecretSlot, key: &[u8]) -> Option<WorkingKey> {
    if slot.expose(<[u8]>::len)? != key.len() {
        return None;
    }
    // SEAM-15 INV-KEY-12: the key's resting place is the locked, non-dumpable slot
    slot.fill(|b| b.copy_from_slice(key))?;
    Some(WorkingKey { slot })
}

/// Copies a received DEK into a slot of the arena. The source is a view of the wiped frame buffer (SEAM-15 §3.12.3
/// `SECRET_BODY`), never a plain heap copy of this crate's.
pub(crate) fn land(mut slot: SecretSlot, dek: &[u8]) -> Option<SecretSlot> {
    if dek.len() != DEK_LEN {
        return None;
    }
    // SEAM-15 INV-KEY-12: the DEK's resting place is the locked, non-dumpable slot
    slot.fill(|b| b.copy_from_slice(dek))?;
    Some(slot)
}

/// The client's arena for its DEK slots: `mlock`ed and excluded from core dumps, or not built at all (SEAM-15
/// INV-KEY-12). Each [`SecretSlot`] it hands out is `!Clone`, has a redacted `Debug`, and is zeroized on drop and again
/// before reuse.
#[derive(Debug)]
pub struct DekArena {
    arena: SecretArena,
}

impl DekArena {
    /// Builds an arena of `slots` DEK slots of [`DEK_LEN`] bytes (the mapping is rounded up to whole pages).
    ///
    /// # Errors
    /// [`ArenaError::BadSize`] for zero slots or a size that overflows; [`ArenaError::LockFailed`] or
    /// [`ArenaError::DontDumpFailed`] when the memory cannot be locked or excluded from dumps, and
    /// [`ArenaError::Unsupported`] off Linux. There is never an unlocked or dumpable fallback.
    pub fn new(slots: usize) -> Result<DekArena, ArenaError> {
        // SEAM-15 INV-KEY-12: locked and non-dumpable, or refused (no fallback)
        let capacity = slots.checked_mul(DEK_LEN).ok_or(ArenaError::BadSize)?;
        Ok(DekArena {
            arena: SecretArena::new(capacity, DEK_LEN)?,
        })
    }

    /// Takes a free DEK slot, zeroized before it is handed out.
    ///
    /// # Errors
    /// [`ArenaError::Exhausted`] when every slot is in use: the caller gets no key memory, never memory outside the
    /// arena; [`ArenaError::Poisoned`] after a panic elsewhere held the free list.
    pub fn alloc(&self) -> Result<SecretSlot, ArenaError> {
        self.arena.alloc()
    }

    /// Number of DEK slots.
    #[must_use]
    pub fn slots(&self) -> usize {
        self.arena.slots()
    }

    /// Free DEK slots right now.
    ///
    /// # Errors
    /// [`ArenaError::Poisoned`] after a panic elsewhere held the free list.
    pub fn available(&self) -> Result<usize, ArenaError> {
        self.arena.available()
    }

    /// Test hook: the address range `[start, end)` of the arena's mapping, for the `/proc/self/smaps` checks of this
    /// crate's tests, through `nv-stx-secret-mem`'s dev-dependency-only feature `test-hooks`.
    #[cfg(test)]
    pub(crate) fn range(&self) -> (usize, usize) {
        self.arena.range()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// VmFlags words of the `/proc/self/smaps` entry that contains `addr` (the kernel may merge the mapping with an
    /// adjacent one that has identical flags, so the entry need not start at `addr`).
    fn vm_flags(addr: usize) -> Option<Vec<String>> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let mut in_entry = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ')
                && let Some((a, b)) = range.split_once('-')
                && !a.is_empty()
                && a.chars().all(|c| c.is_ascii_hexdigit())
                && b.chars().all(|c| c.is_ascii_hexdigit())
            {
                in_entry = match (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) {
                    (Ok(s), Ok(e)) => s <= addr && addr < e,
                    _ => false,
                };
                continue;
            }
            if in_entry && let Some(flags) = line.strip_prefix("VmFlags:") {
                return Some(flags.split_whitespace().map(str::to_owned).collect());
            }
        }
        None
    }

    /// SEAM-15 INV-KEY-12, OD-KEY-07 (b). ALLOW: the client's arena is created locked (`lo`) and excluded from dumps
    /// (`dd`), read from the kernel's own `/proc/self/smaps`, and its slots hold exactly a DEK. The slot's `Debug` is
    /// redacted: the bytes written into it appear in no form. DENY: a request beyond capacity fails closed with
    /// `Exhausted` (no key memory outside the arena), and zero slots is `BadSize`; PRESERVE: a freed slot is handed
    /// out again, zeroed.
    #[test]
    fn dek_arena_is_locked_redacted_and_fails_closed_when_full() {
        let arena = DekArena::new(4).unwrap();
        assert_eq!(arena.slots(), 4);
        let (start, end) = arena.range();
        let flags =
            vm_flags(start).unwrap_or_else(|| panic!("arena {start:#x}-{end:#x} not in smaps"));
        assert!(
            flags.iter().any(|w| w == "lo"),
            "arena not locked: {flags:?}"
        );
        assert!(flags.iter().any(|w| w == "dd"), "arena dumpable: {flags:?}");
        // Falsification of the flag check: this test's own heap is neither locked nor excluded from dumps.
        let heap = vec![0u8; 64 * 1024];
        let hf = vm_flags(heap.as_ptr() as usize).expect("heap mapping in smaps");
        assert!(
            !hf.iter().any(|w| w == "dd"),
            "control mapping flags: {hf:?}"
        );

        let mut slot = arena.alloc().unwrap();
        assert_eq!(slot.fill(|b| b.len()), Some(DEK_LEN));
        slot.fill(|b| b.copy_from_slice(&[0x5a; DEK_LEN])).unwrap();
        let d = format!("{slot:?} {arena:?}");
        assert!(d.contains("SecretSlot(<redacted>)"), "{d}");
        assert!(
            !d.contains("5a") && !d.contains("5A") && !d.contains("90"),
            "slot bytes in Debug: {d}"
        );

        let rest: Vec<SecretSlot> = (0..3).map(|_| arena.alloc().unwrap()).collect();
        assert_eq!(arena.available().unwrap(), 0);
        assert_eq!(arena.alloc().map(|_| ()), Err(ArenaError::Exhausted));
        drop(rest);
        drop(slot);
        assert_eq!(arena.available().unwrap(), 4);
        let again = arena.alloc().unwrap();
        assert_eq!(again.expose(|b| b.iter().all(|&x| x == 0)), Some(true));

        assert_eq!(DekArena::new(0).map(|_| ()), Err(ArenaError::BadSize));
        assert_eq!(
            DekArena::new(usize::MAX).map(|_| ()),
            Err(ArenaError::BadSize)
        );
    }
}
