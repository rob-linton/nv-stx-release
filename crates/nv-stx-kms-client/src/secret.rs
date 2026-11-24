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
        note_exposure();
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }

    /// The read side of [`SingleUseDek::expose_once_deriving`]: one exposure of the DEK that lends it to `sink` (if any)
    /// and derives `label`'s [`SubKey`] over it in its own slot, consuming the DEK (S6.21 3f(i) B, SEAM-15 owner
    /// condition 1: the open side's derivation runs inside the DEK's exposure).
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read or written, or the derivation fails.
    pub fn expose_deriving(
        self,
        sink: Option<&mut dyn KeyImportSink>,
        label: &SubKeyLabel<'_>,
    ) -> Result<SubKey, crate::KeyError> {
        note_exposure();
        let mut slot = self.slot;
        derive_in_place(&mut slot, sink, label)?;
        Ok(SubKey { slot })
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
        note_exposure();
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }

    /// [`Self::expose_once`]'s one exposure, which also derives a [`SubKey`] from the DEK (S6.21 3f(i) B, SEAM-15 owner
    /// condition 1: the sealed OBJECT_META key). Inside the one access to the locked slot, `sink` is lent the DEK and
    /// returns, then HKDF-Extract and HKDF-Expand run over it and write the sub-key over the DEK in the same slot. The DEK is gone when this
    /// returns; the sub-key lives in its slot and is zeroized when the [`SubKey`] drops (module docs, [`SubKey`]).
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read or written, or the derivation fails: no key, and the
    /// slot is zeroized as it drops.
    pub fn expose_once_deriving(
        self,
        sink: &mut dyn KeyImportSink,
        label: &SubKeyLabel<'_>,
    ) -> Result<SubKey, crate::KeyError> {
        // SEAM-15 INV-KEY-13: consumed by value; the sink and the derivation share this one exposure
        note_exposure();
        let mut slot = self.slot;
        derive_in_place(&mut slot, Some(sink), label)?;
        Ok(SubKey { slot })
    }
}

/// The HKDF-SHA256 inputs of a [`SubKey`]: a fixed `salt` naming its use, and `info` slices that the caller makes
/// unambiguous (fixed widths; HKDF concatenates them with no separator).
#[derive(Clone, Copy, Debug)]
pub struct SubKeyLabel<'a> {
    /// HKDF-Extract's salt (public).
    pub salt: &'a [u8],
    /// HKDF-Expand's info, concatenated in order (public).
    pub info: &'a [&'a [u8]],
}

/// Length of a [`SubKey`]: an AES-256 key, the DEK slot's length.
pub const SUB_KEY_LEN: usize = DEK_LEN;

/// A key derived from one DEK by HKDF-SHA256 (S6.21 3f(i) B, SEAM-15 owner condition 1), held in that DEK's own locked,
/// non-dumpable slot, which the derivation overwrote: it shares the DEK's arena and its lifetime rules (zeroized on drop
/// and before the slot's reuse), `!Clone`, redacted `Debug`, and its bytes reach only a [`KeyImportSink`]. There is no
/// `as_bytes()`. HKDF key separation makes it a different key from the DEK, so nonces under it never meet the DEK's.
pub struct SubKey {
    slot: SecretSlot,
}

impl core::fmt::Debug for SubKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-15 INV-KEY-27: never a key byte
        f.write_str("SubKey(<redacted>)")
    }
}

impl SubKey {
    /// Lends the sub-key's bytes to `sink`, read in place from the locked slot.
    ///
    /// # Errors
    /// [`crate::KeyError::SecretMemory`] if the slot cannot be read.
    pub fn expose_to(&self, sink: &mut dyn KeyImportSink) -> Result<(), crate::KeyError> {
        self.slot
            .expose(|b| sink.import(b))
            .ok_or(crate::KeyError::SecretMemory)
    }
}

/// HKDF-SHA256's output length as `aws-lc-rs` asks for it.
struct SubKeyLen;

impl aws_lc_rs::hkdf::KeyType for SubKeyLen {
    fn len(&self) -> usize {
        SUB_KEY_LEN
    }
}

/// Derives `label`'s sub-key from the DEK in `slot` into the same slot, lending the DEK to `sink` (if any) in between,
/// all within one access to the slot.
fn derive_in_place(
    slot: &mut SecretSlot,
    sink: Option<&mut dyn KeyImportSink>,
    label: &SubKeyLabel<'_>,
) -> Result<(), crate::KeyError> {
    use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
    let done = slot.fill(|b| {
        if b.len() != SUB_KEY_LEN {
            return false;
        }
        // SEAM-15 INV-KEY-13: the order (the SEAM-15 owner's B1 conditions 1 and 3): the payload sink is lent the DEK
        // first and returns; only then does HKDF run over the DEK in the locked software slot (before any engine
        // import, a DOCA one included), and the sub-key overwrites the DEK in the same slot. So no aws-lc object
        // derived from the DEK lives across the sink call, and the slot holds the DEK until the sink has returned
        if let Some(s) = sink {
            s.import(b);
        }
        let ok = {
            // SEAM-15 OD-KEY-23: aws-lc-rs keeps its own copy of the HKDF input in a zeroize-on-drop heap box (`Salt`,
            // then the `Prk`), and aws-lc's HKDF cleanses its pseudo-random key on its stack; both live only in this
            // block, which ends before the slot is released
            let prk = Salt::new(HKDF_SHA256, label.salt).extract(b);
            // SEAM-15 INV-KEY-12: the sub-key is written straight into the locked slot over the DEK, never through an
            // unlocked buffer of this crate's (not `UnboundKey::from(Okm)`, which leaves an unwiped stack copy)
            let ok = prk
                .expand(label.info, SubKeyLen)
                .and_then(|okm| okm.fill(b))
                .is_ok();
            drop(prk);
            ok
        };
        if !ok {
            // SEAM-15 owner condition 4: a failed derivation leaves no key in the slot
            b.fill(0);
        }
        ok
    });
    match done {
        Some(true) => Ok(()),
        _ => Err(crate::KeyError::SecretMemory),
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

/// Counts one DEK exposure on this thread for [`test_dek::exposures`]; nothing outside test builds.
#[inline]
fn note_exposure() {
    #[cfg(any(test, feature = "test-provider"))]
    test_dek::EXPOSURES.with(|n| n.set(n.get().saturating_add(1)));
}

/// DEKs of chosen bytes for unit tests of a DEK's consumers (feature `test-provider`, and this crate's own tests; a
/// consumer enables it on its dev-dependency only, so it never reaches a release build: SEAM-15 `TestKeyProvider` rule),
/// in slots of the caller's own locked arena, and a per-thread count of DEK exposures (`expose_to`, `expose_once` and
/// the deriving forms), so a test can show a consumer exposes a DEK exactly once.
#[cfg(any(test, feature = "test-provider"))]
pub mod test_dek {
    use super::{DEK_LEN, Dek, SecretSlot, SingleUseDek};

    std::thread_local! {
        pub(super) static EXPOSURES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// DEK exposures on this thread so far.
    #[must_use]
    pub fn exposures() -> usize {
        EXPOSURES.with(core::cell::Cell::get)
    }

    /// A write DEK of `bytes` in `slot` (a [`DEK_LEN`]-byte slot); `None` for another slot length.
    #[must_use]
    pub fn single_use(mut slot: SecretSlot, bytes: &[u8; DEK_LEN]) -> Option<SingleUseDek> {
        slot.fill(|b| (b.len() == DEK_LEN).then(|| b.copy_from_slice(bytes)))??;
        Some(SingleUseDek { slot })
    }

    /// A read DEK of `bytes` in `slot` (a [`DEK_LEN`]-byte slot); `None` for another slot length.
    #[must_use]
    pub fn read(mut slot: SecretSlot, bytes: &[u8; DEK_LEN]) -> Option<Dek> {
        slot.fill(|b| (b.len() == DEK_LEN).then(|| b.copy_from_slice(bytes)))??;
        Some(Dek { slot })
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

    /// Copies what it is lent (synthetic test keys only).
    #[derive(Default)]
    struct Keep(Vec<Vec<u8>>);

    impl KeyImportSink for Keep {
        fn import(&mut self, key: &[u8]) {
            self.0.push(key.to_vec());
        }
    }

    /// RFC 5869 HKDF-SHA256 through `aws-lc-rs`'s HMAC (a different API from the `hkdf` module the derivation uses).
    fn hkdf_by_hmac(ikm: &[u8], salt: &[u8], info: &[u8]) -> Vec<u8> {
        use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
        let prk = sign(&Key::new(HMAC_SHA256, salt), ikm);
        let mut t = info.to_vec();
        t.push(1);
        sign(&Key::new(HMAC_SHA256, prk.as_ref()), &t)
            .as_ref()
            .to_vec()
    }

    /// S6.21 3f(i) B (SEAM-15 owner condition 1; INV-KEY-12, INV-KEY-13). ALLOW: `expose_once_deriving` lends the DEK
    /// to the sink exactly once, then leaves HKDF-SHA256(DEK, salt, info) in the DEK's own slot (checked against an
    /// HMAC-built HKDF), one counted exposure; `Dek::expose_deriving` derives the same sub-key. DENY: the slot no longer
    /// holds the DEK (the sub-key overwrote it), the sub-key's `Debug` is redacted, and when the `SubKey` drops its slot
    /// is zeroed and back in the arena (the DEK's lifetime rules).
    #[test]
    fn s621_3f_sealed_a_sub_key_shares_the_deks_one_exposure_slot_and_lifetime() {
        let arena = DekArena::new(2).unwrap();
        let dek = [0x11u8; DEK_LEN];
        let (salt, kc, rid) = (b"nvstx-object-meta-seal-v1", [0x2Cu8; 40], [0x66u8; 16]);
        let info: [&[u8]; 2] = [&kc, &rid];
        let label = SubKeyLabel { salt, info: &info };
        let want = hkdf_by_hmac(&dek, salt, &[kc.as_slice(), &rid].concat());
        let slot = arena.alloc().unwrap();
        let index = slot.index();
        let d = test_dek::single_use(slot, &dek).unwrap();
        let mut sink = Keep::default();
        let before = test_dek::exposures();
        let sub = d.expose_once_deriving(&mut sink, &label).unwrap();
        assert_eq!(test_dek::exposures() - before, 1);
        assert_eq!(sink.0, vec![dek.to_vec()], "the sink got the DEK, once");
        let mut got = Keep::default();
        sub.expose_to(&mut got).unwrap();
        assert_eq!(got.0, vec![want.clone()], "HKDF-SHA256 in the slot");
        assert_ne!(got.0[0], dek.to_vec(), "the DEK is overwritten");
        assert_eq!(format!("{sub:?}"), "SubKey(<redacted>)");
        assert_eq!(
            arena.available().unwrap(),
            1,
            "the sub-key holds the DEK's slot"
        );
        // the read side, no sink
        let r = test_dek::read(arena.alloc().unwrap(), &dek).unwrap();
        let sub2 = r.expose_deriving(None, &label).unwrap();
        let mut got2 = Keep::default();
        sub2.expose_to(&mut got2).unwrap();
        assert_eq!(got2.0, vec![want]);
        drop(sub2);
        drop(sub);
        assert_eq!(arena.available().unwrap(), 2);
        assert!(
            arena.arena.raw_slot(index).iter().all(|&b| b == 0),
            "the dropped sub-key's slot is zeroed"
        );
    }
}
