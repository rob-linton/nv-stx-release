//! The lb's side of the GET relay pool (operator q44 R-E, 7 Nov 20:07; SEAM-09 TL-01 local, O3; nv-stx8's rulings of
//! 7 November 2026): one pool per exec session, bound to storage after Ready (`BindRelayPool`), and the ledger that
//! decides which stream may use which slot at which generation.
//!
//! - **Ownership** (ruling (a), interim [PROPOSED]): a slot belongs to one stream, of one namespace, from its grant to
//!   its release. A stream takes its slots all at once ([`Relay::take`]); a slot last used by another namespace is
//!   zeroed first, so no byte of namespace A is readable by B, even past B's own write. Reuse within a namespace only
//!   bumps the generation.
//! - **Generations** (INV-TR-31): every grant of a slot carries a generation above the slot's last one. A post that
//!   names a slot this stream does not hold for that window, an older generation, or a length over the slot proves
//!   storage wrote memory that may belong to another stream: the relay is **fenced** ([`Fenced`]): every later post on
//!   it fails, nothing more is granted, and the pool is discarded with its session. No byte of such a post leaves.
//! - **Release** (INV-TR-05/13): a slot goes back to its stream for the next window once the lb's own `write` of it to
//!   the client returned ([`StreamSlots::regrant`]; `write` copies, so no kernel or NIC reference to the slot remains).
//!   The stream's slots go back to the pool only after storage's terminal frame ([`StreamSlots::finish`]); a stream
//!   that ends any other way (the client went away, a deadline) **retires** its slots for the life of the session:
//!   they are never granted again, never reused on a timer.

use std::sync::{Arc, Mutex};

use nv_stx_rpc::proto::exec as px;
use nv_stx_transport::local_ipc::relay::{LocalSlotRef, RelayPool, SlotRead};

/// The bytes of an lb pool: 4 MiB per exec session (storage serves one exec request per session at a time, so one
/// stream holds them all, as many bytes in flight as the inline path's event credits allowed), whatever the slot size.
pub(crate) const POOL_BYTES: usize = 4 * 1024 * 1024;
/// The slots of a pool of the default slot size: 16 × 256 KiB.
pub(crate) const POOL_SLOTS: usize = POOL_BYTES / nv_stx_transport::local_ipc::relay::SLOT_SIZE;

/// (operator q44 R-E, the slot-size knob; XO, 8 November 2026) The slot size this lb binds its pools with:
/// `NVSTX_RELAY_SLOT_KIB` = 1024 (the default) or 256. Any other value is the default, logged once. Read once per
/// process. 1 MiB is the read window, so storage reads a whole-object GET straight into the slots; it won the R-E ABAB
/// (#1393: 64 MiB and 1 MiB GET c32, x86 and arm64, MinIO beside) over both 256 KiB and main.
pub(crate) fn slot_size() -> usize {
    use nv_stx_transport::local_ipc::relay::SLOT_SIZES;
    const DEFAULT: usize = 1024 * 1024;
    static SIZE: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        let Some(v) = std::env::var_os("NVSTX_RELAY_SLOT_KIB") else {
            return DEFAULT;
        };
        match v
            .to_str()
            .and_then(|v| v.parse::<usize>().ok())
            .and_then(|k| k.checked_mul(1024))
            .filter(|b| SLOT_SIZES.contains(b))
        {
            Some(b) => b,
            None => {
                tracing::warn!(value = ?v, "lb: NVSTX_RELAY_SLOT_KIB is not 1024 or 256; relay slots stay 1 MiB");
                DEFAULT
            }
        }
    });
    *SIZE
}

/// (S6 GET p99, XO order of 17 November 2026: a measurement knob, not a lever) The bytes of each pool this lb binds:
/// `NVSTX_RELAY_POOL_MIB` = 4 (the default, [`POOL_BYTES`]), 8, 16 or 32. Any other value is the default, logged once.
/// Read once per process. A GET stream takes every slot of its session's pool, so this sets how many windows storage
/// may read ahead of the client before it waits for a grant (`grant_wait_us` in storage's GET probe).
pub(crate) fn pool_bytes() -> usize {
    static BYTES: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        let v = std::env::var_os("NVSTX_RELAY_POOL_MIB");
        let b = pool_bytes_from(v.as_deref().and_then(std::ffi::OsStr::to_str));
        if v.is_some() && b.is_none() {
            tracing::warn!(value = ?v, "lb: NVSTX_RELAY_POOL_MIB is not 4, 8, 16 or 32; relay pools stay 4 MiB");
        }
        b.unwrap_or(POOL_BYTES)
    });
    *BYTES
}

/// The pool bytes `NVSTX_RELAY_POOL_MIB`'s value names: `Some` only for 4, 8, 16 or 32 (MiB).
fn pool_bytes_from(v: Option<&str>) -> Option<usize> {
    v?.parse::<usize>()
        .ok()
        .filter(|m| [4, 8, 16, 32].contains(m))
        .and_then(|m| m.checked_mul(1024 * 1024))
}

/// The slots of a pool of `slot_size`-byte slots: [`pool_bytes`] of them, so the credit stays equal across sizes.
pub(crate) fn pool_slots(slot_size: usize) -> usize {
    (pool_bytes() / slot_size.max(1)).max(1)
}

/// Whether this lb offers SEAM-08 bit 19 `transport.local-relay`: on unless `NVSTX_IPC_RELAY=0`.
pub(crate) fn offered() -> bool {
    std::env::var_os("NVSTX_IPC_RELAY").is_none_or(|v| v != "0")
}

/// A post broke the slot protocol: the relay is fenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fenced(pub(crate) &'static str);

#[derive(Clone, Copy, Debug)]
enum Slot {
    /// Free; last written for `namespace` (none yet: zeros).
    Free { namespace: Option<[u8; 16]> },
    /// Held by a stream.
    Held { namespace: [u8; 16] },
    /// Retired for the session's life: a stream ended without storage's terminal frame while holding it.
    Retired,
}

#[derive(Debug)]
struct Ledger {
    slots: Vec<Slot>,
    /// The last generation granted, per slot.
    generations: Vec<u64>,
    fenced: bool,
}

/// One session's bound pool and its ledger.
#[derive(Debug)]
pub(crate) struct Relay {
    pool: RelayPool,
    ledger: Mutex<Ledger>,
    /// Which once-per-session diagnostics were logged ([`Relay::once`]).
    notes: std::sync::atomic::AtomicU8,
}

impl Relay {
    /// The bound pool's slot count.
    pub(crate) fn slots(&self) -> usize {
        self.pool.slots()
    }

    /// The bound pool's slot size, as the wire carries it.
    pub(crate) fn slot_size(&self) -> u32 {
        u32::try_from(self.pool.slot_size()).unwrap_or(u32::MAX)
    }

    /// The ledger over a bound `pool`, every slot free.
    pub(crate) fn new(pool: RelayPool) -> Relay {
        let n = pool.slots();
        Relay {
            pool,
            ledger: Mutex::new(Ledger {
                slots: vec![Slot::Free { namespace: None }; n],
                generations: vec![0; n],
                fenced: false,
            }),
            notes: std::sync::atomic::AtomicU8::new(0),
        }
    }

    /// `true` the first time `note` is asked for on this session: a diagnostic logged once, not per GET.
    pub(crate) fn once(&self, note: u8) -> bool {
        self.notes
            .fetch_or(note, std::sync::atomic::Ordering::Relaxed)
            & note
            == 0
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a post broke the protocol on this session.
    pub(crate) fn is_fenced(&self) -> bool {
        self.ledger().fenced
    }

    /// Takes `k` free slots for one GET stream of `namespace`, all or none (`None`: too few free, or fenced; the
    /// stream then runs inline). A slot last written for another namespace is zeroed at the stream's first grant
    /// ([`StreamSlots::initial_grants`]), never before: a GET storage serves inline (outside the size band) grants
    /// nothing, so it zeroes nothing.
    pub(crate) fn take(self: &Arc<Self>, k: usize, namespace: [u8; 16]) -> Option<StreamSlots> {
        let mut l = self.ledger();
        if l.fenced || k == 0 {
            return None;
        }
        let free: Vec<usize> = l
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Slot::Free { .. }))
            .map(|(i, _)| i)
            .take(k)
            .collect();
        if free.len() < k {
            return None;
        }
        let mut held = Vec::with_capacity(k);
        let mut unclear = Vec::new();
        for i in free {
            let last = match l.slots.get(i) {
                Some(Slot::Free { namespace }) => *namespace,
                _ => return None,
            };
            let slot = u32::try_from(i).ok()?;
            // ruling (a): a cross-namespace relabel clears the slot before storage is granted it (INV-TR-05)
            if let Some(n) = last.filter(|n| *n != namespace) {
                unclear.push((slot, n));
            }
            *l.slots.get_mut(i)? = Slot::Held { namespace };
            held.push(slot);
        }
        drop(l);
        Some(StreamSlots {
            relay: Arc::clone(self),
            held,
            unclear,
            windows: std::collections::VecDeque::new(),
            next_seq: 0,
            finished: false,
        })
    }

    /// The next generation of `slot`, recorded (strictly increasing).
    fn bump(&self, slot: u32) -> Option<u64> {
        let mut l = self.ledger();
        let g = l.generations.get_mut(usize::try_from(slot).ok()?)?;
        *g = g.checked_add(1)?;
        Some(*g)
    }

    /// The first `len` bytes of `slot`, read in place (`None` out of the pool's bounds); the lb cannot clear the slot
    /// while the read lives.
    pub(crate) fn bytes(&self, slot: u32, len: usize) -> Option<SlotRead<'_>> {
        self.pool.read(slot, len)
    }

    fn fence(&self, why: &'static str) -> Fenced {
        self.ledger().fenced = true;
        Fenced(why)
    }
}

/// The slots one GET stream holds, and the windows it granted on them.
#[derive(Debug)]
pub(crate) struct StreamSlots {
    relay: Arc<Relay>,
    held: Vec<u32>,
    /// Held slots still holding another namespace's bytes, with that namespace: cleared at the first grant.
    unclear: Vec<(u32, [u8; 16])>,
    /// Granted windows in order: (window_seq, slot, generation).
    windows: std::collections::VecDeque<(u32, u32, u64)>,
    next_seq: u32,
    finished: bool,
}

impl StreamSlots {
    /// One grant entry per held slot, for windows 0..k (sent once storage's `Accepted` says the GET is relayed, before
    /// it posts). Every slot another namespace last wrote is zeroed first (ruling (a)); `None` if one cannot be.
    pub(crate) fn initial_grants(&mut self) -> Option<px::WindowGrant> {
        for (slot, _) in &self.unclear {
            if !self.relay.pool.clear(*slot) {
                return None;
            }
        }
        self.unclear.clear();
        let held = self.held.clone();
        let grants = held
            .into_iter()
            .map(|slot| self.grant(slot))
            .collect::<Option<Vec<_>>>()?;
        Some(px::WindowGrant { grants })
    }

    fn grant(&mut self, slot: u32) -> Option<px::WindowGrantEntry> {
        let owner_gen = self.relay.bump(slot)?;
        let window_seq = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1)?;
        self.windows.push_back((window_seq, slot, owner_gen));
        Some(px::WindowGrantEntry {
            window_seq,
            remote_window: LocalSlotRef { slot, owner_gen }.encode().to_vec(),
        })
    }

    /// Storage posted `w`: it must name the oldest window this stream granted, its slot and generation, with a length
    /// within the slot. Returns the slot and length to read. Anything else fences the relay (SEAM-09 INV-TR-31).
    ///
    /// # Errors
    /// [`Fenced`] for a fenced relay or a post outside the grant.
    pub(crate) fn on_posted(&mut self, w: &px::WindowPosted) -> Result<(u32, usize), Fenced> {
        if self.relay.is_fenced() {
            return Err(Fenced("the relay is fenced"));
        }
        let Some(r) = LocalSlotRef::decode(&w.window) else {
            return Err(self.relay.fence("a post without a slot reference"));
        };
        let Some(&(seq, slot, owner_gen)) = self.windows.front() else {
            return Err(self.relay.fence("a post with no window granted"));
        };
        if w.seq != seq || r.slot != slot {
            return Err(self
                .relay
                .fence("a post on a slot not granted for that window"));
        }
        if r.owner_gen != owner_gen {
            return Err(self.relay.fence("a post at a stale generation"));
        }
        let len = usize::try_from(w.len).unwrap_or(usize::MAX);
        if len == 0 || len > self.relay.pool.slot_size() {
            return Err(self.relay.fence("a post over the slot"));
        }
        self.windows.pop_front();
        Ok((slot, len))
    }

    /// The first `len` bytes of `slot`, after [`StreamSlots::on_posted`] accepted them.
    pub(crate) fn bytes(&self, slot: u32, len: usize) -> Option<SlotRead<'_>> {
        self.relay.bytes(slot, len)
    }

    /// The relay these slots are of (a held window reads its slot through it).
    pub(crate) fn relay(&self) -> Arc<Relay> {
        Arc::clone(&self.relay)
    }

    /// The windows on `slots` went to the client (the lb's `write` of each returned): each slot is granted again, in
    /// order, for the next windows, at a new generation (the grant is the release, SEAM-09 INV-TR-13). One event
    /// carries the batch, so the lb spends one event credit per batch, not per window. `None` once the relay is fenced
    /// or for an empty batch.
    pub(crate) fn regrant(&mut self, slots: &[u32]) -> Option<px::WindowGrant> {
        if self.relay.is_fenced() || slots.is_empty() {
            return None;
        }
        let grants = slots
            .iter()
            .map(|s| self.grant(*s))
            .collect::<Option<Vec<_>>>()?;
        Some(px::WindowGrant { grants })
    }

    /// Storage's terminal frame arrived (`Completed`, a refusal, its `CANCEL`): it writes none of these slots again, so
    /// they go back to the pool (zeroed later only if another namespace takes them).
    pub(crate) fn finish(mut self) {
        self.finished = true;
    }

    /// The held slots go back to the pool, labelled with the namespace whose bytes they hold: this stream's, or for a
    /// slot never cleared (no grant), the namespace that last wrote it.
    fn release(&self) {
        let mut l = self.relay.ledger();
        for s in &self.held {
            if let Some(e) = usize::try_from(*s).ok().and_then(|i| l.slots.get_mut(i))
                && let Slot::Held { namespace } = *e
            {
                let last = self
                    .unclear
                    .iter()
                    .find(|(u, _)| u == s)
                    .map_or(namespace, |(_, n)| *n);
                *e = Slot::Free {
                    namespace: Some(last),
                };
            }
        }
    }
}

impl Drop for StreamSlots {
    // a stream that ended without storage's terminal frame after a grant: storage may still write its granted slots,
    // so they are retired for the session's life (INV-TR-05: never reused on a timer; the pool goes with the session).
    // Slots never granted (the dispatch failed first) go straight back to the pool: storage cannot name them.
    fn drop(&mut self) {
        if self.finished || self.next_seq == 0 {
            self.release();
            return;
        }
        let mut l = self.relay.ledger();
        for s in &self.held {
            if let Some(e) = usize::try_from(*s).ok().and_then(|i| l.slots.get_mut(i)) {
                *e = Slot::Retired;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing, reason = "test harness")]
mod tests {
    use super::*;

    const A: [u8; 16] = [0xA; 16];
    const B: [u8; 16] = [0xB; 16];

    /// S6 GET p99 knob: `NVSTX_RELAY_POOL_MIB` names 4, 8, 16 or 32 MiB; anything else (absent, 0, 3, 64, a word) is
    /// `None`, the 4 MiB default. Every size the knob allows fits the transport's slot bound at both slot sizes.
    #[test]
    fn the_pool_size_knob_takes_4_8_16_or_32_mib_and_nothing_else() {
        const MIB: usize = 1024 * 1024;
        for (v, want) in [
            (Some("4"), Some(4 * MIB)),
            (Some("8"), Some(8 * MIB)),
            (Some("16"), Some(16 * MIB)),
            (Some("32"), Some(32 * MIB)),
            (None, None),
            (Some(""), None),
            (Some("0"), None),
            (Some("3"), None),
            (Some("64"), None),
            (Some("8MiB"), None),
            (Some("-8"), None),
        ] {
            assert_eq!(pool_bytes_from(v), want, "{v:?}");
        }
        assert_eq!(POOL_BYTES, 4 * MIB);
        for size in nv_stx_transport::local_ipc::relay::SLOT_SIZES {
            assert!(32 * MIB / size <= nv_stx_transport::local_ipc::relay::MAX_SLOTS);
        }
    }

    fn relay(slots: usize) -> (Arc<Relay>, RelayPool) {
        let size = nv_stx_transport::local_ipc::relay::SLOT_SIZE;
        let pool = RelayPool::create(slots, size).expect("pool");
        let storage = RelayPool::adopt(
            rustix::io::fcntl_dupfd_cloexec(pool.fd(), 0).expect("dup"),
            slots,
            size,
        )
        .expect("adopt");
        (Arc::new(Relay::new(pool)), storage)
    }

    fn post(seq: u32, slot: u32, owner_gen: u64, len: u32) -> px::WindowPosted {
        px::WindowPosted {
            seq,
            logical_offset: 0,
            len,
            window: LocalSlotRef { slot, owner_gen }.encode().to_vec(),
            crc32c: 0,
        }
    }

    fn refs(g: &px::WindowGrant) -> Vec<(u32, LocalSlotRef)> {
        g.grants
            .iter()
            .map(|e| {
                (
                    e.window_seq,
                    LocalSlotRef::decode(&e.remote_window).expect("ref"),
                )
            })
            .collect()
    }

    // ALLOW: grants name each slot at a new generation; a post on the granted slot reads storage's bytes; the regrant
    // after the write carries the next window and a higher generation
    #[test]
    fn a_stream_reads_its_granted_slots_and_regrants_them_at_a_new_generation() {
        let (r, storage) = relay(2);
        let mut s = r.take(2, A).expect("two free slots");
        let g = refs(&s.initial_grants().expect("grants"));
        assert_eq!(g.len(), 2);
        let (seq0, r0) = g[0];
        assert!(storage.write(r0.slot, b"hello"));
        let (slot, len) = s
            .on_posted(&post(seq0, r0.slot, r0.owner_gen, 5))
            .expect("granted");
        assert_eq!(&*s.bytes(slot, len).expect("read"), b"hello");
        let again = refs(&s.regrant(&[slot]).expect("regrant"));
        assert_eq!(again[0].0, 2, "the next window after the two granted");
        assert_eq!(again[0].1.slot, r0.slot);
        assert!(again[0].1.owner_gen > r0.owner_gen);
        // a second stream finds no free slot while this one holds both: it runs inline
        assert!(r.take(1, A).is_none());
        s.finish();
        assert!(r.take(2, A).is_some());
    }

    // DENY: a stale generation, a slot not granted for that window, a length over the slot, or no reference at all
    // fences the relay; every later post fails and nothing more is granted
    #[test]
    fn a_post_outside_its_grant_fences_the_relay() {
        let cases: [fn(u32, u32, u64) -> px::WindowPosted; 4] = [
            |seq, slot, g| post(seq, slot, g.saturating_sub(1), 1),
            |seq, slot, g| post(seq, slot ^ 1, g, 1),
            |seq, slot, g| post(seq, slot, g, (256 * 1024) + 1),
            |seq, _, _| px::WindowPosted {
                seq,
                len: 1,
                ..Default::default()
            },
        ];
        for (i, bad) in cases.iter().enumerate() {
            let (r, _storage) = relay(2);
            let mut s = r.take(2, A).expect("slots");
            let g = refs(&s.initial_grants().expect("grants"));
            let (seq, r0) = g[0];
            assert!(
                s.on_posted(&bad(seq, r0.slot, r0.owner_gen)).is_err(),
                "case {i}"
            );
            assert!(r.is_fenced(), "case {i}");
            // the good post for that window is refused too, and nothing more is granted
            assert!(
                s.on_posted(&post(seq, r0.slot, r0.owner_gen, 1)).is_err(),
                "case {i}"
            );
            assert!(s.regrant(&[r0.slot]).is_none(), "case {i}");
            s.finish();
            assert!(
                r.take(1, A).is_none(),
                "case {i}: a fenced relay takes no stream"
            );
        }
    }

    // DENY then ALLOW (tenancy, ruling (a)): a slot relabelled from namespace A to B is zeroed, so B reads none of A's
    // bytes past its own write; B's own window still flows
    #[test]
    fn a_slot_relabelled_to_another_namespace_never_shows_the_last_owners_bytes() {
        let (r, storage) = relay(1);
        let mut a = r.take(1, A).expect("slot");
        let ga = refs(&a.initial_grants().expect("grant"));
        assert!(storage.write(ga[0].1.slot, &[0xAA; 4096]));
        a.on_posted(&post(ga[0].0, ga[0].1.slot, ga[0].1.owner_gen, 4096))
            .expect("A's window");
        a.finish();
        let mut b = r.take(1, B).expect("the slot, for B");
        let gb = refs(&b.initial_grants().expect("grant"));
        assert!(gb[0].1.owner_gen > ga[0].1.owner_gen);
        // B writes a short window; past it, the slot reads zeros, never A's 0xAA
        assert!(storage.write(gb[0].1.slot, b"bee"));
        let (slot, len) = b
            .on_posted(&post(gb[0].0, gb[0].1.slot, gb[0].1.owner_gen, 3))
            .expect("B's window");
        assert_eq!(&*b.bytes(slot, len).expect("read"), b"bee");
        assert!(
            b.bytes(slot, 4096).expect("read")[3..]
                .iter()
                .all(|x| *x == 0)
        );
        b.finish();
        // the same namespace again: no clear (the generation alone moves on)
        let mut b2 = r.take(1, B).expect("the slot, for B again");
        let g2 = refs(&b2.initial_grants().expect("grant"));
        assert!(g2[0].1.owner_gen > gb[0].1.owner_gen);
        assert_eq!(&*b2.bytes(slot, 3).expect("read"), b"bee");
    }

    // XO (8 November 2026, review LOW 4): a GET storage serves inline (outside the size band) grants nothing, so it
    // zeroes nothing; the slots keep the label of the namespace whose bytes they still hold, so the next GET of another
    // namespace still zeroes them before its grant (DENY: B never reads A's bytes) and A's own next GET does not
    #[test]
    fn a_declined_get_zeroes_no_slot_and_keeps_the_last_owners_label() {
        let (r, storage) = relay(1);
        let mut a = r.take(1, A).expect("slot");
        let ga = refs(&a.initial_grants().expect("grant"));
        assert!(storage.write(ga[0].1.slot, &[0xAA; 4096]));
        a.on_posted(&post(ga[0].0, ga[0].1.slot, ga[0].1.owner_gen, 4096))
            .expect("A's window");
        a.finish();
        // B's GET is declined (served inline): its slots are taken and finished with no grant, and nothing is zeroed
        let declined = r.take(1, B).expect("the slot, for B");
        declined.finish();
        assert_eq!(&*r.bytes(ga[0].1.slot, 4).expect("read"), &[0xAA; 4]);
        // A again: still A's bytes, no clear
        let a2 = r.take(1, A).expect("the slot, for A again");
        assert_eq!(&*r.bytes(ga[0].1.slot, 4).expect("read"), &[0xAA; 4]);
        a2.finish();
        // B relayed: the first grant zeroes the slot before storage may name it
        let mut b = r.take(1, B).expect("the slot, for B relayed");
        let gb = refs(&b.initial_grants().expect("grant"));
        assert!(
            r.bytes(gb[0].1.slot, 4096)
                .expect("read")
                .iter()
                .all(|x| *x == 0)
        );
        b.finish();
    }

    // a stream dropped after its grant without storage's terminal frame retires its slots: they are never granted
    // again; one dropped before any grant (its dispatch failed) frees them
    #[test]
    fn a_stream_cut_short_retires_its_slots() {
        let (r, _storage) = relay(2);
        let mut s = r.take(1, A).expect("slot");
        s.initial_grants().expect("grant");
        drop(s);
        assert!(r.take(2, A).is_none(), "one slot retired");
        let never = r.take(1, A).expect("the other is still free");
        drop(never);
        assert!(
            r.take(1, A).is_some(),
            "a slot never granted goes back to the pool"
        );
    }

    /// R-E review M1: a GET abandoned after its grants hands its slots to the drain (`Owned`'s drop gives
    /// `Stream::abandon_then` a closure that finishes them). Once the drain reaches storage's terminal frame the slots go
    /// back to the pool, so the session's next GET takes the relay path with every slot. DENY: if that frame never
    /// comes, the closure is dropped uncalled and the slots are retired, because storage may still write them.
    #[test]
    fn an_aborted_gets_slots_return_at_storages_terminal_frame_and_the_next_get_relays() {
        let (r, _pool) = relay(POOL_SLOTS);
        let mut aborted = r.take(POOL_SLOTS, A).expect("every slot free");
        aborted.initial_grants().expect("grants");
        let on_end = move || aborted.finish();
        assert!(r.take(1, A).is_none(), "held while storage may write them");
        on_end();
        let next = r.take(POOL_SLOTS, A);
        assert!(next.is_some(), "the next GET relays with every slot");
        drop(next);
        // DENY: the drain never saw storage's terminal frame
        let mut cut = r.take(POOL_SLOTS, A).expect("every slot free again");
        cut.initial_grants().expect("grants");
        let on_end = move || cut.finish();
        drop(on_end);
        assert!(r.take(1, A).is_none(), "retired for the session's life");
    }
}
