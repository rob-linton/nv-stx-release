//! S6.27 (the PUT copy-cut, `put_zero_copy`): the receive buffers a PUT's window frames land in, each frame in a
//! buffer of its own, so the decoded window is a `Bytes` slice of the very memory the kernel received the packet into
//! (`StreamEventShared`), handed on to the record write and the drive writer's `pwritev` with no copy.
//!
//! A buffer holds one packet of at most [`FRAME_LEN`] bytes (a 64 KiB frame body and its header: every PUT window
//! frame, at most `route_put::MAX_WINDOW` window bytes, fits). The frame's `Bytes` owns it by reference count; when the
//! last slice drops (after the record's `pwritev` and `fdatasync`), the bytes the packet wrote are zeroed and the buffer
//! goes back to a bounded free list for the next frame (SEAM-09 INV-TR-05: no byte of one stream's window is left for
//! the next owner of the buffer). A packet larger than a buffer, or one whose length cannot be peeked, is received into
//! the connection's own buffer as before.

use std::sync::Mutex;
use std::sync::atomic::{Ordering, compiler_fence};

use nv_stx_rpc::frame::{DEFAULT_MAX_FRAME_BODY, HEADER_LEN};
use prost::bytes::Bytes;

/// The largest packet (header included) a pooled buffer takes.
pub(super) const FRAME_LEN: usize = HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize;

/// The idle buffers kept for reuse (32 MiB of them); a buffer returned beyond it is freed (after its wipe).
const KEEP: usize = 512;

static FREE: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// A buffer of [`FRAME_LEN`] bytes for one packet: a reused one (all zero: wiped when its last frame dropped) or a new
/// zeroed one.
pub(super) fn take() -> Vec<u8> {
    FREE.lock()
        .ok()
        .and_then(|mut f| f.pop())
        .unwrap_or_else(|| vec![0u8; FRAME_LEN])
}

/// Returns a buffer no packet was received into (a failed `recv`): it is still all zero.
pub(super) fn give_back(buf: Vec<u8>) {
    keep(buf);
}

fn keep(buf: Vec<u8>) {
    if buf.len() == FRAME_LEN
        && let Ok(mut f) = FREE.lock()
        && f.len() < KEEP
    {
        f.push(buf);
        return;
    }
    // the free path: a buffer of another length, or one beyond KEEP, is freed here (wiped first by `Frame::drop`)
    #[cfg(test)]
    tests::note_freed(&buf);
    drop(buf);
}

/// One received packet: its buffer and the packet's length.
struct Frame {
    buf: Vec<u8>,
    len: usize,
}

impl AsRef<[u8]> for Frame {
    fn as_ref(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        // SEAM-09 INV-TR-05: the window's bytes are zeroed before the buffer takes another stream's packet
        if let Some(b) = self.buf.get_mut(..self.len) {
            wipe(b);
        }
        keep(core::mem::take(&mut self.buf));
    }
}

/// Zeroes `b`, the INV-TR-05 wipe, at memset speed (s627q C2, XO ruling of 20 Nov 2026). `zeroize`'s per-byte volatile
/// stores cost 0.37 CPU s/GiB on the drive threads of a 4-drive x86 PUT. `fill(0)` lowers to the vectorised memset.
/// `zeroize::optimization_barrier` (zeroize's own "plain fill, then barrier" primitive: an `asm!` that takes the
/// slice's address and may read it, on x86_64 and aarch64) makes the optimiser keep every store, also on the path where
/// [`keep`] frees the buffer, where a wipe before the free would otherwise be a dead store (`std::hint::black_box` is
/// only best-effort, so it is not used: XO, #3361 M1 MAJOR, tenancy). The fence keeps the stores before the hand-off.
/// Safe code here: the crate forbids `unsafe`.
fn wipe(b: &mut [u8]) {
    b.fill(0);
    zeroize::optimization_barrier(&*b);
    compiler_fence(Ordering::SeqCst);
}

/// The packet of `len` bytes received into `buf` (taken from [`take`]), as a `Bytes` that owns the buffer: slices of it
/// (the decoded window) share it, and the last one to drop wipes and returns it.
pub(super) fn freeze(buf: Vec<u8>, len: usize) -> Bytes {
    let len = len.min(buf.len());
    #[cfg(test)]
    tests::note(&buf, len);
    Bytes::from_owner(Frame { buf, len })
}

#[cfg(test)]
pub(super) mod tests {
    use std::cell::Cell;

    thread_local! {
        /// The (address, length) of the last packet this thread froze: the test seam of the zero-copy check.
        static LAST: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    }

    pub(super) fn note(buf: &[u8], len: usize) {
        LAST.with(|l| l.set(Some((buf.as_ptr() as usize, len))));
    }

    thread_local! {
        /// The (address, all zero) of the last buffer this thread freed instead of keeping: the free path's test seam.
        static FREED: Cell<Option<(usize, bool)>> = const { Cell::new(None) };
    }

    /// Called by [`super::keep`] just before it frees a buffer: whether every byte of it is zero at that moment.
    pub(super) fn note_freed(buf: &[u8]) {
        let zero = buf.iter().all(|&x| x == 0);
        FREED.with(|f| f.set(Some((buf.as_ptr() as usize, zero))));
    }

    /// DENY (SEAM-09 INV-TR-05, #3361 M1/L1): on the free path (a buffer [`super::keep`] does not keep: here one whose
    /// length is not `FRAME_LEN`), the packet's bytes are zero when the buffer is freed, so no tenant's payload is left
    /// in freed heap memory. The bytes are read at the free itself (`note_freed`), in debug and release builds.
    #[test]
    fn s627q_c2_the_free_path_wipes_before_the_buffer_is_freed() {
        for len in [1usize, 31, 4097, super::FRAME_LEN + 1] {
            let mut buf = vec![0u8; len];
            buf.fill(0xC3);
            let at = buf.as_ptr() as usize;
            let frame = super::freeze(buf, len);
            assert!(frame.iter().all(|&x| x == 0xC3));
            FREED.with(|f| f.set(None));
            drop(frame);
            assert_eq!(
                FREED.with(Cell::get),
                Some((at, true)),
                "len {len}: the freed buffer still held packet bytes, or was not freed"
            );
        }
    }

    /// The (address, length) of the last packet this thread received into a pooled buffer.
    pub(crate) fn last_frame() -> Option<(usize, usize)> {
        LAST.with(Cell::get)
    }

    /// PRESERVE: a frame's `Bytes` is the buffer itself (no copy), and dropping its last slice wipes the packet's
    /// bytes; a buffer is reused only once its frame is gone.
    #[test]
    fn s627_a_frame_is_its_buffer_and_is_wiped_when_its_last_slice_drops() {
        let mut buf = super::take();
        assert_eq!(buf.len(), super::FRAME_LEN);
        buf[..5].copy_from_slice(b"hello");
        let at = buf.as_ptr() as usize;
        let frame = super::freeze(buf, 5);
        assert_eq!(&frame[..], b"hello");
        assert_eq!(
            frame.as_ptr() as usize,
            at,
            "the Bytes is the buffer's own memory"
        );
        let tail = frame.slice(1..);
        drop(frame);
        assert_eq!(&tail[..], b"ello", "a slice keeps the frame alive");
        drop(tail);
    }

    /// Whether the free list holds the buffer at `at` now, and if so whether it is all zero; `None` when another
    /// thread took it first (it is then that thread's, wiped again when its frame drops).
    fn pooled_buffer_is_zero(at: usize) -> Option<bool> {
        let f = super::FREE.lock().expect("free list");
        f.iter()
            .find(|b| b.as_ptr() as usize == at)
            .map(|b| b.iter().all(|&x| x == 0))
    }

    /// DENY (SEAM-09 INV-TR-05, s627q C2): once a frame's last slice drops, no byte of its packet is left in the buffer
    /// the next stream takes. Read back from the free list, so it holds in a release build too (`cargo test --release`):
    /// a wipe the optimiser removed would leave the packet there. Retried with a fresh frame when a test on another
    /// thread takes the buffer first.
    #[test]
    fn s627q_c2_a_dropped_frame_leaves_its_buffer_all_zero_in_the_pool() {
        for _ in 0..200 {
            let mut buf = super::take();
            let n = buf.len() - 3; // a packet that fills the buffer but its last bytes, odd-sized
            buf[..n].fill(0xA5);
            let at = buf.as_ptr() as usize;
            let frame = super::freeze(buf, n);
            assert!(frame.iter().all(|&x| x == 0xA5));
            drop(frame);
            if let Some(zero) = pooled_buffer_is_zero(at) {
                assert!(
                    zero,
                    "a dropped frame's packet bytes are still in the pooled buffer"
                );
                return;
            }
        }
        panic!("the buffer never came back to the free list in 200 tries");
    }

    /// DENY (s627q C2): the wipe itself zeroes every byte, at every length the memset's vector and tail paths take.
    #[test]
    fn s627q_c2_wipe_zeroes_every_byte_of_every_length() {
        for len in [
            1usize,
            7,
            31,
            32,
            33,
            63,
            64,
            65,
            4095,
            4096,
            4097,
            super::FRAME_LEN,
        ] {
            let mut b = vec![0xFFu8; len];
            super::wipe(&mut b);
            assert!(b.iter().all(|&x| x == 0), "len {len}");
        }
        super::wipe(&mut []);
    }

    /// ALLOW (s627q C2): a buffer reused after a wipe carries the next packet exactly, its bytes and its length, and
    /// nothing of the earlier, longer packet past it.
    #[test]
    fn s627q_c2_a_reused_buffer_carries_the_next_packet_exactly() {
        let mut old = super::take();
        old[..1000].fill(0x5A);
        let frame = super::freeze(old, 1000);
        drop(frame);
        let mut buf = super::take();
        assert_eq!(buf.len(), super::FRAME_LEN);
        assert!(
            buf.iter().all(|&x| x == 0),
            "a buffer from the pool is all zero"
        );
        buf[..3].copy_from_slice(b"new");
        let frame = super::freeze(buf, 3);
        assert_eq!(&frame[..], b"new");
        drop(frame);
    }
}
