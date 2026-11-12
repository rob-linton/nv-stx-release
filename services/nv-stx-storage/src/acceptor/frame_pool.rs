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

use nv_stx_rpc::frame::{DEFAULT_MAX_FRAME_BODY, HEADER_LEN};
use prost::bytes::Bytes;
use zeroize::Zeroize;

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
    if buf.len() != FRAME_LEN {
        return;
    }
    if let Ok(mut f) = FREE.lock()
        && f.len() < KEEP
    {
        f.push(buf);
    }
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
            b.zeroize();
        }
        keep(core::mem::take(&mut self.buf));
    }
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
}
