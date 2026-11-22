//! `nvpv/1`, the provider channel (SEAM-16 §3.19.5): the codec and the host session. The provider side is
//! `nv-stx-provider-sdk::nvpv`, over the same codec.
//!
//! The channel runs over the provider's systemd socket unit (`SOCK_STREAM`, `/run/nv-stx/providers/<instance>/
//! nvpv.sock`, OD-EXT-27 (a)). systemd starts the provider; the host connects, and the provider sends `HELLO`. Because
//! the socket is a byte stream, the reader reassembles frames: it reads exactly the 24-byte header, validates it
//! (including the body bound) and only then allocates and reads the body.
//!
//! The 0.17 increment carries `HELLO`, `HELLO_ACK`, one `DISPATCH`/`DISPATCH_RESULT` at a time, `SESSION_ERROR` and
//! `SHUTDOWN`. S4.22 S2b-2 adds `CONFIG_APPLY` (host → provider, stream 0) and the provider-initiated unary
//! `REQUEST`/`RESPONSE` for a family's `host_methods` (OD-EXT-29 (a)): [`host::HostSession::config_apply`],
//! [`host::HostSession::next_request`] and [`host::HostSession::respond`] on the host, `nvpv::serve_session` in the
//! provider SDK. Every other §3.19.5 frame type is known and refused as `protocol_violation` (staged).

pub mod dev_gate;
pub mod frame;
pub mod host;
pub mod proto;

/// (S4.20 P1b-2b) The host-driven tick's `DISPATCH` method number, the same on every family and taken by no family's own
/// method: the host (nv-stx-agent) sends it to a trusted `provider-process` provider whose manifest declares `tick_s`,
/// at most one at a time, and serves only host method `0x0101` `metadata.dispatch` inside it; the body is the family's
/// tick body (on `nv-stx.mgmt-handler.v1` an encoded `DispatchRequest` of operation `provider.tick`). The provider SDK
/// routes it to `nvpv::Session::tick`, whose default answers `ERR_UNSUPPORTED`.
pub const METHOD_TICK: u16 = 0x00F0;

use std::io::{self, Read, Write};

use frame::{FrameError, FrameHeader, FrameType, HEADER_LEN};

/// Why reading a frame failed.
#[derive(Debug)]
pub enum ReadError {
    /// The peer closed the stream before a header started (a clean end of session).
    Eof,
    /// An I/O error, including a read timeout (`WouldBlock`/`TimedOut`) and a stream that ended mid-frame.
    Io(io::Error),
    /// The header was refused; nothing past the 24 header bytes was read.
    Frame(FrameError),
}

/// Reads one frame: the header first, validated against `max_body`, and only then the body.
pub fn read_frame(r: &mut impl Read, max_body: u32) -> Result<(FrameHeader, Vec<u8>), ReadError> {
    let mut header = [0u8; HEADER_LEN];
    let mut got = 0;
    while got < HEADER_LEN {
        match r.read(&mut header[got..]) {
            Ok(0) if got == 0 => return Err(ReadError::Eof),
            Ok(0) => return Err(ReadError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
    // SEAM-16 INV-EXT-81: the header (type, flags, bound) is checked before any body buffer exists
    let h = frame::decode_header(&header, max_body).map_err(ReadError::Frame)?;
    let len =
        usize::try_from(h.body_len).map_err(|_| ReadError::Frame(FrameError::BodyTooLarge))?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(ReadError::Io)?;
    Ok((h, body))
}

/// Writes one frame (header and body in one buffer, so a frame is never interleaved with another writer's).
pub fn write_frame(
    w: &mut impl Write,
    frame_type: FrameType,
    flags: u16,
    stream_id: u64,
    body: &[u8],
) -> io::Result<()> {
    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n <= frame::HARD_MAX_BODY)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let header = frame::encode_header(&FrameHeader {
        frame_type,
        flags,
        stream_id,
        body_len,
    });
    let mut buf = Vec::with_capacity(HEADER_LEN + body.len());
    buf.extend_from_slice(&header);
    buf.extend_from_slice(body);
    w.write_all(&buf)?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that counts the bytes handed out, to prove a refused header reads nothing beyond itself.
    struct Counting<'a> {
        data: &'a [u8],
        read: usize,
    }
    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.data.len() - self.read);
            buf[..n].copy_from_slice(&self.data[self.read..self.read + n]);
            self.read += n;
            Ok(n)
        }
    }

    #[test]
    fn ct_ext_89_an_oversize_body_is_refused_before_it_is_read() {
        // a HELLO declaring 1 MiB, followed by 1 MiB of bytes: refused from the header; only 24 bytes read
        let mut wire = frame::encode_header(&FrameHeader {
            frame_type: FrameType::Hello,
            flags: 0,
            stream_id: 0,
            body_len: frame::HARD_MAX_BODY,
        })
        .to_vec();
        wire.extend(std::iter::repeat_n(0u8, frame::HARD_MAX_BODY as usize));
        let mut r = Counting {
            data: &wire,
            read: 0,
        };
        assert!(matches!(
            read_frame(&mut r, frame::HELLO_MAX),
            Err(ReadError::Frame(FrameError::BodyTooLarge))
        ));
        assert_eq!(r.read, HEADER_LEN, "nothing past the header was read");
        // paired positive: the same frame within its bound is read whole
        let mut ok = Vec::new();
        write_frame(&mut ok, FrameType::Hello, 0, 0, b"hello").unwrap();
        let mut r = Counting { data: &ok, read: 0 };
        let (h, body) = read_frame(&mut r, frame::HELLO_MAX).unwrap();
        assert_eq!(
            (h.frame_type, body.as_slice()),
            (FrameType::Hello, &b"hello"[..])
        );
    }

    #[test]
    fn eof_before_a_header_is_a_clean_end_and_mid_frame_is_an_error() {
        let mut empty: &[u8] = &[];
        assert!(matches!(read_frame(&mut empty, 16), Err(ReadError::Eof)));
        let mut wire = Vec::new();
        write_frame(&mut wire, FrameType::Shutdown, 0, 0, b"abcd").unwrap();
        let mut cut: &[u8] = &wire[..wire.len() - 1];
        assert!(matches!(read_frame(&mut cut, 16), Err(ReadError::Io(_))));
        let mut half: &[u8] = &wire[..10];
        assert!(matches!(read_frame(&mut half, 16), Err(ReadError::Io(_))));
    }
}
