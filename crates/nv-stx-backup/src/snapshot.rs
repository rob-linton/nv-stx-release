//! SEAM-24 §3.10.3 kind 4 SnapshotPart frames (S4.18 T2-1c-2): the bytes a `ReadSnapshot` page (`wire::SnapshotPage`
//! `frames`) carries and CP-005 stores verbatim as a part's body. One frame per carried MD row, in key order:
//! type `0x10` ‖ `family` u8 ‖ `tuple_len` u16 ‖ `tuple` ‖ `value_len` u32 ‖ the MD value bytes, big-endian. The MD
//! value keeps its header (schema, owner, protection), so sealed metadata stays sealed; the key's scope header is not
//! carried (the part's `NXBK` header names the one tenant and namespace). `Delta` tombstones (`0x11`) are not written
//! in T2-1 (every checkpoint is a `Full`). Pure: no I/O.

/// A `Full` row frame.
pub const FRAME_ROW: u8 = 0x10;

/// Why a row was not framed. Nothing is written for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The tuple is longer than `u16::MAX` bytes.
    TupleTooLong,
    /// The value is longer than `u32::MAX` bytes.
    ValueTooLong,
}

/// Appends the frame of one row of `family` with key tuple `tuple` (the key after its scope header and family byte)
/// and MD value bytes `value` to `out`.
///
/// # Errors
/// [`FrameError`] for a length its field cannot hold; `out` is unchanged then.
pub fn push_row(
    out: &mut Vec<u8>,
    family: u8,
    tuple: &[u8],
    value: &[u8],
) -> Result<(), FrameError> {
    let tl = u16::try_from(tuple.len()).map_err(|_| FrameError::TupleTooLong)?;
    let vl = u32::try_from(value.len()).map_err(|_| FrameError::ValueTooLong)?;
    out.reserve(8 + tuple.len() + value.len());
    out.push(FRAME_ROW);
    out.push(family);
    out.extend_from_slice(&tl.to_be_bytes());
    out.extend_from_slice(tuple);
    out.extend_from_slice(&vl.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// One framed row: `(family, tuple, value)`.
pub type Row<'a> = (u8, &'a [u8], &'a [u8]);

/// The rows of `frames`; `None` for bytes that are not whole `0x10` frames.
#[must_use]
pub fn rows(mut frames: &[u8]) -> Option<Vec<Row<'_>>> {
    let mut out = Vec::new();
    while !frames.is_empty() {
        let (head, rest) = frames.split_at_checked(4)?;
        let [ty, family, a, b] = <[u8; 4]>::try_from(head).ok()?;
        if ty != FRAME_ROW {
            return None;
        }
        let (tuple, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes([a, b])))?;
        let (vl, rest) = rest.split_at_checked(4)?;
        let vl = usize::try_from(u32::from_be_bytes(vl.try_into().ok()?)).ok()?;
        let (value, rest) = rest.split_at_checked(vl)?;
        out.push((family, tuple, value));
        frames = rest;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_row_frames_big_endian_and_reads_back() {
        let mut out = Vec::new();
        push_row(&mut out, 0xB0, &[1, 2, 3], b"value").unwrap();
        push_row(&mut out, 0x01, &[], &[]).unwrap();
        assert_eq!(
            out,
            [
                &[0x10, 0xB0, 0, 3, 1, 2, 3, 0, 0, 0, 5][..],
                b"value",
                &[0x10, 0x01, 0, 0, 0, 0, 0, 0]
            ]
            .concat()
        );
        assert_eq!(
            rows(&out).unwrap(),
            vec![
                (0xB0, &[1u8, 2, 3][..], &b"value"[..]),
                (0x01, &[][..], &[][..])
            ]
        );
    }

    #[test]
    fn an_oversized_tuple_is_refused_and_a_torn_or_foreign_frame_reads_as_none() {
        let mut out = vec![9];
        assert_eq!(
            push_row(&mut out, 1, &vec![0; 65_536], b""),
            Err(FrameError::TupleTooLong)
        );
        assert_eq!(out, vec![9]);
        let mut f = Vec::new();
        push_row(&mut f, 1, b"k", b"v").unwrap();
        assert!(rows(&f[..f.len() - 1]).is_none());
        f[0] = 0x11;
        assert!(rows(&f).is_none());
    }
}
