//! The cuObject direct-client path, vendor-free half (SEAM-09 TL-05 `CuObjectDirect`; SEAM-07 §3.20): the client's
//! RDMA descriptor and the writer a provider implements. No verbs here: the provider crate that speaks RDMA
//! (`providers/cuobject-rdma`, XO ruling (b) of 7 November 2026) implements [`DirectClientWriter`], and the core never
//! links it (SEAM-01 INV-WS-60 R1).
//!
//! DEVELOPMENT-ONLY definition, not M0-qualified (SEAM-07 OD-S3-24, OD-S3-29; XO ruling, 7 November 2026): the
//! descriptor is NVIDIA's cuObject RDMA descriptor as WP-M0-09 vendor-facts P-5 records it, 81 ASCII characters,
//! colon-separated: 16 hex remote base address, 8 hex maximum region size (`u32`), 8 hex remote key, 4 hex LID,
//! 6 hex DCT number, 1 GID-present flag (`0`/`1`), 32 hex GID. Hex digits are accepted in either case (P-5 does not
//! say). Wire compatibility with NVIDIA's own `cuObjClient` is a HYPOTHESIS until one talks to this path.

use std::future::Future;
use std::pin::Pin;

/// The descriptor's exact length (P-5).
pub const DESCRIPTOR_LEN: usize = 81;

/// The client's registered region, as its descriptor names it. A bearer capability: never logged, never cached,
/// never rendered ([`std::fmt::Debug`] shows only the region size).
#[derive(Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// The region's remote base address.
    pub addr: u64,
    /// The region's size in bytes.
    pub size: u32,
    /// The remote key.
    pub rkey: u32,
    /// The InfiniBand LID (0 on RoCE).
    pub lid: u16,
    /// The client's DC target number (24 bits).
    pub dctn: u32,
    /// The client's GID, when the descriptor carries one (RoCE).
    pub gid: Option<[u8; 16]>,
}

impl std::fmt::Debug for Descriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Descriptor")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// Why a descriptor was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorInvalid;

fn hex_field(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 16 {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = (v << 4) | u64::from(d);
    }
    Some(v)
}

impl Descriptor {
    /// Parses the P-5 text. Refused: another length, a field of another width, a non-hex digit, a flag other than
    /// `0`/`1`, a zero size, rkey or DCT number, a GID flag of `0` with a non-zero GID, and a region whose end
    /// overflows 64 bits.
    pub fn parse(text: &[u8]) -> Result<Self, DescriptorInvalid> {
        if text.len() != DESCRIPTOR_LEN {
            return Err(DescriptorInvalid);
        }
        let fields: Vec<&[u8]> = text.split(|&c| c == b':').collect();
        let widths = [16, 8, 8, 4, 6, 1, 32];
        if fields.len() != widths.len() || fields.iter().zip(widths).any(|(f, w)| f.len() != w) {
            return Err(DescriptorInvalid);
        }
        let num = |i: usize| hex_field(fields[i]).ok_or(DescriptorInvalid);
        let addr = num(0)?;
        let size = u32::try_from(num(1)?).map_err(|_| DescriptorInvalid)?;
        let rkey = u32::try_from(num(2)?).map_err(|_| DescriptorInvalid)?;
        let lid = u16::try_from(num(3)?).map_err(|_| DescriptorInvalid)?;
        let dctn = u32::try_from(num(4)?).map_err(|_| DescriptorInvalid)?;
        let present = match fields[5] {
            b"0" => false,
            b"1" => true,
            _ => return Err(DescriptorInvalid),
        };
        let mut gid = [0u8; 16];
        for (i, pair) in fields[6].chunks(2).enumerate() {
            gid[i] = u8::try_from(hex_field(pair).ok_or(DescriptorInvalid)?)
                .map_err(|_| DescriptorInvalid)?;
        }
        if size == 0 || rkey == 0 || dctn == 0 || (!present && gid != [0; 16]) {
            return Err(DescriptorInvalid);
        }
        addr.checked_add(u64::from(size)).ok_or(DescriptorInvalid)?;
        Ok(Self {
            addr,
            size,
            rkey,
            lid,
            dctn,
            gid: present.then_some(gid),
        })
    }

    /// Whether `len` bytes at `offset` lie inside the region.
    pub fn holds(&self, offset: u64, len: u64) -> bool {
        offset
            .checked_add(len)
            .is_some_and(|end| end <= u64::from(self.size))
    }
}

/// Why a direct write failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectError {
    /// The bytes do not fit the client's region; nothing was written.
    OutOfRegion,
    /// The provider has no usable device or path.
    Unavailable,
    /// The RDMA operation failed after it was posted.
    Failed,
}

/// A boxed write in flight.
pub type WriteFuture = Pin<Box<dyn Future<Output = Result<(), DirectError>> + Send>>;

/// A provider that writes bytes into a client's registered region (GET by RDMA_WRITE). Implemented only outside the
/// core; the core calls it only after [`Descriptor::holds`] passed for the write.
///
/// The drop fence (SEAM-16 OD-EXT-39, default (a); the XO's M3 contract of 7 November 2026): the core may drop a
/// [`WriteFuture`] before it resolves (a body timeout, a client gone). A dropped future fences before its drop
/// returns: no byte of its write lands in the client's region after the drop returns. A write not yet posted is
/// cancelled and never posted. A posted write makes the drop block until its completion is reaped, or until the
/// provider has quiesced the path (the queue pair destroyed, the source region deregistered). The core treats a
/// dropped write as failed, never as written, and never answers the request over another transport after it.
pub trait DirectClientWriter: Send + Sync + 'static {
    /// Writes `bytes` at `offset` into the region `region` names; resolves once the write completed (its bytes are
    /// in the client's region), or with the reason it did not.
    fn write(&self, region: &Descriptor, offset: u64, bytes: Vec<u8>) -> WriteFuture;
}

/// A boxed read in flight: the bytes read, exactly the length asked.
pub type ReadFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, DirectError>> + Send>>;

/// A provider that reads bytes out of a client's registered region (PUT by RDMA_READ; RDMA R3, DEVELOPMENT-ONLY).
/// Implemented only outside the core; the core calls it only after [`Descriptor::holds`] passed for the read.
///
/// The drop fence (SEAM-16 OD-EXT-39 (a), as for [`DirectClientWriter`]): a dropped [`ReadFuture`] fences before its
/// drop returns, so the provider's local landing buffer is never written after the drop returns and is never handed
/// to anyone else while a read into it is posted. A read not yet posted is cancelled and never posted; a posted read
/// makes the drop block until its completion is reaped, or until the provider has quiesced the path. The core treats
/// a dropped read as failed: no byte of it reaches the object.
pub trait DirectClientReader: Send + Sync + 'static {
    /// Reads `len` bytes at `offset` from the region `region` names; resolves with exactly `len` bytes once the read
    /// completed, or with the reason it did not.
    fn read(&self, region: &Descriptor, offset: u64, len: u32) -> ReadFuture;
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const GOOD: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";

    #[test]
    fn the_p5_descriptor_parses_and_every_malformed_form_is_refused() {
        assert_eq!(GOOD.len(), DESCRIPTOR_LEN);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        assert_eq!(
            (d.addr, d.size, d.rkey, d.lid, d.dctn),
            (0x7f00_0000_1000, 0x10_0000, 0xabcd, 0, 0x12a)
        );
        assert_eq!(d.gid.unwrap()[12..], [0xc0, 0xa8, 0x62, 0x01]);
        assert!(
            !format!("{d:?}").contains("abcd"),
            "Debug never shows the rkey"
        );
        assert!(d.holds(0, 0x10_0000) && !d.holds(1, 0x10_0000) && !d.holds(u64::MAX, 2));
        let no_gid =
            "00007f0000001000:00100000:0000abcd:0000:00012a:0:00000000000000000000000000000000";
        assert_eq!(Descriptor::parse(no_gid.as_bytes()).unwrap().gid, None);
        for bad in [
            &GOOD[..80],
            &format!("{GOOD}0"),
            &GOOD.replacen(':', ";", 1),
            &GOOD.replacen("00100000", "00000000", 1),
            &GOOD.replacen("0000abcd", "00000000", 1),
            &GOOD.replacen("00012a", "000000", 1),
            &GOOD.replacen(":1:", ":2:", 1),
            &GOOD.replacen("00007f00", "00007g00", 1),
            &GOOD.replacen(":1:", ":0:", 1),
            "ffffffffffffffff:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201",
        ] {
            assert_eq!(
                Descriptor::parse(bad.as_bytes()),
                Err(DescriptorInvalid),
                "{bad}"
            );
        }
    }
}
