//! The probe report, owned and validated (SEAM-10 §3.24 "Probe report").

use nv_stx_fabric_sys::bindings_v0::{
    NVSTX_FABRIC_EMULATION_EMULATED, NVSTX_FABRIC_EMULATION_REAL, NVSTX_FABRIC_EMULATION_UNKNOWN,
    nvstx_fabric_report_t,
};

/// Whether an RDMA operation is done by the device or emulated in software.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Emulation {
    /// The device performs it.
    Real,
    /// Software emulates it.
    Emulated,
    /// The backend cannot tell (the null backend always reports this).
    Unknown,
}

impl Emulation {
    fn from_raw(b: u8) -> Option<Self> {
        match b {
            NVSTX_FABRIC_EMULATION_REAL => Some(Self::Real),
            NVSTX_FABRIC_EMULATION_EMULATED => Some(Self::Emulated),
            NVSTX_FABRIC_EMULATION_UNKNOWN => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// What the fabric backend observed. Built only from a validated shim report, or directly by a caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FabricReport {
    /// The libfabric provider name, for example `efa`; empty when there is none.
    pub provider: String,
    /// Devices of `provider` the backend can open.
    pub device_count: u32,
    /// RDMA write.
    pub write: Emulation,
    /// RDMA read.
    pub read: Emulation,
}

impl FabricReport {
    /// Validates a raw report. Fails closed: a short write, an unterminated or non-ASCII provider, an emulation
    /// value outside 0-2 or a non-zero reserved byte is refused, never read as "unknown" or "real".
    pub(crate) fn from_raw(r: &nvstx_fabric_report_t) -> Result<Self, &'static str> {
        if r.struct_size < nvstx_fabric_report_t::sized().struct_size {
            return Err("struct_size shorter than the v0.1 report");
        }
        let nul = r
            .provider
            .iter()
            .position(|&b| b == 0)
            .ok_or("provider is not NUL-terminated")?;
        if r.provider[nul..].iter().any(|&b| b != 0) {
            return Err("provider is not zero-padded");
        }
        let name = &r.provider[..nul];
        if !name.is_ascii() {
            return Err("provider is not ASCII");
        }
        let provider = String::from_utf8(name.to_vec()).map_err(|_| "provider is not ASCII")?;
        if r.reserved.iter().any(|&b| b != 0) {
            return Err("reserved bytes are not zero");
        }
        let write =
            Emulation::from_raw(r.write_emulated).ok_or("write_emulated is not 0, 1 or 2")?;
        let read = Emulation::from_raw(r.read_emulated).ok_or("read_emulated is not 0, 1 or 2")?;
        Ok(Self {
            provider,
            device_count: r.device_count,
            write,
            read,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(provider: &[u8], dev: u32, w: u8, rd: u8) -> nvstx_fabric_report_t {
        let mut r = nvstx_fabric_report_t::sized();
        r.provider[..provider.len()].copy_from_slice(provider);
        r.device_count = dev;
        r.write_emulated = w;
        r.read_emulated = rd;
        r
    }

    /// CT-FFI-37 (unit): the null report parses; a well-formed efa report parses (paired positive); malformed
    /// reports are refused.
    #[test]
    fn ct_ffi_37_report_parsing_fails_closed() {
        assert_eq!(
            FabricReport::from_raw(&raw(b"", 0, 2, 2)).unwrap(),
            FabricReport {
                provider: String::new(),
                device_count: 0,
                write: Emulation::Unknown,
                read: Emulation::Unknown
            }
        );
        let efa = FabricReport::from_raw(&raw(b"efa", 1, 0, 1)).unwrap();
        assert_eq!((efa.provider.as_str(), efa.device_count), ("efa", 1));
        assert_eq!(
            (efa.write, efa.read),
            (Emulation::Real, Emulation::Emulated)
        );

        assert!(FabricReport::from_raw(&raw(b"efa", 1, 3, 0)).is_err());
        assert!(FabricReport::from_raw(&raw(b"efa", 1, 0, 9)).is_err());
        assert!(FabricReport::from_raw(&raw(&[b'x'; 32], 1, 0, 0)).is_err()); // no NUL
        assert!(FabricReport::from_raw(&raw(&[0xC3, 0xA9], 1, 0, 0)).is_err()); // non-ASCII
        let mut pad = raw(b"efa", 1, 0, 0);
        pad.provider[10] = b'z'; // garbage after the NUL
        assert!(FabricReport::from_raw(&pad).is_err());
        let mut res = raw(b"efa", 1, 0, 0);
        res.reserved[5] = 1;
        assert!(FabricReport::from_raw(&res).is_err());
        let mut short = raw(b"efa", 1, 0, 0);
        short.struct_size = 40;
        assert!(FabricReport::from_raw(&short).is_err());
    }
}
