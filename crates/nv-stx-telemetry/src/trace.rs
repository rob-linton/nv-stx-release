//! Binary `TraceContext` v1 and its W3C `traceparent` text form (SEAM-18 §3.13; CT-TEL-02).
//!
//! Exactly 32 bytes: the SEAM-08 envelope field `trace`, the SEAM-03 `MetadataScope.trace`, and the KEY, worker RPC
//! and console channel fields. A longer context or a new version needs a SEAM-08 feature bit first.
//!
//! This module only encodes and decodes. Issuers mint the IDs (SEAM-02 §3.2: an external request's `trace_id` is its
//! `RequestId`), and a client-supplied `traceparent` is parsed into a [`W3cTraceparent`] link, never into a
//! `TraceContext`.

use std::fmt;

/// Encoded size of a v1 context.
pub const SIZE: usize = 32;
/// The only version this codec reads and writes.
pub const VERSION: u8 = 1;

const FLAG_SAMPLED: u8 = 1;
const FLAG_DEV_FORCED: u8 = 2;
const FLAG_PARENT_UNTRUSTED: u8 = 4;
const FLAG_DEFINED: u8 = FLAG_SAMPLED | FLAG_DEV_FORCED | FLAG_PARENT_UNTRUSTED;

/// The `flags` byte, as named booleans (bits 3-7 are reserved zero).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TraceFlags {
    /// bit 0: the root decided to sample.
    pub sampled: bool,
    /// bit 1: development mode traces everything.
    pub dev_forced: bool,
    /// bit 2: the parent came from outside the receiving service's trust boundary; it is used only as a span link.
    pub parent_untrusted: bool,
}

impl TraceFlags {
    const fn byte(self) -> u8 {
        (if self.sampled { FLAG_SAMPLED } else { 0 })
            | (if self.dev_forced { FLAG_DEV_FORCED } else { 0 })
            | (if self.parent_untrusted {
                FLAG_PARENT_UNTRUSTED
            } else {
                0
            })
    }
}

/// `scope_kind`. Spans inherit the scope. The namespace itself comes from the authenticated `RequestContext`,
/// never from this byte, which is untrusted wire data: it never selects a namespace or grants anything (§3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TraceScope {
    /// 0
    System,
    /// 1
    Node,
    /// 2
    Tenant,
    /// 3
    Namespace,
}

impl TraceScope {
    const fn wire(self) -> u8 {
        match self {
            Self::System => 0,
            Self::Node => 1,
            Self::Tenant => 2,
            Self::Namespace => 3,
        }
    }

    const fn from_wire(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::System),
            1 => Some(Self::Node),
            2 => Some(Self::Tenant),
            3 => Some(Self::Namespace),
            _ => None,
        }
    }
}

// SEAM-18 INV-TEL-46: exactly the typed §3.13 fields; there is no baggage or free-form field to fill.
/// A decoded v1 trace context.
///
/// It is `Copy`, so it can never carry a heap value, and no baggage path compiles (CT-TEL-02):
///
/// ```compile_fail,E0609
/// let mut c = nv_stx_telemetry::TraceContext::decode(&[1u8; 32]).unwrap();
/// c.baggage = String::from("tenant=a");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// The `flags` byte.
    pub flags: TraceFlags,
    /// The `scope_kind` byte.
    pub scope: TraceScope,
    /// 16-byte trace ID.
    pub trace_id: [u8; 16],
    /// Span ID of the sender's current span.
    pub parent_span_id: [u8; 8],
    /// The root's sampling decision, for count correction.
    pub sample_rate_ppm: u32,
}

/// Why bytes are not a v1 trace context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceError {
    /// Not exactly 32 bytes.
    Length,
    /// `version` is not 1.
    UnknownVersion,
    /// A reserved flag bit (3-7) is set.
    ReservedFlag,
    /// `scope_kind` is above 3.
    UnknownScope,
    /// The reserved byte is not 0.
    ReservedByte,
}

impl TraceContext {
    /// The 32-byte wire form.
    pub fn encode(&self) -> [u8; SIZE] {
        let mut b = [0u8; SIZE];
        // Lengths are fixed by the types: 4 + 16 + 8 + 4 = 32.
        let (head, rest) = b.split_at_mut(4);
        head.copy_from_slice(&[VERSION, self.flags.byte(), self.scope.wire(), 0]);
        let (trace, rest) = rest.split_at_mut(16);
        trace.copy_from_slice(&self.trace_id);
        let (span, ppm) = rest.split_at_mut(8);
        span.copy_from_slice(&self.parent_span_id);
        ppm.copy_from_slice(&self.sample_rate_ppm.to_be_bytes());
        b
    }

    /// Decodes exactly 32 bytes; anything else is refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, TraceError> {
        let b: &[u8; SIZE] = bytes.try_into().map_err(|_| TraceError::Length)?;
        let (head, rest) = b.split_at(4);
        let (trace_id, rest) = rest.split_at(16);
        let (span, ppm) = rest.split_at(8);
        let [version, flags, scope, reserved] =
            <[u8; 4]>::try_from(head).map_err(|_| TraceError::Length)?;
        if version != VERSION {
            return Err(TraceError::UnknownVersion);
        }
        if flags & !FLAG_DEFINED != 0 {
            return Err(TraceError::ReservedFlag);
        }
        let scope = TraceScope::from_wire(scope).ok_or(TraceError::UnknownScope)?;
        if reserved != 0 {
            return Err(TraceError::ReservedByte);
        }
        Ok(Self {
            flags: TraceFlags {
                sampled: flags & FLAG_SAMPLED != 0,
                dev_forced: flags & FLAG_DEV_FORCED != 0,
                parent_untrusted: flags & FLAG_PARENT_UNTRUSTED != 0,
            },
            scope,
            trace_id: trace_id.try_into().map_err(|_| TraceError::Length)?,
            parent_span_id: span.try_into().map_err(|_| TraceError::Length)?,
            sample_rate_ppm: u32::from_be_bytes(ppm.try_into().map_err(|_| TraceError::Length)?),
        })
    }

    /// The W3C text form for HTTP and OTLP: `00-<trace_id>-<parent_span_id>-<01|00>`, lowercase hex.
    pub fn traceparent(&self) -> String {
        W3cTraceparent {
            trace_id: self.trace_id,
            parent_id: self.parent_span_id,
            sampled: self.flags.sampled,
        }
        .to_string()
    }
}

/// A W3C `traceparent` (version `00`). Parsed from a client, it is a span link only (§3.13: a client-supplied
/// `traceparent` never becomes the trace ID).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct W3cTraceparent {
    /// 16-byte trace ID (never all zero).
    pub trace_id: [u8; 16],
    /// 8-byte parent span ID (never all zero).
    pub parent_id: [u8; 8],
    /// `trace-flags` bit 0.
    pub sampled: bool,
}

/// Why a `traceparent` was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceparentError {
    /// Not four `-`-separated fields of 2, 32, 16 and 2 characters.
    Shape,
    /// The version is not `00`.
    Version,
    /// A character is not lowercase hex.
    Hex,
    /// The trace or parent ID is all zero (invalid in W3C).
    ZeroId,
    /// `trace-flags` is not `00` or `01`.
    Flags,
}

fn hex_into(s: &str, out: &mut [u8]) -> Result<(), TraceparentError> {
    let b = s.as_bytes();
    if b.len() != out.len().saturating_mul(2) {
        return Err(TraceparentError::Shape);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(c.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(TraceparentError::Hex),
    };
    let (pairs, _) = b.as_chunks::<2>();
    for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (nibble(*hi)? << 4) | nibble(*lo)?;
    }
    Ok(())
}

impl W3cTraceparent {
    /// Parses `00-<32 hex>-<16 hex>-<00|01>`, strictly.
    pub fn parse(s: &str) -> Result<Self, TraceparentError> {
        let mut fields = s.split('-');
        let (Some(version), Some(trace), Some(parent), Some(flags), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(TraceparentError::Shape);
        };
        if version.len() != 2 || flags.len() != 2 {
            return Err(TraceparentError::Shape);
        }
        let mut v = [0u8; 1];
        hex_into(version, &mut v)?;
        if v != [0] {
            return Err(TraceparentError::Version);
        }
        let mut trace_id = [0u8; 16];
        let mut parent_id = [0u8; 8];
        hex_into(trace, &mut trace_id)?;
        hex_into(parent, &mut parent_id)?;
        if trace_id == [0; 16] || parent_id == [0; 8] {
            return Err(TraceparentError::ZeroId);
        }
        let mut f = [0u8; 1];
        hex_into(flags, &mut f)?;
        let sampled = match f {
            [0] => false,
            [1] => true,
            _ => return Err(TraceparentError::Flags),
        };
        Ok(Self {
            trace_id,
            parent_id,
            sampled,
        })
    }
}

impl fmt::Display for W3cTraceparent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("00-")?;
        for b in self.trace_id {
            write!(f, "{b:02x}")?;
        }
        f.write_str("-")?;
        for b in self.parent_id {
            write!(f, "{b:02x}")?;
        }
        f.write_str(if self.sampled { "-01" } else { "-00" })
    }
}
