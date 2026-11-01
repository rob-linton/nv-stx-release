//! cuObject segmentation planner (SEAM-09 §3.12, CT-TR-08). Pure: no I/O and no allocation.
//!
//! A request's object range is cut into cuObject server library calls, each at most `server_call_max` bytes in at most
//! `sg_entries_max` scatter/gather entries, each entry at most one server-side buffer window. The plan is computed,
//! not materialised: [`SegmentPlan`] has a constant size and [`SegmentPlan::calls`] yields each [`ServerCall`] lazily,
//! so a 5 GiB part or a 48.8 TiB object allocates nothing per segment.
//!
//! These are vendor call limits, never object-size limits. A request larger than one client registration is refused
//! with [`SegmentError::RequiresMultiRegistration`] until multi-registration sequencing is qualified, and its caller
//! serves the part over HTTPS; the planner never returns a shorter plan. The mapping of [`SegmentError`] to the `TR_*`
//! registry (`TR_REQUIRES_HTTPS` for the refusal, `crate::error`) waits for SEAM-20's `tr.v1.toml`.

use nv_stx_types::ByteRange;

/// The vendor call limits a plan respects (§3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentLimits {
    /// Bytes per cuObject server GET/PUT library call.
    pub server_call_max: u64,
    /// Scatter/gather entries per server operation.
    pub sg_entries_max: u8,
    /// Bytes one client registration covers, when the client has a limit.
    pub client_registration_max: Option<u64>,
    /// Whether sequencing across several client registrations is qualified (false until M2).
    pub multi_registration_qualified: bool,
}

impl SegmentLimits {
    /// The §3.12 vendor-limit table: cuObject server 2.0.0 (1 GiB per call, 10 entries) and the cuObject client
    /// registration limit (4 GiB − 64 KiB), unqualified for multi-registration. Qualify on the selected BSP.
    pub const CUOBJECT_SERVER_2_0_0: SegmentLimits = SegmentLimits {
        server_call_max: 1 << 30,
        sg_entries_max: 10,
        client_registration_max: Some(4_294_901_760),
        multi_registration_qualified: false,
    };
}

/// Why no plan was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SegmentError {
    /// The request is not inside the descriptor's range.
    RangeOutsideDescriptor,
    /// A checked step overflowed (valid `ByteRange` inputs do not reach it).
    Overflow,
    /// The request exceeds one client registration and multi-registration is not qualified: serve it over HTTPS.
    RequiresMultiRegistration,
    /// A zero call size, entry count, window or registration size.
    InvalidLimits,
}

/// A computed plan for one request: the calls tile `range` in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentPlan {
    range: ByteRange,
    /// Bytes per call: min(entries × window, server call max), never zero.
    call_max: u64,
    /// Bytes per entry: min(window, call_max), never zero.
    entry_max: u64,
    /// Registration tiling `(origin, size)` when calls must not span client registrations.
    registration: Option<(u64, u64)>,
    call_count: u64,
}

impl SegmentPlan {
    /// The planned request.
    pub fn range(&self) -> ByteRange {
        self.range
    }

    /// The number of server calls.
    pub fn call_count(&self) -> u64 {
        self.call_count
    }

    /// The server calls, in object order.
    pub fn calls(&self) -> Calls {
        Calls {
            plan: *self,
            cursor: self.range.start(),
        }
    }

    /// The call starting at `cursor`, `range.start() <= cursor < range.end_exclusive()`.
    fn call_at(&self, cursor: u64) -> Option<ServerCall> {
        let left = self.range.end_exclusive().checked_sub(cursor)?;
        let mut len = self.call_max.min(left);
        if let Some((origin, size)) = self.registration {
            // `origin <= cursor`: the request lies inside the descriptor whose start is `origin`.
            let into = cursor.checked_sub(origin)? % size;
            len = len.min(size - into);
        }
        Some(ServerCall {
            range: ByteRange::from_start_len(cursor, len)?,
            entry_max: self.entry_max,
        })
    }
}

/// The calls of a [`SegmentPlan`], yielded lazily.
#[derive(Clone, Debug)]
pub struct Calls {
    plan: SegmentPlan,
    cursor: u64,
}

impl Iterator for Calls {
    type Item = ServerCall;

    fn next(&mut self) -> Option<ServerCall> {
        if self.cursor >= self.plan.range.end_exclusive() {
            return None;
        }
        let call = self.plan.call_at(self.cursor)?;
        if call.range.is_empty() {
            return None;
        }
        self.cursor = call.range.end_exclusive();
        Some(call)
    }
}

/// One cuObject server library call: an object range and its scatter/gather entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerCall {
    range: ByteRange,
    entry_max: u64,
}

impl ServerCall {
    /// The object bytes this call moves.
    pub fn range(&self) -> ByteRange {
        self.range
    }

    /// The number of scatter/gather entries.
    pub fn entry_count(&self) -> u64 {
        self.range.len().div_ceil(self.entry_max)
    }

    /// The entries, contiguous, each at most one window; the last may be shorter.
    pub fn entries(&self) -> Entries {
        Entries {
            cursor: self.range.start(),
            end: self.range.end_exclusive(),
            step: self.entry_max,
        }
    }
}

/// The entries of a [`ServerCall`].
#[derive(Clone, Debug)]
pub struct Entries {
    cursor: u64,
    end: u64,
    step: u64,
}

impl Iterator for Entries {
    type Item = ByteRange;

    fn next(&mut self) -> Option<ByteRange> {
        if self.cursor >= self.end {
            return None;
        }
        let len = self.step.min(self.end - self.cursor);
        let entry = ByteRange::from_start_len(self.cursor, len)?;
        self.cursor = entry.end_exclusive();
        Some(entry)
    }
}

/// Plan the cuObject server calls for `req`, an object range inside `descriptor`, under `lim`, with server-side buffer
/// windows of `window` bytes (one per scatter/gather entry).
pub fn plan_segments(
    req: ByteRange,
    descriptor: ByteRange,
    lim: &SegmentLimits,
    window: u64,
) -> Result<SegmentPlan, SegmentError> {
    if lim.server_call_max == 0
        || lim.sg_entries_max == 0
        || window == 0
        || lim.client_registration_max == Some(0)
    {
        return Err(SegmentError::InvalidLimits);
    }
    // SEAM-09 INV-TR-14: every planned range stays inside its descriptor; the calls tile `req`, so `req` must be.
    if !req.is_within(&descriptor) {
        return Err(SegmentError::RangeOutsideDescriptor);
    }
    let mut registration = None;
    if let Some(reg) = lim.client_registration_max {
        if lim.multi_registration_qualified {
            registration = Some((descriptor.start(), reg));
        } else if req.len() > reg {
            // SEAM-09 INV-TR-44 OD-TR-16: a part above one client registration is refused, never capped; the caller
            // serves it over HTTPS and reports it non-accelerated.
            // SEAM-09 INV-TR-18: the registration limit never becomes an object-size limit.
            return Err(SegmentError::RequiresMultiRegistration);
        }
    }
    let call_max = u64::from(lim.sg_entries_max)
        .saturating_mul(window)
        .min(lim.server_call_max);
    let entry_max = window.min(call_max);
    let call_count = count_calls(req, call_max, registration).ok_or(SegmentError::Overflow)?;
    Ok(SegmentPlan {
        range: req,
        call_max,
        entry_max,
        registration,
        call_count,
    })
}

/// The number of calls, computed without iterating: per registration piece, ceil(piece / call_max).
fn count_calls(req: ByteRange, call_max: u64, registration: Option<(u64, u64)>) -> Option<u64> {
    let len = req.len();
    let Some((origin, size)) = registration else {
        return Some(len.div_ceil(call_max));
    };
    let into = req.start().checked_sub(origin)? % size;
    let head = (size - into).min(len);
    let rest = len - head;
    let full = rest / size;
    let tail = rest % size;
    head.div_ceil(call_max)
        .checked_add(full.checked_mul(size.div_ceil(call_max))?)?
        .checked_add(tail.div_ceil(call_max))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u64, len: u64) -> ByteRange {
        ByteRange::from_start_len(start, len).unwrap()
    }

    #[test]
    fn the_cuobject_limits_are_the_vendor_table() {
        let l = SegmentLimits::CUOBJECT_SERVER_2_0_0;
        assert_eq!(l.server_call_max, 1_073_741_824);
        assert_eq!(l.sg_entries_max, 10);
        assert_eq!(l.client_registration_max, Some((4u64 << 30) - (64 << 10)));
        assert!(!l.multi_registration_qualified);
    }

    #[test]
    fn an_empty_request_has_no_calls() {
        let p = plan_segments(
            r(7, 0),
            r(0, 10),
            &SegmentLimits::CUOBJECT_SERVER_2_0_0,
            1 << 20,
        )
        .unwrap();
        assert_eq!(p.call_count(), 0);
        assert_eq!(p.calls().count(), 0);
    }
}
