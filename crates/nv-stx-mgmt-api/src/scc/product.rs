//! Product dispatch over the SCC (SEAM-17 §3.2.1): the handler roles a role service links, the `mgmt-handler.v1:<role>`
//! capability, the split of an encoded `DispatchRequest` / `DispatchResponse` into packets and their reassembly.
//!
//! Reassembly enforces §3.2.1 rules 1-3 for one session: parts arrive in order from 0 with no gap or repeat; a part of
//! an unknown or closed request is refused; the reassembled total is bounded; at most [`MAX_OPEN_DISPATCHES`] requests
//! are open at once. Each refusal fails that one dispatch and the session continues ([`PartRefusal`]).

use core::fmt;
use std::collections::{HashMap, VecDeque};

use super::{DispatchOrigin, ProductDispatch, ProductDispatchResult, Role, ScBody};

/// Largest fragment in one packet. With the other fields (a 16-byte `request_id`, a role name of at most 13 bytes,
/// `part`, `last` and the envelope) a full fragment's packet stays under the 64 KiB `MAX_PACKET_BYTES`.
pub const MAX_FRAGMENT_BYTES: usize = 60 * 1024;
/// Most dispatches open at once on one role session (§3.2.1); a further one is refused with `provider_unavailable`.
pub const MAX_OPEN_DISPATCHES: usize = 32;
/// The capability prefix a role service offers in `HelloAck.capabilities` for each handler it links.
pub const CAP_MGMT_HANDLER_PREFIX: &str = "mgmt-handler.v1:";
/// `RequestId` length (SEAM-02 kind 0x0016, raw).
const REQUEST_ID_LEN: usize = 16;
/// How many completed or refused request IDs a session remembers, so a late part of one is refused as closed.
const CLOSED_REMEMBERED: usize = 128;

/// A `ProviderRole` answered by a handler linked into a role service, not by a provider process (§3.2.1 table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandlerRole {
    /// CP-018 in nv-stx-storage (wire `authorization`).
    Authorization,
    /// CP-019 in nv-stx-storage (wire `metadata`).
    Metadata,
    /// CP-021 in nv-stx-lb (wire `s3_adapter`).
    S3Adapter,
}

impl HandlerRole {
    /// Every handler role.
    pub const ALL: [Self; 3] = [Self::Authorization, Self::Metadata, Self::S3Adapter];

    /// The `ProviderRole` wire name.
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Metadata => "metadata",
            Self::S3Adapter => "s3_adapter",
        }
    }

    /// The role for a wire name; `None` for any other text.
    #[must_use]
    pub fn from_wire(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.wire() == s)
    }

    /// The role service that links this handler.
    #[must_use]
    pub const fn service(self) -> Role {
        match self {
            Self::Authorization | Self::Metadata => Role::Storage,
            Self::S3Adapter => Role::Lb,
        }
    }

    /// The capability a role service offers for this handler: `mgmt-handler.v1:<wire>`.
    #[must_use]
    pub fn capability(self) -> String {
        format!("{CAP_MGMT_HANDLER_PREFIX}{}", self.wire())
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Authorization => 1,
            Self::Metadata => 2,
            Self::S3Adapter => 4,
        }
    }
}

/// The handler roles a `HelloAck` offered. Unknown capability strings are ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandlerSet(u8);

impl HandlerSet {
    /// The handlers named by exact `mgmt-handler.v1:<role>` entries of `capabilities`.
    #[must_use]
    pub fn offered(capabilities: &[String]) -> Self {
        let mut set = Self::default();
        for c in capabilities {
            if let Some(role) = c
                .strip_prefix(CAP_MGMT_HANDLER_PREFIX)
                .and_then(HandlerRole::from_wire)
            {
                set.0 |= role.bit();
            }
        }
        set
    }

    /// Whether `role` was offered.
    #[must_use]
    pub const fn contains(self, role: HandlerRole) -> bool {
        self.0 & role.bit() != 0
    }
}

/// Splits an encoded `DispatchRequest` into `ProductDispatch` packets of at most [`MAX_FRAGMENT_BYTES`]; an empty
/// encoding is one empty final part. Every part carries the same `origin` (only the agent calls this).
#[must_use]
pub fn split_dispatch(
    request_id: &[u8; 16],
    role: HandlerRole,
    origin: &DispatchOrigin,
    encoded: &[u8],
) -> Vec<ScBody> {
    fragments(encoded)
        .map(|(part, last, fragment)| {
            ScBody::ProductDispatch(ProductDispatch {
                request_id: request_id.to_vec(),
                role: role.wire().to_owned(),
                part,
                last,
                fragment: fragment.to_vec(),
                origin: Some(origin.clone()),
            })
        })
        .collect()
}

/// Splits an encoded `DispatchResponse` into `ProductDispatchResult` packets, as [`split_dispatch`].
#[must_use]
pub fn split_dispatch_result(request_id: &[u8; 16], encoded: &[u8]) -> Vec<ScBody> {
    fragments(encoded)
        .map(|(part, last, fragment)| {
            ScBody::ProductDispatchResult(ProductDispatchResult {
                request_id: request_id.to_vec(),
                part,
                last,
                fragment: fragment.to_vec(),
            })
        })
        .collect()
}

fn fragments(encoded: &[u8]) -> impl Iterator<Item = (u32, bool, &[u8])> {
    let n = encoded.len().div_ceil(MAX_FRAGMENT_BYTES).max(1);
    (0..n).map(move |i| {
        let start = i.saturating_mul(MAX_FRAGMENT_BYTES).min(encoded.len());
        let end = start.saturating_add(MAX_FRAGMENT_BYTES).min(encoded.len());
        let part = u32::try_from(i).unwrap_or(u32::MAX);
        (
            part,
            i.saturating_add(1) == n,
            encoded.get(start..end).unwrap_or_default(),
        )
    })
}

/// Why a part was refused. Each fails only its dispatch; the session continues (§3.2.1 rules 2-3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartRefusal {
    /// `request_id` is not 16 bytes, or is all zero.
    RequestIdMalformed,
    /// A part is missing, repeated or out of order: `got` arrived where `expected` was due.
    OutOfOrder {
        /// The part due next.
        expected: u32,
        /// The part received.
        got: u32,
    },
    /// A part other than 0 of a request that is not open.
    UnknownRequest,
    /// A part of a request already completed or refused on this session.
    ClosedRequest,
    /// The reassembled total would exceed the bound.
    TooLarge {
        /// The bound, in bytes.
        max: usize,
    },
    /// [`MAX_OPEN_DISPATCHES`] requests are already open.
    TooManyOpen,
    /// A part's header (its role and origin) differs from part 0's.
    HeaderChanged,
}

impl PartRefusal {
    /// Whether the refusal is a limit (`limit_exceeded`, or `provider_unavailable` for [`Self::TooManyOpen`]) rather
    /// than a protocol violation.
    #[must_use]
    pub const fn is_limit(self) -> bool {
        matches!(self, Self::TooLarge { .. } | Self::TooManyOpen)
    }
}

impl fmt::Display for PartRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestIdMalformed => f.write_str("dispatch request_id is malformed"),
            Self::OutOfOrder { expected, got } => {
                write!(
                    f,
                    "dispatch part {got} arrived where part {expected} was due"
                )
            }
            Self::UnknownRequest => f.write_str("dispatch part of a request that is not open"),
            Self::ClosedRequest => f.write_str("dispatch part of a closed request"),
            Self::TooLarge { max } => write!(f, "dispatch exceeds {max} bytes"),
            Self::TooManyOpen => write!(f, "more than {MAX_OPEN_DISPATCHES} dispatches open"),
            Self::HeaderChanged => {
                f.write_str("dispatch part's role or origin differs from part 0's")
            }
        }
    }
}

impl std::error::Error for PartRefusal {}

/// A refused part: the request it belongs to (`None` when its `request_id` is malformed, so no answer can name it) and
/// why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The request the refusal fails, when its ID is well formed.
    pub request_id: Option<[u8; 16]>,
    /// Why.
    pub reason: PartRefusal,
}

/// A reassembled encoding, decoded by the caller only now that its last part arrived.
#[derive(Clone, PartialEq, Eq)]
pub struct Assembled {
    /// The request's ID.
    pub request_id: [u8; 16],
    /// The concatenated fragments.
    pub encoded: Vec<u8>,
}

impl fmt::Debug for Assembled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Assembled {{ encoded: <{} bytes> }}", self.encoded.len())
    }
}

/// One open request: the part due next, part 0's header and the fragments so far.
#[derive(Debug)]
struct Open {
    next: u32,
    header: Vec<u8>,
    buf: Vec<u8>,
}

/// Reassembles one session's dispatch parts (§3.2.1 rules 1-3).
#[derive(Debug)]
pub struct DispatchAssembler {
    max_total: usize,
    open: HashMap<[u8; 16], Open>,
    closed: VecDeque<[u8; 16]>,
}

impl DispatchAssembler {
    /// An assembler whose reassembled encodings are at most `max_total` bytes.
    #[must_use]
    pub fn new(max_total: usize) -> Self {
        Self {
            max_total,
            open: HashMap::new(),
            closed: VecDeque::new(),
        }
    }

    /// How many requests are open.
    #[must_use]
    pub fn open_count(&self) -> usize {
        self.open.len()
    }

    /// Takes one part. `header` is what every part of a request must repeat unchanged (the role side passes the
    /// part's role and encoded origin; the agent passes nothing for results). `Ok(Some)` when the part completed its
    /// request, `Ok(None)` when more parts are due.
    ///
    /// # Errors
    /// [`Refused`]: the part fails its request, which is closed; the assembler stays usable.
    pub fn push(
        &mut self,
        request_id: &[u8],
        header: &[u8],
        part: u32,
        last: bool,
        fragment: &[u8],
    ) -> Result<Option<Assembled>, Refused> {
        let id: [u8; 16] = match <[u8; REQUEST_ID_LEN]>::try_from(request_id) {
            Ok(id) if id.iter().any(|b| *b != 0) => id,
            _ => {
                return Err(Refused {
                    request_id: None,
                    reason: PartRefusal::RequestIdMalformed,
                });
            }
        };
        let refuse = |reason| Refused {
            request_id: Some(id),
            reason,
        };
        if let Some(open) = self.open.get_mut(&id) {
            let expected = open.next;
            let total = open.buf.len().saturating_add(fragment.len());
            let reason = if part != expected {
                Some(PartRefusal::OutOfOrder {
                    expected,
                    got: part,
                })
            } else if open.header != header {
                Some(PartRefusal::HeaderChanged)
            } else if total > self.max_total || (!last && expected == u32::MAX) {
                Some(PartRefusal::TooLarge {
                    max: self.max_total,
                })
            } else {
                None
            };
            if let Some(reason) = reason {
                self.open.remove(&id);
                self.close(id);
                return Err(refuse(reason));
            }
            open.buf.extend_from_slice(fragment);
            if last {
                let encoded = self.open.remove(&id).map(|o| o.buf).unwrap_or_default();
                self.close(id);
                return Ok(Some(Assembled {
                    request_id: id,
                    encoded,
                }));
            }
            open.next = expected.saturating_add(1); // below u32::MAX: checked above
            return Ok(None);
        }
        if self.closed.contains(&id) {
            return Err(refuse(PartRefusal::ClosedRequest));
        }
        if part != 0 {
            return Err(refuse(PartRefusal::UnknownRequest));
        }
        let reason = if self.open.len() >= MAX_OPEN_DISPATCHES {
            Some(PartRefusal::TooManyOpen)
        } else if fragment.len() > self.max_total {
            Some(PartRefusal::TooLarge {
                max: self.max_total,
            })
        } else {
            None
        };
        if let Some(reason) = reason {
            self.close(id);
            return Err(refuse(reason));
        }
        if last {
            self.close(id);
            return Ok(Some(Assembled {
                request_id: id,
                encoded: fragment.to_vec(),
            }));
        }
        self.open.insert(
            id,
            Open {
                next: 1,
                header: header.to_vec(),
                buf: fragment.to_vec(),
            },
        );
        Ok(None)
    }

    fn close(&mut self, id: [u8; 16]) {
        self.closed.push_back(id);
        if self.closed.len() > CLOSED_REMEMBERED {
            self.closed.pop_front();
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::super::{HostOrigin, OriginFrom};
    use super::*;

    const MAX: usize = (1 << 20) + (64 << 10);

    fn id(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn host() -> DispatchOrigin {
        DispatchOrigin {
            from: Some(OriginFrom::Host(HostOrigin {})),
        }
    }

    /// Feeds split packets back through an assembler, as the role side does.
    fn reassemble(
        a: &mut DispatchAssembler,
        parts: &[ScBody],
    ) -> Vec<Result<Option<Assembled>, Refused>> {
        parts
            .iter()
            .map(|p| match p {
                ScBody::ProductDispatch(d) => a.push(
                    &d.request_id,
                    d.role.as_bytes(),
                    d.part,
                    d.last,
                    &d.fragment,
                ),
                ScBody::ProductDispatchResult(r) => {
                    a.push(&r.request_id, &[], r.part, r.last, &r.fragment)
                }
                _ => panic!("not a dispatch packet"),
            })
            .collect()
    }

    #[test]
    fn handler_roles_wire_and_capability() {
        for r in HandlerRole::ALL {
            assert_eq!(HandlerRole::from_wire(r.wire()), Some(r));
            assert!(HandlerSet::offered(&[r.capability()]).contains(r));
        }
        assert_eq!(HandlerRole::from_wire("Metadata"), None);
        assert_eq!(HandlerRole::from_wire("search"), None);
        // Deny: a near-miss capability names no handler.
        let near = [
            "mgmt-handler.v2:metadata",
            "mgmt-handler.v1:metadata ",
            "mgmt-handler.v1:",
            "metadata",
        ];
        let set = HandlerSet::offered(&near.map(String::from));
        assert!(HandlerRole::ALL.iter().all(|r| !set.contains(*r)));
    }

    #[test]
    fn split_and_reassemble_round_trip() {
        for len in [
            0,
            1,
            MAX_FRAGMENT_BYTES,
            MAX_FRAGMENT_BYTES + 1,
            3 * MAX_FRAGMENT_BYTES + 7,
            MAX,
        ] {
            let encoded: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let parts = split_dispatch(&id(1), HandlerRole::Metadata, &host(), &encoded);
            assert_eq!(
                parts.len(),
                len.div_ceil(MAX_FRAGMENT_BYTES).max(1),
                "{len}"
            );
            for p in &parts {
                // Every packet fits the SCC bound.
                let raw = super::super::encode_packet(p.clone()).expect("packet within bound");
                assert!(raw.len() <= super::super::MAX_PACKET_BYTES);
            }
            let mut a = DispatchAssembler::new(MAX);
            let out = reassemble(&mut a, &parts);
            let (done, pending) = out.split_last().unwrap();
            assert!(pending.iter().all(|r| matches!(r, Ok(None))), "{len}");
            let done = done.clone().unwrap().unwrap();
            assert_eq!(done.request_id, id(1));
            assert_eq!(done.encoded, encoded, "{len}");
            assert_eq!(a.open_count(), 0);
            // The result side round-trips too.
            let res = split_dispatch_result(&id(2), &encoded);
            let out = reassemble(&mut a, &res);
            assert_eq!(
                out.last().unwrap().clone().unwrap().unwrap().encoded,
                encoded
            );
        }
    }

    #[test]
    fn deny_out_of_order_repeated_and_missing_parts() {
        let mut a = DispatchAssembler::new(MAX);
        assert_eq!(a.push(&id(1), b"h", 0, false, b"a"), Ok(None));
        // A repeat of part 0 fails the request, and every later part of it is refused as closed.
        assert_eq!(
            a.push(&id(1), b"h", 0, false, b"a").unwrap_err().reason,
            PartRefusal::OutOfOrder {
                expected: 1,
                got: 0
            }
        );
        assert_eq!(
            a.push(&id(1), b"h", 1, true, b"b").unwrap_err().reason,
            PartRefusal::ClosedRequest
        );
        // A gap.
        assert_eq!(a.push(&id(2), b"h", 0, false, b"a"), Ok(None));
        assert_eq!(
            a.push(&id(2), b"h", 2, true, b"c").unwrap_err().reason,
            PartRefusal::OutOfOrder {
                expected: 1,
                got: 2
            }
        );
        // A first part other than 0.
        assert_eq!(
            a.push(&id(3), b"h", 1, true, b"b").unwrap_err().reason,
            PartRefusal::UnknownRequest
        );
        // Allow: the session continues; a fresh request completes.
        assert_eq!(a.push(&id(4), b"h", 0, false, b"a"), Ok(None));
        let done = a.push(&id(4), b"h", 1, true, b"b").unwrap().unwrap();
        assert_eq!(done.encoded, b"ab");
        // A completed request is closed too.
        assert_eq!(
            a.push(&id(4), b"h", 2, true, b"c").unwrap_err().reason,
            PartRefusal::ClosedRequest
        );
        assert_eq!(
            a.push(&id(4), b"h", 0, true, b"c").unwrap_err().reason,
            PartRefusal::ClosedRequest
        );
    }

    #[test]
    fn deny_malformed_request_id() {
        let mut a = DispatchAssembler::new(MAX);
        for bad in [&[0u8; 16][..], &[1u8; 15][..], &[1u8; 17][..], &[][..]] {
            assert_eq!(
                a.push(bad, b"h", 0, true, b"x"),
                Err(Refused {
                    request_id: None,
                    reason: PartRefusal::RequestIdMalformed
                })
            );
        }
    }

    #[test]
    fn deny_header_change_between_parts() {
        let mut a = DispatchAssembler::new(MAX);
        assert_eq!(a.push(&id(1), b"metadata|host", 0, false, b"a"), Ok(None));
        assert_eq!(
            a.push(&id(1), b"metadata|provider", 1, true, b"b")
                .unwrap_err()
                .reason,
            PartRefusal::HeaderChanged
        );
        assert_eq!(a.open_count(), 0);
    }

    #[test]
    fn deny_over_the_bound_allow_at_it() {
        let mut a = DispatchAssembler::new(10);
        // Allow: exactly the bound, in two parts.
        assert_eq!(a.push(&id(1), b"", 0, false, &[7; 6]), Ok(None));
        assert_eq!(
            a.push(&id(1), b"", 1, true, &[7; 4])
                .unwrap()
                .unwrap()
                .encoded
                .len(),
            10
        );
        // Deny: one byte over, on a later part and on part 0 alone.
        assert_eq!(a.push(&id(2), b"", 0, false, &[7; 6]), Ok(None));
        let r = a.push(&id(2), b"", 1, true, &[7; 5]).unwrap_err();
        assert_eq!(
            r,
            Refused {
                request_id: Some(id(2)),
                reason: PartRefusal::TooLarge { max: 10 }
            }
        );
        assert!(r.reason.is_limit());
        assert_eq!(
            a.push(&id(3), b"", 0, true, &[7; 11]).unwrap_err().reason,
            PartRefusal::TooLarge { max: 10 }
        );
        assert_eq!(a.open_count(), 0);
    }

    #[test]
    fn deny_the_33rd_open_dispatch() {
        let mut a = DispatchAssembler::new(MAX);
        for n in 1..=MAX_OPEN_DISPATCHES as u8 {
            assert_eq!(a.push(&id(n), b"", 0, false, b"a"), Ok(None));
        }
        assert_eq!(a.open_count(), MAX_OPEN_DISPATCHES);
        let r = a.push(&id(0xee), b"", 0, false, b"a").unwrap_err();
        assert_eq!(r.reason, PartRefusal::TooManyOpen);
        assert!(r.reason.is_limit());
        // A single-part request is refused too: the limit counts before the part is looked at.
        assert_eq!(
            a.push(&id(0xef), b"", 0, true, b"a").unwrap_err().reason,
            PartRefusal::TooManyOpen
        );
        // Allow: completing one frees a slot.
        assert!(a.push(&id(1), b"", 1, true, b"b").unwrap().is_some());
        assert_eq!(
            a.push(&id(0xf0), b"", 0, true, b"a")
                .unwrap()
                .unwrap()
                .encoded,
            b"a"
        );
    }

    #[test]
    fn closed_memory_is_bounded() {
        let mut a = DispatchAssembler::new(MAX);
        for n in 0..(CLOSED_REMEMBERED as u16 + 10) {
            let mut rid = [0x80u8; 16];
            rid[..2].copy_from_slice(&n.to_be_bytes());
            assert!(a.push(&rid, b"", 0, true, b"a").unwrap().is_some());
        }
        assert_eq!(a.closed.len(), CLOSED_REMEMBERED);
    }
}
