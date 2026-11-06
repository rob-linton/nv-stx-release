//! Session-level rules that the frame layer needs before the HELLO state machine exists (SEAM-08 §3.3 `stream_id`).
//!
//! The initiator opens odd stream IDs, the acceptor even ones; within a session each side's IDs are strictly
//! increasing and never reused. HELLO negotiation (§3.6, §5) is the pure decision over both sides' offers:
//! [`negotiate_major`], [`negotiate_features`] and [`agree_limits`]. The HELLO bodies and the session state machine
//! arrive with P3b.

use crate::features::FeatureSet;
use crate::frame::agree_max_frame_body;
use crate::status::RpcStatus;

/// Which end of the session this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The side that connected and sends `HELLO`; opens odd stream IDs.
    Initiator,
    /// The side that accepted and sends `HELLO_ACK`; opens even stream IDs.
    Acceptor,
}

impl Side {
    /// The other end.
    pub fn peer(self) -> Side {
        match self {
            Side::Initiator => Side::Acceptor,
            Side::Acceptor => Side::Initiator,
        }
    }

    /// Whether `stream_id` is one this side may open (never 0, which is the session stream).
    pub fn opens(self, stream_id: u64) -> bool {
        let odd = stream_id & 1 == 1;
        stream_id != 0
            && match self {
                Side::Initiator => odd,
                Side::Acceptor => !odd,
            }
    }

    fn first(self) -> u64 {
        match self {
            Side::Initiator => 1,
            Side::Acceptor => 2,
        }
    }
}

/// Why a peer-opened stream ID was refused. Either is `PROTOCOL_VIOLATION` and closes the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamIdError {
    /// The ID has our parity, or is 0.
    WrongParity {
        /// The refused ID.
        stream_id: u64,
    },
    /// The ID is not above every stream the peer opened before (reuse or reordering).
    NotIncreasing {
        /// The refused ID.
        stream_id: u64,
        /// The highest ID the peer opened so far.
        last: u64,
    },
}

/// Stream-ID allocation for our side and admission of the peer's new streams.
#[derive(Clone, Debug)]
pub struct StreamIds {
    side: Side,
    next_local: Option<u64>,
    last_peer: u64,
}

impl StreamIds {
    /// A fresh session's IDs for `side`.
    pub fn new(side: Side) -> StreamIds {
        StreamIds {
            side,
            next_local: Some(side.first()),
            last_peer: 0,
        }
    }

    /// Our side.
    pub fn side(&self) -> Side {
        self.side
    }

    /// The next ID for a stream we open. `None` once the space is exhausted: the session then sends `GOAWAY` and a
    /// new session takes over; IDs never wrap.
    pub fn next_local(&mut self) -> Option<u64> {
        let id = self.next_local?;
        self.next_local = id.checked_add(2);
        Some(id)
    }

    /// Admits the ID of a `REQUEST` the peer sent to open a stream.
    pub fn accept_peer(&mut self, stream_id: u64) -> Result<(), StreamIdError> {
        if !self.side.peer().opens(stream_id) {
            return Err(StreamIdError::WrongParity { stream_id });
        }
        if stream_id <= self.last_peer {
            return Err(StreamIdError::NotIncreasing {
                stream_id,
                last: self.last_peer,
            });
        }
        self.last_peer = stream_id;
        Ok(())
    }

    /// The highest ID the peer has opened (0 before the first), the `last_accepted_stream` a `GOAWAY` reports.
    pub fn last_peer(&self) -> u64 {
        self.last_peer
    }
}

/// Why HELLO negotiation failed (SEAM-08 §3.6, §5). Every failure ends the session; [`NegotiationError::status`] is
/// the `SESSION_ERROR` status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiationError {
    /// Our own offer sets a bit outside this build's registry: a build defect (§5). A peer's unknown bits are handled
    /// by [`Offer::from_peer`] instead.
    ReservedBit {
        /// The reserved bits set.
        bits: FeatureSet,
    },
    /// An offer requires a bit it does not itself support.
    RequiredNotSupported {
        /// The required bits missing from the same offer's supported set.
        bits: FeatureSet,
    },
    /// The peer requires bits this side does not support (INV-RPC-05: rejected, never stripped).
    RequiredFeatureUnknown {
        /// The peer's required bits this side lacks.
        bits: FeatureSet,
    },
    /// This side requires bits the peer does not support.
    PeerLacksRequired {
        /// Our required bits the peer lacks.
        bits: FeatureSet,
    },
    /// A version range with `major_min` 0 or `major_min > major_max`.
    BadVersionRange,
    /// No protocol major both sides speak.
    NoCommonMajor,
}

impl NegotiationError {
    /// The §6.1 status sent in `SESSION_ERROR`.
    pub fn status(self) -> RpcStatus {
        match self {
            NegotiationError::ReservedBit { .. }
            | NegotiationError::RequiredNotSupported { .. }
            | NegotiationError::BadVersionRange => RpcStatus::ProtocolViolation,
            // Interpretation recorded for P3b's SEAM-08 text: a required bit the other side lacks is status 7 from
            // whichever side detects it.
            NegotiationError::RequiredFeatureUnknown { .. }
            | NegotiationError::PeerLacksRequired { .. } => RpcStatus::RequiredFeatureUnknown,
            NegotiationError::NoCommonMajor => RpcStatus::VersionUnsupported,
        }
    }
}

/// One side's feature offer (HELLO `features_supported`, `features_required`). Our offer is built by [`Offer::new`],
/// which is strict; the peer's by [`Offer::from_peer`], which follows the §5 staged rollout and returns a
/// [`PeerOffer`]. Either way the offer carries no bit outside this build's registry and requires only what it
/// supports.
///
/// A service puts in `supported` only the bits it implements: a registered future-stage bit it has not built stays
/// out, so the peer sees it as unsupported rather than accepted as a no-op (SEAM-08 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    supported: FeatureSet,
    required: FeatureSet,
}

impl Offer {
    /// Our own offer, strict: a bit outside this build's registry is our build defect (`ReservedBit`), and so is
    /// requiring what we do not support.
    pub fn new(supported: FeatureSet, required: FeatureSet) -> Result<Offer, NegotiationError> {
        let reserved = supported.union(required).unregistered();
        if !reserved.is_empty() {
            return Err(NegotiationError::ReservedBit { bits: reserved });
        }
        if !required.is_subset_of(supported) {
            return Err(NegotiationError::RequiredNotSupported {
                bits: required.difference(supported),
            });
        }
        Ok(Offer {
            supported,
            required,
        })
    }

    /// The peer's offer, read under the §5 staged rollout ([ARCH], CONF §1.3 L74): a newer release advertises bits
    /// this build does not know while both are in the fleet, so a bit "reserved" here is only reserved in this release.
    /// - A required bit this build does not know is `RequiredFeatureUnknown` (status 7; SEAM-08 §3.4 `required`
    ///   row, INV-RPC-05): rejected, never ignored.
    /// - Requiring what one does not itself support is a malformed offer (`RequiredNotSupported`).
    /// - A supported bit this build does not know is dropped. It could never be enabled anyway, since the enabled set
    ///   is the intersection with our supported set, which holds registered bits only; so nothing is smuggled in.
    ///
    /// It returns a [`PeerOffer`], a distinct type, so that a peer's offer can never be read through the strict
    /// [`Offer::new`] by mistake (nv-stx7's #422 advisory (b)).
    pub fn from_peer(
        supported: FeatureSet,
        required: FeatureSet,
    ) -> Result<PeerOffer, NegotiationError> {
        // SEAM-08 INV-RPC-05: an unknown required feature rejects the session; it is never stripped.
        let unknown = required.unregistered();
        if !unknown.is_empty() {
            return Err(NegotiationError::RequiredFeatureUnknown { bits: unknown });
        }
        if !required.is_subset_of(supported) {
            return Err(NegotiationError::RequiredNotSupported {
                bits: required.difference(supported),
            });
        }
        Ok(PeerOffer(Offer {
            supported: supported.intersection(FeatureSet::REGISTERED),
            required,
        }))
    }

    /// The supported bits.
    pub fn supported(&self) -> FeatureSet {
        self.supported
    }

    /// The required bits.
    pub fn required(&self) -> FeatureSet {
        self.required
    }
}

/// A peer's offer, built only by [`Offer::from_peer`] (§5 staged rollout), or from one of our own strict offers (a
/// strict offer is always a valid peer offer, never the reverse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerOffer(Offer);

impl PeerOffer {
    /// The supported bits this release knows; a newer peer's unknown bits are already dropped.
    pub fn supported(&self) -> FeatureSet {
        self.0.supported
    }

    /// The required bits.
    pub fn required(&self) -> FeatureSet {
        self.0.required
    }
}

impl From<Offer> for PeerOffer {
    fn from(o: Offer) -> PeerOffer {
        PeerOffer(o)
    }
}

/// The enabled feature set: the intersection of both supported sets, after each side's required set is found inside
/// the other's supported set (§3.6).
pub fn negotiate_features(ours: Offer, theirs: PeerOffer) -> Result<FeatureSet, NegotiationError> {
    let theirs = theirs.0;
    // SEAM-08 INV-RPC-05: an unknown required feature rejects the session; it is never stripped.
    let unknown = theirs.required.difference(ours.supported);
    if !unknown.is_empty() {
        return Err(NegotiationError::RequiredFeatureUnknown { bits: unknown });
    }
    let lacking = ours.required.difference(theirs.supported);
    if !lacking.is_empty() {
        return Err(NegotiationError::PeerLacksRequired { bits: lacking });
    }
    Ok(ours.supported.intersection(theirs.supported))
}

/// HELLO `protocol_major_min`, `protocol_major_max`, `protocol_minor` (u16 each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Versions {
    /// Lowest major spoken.
    pub major_min: u16,
    /// Highest major spoken.
    pub major_max: u16,
    /// This side's minor: it informs optional fields only and never rejects (§3.6).
    pub minor: u16,
}

/// The highest protocol major both sides speak (§3.6).
pub fn negotiate_major(ours: Versions, theirs: Versions) -> Result<u16, NegotiationError> {
    for v in [ours, theirs] {
        if v.major_min == 0 || v.major_min > v.major_max {
            return Err(NegotiationError::BadVersionRange);
        }
    }
    let hi = ours.major_max.min(theirs.major_max);
    let lo = ours.major_min.max(theirs.major_min);
    if lo > hi {
        return Err(NegotiationError::NoCommonMajor);
    }
    Ok(hi)
}

/// HELLO `max_frame_body`, `max_streams`, `initial_event_credits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest frame body this side accepts.
    pub max_frame_body: u32,
    /// Most concurrent streams.
    pub max_streams: u32,
    /// Control-event credits granted at the start of a stream.
    pub initial_event_credits: u32,
}

/// The agreed limits: the minimum of both for each, `max_frame_body` also at most the hard cap (§3.6, §3.3). Whether
/// a zero value is acceptable is HELLO validation's to decide.
pub fn agree_limits(ours: Limits, theirs: Limits) -> Limits {
    Limits {
        max_frame_body: agree_max_frame_body(ours.max_frame_body, theirs.max_frame_body),
        max_streams: ours.max_streams.min(theirs.max_streams),
        initial_event_credits: ours.initial_event_credits.min(theirs.initial_event_credits),
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn stream_ids_follow_parity_and_never_repeat() {
        let mut i = StreamIds::new(Side::Initiator);
        let mut a = StreamIds::new(Side::Acceptor);
        assert_eq!(
            (0..4).map(|_| i.next_local().unwrap()).collect::<Vec<_>>(),
            [1, 3, 5, 7]
        );
        assert_eq!(
            (0..4).map(|_| a.next_local().unwrap()).collect::<Vec<_>>(),
            [2, 4, 6, 8]
        );

        // The acceptor admits the initiator's odd IDs, strictly increasing, gaps allowed.
        assert_eq!(a.accept_peer(1), Ok(()));
        assert_eq!(a.accept_peer(5), Ok(()));
        assert_eq!(a.last_peer(), 5);
        assert_eq!(
            a.accept_peer(5),
            Err(StreamIdError::NotIncreasing {
                stream_id: 5,
                last: 5
            })
        );
        assert_eq!(
            a.accept_peer(3),
            Err(StreamIdError::NotIncreasing {
                stream_id: 3,
                last: 5
            })
        );
        assert_eq!(
            a.accept_peer(6),
            Err(StreamIdError::WrongParity { stream_id: 6 })
        );
        assert_eq!(
            a.accept_peer(0),
            Err(StreamIdError::WrongParity { stream_id: 0 })
        );
        assert_eq!(
            a.accept_peer(7),
            Ok(()),
            "a refusal does not move the cursor"
        );

        // And the reverse direction.
        assert_eq!(i.accept_peer(2), Ok(()));
        assert_eq!(
            i.accept_peer(3),
            Err(StreamIdError::WrongParity { stream_id: 3 })
        );
        assert_eq!(
            i.accept_peer(2),
            Err(StreamIdError::NotIncreasing {
                stream_id: 2,
                last: 2
            })
        );
        assert_eq!(i.accept_peer(u64::MAX - 1), Ok(()));
        assert_eq!(
            i.accept_peer(u64::MAX - 1),
            Err(StreamIdError::NotIncreasing {
                stream_id: u64::MAX - 1,
                last: u64::MAX - 1
            })
        );
    }

    #[test]
    fn stream_id_space_ends_without_wrapping() {
        let mut i = StreamIds {
            side: Side::Initiator,
            next_local: Some(u64::MAX - 2),
            last_peer: 0,
        };
        assert_eq!(i.next_local(), Some(u64::MAX - 2));
        assert_eq!(i.next_local(), Some(u64::MAX));
        assert_eq!(i.next_local(), None);
        assert_eq!(i.next_local(), None, "stays exhausted");

        let mut a = StreamIds {
            side: Side::Acceptor,
            next_local: Some(u64::MAX - 1),
            last_peer: 0,
        };
        assert_eq!(a.next_local(), Some(u64::MAX - 1));
        assert_eq!(a.next_local(), None);
        assert!(Side::Initiator.opens(u64::MAX));
        assert!(Side::Acceptor.opens(u64::MAX - 1));
        assert!(!Side::Initiator.opens(0) && !Side::Acceptor.opens(0));
    }

    use crate::features::Feature;

    fn set(fs: &[Feature]) -> FeatureSet {
        fs.iter().copied().collect()
    }

    /// INV-RPC-05, both halves.
    #[test]
    fn unknown_required_bit_is_rejected_never_stripped() {
        let ours = Offer::new(
            set(&[Feature::CORE_V1, Feature::PERMIT_SHA256]),
            set(&[Feature::CORE_V1]),
        )
        .unwrap();
        // A registered bit we have not built, required by the peer: refused with status 7, and not stripped.
        let peer = Offer::from_peer(
            set(&[Feature::CORE_V1, Feature::DIRECT_CUOBJECT]),
            set(&[Feature::CORE_V1, Feature::DIRECT_CUOBJECT]),
        )
        .unwrap();
        let e = negotiate_features(ours, peer).unwrap_err();
        assert_eq!(
            e,
            NegotiationError::RequiredFeatureUnknown {
                bits: set(&[Feature::DIRECT_CUOBJECT])
            }
        );
        assert_eq!(e.status(), RpcStatus::RequiredFeatureUnknown);
        // The same peer offering it only as supported negotiates, without it.
        let peer = Offer::from_peer(
            set(&[Feature::CORE_V1, Feature::DIRECT_CUOBJECT]),
            set(&[Feature::CORE_V1]),
        )
        .unwrap();
        let enabled = negotiate_features(ours, peer).unwrap();
        assert_eq!(enabled, set(&[Feature::CORE_V1]));
        assert!(!enabled.contains(Feature::DIRECT_CUOBJECT));
        // §5 staged rollout: a newer peer's bit this build does not know.
        let newer = FeatureSet::from_bits(1 | 1 << 18 | 1 << 100);
        // Required by the peer: status 7, never ignored.
        let e = Offer::from_peer(newer, FeatureSet::from_bits(1 << 18)).unwrap_err();
        assert_eq!(
            e,
            NegotiationError::RequiredFeatureUnknown {
                bits: FeatureSet::from_bits(1 << 18)
            }
        );
        assert_eq!(e.status(), RpcStatus::RequiredFeatureUnknown);
        // Merely supported by the peer: dropped, the session negotiates, and the bit is never enabled.
        let peer = Offer::from_peer(newer, FeatureSet::from_bits(1)).unwrap();
        assert_eq!(peer.supported(), FeatureSet::from_bits(1));
        let enabled = negotiate_features(ours, peer).unwrap();
        assert_eq!(enabled, set(&[Feature::CORE_V1]));
        assert!(enabled.unregistered().is_empty());
        // The same bit in OUR offer is our build defect.
        for (sup, req) in [
            (newer, FeatureSet::from_bits(1 << 18)),
            (newer, FeatureSet::from_bits(1)),
        ] {
            let e = Offer::new(sup, req).unwrap_err();
            assert_eq!(
                e,
                NegotiationError::ReservedBit {
                    bits: FeatureSet::from_bits(1 << 18 | 1 << 100)
                }
            );
            assert_eq!(e.status(), RpcStatus::ProtocolViolation);
        }
        // A peer requiring what it does not support is malformed.
        assert_eq!(
            Offer::from_peer(set(&[Feature::CORE_V1]), set(&[Feature::RECONCILE_FENCE])),
            Err(NegotiationError::RequiredNotSupported {
                bits: set(&[Feature::RECONCILE_FENCE])
            })
        );
        // Requiring what one does not support is refused.
        assert_eq!(
            Offer::new(set(&[Feature::CORE_V1]), set(&[Feature::RECONCILE_FENCE])),
            Err(NegotiationError::RequiredNotSupported {
                bits: set(&[Feature::RECONCILE_FENCE])
            })
        );
        // We require what the peer lacks: refused from our side too.
        let ours_req = Offer::new(
            set(&[Feature::CORE_V1, Feature::RECONCILE_FENCE]),
            set(&[Feature::RECONCILE_FENCE]),
        )
        .unwrap();
        let bare = Offer::new(set(&[Feature::CORE_V1]), FeatureSet::EMPTY).unwrap();
        let e = negotiate_features(ours_req, bare.into()).unwrap_err();
        assert_eq!(
            e,
            NegotiationError::PeerLacksRequired {
                bits: set(&[Feature::RECONCILE_FENCE])
            }
        );
        assert_eq!(e.status(), RpcStatus::RequiredFeatureUnknown);
        // The reverse direction is the peer-side error.
        assert!(matches!(
            negotiate_features(bare, ours_req.into()),
            Err(NegotiationError::RequiredFeatureUnknown { .. })
        ));
    }

    #[test]
    fn version_and_limit_edges() {
        let v = |major_min, major_max, minor| Versions {
            major_min,
            major_max,
            minor,
        };
        assert_eq!(
            negotiate_major(v(1, 1, 0), v(1, 1, 7)),
            Ok(1),
            "the minor never rejects"
        );
        assert_eq!(negotiate_major(v(1, 3, 0), v(2, 5, 0)), Ok(3));
        assert_eq!(negotiate_major(v(2, 5, 0), v(1, 3, 0)), Ok(3));
        assert_eq!(negotiate_major(v(1, 1, 0), v(1, u16::MAX, 0)), Ok(1));
        assert_eq!(
            negotiate_major(v(1, 1, 0), v(2, 2, 0)),
            Err(NegotiationError::NoCommonMajor)
        );
        assert_eq!(
            NegotiationError::NoCommonMajor.status(),
            RpcStatus::VersionUnsupported
        );
        for bad in [v(0, 1, 0), v(3, 2, 0)] {
            assert_eq!(
                negotiate_major(v(1, 1, 0), bad),
                Err(NegotiationError::BadVersionRange)
            );
            assert_eq!(
                negotiate_major(bad, v(1, 1, 0)),
                Err(NegotiationError::BadVersionRange)
            );
        }
        let l = |max_frame_body, max_streams, initial_event_credits| Limits {
            max_frame_body,
            max_streams,
            initial_event_credits,
        };
        assert_eq!(
            agree_limits(l(65_536, 100, 8), l(200_000, 50, 16)),
            l(65_536, 50, 8)
        );
        assert_eq!(
            agree_limits(l(u32::MAX, 1, 1), l(u32::MAX, 2, 2)),
            l(1 << 20, 1, 1),
            "max_frame_body is capped at 1 MiB"
        );
        assert_eq!(agree_limits(l(0, 0, 0), l(10, 10, 10)), l(0, 0, 0));
    }
}
