//! Session-level rules that the frame layer needs before the HELLO state machine exists (SEAM-08 §3.3 `stream_id`).
//!
//! The initiator opens odd stream IDs, the acceptor even ones; within a session each side's IDs are strictly
//! increasing and never reused. The rest of the session state machine (§3.6) arrives with the HELLO messages.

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
}
