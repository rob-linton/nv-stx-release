//! The acceptor's ledger of payload channels for one (control session, namespace) (SEAM-09 §3.13 "Channel set",
//! 0.8). Pure: no I/O, no clock. The caller passes its monotonic time in milliseconds.
//!
//! 1..=K channels per (session, namespace), K = `max` (`payload_channels_max`, default 16, range 1-64). Every
//! channel serves this one namespace (INV-TR-28) and opens with its own single-use token, issued on the control
//! session as SEAM-08 `Accepted.payload_bind` (10 s TTL), and its peer must be the control session's peer
//! (OD-TR-05, through [`check_payload_peer`]). A presented token is consumed whether the bind succeeds or not, so a
//! token is never presented twice. A stream lives on the channel of its first window.

use std::collections::BTreeMap;

use nv_stx_types::id::NamespaceId;

use super::peer::{PeerCred, PeerRefusal, check_payload_peer};

/// The default `payload_channels_max`.
pub const PAYLOAD_CHANNELS_DEFAULT: u16 = 16;
/// The largest `payload_channels_max`.
pub const PAYLOAD_CHANNELS_LIMIT: u16 = 64;

/// A bind token (`PayloadChannelToken.token`).
pub type BindToken = [u8; 32];

/// One open payload channel of the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelIdx(u16);

impl ChannelIdx {
    pub fn get(self) -> u16 {
        self.0
    }
}

/// `payload_channels_max` outside 1..=64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidChannelMax(pub u16);

/// Why a `PayloadChannelBind` was refused. The connection is closed before any window is read; the set is unchanged
/// except that the presented token, if it was known, is consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindRefusal {
    /// The bind frame names another namespace than this set's.
    NamespaceMismatch,
    /// The token was never issued for this set, or was already presented once.
    UnknownToken,
    /// The token's TTL had passed.
    TokenExpired,
    /// The channel's peer is not the control session's peer (OD-TR-05).
    Peer(PeerRefusal),
    /// K channels are already open.
    ChannelLimit { max: u16 },
}

/// Why a window was refused. `StreamOnWrongChannel` aborts that stream (`TR_STREAM_TERMINATED`), never the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowRefusal {
    /// The channel is not open in this set.
    ChannelNotOpen,
    /// The stream's earlier windows came on another channel.
    StreamOnWrongChannel {
        stream_id: u64,
        bound: ChannelIdx,
        got: ChannelIdx,
    },
}

/// The ledger. Its `Debug` never prints a token (bearer secrets; SEAM-18 never-emit), only how many are live.
pub struct ChannelSet {
    namespace: NamespaceId,
    expected_uid: u32,
    control: PeerCred,
    max: u16,
    /// Issued, not yet presented: token and its deadline on the caller's monotonic clock.
    tokens: Vec<(BindToken, u64)>,
    open: Vec<bool>,
    streams: BTreeMap<u64, ChannelIdx>,
}

impl core::fmt::Debug for ChannelSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChannelSet")
            .field("namespace", &self.namespace)
            .field("max", &self.max)
            .field("live_tokens", &self.tokens.len())
            .field("open_channels", &self.open_channels())
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

impl ChannelSet {
    /// A set for `namespace` on a control session whose authenticated peer is `control`, expected to run as
    /// `expected_uid`, accepting at most `max` channels.
    ///
    /// # Errors
    /// [`InvalidChannelMax`] when `max` is outside 1..=64.
    pub fn new(
        namespace: NamespaceId,
        expected_uid: u32,
        control: PeerCred,
        max: u16,
    ) -> Result<Self, InvalidChannelMax> {
        if !(1..=PAYLOAD_CHANNELS_LIMIT).contains(&max) {
            return Err(InvalidChannelMax(max));
        }
        Ok(Self {
            namespace,
            expected_uid,
            control,
            max,
            tokens: Vec::new(),
            open: vec![false; usize::from(max)],
            streams: BTreeMap::new(),
        })
    }

    /// Record a token issued in `Accepted.payload_bind` for this set, valid until `expires_at_ms`. Expired tokens are
    /// dropped here, so the list holds only live ones.
    pub fn issue(&mut self, token: BindToken, expires_at_ms: u64, now_ms: u64) {
        self.tokens.retain(|(_, exp)| *exp > now_ms);
        self.tokens.push((token, expires_at_ms));
    }

    /// Accept or refuse a `PayloadChannelBind` from a connection whose `SO_PEERCRED` is `peer`.
    ///
    /// # Errors
    /// [`BindRefusal`]; the connection must then be closed before any window is read.
    pub fn bind(
        &mut self,
        token: &BindToken,
        namespace: NamespaceId,
        peer: PeerCred,
        now_ms: u64,
    ) -> Result<ChannelIdx, BindRefusal> {
        // SEAM-09 INV-TR-28: a channel serves exactly the namespace its set was opened for.
        if namespace != self.namespace {
            self.consume(token);
            return Err(BindRefusal::NamespaceMismatch);
        }
        // SEAM-09 OD-TR-05: single use; a presented token is spent whatever the outcome.
        let Some(expires_at_ms) = self.consume(token) else {
            return Err(BindRefusal::UnknownToken);
        };
        if expires_at_ms <= now_ms {
            return Err(BindRefusal::TokenExpired);
        }
        check_payload_peer(self.expected_uid, self.control, peer).map_err(BindRefusal::Peer)?;
        let Some(free) = self.open.iter().position(|o| !o) else {
            return Err(BindRefusal::ChannelLimit { max: self.max });
        };
        let idx = u16::try_from(free).map_err(|_| BindRefusal::ChannelLimit { max: self.max })?;
        if let Some(slot) = self.open.get_mut(free) {
            *slot = true;
        }
        Ok(ChannelIdx(idx))
    }

    /// Check one window's channel. A new stream is pinned to `channel`; a known stream must stay on its channel.
    ///
    /// # Errors
    /// [`WindowRefusal`].
    pub fn on_window(&mut self, channel: ChannelIdx, stream_id: u64) -> Result<(), WindowRefusal> {
        if !self.is_open(channel) {
            return Err(WindowRefusal::ChannelNotOpen);
        }
        // SEAM-09 INV-TR-15: one stream's windows arrive in sequence on one channel, so no ordering crosses channels.
        match self.streams.get(&stream_id) {
            None => {
                self.streams.insert(stream_id, channel);
                Ok(())
            }
            Some(&bound) if bound == channel => Ok(()),
            Some(&bound) => {
                self.streams.remove(&stream_id);
                Err(WindowRefusal::StreamOnWrongChannel {
                    stream_id,
                    bound,
                    got: channel,
                })
            }
        }
    }

    /// The stream ended or was aborted: forget its channel.
    pub fn stream_end(&mut self, stream_id: u64) {
        self.streams.remove(&stream_id);
    }

    /// The channel closed: free its slot and forget the streams pinned to it (they end with the connection).
    pub fn close(&mut self, channel: ChannelIdx) {
        if let Some(slot) = self.open.get_mut(usize::from(channel.0)) {
            *slot = false;
        }
        self.streams.retain(|_, c| *c != channel);
    }

    /// Open channels.
    pub fn open_channels(&self) -> usize {
        self.open.iter().filter(|o| **o).count()
    }

    fn is_open(&self, channel: ChannelIdx) -> bool {
        self.open
            .get(usize::from(channel.0))
            .copied()
            .unwrap_or(false)
    }

    /// Remove `token` from the issued list; its deadline if it was there.
    fn consume(&mut self, token: &BindToken) -> Option<u64> {
        let at = self
            .tokens
            .iter()
            .position(|(t, _)| tokens_equal(t, token))?;
        Some(self.tokens.swap_remove(at).1)
    }
}

/// Compare two bind tokens in time independent of where they differ: a token is a bearer secret, and a presenter
/// must learn nothing from how long a refusal took (OD-TR-05).
fn tokens_equal(a: &BindToken, b: &BindToken) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 900;
    const CONTROL: PeerCred = PeerCred {
        pid: 42,
        uid: UID,
        gid: 900,
    };

    fn ns(n: u8) -> NamespaceId {
        NamespaceId::from_bytes([n; 16]).unwrap()
    }

    fn tok(n: u8) -> BindToken {
        [n; 32]
    }

    fn set(max: u16) -> ChannelSet {
        ChannelSet::new(ns(1), UID, CONTROL, max).unwrap()
    }

    fn issue_and_bind(s: &mut ChannelSet, n: u8) -> Result<ChannelIdx, BindRefusal> {
        s.issue(tok(n), 10_000, 0);
        s.bind(&tok(n), ns(1), CONTROL, 1)
    }

    #[test]
    fn ct_tr_55_k_channels_bind_and_the_next_is_refused_until_one_closes() {
        let mut s = set(3);
        let a = issue_and_bind(&mut s, 1).unwrap();
        issue_and_bind(&mut s, 2).unwrap();
        issue_and_bind(&mut s, 3).unwrap();
        assert_eq!(s.open_channels(), 3);
        assert_eq!(
            issue_and_bind(&mut s, 4),
            Err(BindRefusal::ChannelLimit { max: 3 })
        );
        assert_eq!(s.open_channels(), 3);
        // The paired positive: once one closes, a fresh token binds again.
        s.close(a);
        assert_eq!(issue_and_bind(&mut s, 5), Ok(a));
        assert_eq!(s.open_channels(), 3);
    }

    #[test]
    fn ct_tr_55_a_token_binds_once() {
        let mut s = set(4);
        s.issue(tok(7), 10_000, 0);
        s.bind(&tok(7), ns(1), CONTROL, 1).unwrap();
        // The same token on a second channel is refused.
        assert_eq!(
            s.bind(&tok(7), ns(1), CONTROL, 2),
            Err(BindRefusal::UnknownToken)
        );
        assert_eq!(s.open_channels(), 1);
        // The paired positive: a fresh token binds.
        assert!(issue_and_bind(&mut s, 8).is_ok());
        // A token presented with a refused bind is spent too (here: the wrong peer), so it cannot be retried.
        s.issue(tok(9), 10_000, 0);
        let stranger = PeerCred {
            pid: 43,
            uid: UID,
            gid: 900,
        };
        assert!(matches!(
            s.bind(&tok(9), ns(1), stranger, 1),
            Err(BindRefusal::Peer(_))
        ));
        assert_eq!(
            s.bind(&tok(9), ns(1), CONTROL, 1),
            Err(BindRefusal::UnknownToken)
        );
    }

    #[test]
    fn ct_tr_55_an_expired_token_is_refused() {
        let mut s = set(4);
        s.issue(tok(1), 10_000, 0);
        assert_eq!(
            s.bind(&tok(1), ns(1), CONTROL, 10_000),
            Err(BindRefusal::TokenExpired)
        );
        // The paired positive: one millisecond before its deadline a token binds.
        s.issue(tok(2), 10_000, 0);
        assert!(s.bind(&tok(2), ns(1), CONTROL, 9_999).is_ok());
    }

    #[test]
    fn ct_tr_55_another_namespaces_token_or_frame_is_refused() {
        let mut a = set(4);
        let mut b = ChannelSet::new(ns(2), UID, CONTROL, 4).unwrap();
        // A token issued for namespace B is unknown to A's set.
        b.issue(tok(1), 10_000, 0);
        assert_eq!(
            a.bind(&tok(1), ns(1), CONTROL, 1),
            Err(BindRefusal::UnknownToken)
        );
        // A bind frame naming B is refused by A's set even with A's own token, and the token is spent.
        a.issue(tok(2), 10_000, 0);
        assert_eq!(
            a.bind(&tok(2), ns(2), CONTROL, 1),
            Err(BindRefusal::NamespaceMismatch)
        );
        assert_eq!(
            a.bind(&tok(2), ns(1), CONTROL, 1),
            Err(BindRefusal::UnknownToken)
        );
        // The paired positives: each set binds its own token for its own namespace.
        assert!(b.bind(&tok(1), ns(2), CONTROL, 1).is_ok());
        assert!(issue_and_bind(&mut a, 3).is_ok());
    }

    #[test]
    fn ct_tr_55_a_peer_other_than_the_control_peer_is_refused() {
        let mut s = set(4);
        s.issue(tok(1), 10_000, 0);
        let other_uid = PeerCred {
            pid: 42,
            uid: UID + 1,
            gid: 900,
        };
        assert_eq!(
            s.bind(&tok(1), ns(1), other_uid, 1),
            Err(BindRefusal::Peer(PeerRefusal::PayloadPeerDiffers))
        );
        // A control session whose peer is not the expected service uid refuses every channel.
        let mut wrong_control = ChannelSet::new(ns(1), UID + 7, CONTROL, 4).unwrap();
        wrong_control.issue(tok(2), 10_000, 0);
        assert!(matches!(
            wrong_control.bind(&tok(2), ns(1), CONTROL, 1),
            Err(BindRefusal::Peer(PeerRefusal::UnexpectedUid { .. }))
        ));
        // The paired positive: the control session's own peer binds.
        assert!(issue_and_bind(&mut s, 3).is_ok());
    }

    #[test]
    fn ct_tr_55_a_stream_stays_on_its_channel() {
        let mut s = set(4);
        let c0 = issue_and_bind(&mut s, 1).unwrap();
        let c1 = issue_and_bind(&mut s, 2).unwrap();
        // Interleaved streams on two channels, each in order on its own: all accepted.
        for _ in 0..3 {
            s.on_window(c0, 10).unwrap();
            s.on_window(c1, 11).unwrap();
            s.on_window(c0, 12).unwrap();
        }
        // Stream 10's window on the other channel aborts stream 10 only.
        assert_eq!(
            s.on_window(c1, 10),
            Err(WindowRefusal::StreamOnWrongChannel {
                stream_id: 10,
                bound: c0,
                got: c1
            })
        );
        s.on_window(c1, 11).unwrap();
        s.on_window(c0, 12).unwrap();
        // A window on a channel that is not open is refused.
        s.close(c1);
        assert_eq!(s.on_window(c1, 11), Err(WindowRefusal::ChannelNotOpen));
        // After a stream ends, a new stream with that ID may start on any open channel.
        s.stream_end(12);
        s.on_window(c0, 12).unwrap();
    }

    #[test]
    fn channel_max_is_bounded() {
        assert_eq!(
            ChannelSet::new(ns(1), UID, CONTROL, 0).err(),
            Some(InvalidChannelMax(0))
        );
        assert_eq!(
            ChannelSet::new(ns(1), UID, CONTROL, 65).err(),
            Some(InvalidChannelMax(65))
        );
        assert!(ChannelSet::new(ns(1), UID, CONTROL, PAYLOAD_CHANNELS_LIMIT).is_ok());
        assert!(ChannelSet::new(ns(1), UID, CONTROL, PAYLOAD_CHANNELS_DEFAULT).is_ok());
    }

    #[test]
    fn debug_never_prints_a_token() {
        let mut s = set(4);
        s.issue([0xAB; 32], 10_000, 0);
        let shown = format!("{s:?}");
        // The token's bytes in any Debug spelling (decimal array, hex) are absent; the count is shown.
        assert!(!shown.contains("171"), "{shown}");
        assert!(!shown.to_ascii_lowercase().contains("ab, ab"), "{shown}");
        assert!(shown.contains("live_tokens: 1"), "{shown}");
    }

    #[test]
    fn token_comparison_matches_only_the_identical_token() {
        let t = [0x5Au8; 32];
        assert!(tokens_equal(&t, &t));
        for at in [0usize, 15, 31] {
            let mut other = t;
            if let Some(b) = other.get_mut(at) {
                *b ^= 1;
            }
            assert!(!tokens_equal(&t, &other), "differs at {at}");
        }
    }
}
