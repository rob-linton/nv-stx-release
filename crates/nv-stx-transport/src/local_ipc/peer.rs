//! Local peer authentication for the payload channel (SEAM-09 §3.13 "Binding", OD-TR-05 recommended default:
//! `SO_PEERCRED` + distinct service uids + a bind token from the authenticated control session).

/// The kernel's `SO_PEERCRED` view of a connected Unix-domain peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Why a payload-channel peer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRefusal {
    /// The control session's peer is not the expected service uid.
    UnexpectedUid { expected: u32, got: u32 },
    /// The payload socket's peer is not the control socket's peer.
    PayloadPeerDiffers,
}

/// Accepts a payload channel only when the control session's peer runs as `expected_uid` and the payload socket's
/// peer credentials equal the control socket's.
// SEAM-09 OD-TR-05: the recommended default, `SO_PEERCRED` equal to the control socket's and distinct service uids.
pub fn check_payload_peer(
    expected_uid: u32,
    control: PeerCred,
    payload: PeerCred,
) -> Result<(), PeerRefusal> {
    if control.uid != expected_uid {
        return Err(PeerRefusal::UnexpectedUid {
            expected: expected_uid,
            got: control.uid,
        });
    }
    // SEAM-09 INV-TR-28: the payload channel inherits its scope from the authenticated control session only, so it
    // must be the same peer.
    if payload != control {
        return Err(PeerRefusal::PayloadPeerDiffers);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SVC: PeerCred = PeerCred {
        pid: 100,
        uid: 1001,
        gid: 1001,
    };

    #[test]
    fn expected_peer_accepted_and_others_refused() {
        // The paired positive: the expected service uid on both sockets.
        assert_eq!(check_payload_peer(1001, SVC, SVC), Ok(()));
        // A wrong uid on the control session.
        assert_eq!(
            check_payload_peer(1002, SVC, SVC),
            Err(PeerRefusal::UnexpectedUid {
                expected: 1002,
                got: 1001
            })
        );
        // The payload socket from another process of the same uid, or another uid.
        let other_pid = PeerCred { pid: 101, ..SVC };
        assert_eq!(
            check_payload_peer(1001, SVC, other_pid),
            Err(PeerRefusal::PayloadPeerDiffers)
        );
        let other_uid = PeerCred { uid: 0, ..SVC };
        assert_eq!(
            check_payload_peer(1001, SVC, other_uid),
            Err(PeerRefusal::PayloadPeerDiffers)
        );
    }
}
