//! `ConsensusEngine`: the operations SEAM-22 needs from the consensus library (§3.1 `consensus/engine.rs`, §3.13),
//! so the rest of `nv-stx-kms-core` does not name openraft types. Implemented for the OD-KMS-02 candidate (b) by
//! [`OpenraftEngine`].

use core::fmt;

use openraft::{Raft, ServerState};

use super::adapter::{KmsCommand, KmsRaftConfig};

/// Why a proposal was not committed. A proposal is acknowledged only when committed and applied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineError {
    /// This member is not the leader (`KMS_NOT_LEADER` at the wire); the hint is the leader it knows, if any.
    NotLeader(Option<u64>),
    /// The engine failed or shut down; the proposal's outcome is unknown to this caller.
    Unavailable(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::NotLeader(Some(l)) => write!(f, "not the leader (leader: {l})"),
            EngineError::NotLeader(None) => f.write_str("not the leader (leader unknown)"),
            EngineError::Unavailable(e) => write!(f, "consensus unavailable: {e}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// The consensus operations the KMS uses.
pub trait ConsensusEngine {
    /// Proposes `command`; returns the log index once it is committed by a quorum and applied (SEAM-22 INV-KMS-05,
    /// INV-KMS-07: nothing is acknowledged before that).
    fn propose(&self, command: Vec<u8>) -> impl Future<Output = Result<u64, EngineError>> + Send;
    /// Enables or disables campaigning (OD-KMS-16: off while sealed).
    fn set_campaign(&self, enabled: bool);
    /// Current term.
    fn current_term(&self) -> u64;
    /// The leader this member knows, if any.
    fn current_leader(&self) -> Option<u64>;
    /// Whether this member is currently the leader.
    fn is_leader(&self) -> bool;
}

/// [`ConsensusEngine`] over an openraft `Raft` handle.
#[derive(Clone)]
pub struct OpenraftEngine {
    raft: Raft<KmsRaftConfig>,
}

impl OpenraftEngine {
    /// Wraps a running openraft member.
    pub fn new(raft: Raft<KmsRaftConfig>) -> Self {
        OpenraftEngine { raft }
    }

    /// The underlying handle (harness and tests).
    pub fn raft(&self) -> &Raft<KmsRaftConfig> {
        &self.raft
    }
}

impl ConsensusEngine for OpenraftEngine {
    async fn propose(&self, command: Vec<u8>) -> Result<u64, EngineError> {
        match self.raft.client_write(KmsCommand(command)).await {
            Ok(resp) => Ok(resp.data.index),
            Err(openraft::error::RaftError::APIError(
                openraft::error::ClientWriteError::ForwardToLeader(f),
            )) => Err(EngineError::NotLeader(f.leader_id)),
            Err(e) => Err(EngineError::Unavailable(e.to_string())),
        }
    }

    fn set_campaign(&self, enabled: bool) {
        self.raft.runtime_config().elect(enabled);
    }

    fn current_term(&self) -> u64 {
        self.raft.metrics().borrow().current_term
    }

    fn current_leader(&self) -> Option<u64> {
        self.raft.metrics().borrow().current_leader
    }

    fn is_leader(&self) -> bool {
        self.raft.metrics().borrow().state == ServerState::Leader
    }
}
