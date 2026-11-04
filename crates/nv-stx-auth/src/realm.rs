//! Realms and audiences (SEAM-14 §3.3, §3.7). So far the session [`Audience`] (WP-D0-05 slice S3c).

use core::fmt;

use nv_stx_types::id::{ClusterId, ConsoleId, NodeId};

use crate::AuthError;

/// The one audience a session, and every token of it, is bound to (SEAM-14 §3.7; text forms SEAM-17 §3.1 rule 2).
/// `Kms` is an assertion audience only (§3.20.1) and the retired `Dev` is never issued (OD-AUZ-18), so neither is a
/// session audience.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Audience {
    /// `nv-stx-mgmt:node:<node_id>`: a node's management endpoint (node-maintenance sessions).
    NodeMgmt(NodeId),
    /// `nv-stx-mgmt:cluster:<cluster_id>`.
    ClusterMgmt(ClusterId),
    /// `nv-stx-mgmt:console:<console_id>`, issued only by nv-stx-console on its own API.
    ConsoleMgmt(ConsoleId),
    /// `nv-stx-recovery:node:<node_id>`: `/v1/recovery` on that node only.
    Recovery(NodeId),
}

impl Audience {
    /// The SEAM-17 §3.1 rule 2 text form.
    pub fn text(&self) -> String {
        match self {
            Self::NodeMgmt(n) => format!("nv-stx-mgmt:node:{}", n.to_text()),
            Self::ClusterMgmt(c) => format!("nv-stx-mgmt:cluster:{}", c.to_text()),
            Self::ConsoleMgmt(c) => format!("nv-stx-mgmt:console:{}", c.to_text()),
            Self::Recovery(n) => format!("nv-stx-recovery:node:{}", n.to_text()),
        }
    }

    /// Parses a text form; anything else is refused.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] for an unknown form or a malformed ID.
    pub fn parse(s: &str) -> Result<Self, AuthError> {
        let bad = |_| AuthError::InvalidInput;
        if let Some(id) = s.strip_prefix("nv-stx-mgmt:node:") {
            return NodeId::parse_text(id).map(Self::NodeMgmt).map_err(bad);
        }
        if let Some(id) = s.strip_prefix("nv-stx-mgmt:cluster:") {
            return ClusterId::parse_text(id)
                .map(Self::ClusterMgmt)
                .map_err(bad);
        }
        if let Some(id) = s.strip_prefix("nv-stx-mgmt:console:") {
            return ConsoleId::parse_text(id)
                .map(Self::ConsoleMgmt)
                .map_err(bad);
        }
        if let Some(id) = s.strip_prefix("nv-stx-recovery:node:") {
            return NodeId::parse_text(id).map(Self::Recovery).map_err(bad);
        }
        Err(AuthError::InvalidInput)
    }
}

impl fmt::Display for Audience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;

    fn id(n: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = 0x40;
        b[15] = n;
        b
    }

    /// The SEAM-17 §3.1 rule 2 text forms round-trip, and other spellings are refused.
    #[test]
    fn audience_text_forms_round_trip_and_nothing_else_parses() {
        let n = NodeId::from_bytes(id(1)).unwrap();
        let all = [
            Audience::NodeMgmt(n),
            Audience::ClusterMgmt(ClusterId::from_bytes(id(2)).unwrap()),
            Audience::ConsoleMgmt(ConsoleId::from_bytes(id(3)).unwrap()),
            Audience::Recovery(n),
        ];
        let prefixes = [
            "nv-stx-mgmt:node:",
            "nv-stx-mgmt:cluster:",
            "nv-stx-mgmt:console:",
            "nv-stx-recovery:node:",
        ];
        for (a, p) in all.iter().zip(prefixes) {
            let t = a.text();
            assert!(t.starts_with(p), "{t}");
            assert_eq!(Audience::parse(&t), Ok(*a), "{t}");
        }
        // DENY: another scheme, a node ID behind the cluster prefix, an empty ID, a case change
        let node_text = n.to_text();
        for bad in [
            format!("nv-stx-dev:node:{node_text}"),
            format!("nv-stx-mgmt:cluster:{node_text}"),
            "nv-stx-mgmt:node:".to_owned(),
            format!("NV-STX-MGMT:node:{node_text}"),
        ] {
            assert_eq!(Audience::parse(&bad), Err(AuthError::InvalidInput), "{bad}");
        }
    }
}
