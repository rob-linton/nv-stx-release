//! Principal and authority types (SEAM-02 §3.6). So far: `CredentialRef`. SEAM-14 owns what a credential
//! authenticates and when its generation advances.

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::generation::CredentialGeneration;
use crate::id::CredentialId;

/// The credential a principal authenticated with: the credential's ID and the generation it was checked at
/// (SEAM-02 §3.6 `PrincipalContext.credential`). DM-CBE: the 16 ID bytes then the generation u64, 24 bytes, no struct
/// header (an embedded value, §3.13 `principal` row, §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CredentialRef {
    /// The credential (kind `cr`, 0x0018).
    pub id: CredentialId,
    /// The credential generation at authentication (SEAM-02 §3.8).
    pub generation: CredentialGeneration,
}

impl Cbe for CredentialRef {
    fn encode(&self, w: &mut Writer) {
        self.id.encode(w);
        self.generation.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            id: CredentialId::decode(r)?,
            generation: CredentialGeneration::decode(r)?,
        })
    }
}
