//! The KMS state store (SEAM-22 §3.12; WP-D3-14 task 2): families and key encoding ([`families`]), the DM-CBE/1
//! record codec ([`codec`], [`records`]), the AuSK record, signer and Meta signature ([`ausk`]) and the redb store
//! with its format guard, write API and the [`StateView`](crate::policy::StateView) read snapshot ([`store`]).

pub mod ausk;
pub mod codec;
pub mod families;
pub mod records;
pub mod store;

#[cfg(test)]
mod tests;

pub use ausk::{AuskRecord, AuskSigner, AuthoritySigner, MetaSigFault, SignerError};
pub use store::{
    BackupSnapshot, EntryContext, FormatRefusal, LineageCreate, NamespaceSnapshot, OpenOptions,
    SekSource, Store, StoreError, StoreView, VersionCreate, ViewContext, destroy_commitment,
    with_current_sek, with_sek_generation,
};
