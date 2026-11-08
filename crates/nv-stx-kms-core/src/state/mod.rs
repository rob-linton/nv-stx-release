//! The KMS state store (SEAM-22 §3.12; WP-D3-14 task 2): families and key encoding ([`families`]), the DM-CBE/1
//! record codec ([`codec`], [`records`]) and the redb store with its format guard, write API and the
//! [`StateView`](crate::policy::StateView) read snapshot ([`store`]).

pub mod codec;
pub mod families;
pub mod records;
pub mod store;

#[cfg(test)]
mod tests;

pub use store::{
    EntryContext, FormatRefusal, LineageCreate, MetaSealFault, OpenOptions, SekSource, Store,
    StoreError, StoreView, VersionCreate, ViewContext,
};
