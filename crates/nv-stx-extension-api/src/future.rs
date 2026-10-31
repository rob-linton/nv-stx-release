//! Reserved future provider families FP-01..FP-04 (SEAM-16 §3.20.2).
//!
//! Reserved during M0/M1: they add no kernel service, and every method reports `EXT_UNSUPPORTED` until its stage
//! (MVP §20 L1546, L1552).

use crate::errors::ExtError;

/// Placeholder result of a reserved `describe()`; never constructed until the family's stage.
#[derive(Debug)]
pub enum Reserved {}

/// FP-01 service-operation provider (reserved).
pub trait ServiceOperationProvider {
    /// Reserved; always `EXT_UNSUPPORTED`.
    fn describe(&self) -> Result<Reserved, ExtError> {
        Err(ExtError::Unsupported)
    }
}

/// FP-02 derived-index provider (reserved).
pub trait DerivedIndexProvider {
    /// Reserved; always `EXT_UNSUPPORTED`.
    fn describe(&self) -> Result<Reserved, ExtError> {
        Err(ExtError::Unsupported)
    }
}

/// FP-02 retrieval pipeline (reserved).
pub trait RetrievalPipeline {
    /// Reserved; always `EXT_UNSUPPORTED`.
    fn describe(&self) -> Result<Reserved, ExtError> {
        Err(ExtError::Unsupported)
    }
}

/// FP-03 context-cache provider (reserved).
pub trait ContextCacheProvider {
    /// Reserved; always `EXT_UNSUPPORTED`.
    fn describe(&self) -> Result<Reserved, ExtError> {
        Err(ExtError::Unsupported)
    }
}

/// FP-04 dataset-preparation provider (reserved).
pub trait DatasetPreparationProvider {
    /// Reserved; always `EXT_UNSUPPORTED`.
    fn describe(&self) -> Result<Reserved, ExtError> {
        Err(ExtError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Any;
    impl ServiceOperationProvider for Any {}
    impl DerivedIndexProvider for Any {}
    impl RetrievalPipeline for Any {}
    impl ContextCacheProvider for Any {}
    impl DatasetPreparationProvider for Any {}

    #[test]
    fn ct_ext_61_reserved_methods_unsupported() {
        let a = Any;
        assert_eq!(
            ServiceOperationProvider::describe(&a).err(),
            Some(ExtError::Unsupported)
        );
        assert_eq!(
            DerivedIndexProvider::describe(&a).err(),
            Some(ExtError::Unsupported)
        );
        assert_eq!(
            RetrievalPipeline::describe(&a).err(),
            Some(ExtError::Unsupported)
        );
        assert_eq!(
            ContextCacheProvider::describe(&a).err(),
            Some(ExtError::Unsupported)
        );
        assert_eq!(
            DatasetPreparationProvider::describe(&a).err(),
            Some(ExtError::Unsupported)
        );
    }
}
