//! SEAM-03 §3.6.1 (S4.10a): the BucketEncryptionProfile `0xC1` value, keyed `(bucket_id)`. The body is SEAM-02's
//! `BucketEncryptionProfile` in its DM-CBE bytes (struct code `0x0204` v1, SEAM-02 §3.10 and §3.16a), stored as the
//! owning seam's canonical bytes: `schema_id` 0x0201 has SEAM-02's number in its high byte (the §3.5 allocation rule).
//! The record's codec is [`nv_stx_types::Cbe`]; its `Record` impl is in [`crate::authority`].
//!
//! It is written once, in the bucket-create transaction with the BucketNameCatalog `0x02` and the BucketRecord `0x03`
//! (insert-if-absent), and never updated (SEAM-02 INV-DM-13). Mode `none` is a row too. The body's `bucket` is its key's
//! and its `owner` the value header's owner stamp; a row that names another is refused on read.

/// `schema_id` of the BucketEncryptionProfile body (SEAM-02's high byte, 0x02).
pub const BUCKET_ENCRYPTION_PROFILE_SCHEMA_ID: u16 = 0x0201;
/// `schema_version` of the BucketEncryptionProfile body: the DM-CBE struct version.
pub const BUCKET_ENCRYPTION_PROFILE_SCHEMA_VERSION: u16 =
    nv_stx_types::profile::BUCKET_ENCRYPTION_PROFILE_VERSION;
