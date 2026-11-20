//! S4.6 tagging slice 2 over the publication tests' in-memory `MetadataAuthority` double: a PUT is published through the
//! real `publish`, then its tag set is written.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_types::Cbe;

use crate::pipeline::publication::publish;
use crate::pipeline::publication::tests::{Case, KEY, Mem, block_on, bucket_ctx, context, read};

const GEN_A: u8 = 0x31;
const GEN_B: u8 = 0x32;

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

fn seed_bucket(md: &Mem, ctx: &RequestContext) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn put(md: &Mem, ctx: &RequestContext, g: u8, c: u8) {
    block_on(publish(md, &Case::new(g, c, &[5]).req(ctx))).unwrap();
}

fn pairs(p: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    p.iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

fn write(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    tags: &[(Vec<u8>, Vec<u8>)],
) -> Result<TagsOutcome, NvStxError> {
    // storage mints a fresh CommitId per write; so does each call here (a reused one collides on its marker)
    static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x80);
    let c = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(write_tags(
        md,
        &TagsRequest {
            ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(g),
            commit_id: CommitId::from_bytes([c; 16]).unwrap(),
            tags,
        },
    ))
}

fn stored(md: &Mem, ctx: &RequestContext, g: u8) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    read::<ObjectTags>(
        md,
        ctx,
        &ObjectTagsKey {
            bucket: bucket_ctx().bucket,
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: generation(g),
        },
    )
    .map(|t| t.record.pairs())
}

fn rows(md: &Mem) -> usize {
    md.0.lock().unwrap().rows.len()
}

/// ALLOW: PutObjectTagging writes the current version's set, a second one replaces it, an empty one removes it, and
/// DeleteObjectTagging of a version with no set commits and writes nothing more. The version itself is untouched.
#[test]
fn a_tag_write_replaces_or_removes_the_current_versions_set() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx);
    put(&md, &ctx, GEN_A, 0x41);
    let out = write(&md, &ctx, GEN_A, &pairs(&[("env", "prod")])).unwrap();
    assert_eq!(out.generation, generation(GEN_A));
    assert_eq!(stored(&md, &ctx, GEN_A), Some(pairs(&[("env", "prod")])));
    write(&md, &ctx, GEN_A, &pairs(&[("a", "1"), ("b", "")])).unwrap();
    assert_eq!(
        stored(&md, &ctx, GEN_A),
        Some(pairs(&[("a", "1"), ("b", "")]))
    );
    write(&md, &ctx, GEN_A, &[]).unwrap();
    assert_eq!(stored(&md, &ctx, GEN_A), None);
    let before = rows(&md);
    write(&md, &ctx, GEN_A, &[]).unwrap();
    assert_eq!(stored(&md, &ctx, GEN_A), None);
    // the commit marker is the only row a no-op removal adds
    assert!(rows(&md) <= before + 1);
    assert!(
        read::<ObjectVersion>(
            &md,
            &ctx,
            &ObjectVersionKey {
                bucket: bucket_ctx().bucket,
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                generation: generation(GEN_A),
            }
        )
        .is_some()
    );
}

/// DENY: a version that is no longer current (a PUT overwrote it) is IO_PUBLISH_CONFLICT; a key with no head is
/// IO_NOT_FOUND; a request naming another bucket than its context's is concealed; a set outside S3's rule (11 tags,
/// keys out of order, a duplicate) is refused by the body codec. None of them changes the stored set.
#[test]
fn a_tag_write_lands_only_on_the_resolved_current_version_and_within_the_rule() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx);
    // no head yet
    assert_eq!(
        write(&md, &ctx, GEN_A, &pairs(&[("env", "prod")]))
            .unwrap_err()
            .code(),
        io::IO_NOT_FOUND
    );
    put(&md, &ctx, GEN_A, 0x41);
    write(&md, &ctx, GEN_A, &pairs(&[("env", "prod")])).unwrap();
    put(&md, &ctx, GEN_B, 0x42);
    // GEN_A is no longer current: the write is refused, and neither version gains a set
    assert_eq!(
        write(&md, &ctx, GEN_A, &pairs(&[("env", "dev")]))
            .unwrap_err()
            .code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert_eq!(stored(&md, &ctx, GEN_A), Some(pairs(&[("env", "prod")])));
    assert_eq!(stored(&md, &ctx, GEN_B), None);
    // another bucket than the context's
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let other = block_on(write_tags(
        &md,
        &TagsRequest {
            ctx: &ctx,
            bucket: BucketId::from_bytes([0x99; 16]).unwrap(),
            key: &key,
            generation: generation(GEN_B),
            commit_id: CommitId::from_bytes([0xEE; 16]).unwrap(),
            tags: &pairs(&[("env", "prod")]),
        },
    ));
    assert_eq!(other.unwrap_err().code(), err::ERR_CONCEALED_NOT_FOUND);
    // outside the tag-set rule
    let eleven: Vec<(Vec<u8>, Vec<u8>)> = (0..11)
        .map(|i| (format!("k{i:02}").into_bytes(), Vec::new()))
        .collect();
    for bad in [
        eleven,
        pairs(&[("b", ""), ("a", "")]),
        pairs(&[("a", "1"), ("a", "2")]),
    ] {
        assert!(write(&md, &ctx, GEN_B, &bad).is_err());
        assert_eq!(stored(&md, &ctx, GEN_B), None);
    }
    // ALLOW, same fixture: the current version takes a set
    write(&md, &ctx, GEN_B, &pairs(&[("env", "dev")])).unwrap();
    assert_eq!(stored(&md, &ctx, GEN_B), Some(pairs(&[("env", "dev")])));
}
