//! S4.3 PR-B: [`write_superseding`] over the publication tests' metadata double.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use nv_stx_metadata::authority::ScopePurpose;
use nv_stx_types::context::RequestContext;

use crate::pipeline::publication::publish;
use crate::pipeline::publication::tests::{Case, KEY, Mem, block_on, bucket_ctx, context, read};

/// The one record of the 5-byte case of generation `g` (the publication tests' numbering).
fn record_of(g: u8) -> RecordId {
    RecordId::from_bytes([0x80 + ((g & 0x0F) << 3); 16]).unwrap()
}

fn object_io(ctx: &RequestContext) -> MetadataScope {
    MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap()
}

fn dir(r: RecordId) -> RecordDirectoryKey {
    RecordDirectoryKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        record: r,
    }
}

/// A row of record `r` under key ID `[0x0D; 16]` version 2.
fn row(r: RecordId, live_generation: u64) -> RewrapRow {
    let mut key_ref = vec![0x11u8; 96];
    key_ref[72..88].copy_from_slice(&[0x0D; 16]);
    key_ref[88..96].copy_from_slice(&2u64.to_be_bytes());
    RewrapRow {
        record: r,
        live_generation,
        row: SupersedingEnvelope {
            key_context: vec![0x4B; 40],
            wrapped_dek_value: vec![0x77; 72],
            key_ref,
            commit_ts: 0,
            at_ms: 1,
        },
    }
}

fn row_key(r: RecordId) -> SupersedingEnvelopeKey {
    SupersedingEnvelopeKey {
        record: r,
        key_id: [0x0D; 16],
        key_version: 2,
    }
}

fn write(md: &Mem, ctx: &RequestContext, rows: &[RewrapRow]) -> Result<RewrapWritten, NvStxError> {
    let mint = || Ok(CommitId::from_bytes([0xD1; 16]).unwrap());
    block_on(write_superseding(
        md,
        &object_io(ctx),
        bucket_ctx().bucket,
        &ObjectKey::from_wire_bytes(KEY).unwrap(),
        rows,
        mint,
    ))
}

/// ALLOW (SEAM-04 OD-PF-18 (b)): a row for a live, `PROTECTED` record at the `live_generation` read is written, with
/// the transaction's start timestamp as its `commit_ts`, under a standalone marker. DENY (SEAM-04 OD-PF-18, CT-PF-45):
/// a second write of the same key writes nothing (insert-only, the first row kept); a row read at another
/// `live_generation`, or for a record with no directory entry, is not written; an empty or 65-row batch is refused.
#[test]
fn a_row_is_written_once_and_only_for_the_live_record_it_was_read_under() {
    let ctx = context();
    let md = Mem::default();
    let case = Case::new(0x31, 0x71, &[5]);
    block_on(publish(&md, &case.req(&ctx))).unwrap();
    let r = record_of(0x31);
    let entry = read::<RecordDirectoryEntry>(&md, &ctx, &dir(r))
        .unwrap()
        .record;
    let live = entry.live_generation;
    // DENY: another live_generation, and a record with no entry
    let stale = write(&md, &ctx, &[row(r, live + 1), row(record_of(0x32), live)]).unwrap();
    assert_eq!(
        stale,
        RewrapWritten {
            written: 0,
            present: 0,
            stale: 2
        }
    );
    assert!(read::<SupersedingEnvelope>(&md, &ctx, &row_key(r)).is_none());
    // ALLOW
    let markers = md.0.lock().unwrap().markers.len();
    let done = write(&md, &ctx, &[row(r, live)]).unwrap();
    assert_eq!(
        done,
        RewrapWritten {
            written: 1,
            present: 0,
            stale: 0
        }
    );
    let stored = read::<SupersedingEnvelope>(&md, &ctx, &row_key(r))
        .unwrap()
        .record;
    assert_ne!(stored.commit_ts, 0, "the transaction's start timestamp");
    assert_eq!(stored.key_context, vec![0x4B; 40]);
    assert_eq!(
        md.0.lock().unwrap().markers.len(),
        markers + 1,
        "one commit"
    );
    // DENY: insert-only, the stored row is kept
    let mut other = row(r, live);
    other.row.wrapped_dek_value = vec![0x55; 72];
    let again = write(&md, &ctx, &[other]).unwrap();
    assert_eq!(
        again,
        RewrapWritten {
            written: 0,
            present: 1,
            stale: 0
        }
    );
    assert_eq!(
        read::<SupersedingEnvelope>(&md, &ctx, &row_key(r))
            .unwrap()
            .record,
        stored
    );
    // DENY: batch bounds
    assert!(write(&md, &ctx, &[]).is_err());
    let many: Vec<_> = (0..=REWRAP_BATCH).map(|_| row(r, live)).collect();
    assert!(write(&md, &ctx, &many).is_err());
}
