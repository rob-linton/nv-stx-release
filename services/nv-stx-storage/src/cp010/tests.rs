//! S4.8 task 3: storage's CP-010 wiring off any pool: the codec's encode and decode (the oracle for the bytes is CP-010's
//! own frame form and lz4_flex's block form, decoded back to the test's bytes), the store registry, and [`codec_for`]'s
//! refusals on kernel-minted contexts.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::exec::audit_sealer::run_tests::{ctx_for_transforms, tid};
use nv_stx_cp_014_xfs_store::store::BaselineRepr;
use nv_stx_types::context::BucketEncryptionSummary;
use nv_stx_types::profile::{CodecSelection, ProviderRef};
use nv_stx_types::repr;
use nv_stx_types::scope::NamespaceScope;

fn tag(version: u16) -> ReprTag {
    ReprTag {
        code: COMPRESSION_LZ4,
        version,
    }
}

fn text(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

/// A pseudo-random body no LZ4 form shrinks (xorshift64).
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// ALLOW: a compressible 1 MiB record encodes to an LZ4 v3 frame (magic, FLG 0x7C, BD 0x40: SEAM-02 §3.11's fixed
/// descriptor) strictly shorter than its input, and decodes back to exactly the input. The codec's tag is the built-in
/// one. An incompressible record answers `Incompressible` (written raw).
#[test]
fn s48_the_codec_writes_lz4_v3_frames_and_reads_them_back() {
    let c = Cp010Codec;
    assert_eq!(c.tag(), BUILTIN_CP010_CODEC);
    assert_eq!(c.tag(), tag(3));
    let plain = text(1 << 20);
    let Encoded::Compressed(z) = c.encode(&plain).unwrap() else {
        panic!("text compresses");
    };
    assert!(z.len() < plain.len() / 10, "{} bytes", z.len());
    assert_eq!(&z[..6], &[0x04, 0x22, 0x4d, 0x18, 0x7c, 0x40]);
    let mut out = vec![0u8; plain.len()];
    c.decode(tag(3), &z, &mut out).unwrap();
    assert!(out == plain);
    assert_eq!(c.encode(&noise(64 << 10)).unwrap(), Encoded::Incompressible);
}

/// ALLOW: the decoder reads the other two registered forms too: v1 (LZ4 block) and v2 (frame without checksums),
/// each from CP-010's encoder in that form.
#[test]
fn s48_the_decoder_reads_lz4_v1_and_v2() {
    let plain = text(100_000);
    let nv_stx_cp_010_compression::Encoded::Compressed(v1) =
        SoftwareCodec.encode(Lz4Form::Block, &plain).unwrap()
    else {
        panic!("text compresses");
    };
    let nv_stx_cp_010_compression::Encoded::Compressed(v2) = SoftwareCodec
        .encode(
            Lz4Form::Frame(nv_stx_cp_010_compression::FrameChecks::None),
            &plain,
        )
        .unwrap()
    else {
        panic!("text compresses");
    };
    for (version, z) in [(1, v1), (2, v2)] {
        let mut out = vec![0u8; plain.len()];
        Cp010Codec.decode(tag(version), &z, &mut out).unwrap();
        assert!(out == plain, "v{version}");
    }
}

/// DENY (SEAM-05 INV-IO-12): a v3 frame cut short, one with a flipped payload byte (its content checksum fails), one
/// decoded into a buffer one byte shorter or longer than its content, and a frame named by another version (v2's
/// descriptor differs) are each `Malformed`, never bytes; an unregistered version or another codec is `Unsupported`.
#[test]
fn s48_the_decoder_refuses_what_does_not_decode_exactly() {
    let plain = text(200_000);
    let Encoded::Compressed(z) = Cp010Codec.encode(&plain).unwrap() else {
        panic!("text compresses");
    };
    let mut flipped = z.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x40;
    let n = plain.len();
    for (what, bytes, version, len) in [
        ("truncated", z[..z.len() - 9].to_vec(), 3, n),
        ("flipped", flipped, 3, n),
        ("short buffer", z.clone(), 3, n - 1),
        ("long buffer", z.clone(), 3, n + 1),
        ("named as v2", z.clone(), 2, n),
        ("named as v1", z.clone(), 1, n),
    ] {
        let mut out = vec![0u8; len];
        assert_eq!(
            Cp010Codec.decode(tag(version), &bytes, &mut out),
            Err(CodecError::Malformed),
            "{what}"
        );
    }
    for t in [
        tag(0),
        tag(4),
        ReprTag {
            code: repr::COMPRESSION_NONE,
            version: 1,
        },
    ] {
        let mut out = vec![0u8; n];
        assert_eq!(
            Cp010Codec.decode(t, &z, &mut out),
            Err(CodecError::Unsupported),
            "{t:?}"
        );
    }
}

/// SEAM-04 INV-PF-04: the `provider-cp-010` registry adds exactly `lz4` versions 1 to 3 to its inner registry: version 0
/// and 4, an unregistered codec, and lz4 named in another field stay unsupported; the inner registry's codes still are.
#[test]
fn s48_the_store_registry_adds_exactly_lz4_v1_to_v3() {
    let r = Cp010Repr(BaselineRepr);
    for v in 1..=3 {
        assert!(
            r.accepts(ReprField::Compression, COMPRESSION_LZ4, v),
            "v{v}"
        );
    }
    assert!(!r.accepts(ReprField::Compression, COMPRESSION_LZ4, 0));
    assert!(!r.accepts(ReprField::Compression, COMPRESSION_LZ4, 4));
    assert!(!r.accepts(ReprField::Compression, 0x0180, 1));
    assert!(!r.accepts(ReprField::Encryption, COMPRESSION_LZ4, 3));
    assert!(r.accepts(ReprField::Compression, repr::COMPRESSION_NONE, 1));
    assert!(r.accepts(ReprField::Encryption, repr::ENCRYPTION_NONE, 1));
    assert!(!BaselineRepr.accepts(ReprField::Compression, COMPRESSION_LZ4, 3));
}

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

fn ctx(
    mode: EncryptionSummary,
    compression: Selection<CodecSelection>,
) -> Arc<nv_stx_types::context::RequestContext> {
    ctx_for_transforms(
        scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode,
            security_domain: tid(0x0F),
        },
        1,
        compression,
    )
}

fn builtin() -> Selection<CodecSelection> {
    Selection::Selected(CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap())
}

/// DENY (SEAM-05 INV-IO-09, SEAM-16 INV-EXT-39): [`codec_for`] refuses `ERR_UNSUPPORTED`, before any byte, a selection
/// naming another provider release or another lz4 version, compression together with encryption, an UploadPart, and an
/// EC layout. ALLOW: the built-in selection on a whole PUT gets the codec; a bucket that selects no compression gets
/// none (the raw path, default off).
#[test]
fn s48_codec_for_serves_only_the_built_in_whole_put() {
    let none = EncryptionSummary::None;
    let other_release = ProviderRef {
        release: tid(0x33),
        ..BUILTIN_CP010_PROVIDER
    };
    let encrypted = EncryptionSummary::encrypted(ReprTag {
        code: repr::ENCRYPTION_AES_256_GCM,
        version: 1,
    })
    .unwrap();
    let denied = [
        (
            "another release",
            ctx(
                none,
                Selection::Selected(
                    CodecSelection::new(other_release, BUILTIN_CP010_CODEC).unwrap(),
                ),
            ),
            false,
            false,
        ),
        (
            "another lz4 version",
            ctx(
                none,
                Selection::Selected(CodecSelection::new(BUILTIN_CP010_PROVIDER, tag(1)).unwrap()),
            ),
            false,
            false,
        ),
        ("with encryption", ctx(encrypted, builtin()), false, false),
        ("an UploadPart", ctx(none, builtin()), true, false),
        ("an EC layout", ctx(none, builtin()), false, true),
    ];
    for (what, c, part, ec) in denied {
        let e = codec_for(&c, part, ec).err().expect(what);
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{what}");
    }
    let codec = codec_for(&ctx(none, builtin()), false, false)
        .unwrap()
        .expect("the built-in selection gets the codec");
    assert_eq!(codec.tag(), BUILTIN_CP010_CODEC);
    assert!(
        codec_for(&ctx(none, Selection::None), false, true)
            .unwrap()
            .is_none()
    );
}
