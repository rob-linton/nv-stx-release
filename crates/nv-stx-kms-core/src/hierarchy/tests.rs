use super::*;

/// Parses `tests/vectors/kms-kwp-ctx-v1.txt` (written by `tools/fixture-ref/kms_ref.py`).
fn vectors() -> Vec<std::collections::BTreeMap<String, Vec<u8>>> {
    parse_vectors(include_str!("../../tests/vectors/kms-kwp-ctx-v1.txt"))
}

/// Line-format parser: `[name]` sections of `key=hex` lines; a `generation` value is decimal, stored as u32 BE.
fn parse_vectors(text: &str) -> Vec<std::collections::BTreeMap<String, Vec<u8>>> {
    let mut cases = Vec::new();
    let mut cur: Option<std::collections::BTreeMap<String, Vec<u8>>> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if let Some(c) = cur.take() {
                cases.push(c);
            }
            let mut m = std::collections::BTreeMap::new();
            m.insert("name".to_string(), name.as_bytes().to_vec());
            cur = Some(m);
            continue;
        }
        let (k, v) = line.split_once('=').expect("key=value");
        if k == "generation" {
            let g: u32 = v.parse().expect("decimal generation");
            cur.as_mut()
                .expect("section")
                .insert(k.to_string(), g.to_be_bytes().to_vec());
            continue;
        }
        let bytes = (0..v.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&v[i..i + 2], 16).expect("hex"))
            .collect();
        cur.as_mut().expect("section").insert(k.to_string(), bytes);
    }
    cases.extend(cur);
    cases
}

fn key32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32-byte key")
}

/// The field values `kms_ref.py` uses (documented there).
fn reference_contexts() -> Vec<(&'static str, Vec<u8>)> {
    let a = Id16([0xA1; 16]);
    let t = Id16([0xB2; 16]);
    let n = Id16([0xC3; 16]);
    let sek = EscrowContext {
        authority_id: a,
        authority_epoch: 7,
        secret: EscrowSecret::Sek {
            generation: core::num::NonZeroU32::new(5).expect("non-zero"),
        },
        recovery_generation: 3,
    };
    let nsk = EscrowContext {
        secret: EscrowSecret::Nsk {
            tenant_id: t,
            namespace_id: n,
        },
        ..sek
    };
    let canary = EscrowContext {
        secret: EscrowSecret::Canary,
        ..sek
    };
    let seal = SealContext {
        authority_id: a,
        tenant_id: t,
        namespace_id: n,
        hierarchy_id: Id16([0xD4; 16]),
        key_class: 4,
        key_id: Id16([0xE5; 16]),
        key_version: 9,
        recovery_generation: 3,
    };
    let kek = KekWrapContext {
        authority_id: a,
        tenant_id: t,
        namespace_id: n,
        security_domain_id: Id16([0xF6; 16]),
        purpose: 0x0102,
        kek_key_id: Id16([0x17; 16]),
        kek_version: 11,
        nrk_version: 2,
    };
    let wk = WorkingKeyWrapContext {
        authority_id: a,
        tenant_id: t,
        namespace_id: n,
        security_domain_id: Id16([0xF6; 16]),
        purpose: 0x0102,
        working_key_id: Id16([0x28; 16]),
        working_version: 13,
        kek_key_id: Id16([0x17; 16]),
        kek_version: 11,
    };
    vec![
        ("escrow-sek", sek.encode()),
        ("escrow-nsk", nsk.encode()),
        ("escrow-canary", canary.encode()),
        ("seal", seal.encode()),
        ("kek-wrap", kek.encode()),
        ("working-key-wrap", wk.encode()),
        ("store-value", reference_store_value().encode()),
        (
            "backup-section",
            BackupSectionContext {
                authority_id: a,
                backup_id: Id16([0x39; 16]),
                section_kind: 2,
                tenant_id: t,
                namespace_id: n,
                recovery_generation: 3,
            }
            .encode(),
        ),
        (
            "tpm-bundle",
            SealedBundleContext {
                authority_id: a,
                member_id: Id16([0x4A; 16]),
                node_id: Id16([0x5B; 16]),
                recovery_generation: 3,
                sek_generation: 5,
            }
            .encode(),
        ),
    ]
}

/// The StoreValueContext `kms_ref.py` uses: family 0x15, struct 0x2205, schema 1,
/// storage key hash SHA-256("kms_ref storage key").
fn reference_store_value() -> StoreValueContext {
    let mut skh = [0u8; 32];
    skh.copy_from_slice(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b"kms_ref storage key").as_ref(),
    );
    StoreValueContext {
        authority_id: Id16([0xA1; 16]),
        family: 0x15,
        storage_key_sha256: skh,
        record_struct_code: 0x2205,
        record_schema_version: 1,
    }
}

#[test]
fn kms_store_gcm_v1_matches_reference() {
    let cases = parse_vectors(include_str!("../../tests/vectors/kms-store-gcm-v1.txt"));
    assert_eq!(cases.len(), 3);
    let ctx = reference_store_value();
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xA0 + i as u8);
    for c in &cases {
        assert_eq!(c["context"], ctx.encode(), "context bytes agree");
        let sek = key32(&c["sek"]);
        let generation = u32::from_be_bytes(c["generation"].as_slice().try_into().expect("u32"));
        // The Rust seal with the reference's fixed salt/nonce equals the reference value byte for byte.
        let ours = store_seal_with(
            &sek,
            generation,
            &ctx.encode(),
            &c["plaintext"],
            salt,
            nonce,
        )
        .expect("seal");
        assert_eq!(ours, c["sealed"]);
        // The Rust open recovers the reference plaintext.
        let opened =
            store_open(|g| (g == generation).then_some(&sek), &ctx, &c["sealed"]).expect("open");
        assert_eq!(opened.as_slice(), c["plaintext"].as_slice());
        // DENY twin: a tampered tag fails.
        let mut bad = c["sealed"].clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        assert_eq!(
            store_open(|g| (g == generation).then_some(&sek), &ctx, &bad).map(|_| ()),
            Err(StoreGcmError::OpenFailed)
        );
    }
}

#[test]
fn aad_ignoring_store_seal_would_be_caught() {
    // Falsification of the CT-KMS-05 store-gcm flips: with an empty AAD/info the value opens under any context;
    // bound to the context it does not.
    let sek = [3u8; 32];
    let a = reference_store_value().encode();
    let mut b = a.clone();
    if let Some(x) = b.last_mut() {
        *x ^= 1;
    }
    let loose = store_seal_with(&sek, 1, &[], b"v", [0; 16], [0; 12]).expect("seal");
    assert!(store_open_raw(|_| Some(&sek), &[], &loose).is_ok());
    let bound = store_seal_with(&sek, 1, &a, b"v", [0; 16], [0; 12]).expect("seal");
    assert!(store_open_raw(|_| Some(&sek), &a, &bound).is_ok());
    assert_eq!(
        store_open_raw(|_| Some(&sek), &b, &bound).map(|_| ()),
        Err(StoreGcmError::OpenFailed)
    );
}

#[test]
fn kms_kwp_ctx_v1_matches_reference() {
    let cases = vectors();
    let ours = reference_contexts();
    assert_eq!(cases.len(), ours.len(), "one vector per reference context");
    for (case, (name, ctx)) in cases.iter().zip(ours) {
        assert_eq!(case["name"], name.as_bytes());
        // Independent encodings of the same field values agree byte for byte.
        assert_eq!(case["context"], ctx, "{name}: context bytes");
        let wk = key32(&case["wrapping_key"]);
        let key = &case["key"];
        // KWP is deterministic: the Rust wrap equals the reference wrap.
        assert_eq!(
            wrap_raw(&wk, &ctx, key).expect("wrap"),
            case["wrapped"],
            "{name}: wrapped"
        );
        assert_eq!(
            unwrap_raw(&wk, &ctx, &case["wrapped"])
                .expect("unwrap")
                .as_slice(),
            key.as_slice()
        );
        assert_eq!(
            commitment_raw(key, &ctx).as_slice(),
            case["commitment"].as_slice(),
            "{name}: commitment"
        );
        // DENY twin: a tampered reference ciphertext fails.
        let mut bad = case["wrapped"].clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        assert_eq!(
            unwrap_raw(&wk, &ctx, &bad).map(|_| ()),
            Err(HierarchyError::UnwrapFailed)
        );
    }
}

#[test]
fn context_ignoring_construction_would_be_caught() {
    // Falsification of CT-KMS-05: a construction that ignores the context (empty info) unwraps under any
    // context, which the field-flip tests would then report. Shown here on the raw path.
    let wk = [7u8; 32];
    let ctx_a = reference_contexts().remove(0).1;
    let mut ctx_b = ctx_a.clone();
    if let Some(b) = ctx_b.last_mut() {
        *b ^= 1;
    }
    let ignoring = wrap_raw(&wk, &[], &[9u8; 32]).expect("wrap");
    assert!(unwrap_raw(&wk, &[], &ignoring).is_ok());
    let bound = wrap_raw(&wk, &ctx_a, &[9u8; 32]).expect("wrap");
    assert!(unwrap_raw(&wk, &ctx_a, &bound).is_ok());
    assert_eq!(
        unwrap_raw(&wk, &ctx_b, &bound).map(|_| ()),
        Err(HierarchyError::UnwrapFailed)
    );
}
