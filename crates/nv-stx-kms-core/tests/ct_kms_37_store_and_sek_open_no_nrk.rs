//! CT-KMS-37 (unit, WP-M0-16 task 2b): a copy of the state store plus the SEK (a test hook) cannot open any namespace
//! root key (NRK) without the namespace escrow and ARR (SEAM-22 INV-KMS-36; namespace independence INV-KMS-04).
//!
//! Fixture shaped like genesis, every key random per run (no key is written anywhere): ARR, SEK generation 1, and for
//! namespaces A and B an NSK and an NRK. The state store image holds, encrypted with `kms-store-gcm-v1` under the SEK,
//! the ARR-wrapped NSK escrows (family 0x15) and the NSK-sealed NRKs. The attacker holds the whole image and the SEK.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_core::hierarchy::{
    EscrowContext, EscrowSecret, HierarchyError, Id16, SealContext, StoreValueContext,
    kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap, store_open, store_seal,
};

const AUTH: Id16 = Id16([0xA0; 16]);
const NRK_CLASS: u16 = 2;

fn random32(rng: &SystemRandom) -> [u8; 32] {
    let mut k = [0u8; 32];
    rng.fill(&mut k).unwrap();
    k
}

struct Ns {
    tenant: Id16,
    namespace: Id16,
    nrk_id: Id16,
}

impl Ns {
    fn escrow_ctx(&self) -> EscrowContext {
        EscrowContext {
            authority_id: AUTH,
            authority_epoch: 1,
            secret: EscrowSecret::Nsk {
                tenant_id: self.tenant,
                namespace_id: self.namespace,
            },
            recovery_generation: 1,
        }
    }
    fn seal_ctx(&self) -> SealContext {
        SealContext {
            authority_id: AUTH,
            tenant_id: self.tenant,
            namespace_id: self.namespace,
            hierarchy_id: Id16([0x01; 16]),
            key_class: NRK_CLASS,
            key_id: self.nrk_id,
            key_version: 1,
            recovery_generation: 1,
        }
    }
}

fn store_ctx(family: u8, key_tag: u8, struct_code: u16) -> StoreValueContext {
    StoreValueContext {
        authority_id: AUTH,
        family,
        storage_key_sha256: [key_tag; 32],
        record_struct_code: struct_code,
        record_schema_version: 1,
    }
}

struct Fixture {
    arr: [u8; 32],
    sek: [u8; 32],
    nrk: [[u8; 32]; 2],
    ns: [Ns; 2],
    /// The persisted state store image: (store context, kms-store-gcm-v1 value) per storage key.
    store: BTreeMap<&'static str, (StoreValueContext, Vec<u8>)>,
}

fn genesis() -> Fixture {
    let rng = SystemRandom::new();
    let arr = random32(&rng);
    let sek = random32(&rng);
    let mut nsk = [random32(&rng), random32(&rng)];
    let nrk = [random32(&rng), random32(&rng)];
    let ns = [
        Ns {
            tenant: Id16([0x11; 16]),
            namespace: Id16([0x21; 16]),
            nrk_id: Id16([0x31; 16]),
        },
        Ns {
            tenant: Id16([0x12; 16]),
            namespace: Id16([0x22; 16]),
            nrk_id: Id16([0x32; 16]),
        },
    ];
    let mut store = BTreeMap::new();
    for (i, (name_escrow, name_root)) in [("escrow/A", "root/A"), ("escrow/B", "root/B")]
        .into_iter()
        .enumerate()
    {
        let escrow = kwp_ctx_v1_wrap(&arr, &ns[i].escrow_ctx(), &nsk[i]).unwrap();
        let sealed_nrk = kwp_ctx_v1_wrap(&nsk[i], &ns[i].seal_ctx(), &nrk[i]).unwrap();
        let ce = store_ctx(0x15, i as u8 + 1, 0x2205);
        let cr = store_ctx(0x12, i as u8 + 0x10, 0x2212);
        store.insert(
            name_escrow,
            (ce, store_seal(&sek, 1, &ce, &escrow, &rng).unwrap()),
        );
        store.insert(
            name_root,
            (cr, store_seal(&sek, 1, &cr, &sealed_nrk, &rng).unwrap()),
        );
    }
    // NSKs exist only in memory of unsealed members: zeroized here and never persisted; the fixture keeps none.
    zeroize::Zeroize::zeroize(&mut nsk);
    Fixture {
        arr,
        sek,
        nrk,
        ns,
        store,
    }
}

/// Opens every store value with the SEK, as an attacker holding the store and the SEK can.
fn open_all(f: &Fixture) -> BTreeMap<&'static str, Vec<u8>> {
    f.store
        .iter()
        .map(|(k, (ctx, v))| {
            (
                *k,
                store_open(|g| (g == 1).then_some(&f.sek), ctx, v)
                    .unwrap()
                    .to_vec(),
            )
        })
        .collect()
}

#[test]
fn ct_kms_37_store_plus_sek_opens_no_nrk() {
    let f = genesis();
    let plain = open_all(&f);
    assert_eq!(
        plain.len(),
        4,
        "the attacker can open every store value with the SEK"
    );
    let zero = [0u8; 32];
    for (i, root) in ["root/A", "root/B"].into_iter().enumerate() {
        let sealed = &plain[root];
        // DENY: the sealed NRK does not open under the SEK, a zero key or ARR used as the seal key.
        for (what, k) in [
            ("SEK", &f.sek),
            ("zero key", &zero),
            ("ARR directly", &f.arr),
        ] {
            assert_eq!(
                kwp_ctx_v1_unwrap(k, &f.ns[i].seal_ctx(), sealed).map(|_| ()),
                Err(HierarchyError::UnwrapFailed),
                "{root} opened with {what}"
            );
        }
        // DENY: the escrow does not yield the NSK under the SEK (ARR absent).
        let escrow = &plain[if i == 0 { "escrow/A" } else { "escrow/B" }];
        assert_eq!(
            kwp_ctx_v1_unwrap(&f.sek, &f.ns[i].escrow_ctx(), escrow).map(|_| ()),
            Err(HierarchyError::UnwrapFailed),
            "escrow opened without ARR"
        );
        // The NRK bytes appear nowhere in the opened store image.
        for v in plain.values() {
            assert!(
                !v.windows(32).any(|w| w == f.nrk[i]),
                "{root} NRK visible in the store image"
            );
        }
    }
}

#[test]
fn ct_kms_37_escrow_and_arr_restore_exactly_their_own_namespace() {
    let f = genesis();
    let plain = open_all(&f);
    // PRESERVE: with ARR (from k officer shares) the escrow yields NSK_A, which opens NRK_A.
    let nsk_a = kwp_ctx_v1_unwrap(&f.arr, &f.ns[0].escrow_ctx(), &plain["escrow/A"]).unwrap();
    let nsk_a: [u8; 32] = nsk_a.as_slice().try_into().unwrap();
    let nrk_a = kwp_ctx_v1_unwrap(&nsk_a, &f.ns[0].seal_ctx(), &plain["root/A"]).unwrap();
    assert_eq!(nrk_a.as_slice(), &f.nrk[0]);
    // DENY (INV-KMS-04): NSK_A does not open namespace B's root, under B's context or A's.
    for ctx in [f.ns[1].seal_ctx(), f.ns[0].seal_ctx()] {
        assert_eq!(
            kwp_ctx_v1_unwrap(&nsk_a, &ctx, &plain["root/B"]).map(|_| ()),
            Err(HierarchyError::UnwrapFailed)
        );
    }
    // DENY: A's escrow context does not open B's escrow even with ARR (escrows are namespace-bound).
    assert_eq!(
        kwp_ctx_v1_unwrap(&f.arr, &f.ns[0].escrow_ctx(), &plain["escrow/B"]).map(|_| ()),
        Err(HierarchyError::UnwrapFailed)
    );
    // PRESERVE: B's own escrow and context restore NRK_B.
    let nsk_b = kwp_ctx_v1_unwrap(&f.arr, &f.ns[1].escrow_ctx(), &plain["escrow/B"]).unwrap();
    let nsk_b: [u8; 32] = nsk_b.as_slice().try_into().unwrap();
    assert_eq!(
        kwp_ctx_v1_unwrap(&nsk_b, &f.ns[1].seal_ctx(), &plain["root/B"])
            .unwrap()
            .as_slice(),
        &f.nrk[1]
    );
}
