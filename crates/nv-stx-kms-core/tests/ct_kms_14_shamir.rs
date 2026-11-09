//! CT-KMS-14 (unit part, WP-M0-16 task 2a): `shamir-gf256-v1` threshold, duplicates and attribution. Each DENY is
//! paired with the legitimate reconstruction returning the secret. Shares here come from random test secrets
//! generated in the test; no real share exists in M0.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_kms_core::seal::shamir::{
    SHARE_LEN, ShamirError, ShamirParams, Share, combine, combine_verified, split,
};
use nv_stx_kms_core::secret_memory::{SecretArena, SecretSlot};

fn secret() -> [u8; 32] {
    let mut s = [0u8; 32];
    SystemRandom::new().fill(&mut s).unwrap();
    s
}

fn copy(s: &Share) -> Share {
    Share::decode(&s.encode()[..]).unwrap()
}

fn pick(shares: &[Share], xs: &[u8]) -> Vec<Share> {
    xs.iter()
        .map(|x| copy(shares.iter().find(|s| s.x() == *x).unwrap()))
        .collect()
}

fn corrupt(s: &Share) -> Share {
    let mut b = s.encode();
    b[SHARE_LEN - 1] ^= 0x01;
    Share::decode(&b[..]).unwrap()
}

#[test]
fn ct_kms_14_threshold() {
    let rng = SystemRandom::new();
    for (k, n) in [(2u8, 3u8), (3, 5), (5, 9), (16, 16)] {
        let s = secret();
        let shares = split(&s, ShamirParams::production(k, n).unwrap(), &rng).unwrap();
        assert_eq!(shares.len(), usize::from(n));
        let xs: Vec<u8> = (1..=n).collect();
        // PRESERVE: every window of k shares, and all n, reconstruct.
        for w in xs.windows(usize::from(k)) {
            assert_eq!(
                combine(&pick(&shares, w), k).unwrap().as_slice(),
                &s,
                "k={k} n={n} {w:?}"
            );
        }
        assert_eq!(combine(&pick(&shares, &xs), k).unwrap().as_slice(), &s);
        // DENY: k-1 distinct shares cannot reconstruct.
        let short = pick(&shares, &xs[..usize::from(k) - 1]);
        assert_eq!(
            combine(&short, k).map(|_| ()),
            Err(ShamirError::Insufficient {
                distinct: usize::from(k) - 1,
                k
            })
        );
        // DENY: k-1 shares padded with a repeated share is still k-1 distinct.
        let mut padded = pick(&shares, &xs[..usize::from(k) - 1]);
        padded.push(copy(&padded[0]));
        assert!(matches!(
            combine(&padded, k),
            Err(ShamirError::Insufficient { .. })
        ));
    }
}

#[test]
fn ct_kms_14_k_minus_one_shares_reveal_nothing_useful() {
    // With k-1 shares, interpolating as if the threshold were k-1 gives a value unrelated to the secret.
    let rng = SystemRandom::new();
    let s = secret();
    let shares = split(&s, ShamirParams::production(3, 5).unwrap(), &rng).unwrap();
    let two = pick(&shares, &[1, 2]);
    assert_ne!(combine(&two, 2).unwrap().as_slice(), &s);
    assert_eq!(
        combine(&pick(&shares, &[1, 2, 3]), 3).unwrap().as_slice(),
        &s
    );
}

#[test]
fn ct_kms_14_duplicate_ignored() {
    let rng = SystemRandom::new();
    let s = secret();
    let shares = split(&s, ShamirParams::production(3, 5).unwrap(), &rng).unwrap();
    // PRESERVE: an officer submitting the same share twice is ignored.
    let mut dup = pick(&shares, &[2, 2, 4, 5]);
    assert_eq!(combine(&dup, 3).unwrap().as_slice(), &s);
    // DENY: the same x with a different y is a conflict, never resolved by picking one.
    dup[1] = corrupt(&dup[1]);
    assert_eq!(
        combine(&dup, 3).map(|_| ()),
        Err(ShamirError::ConflictingShare(2))
    );
}

#[test]
fn ct_kms_14_wrong_share_attributed() {
    let rng = SystemRandom::new();
    let s = secret();
    let shares = split(&s, ShamirParams::production(3, 5).unwrap(), &rng).unwrap();
    let check = |c: &[u8; 32]| c == &s;
    // the reconstruction goes into a locked arena slot (SEAM-22 INV-KMS-31)
    let arena = SecretArena::new(4096, 32).unwrap();
    let mut slot = arena.alloc().unwrap();
    let holds = |slot: &SecretSlot, want: &[u8]| slot.expose(|b| b == want).unwrap();

    // PRESERVE: k+1 honest shares verify with nothing rejected.
    let rejected = combine_verified(&pick(&shares, &[1, 2, 3, 4]), 3, &mut slot, check).unwrap();
    assert!(holds(&slot, &s));
    assert!(rejected.is_empty());

    // DENY + attribution: k+1 shares with x = 2 corrupted; the secret is recovered from the honest subset and
    // only x = 2 is named.
    let mut bad = pick(&shares, &[1, 2, 3, 4]);
    bad[1] = corrupt(&bad[1]);
    let rejected = combine_verified(&bad, 3, &mut slot, check).unwrap();
    assert!(holds(&slot, &s));
    assert_eq!(rejected, vec![2]);

    // Exactly k shares with one corrupted: a mismatch, and no share is falsely named; the slot keeps no candidate.
    let mut k_only = pick(&shares, &[1, 2, 3]);
    k_only[2] = corrupt(&k_only[2]);
    assert_eq!(
        combine_verified(&k_only, 3, &mut slot, check).unwrap_err(),
        ShamirError::CommitmentMismatch
    );
    assert!(holds(&slot, &[0u8; 32]), "a refused candidate is wiped");

    // Two of four corrupted with k = 3: no k-subset passes.
    let mut two_bad = pick(&shares, &[1, 2, 3, 4]);
    two_bad[0] = corrupt(&two_bad[0]);
    two_bad[3] = corrupt(&two_bad[3]);
    assert_eq!(
        combine_verified(&two_bad, 3, &mut slot, check).unwrap_err(),
        ShamirError::CommitmentMismatch
    );
    assert!(holds(&slot, &[0u8; 32]), "a refused candidate is wiped");
}

#[test]
fn ct_kms_14_verified_reconstruction_matches_combine_and_needs_a_secret_sized_slot() {
    let rng = SystemRandom::new();
    let s = secret();
    let shares = split(&s, ShamirParams::production(3, 5).unwrap(), &rng).unwrap();
    // PRESERVE: the in-slot reconstruction is byte-identical to `combine` for every 3-window.
    let arena = SecretArena::new(4096, 32).unwrap();
    let mut slot = arena.alloc().unwrap();
    for w in [[1u8, 2, 3], [2, 3, 4], [3, 4, 5], [1, 3, 5]] {
        let picked = pick(&shares, &w);
        combine_verified(&picked, 3, &mut slot, |_| true).unwrap();
        let plain = combine(&picked, 3).unwrap();
        assert!(slot.expose(|b| b == plain.as_slice()).unwrap(), "{w:?}");
        assert_eq!(plain.as_slice(), &s);
    }
    // DENY: a slot that is not one secret long is refused before any reconstruction.
    let short = SecretArena::new(4096, 16).unwrap();
    let mut short_slot = short.alloc().unwrap();
    assert_eq!(
        combine_verified(&pick(&shares, &[1, 2, 3]), 3, &mut short_slot, |_| true).unwrap_err(),
        ShamirError::Slot
    );
    assert!(short_slot.expose(|b| b.iter().all(|&x| x == 0)).unwrap());
}

#[test]
fn ct_kms_14_params() {
    for (k, n) in [(1u8, 3u8), (2, 2), (4, 3), (2, 17), (0, 5)] {
        assert_eq!(
            ShamirParams::production(k, n),
            Err(ShamirError::BadParameters),
            "({k},{n})"
        );
    }
    for (k, n) in [(2u8, 3u8), (3, 5), (16, 16)] {
        assert!(ShamirParams::production(k, n).is_ok());
    }
    // Development: the single share is the secret holder's only copy (k = n = 1).
    let rng = SystemRandom::new();
    let s = secret();
    let dev = split(&s, ShamirParams::development(), &rng).unwrap();
    assert_eq!(dev.len(), 1);
    assert_eq!(combine(&dev, 1).unwrap().as_slice(), &s);
}

#[test]
fn ct_kms_14_share_encoding() {
    let rng = SystemRandom::new();
    let shares = split(&secret(), ShamirParams::production(2, 3).unwrap(), &rng).unwrap();
    let enc = shares[0].encode();
    assert_eq!(enc.len(), 33);
    assert_eq!(enc[0], 1);
    // DENY: x = 0, x > 16, wrong lengths.
    let mut zero = *enc;
    zero[0] = 0;
    assert_eq!(
        Share::decode(&zero).unwrap_err(),
        ShamirError::MalformedShare
    );
    let mut big = *enc;
    big[0] = 17;
    assert_eq!(
        Share::decode(&big).unwrap_err(),
        ShamirError::MalformedShare
    );
    assert_eq!(
        Share::decode(&enc[..32]).unwrap_err(),
        ShamirError::MalformedShare
    );
    assert_eq!(Share::decode(&[]).unwrap_err(), ShamirError::MalformedShare);
    // Debug never prints y.
    let dbg = format!("{:?}", shares[0]);
    assert!(dbg.contains("redacted") && !dbg.contains(&format!("{:?}", &enc[1..4])));
    // Fresh randomness: two splits of the same secret differ.
    let s = secret();
    let a = split(&s, ShamirParams::production(2, 3).unwrap(), &rng).unwrap();
    let b = split(&s, ShamirParams::production(2, 3).unwrap(), &rng).unwrap();
    assert_ne!(a[0].encode()[1..], b[0].encode()[1..]);
}
