//! SEAM-26 §3.5, §3.7, §3.9 ownership-registry transitions: CT-NVP-02 (property test over random assign, delegate,
//! revoke, release, transfer and dispute sequences), CT-NVP-03 (a second assignment conflicts; a transfer only after a
//! confirmed release or a recorded fencing) and CT-NVP-04 (no delegation, no action; a proof is stale once its record
//! moves).
//!
//! The property test's oracle is a shadow map kept by the test itself: who granted each listed delegation, recorded
//! at the moment `delegate` succeeded. The registry never sees it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use nv_stx_platform::ownership::{
    ActorRef, DelegatedRights, NvpError, OwnerId, OwnershipGuard as _, OwnershipState,
    PlatformResourceKind, Registry, RegistryGuard, RegistrySnapshot, ResourceAction, ResourceId,
    TransferBasis,
};

const DISK: PlatformResourceKind = PlatformResourceKind::WritableDisk;

fn id(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// xorshift64*: a fixed, seeded sequence, so a failing seed replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const RESOURCES: [(PlatformResourceKind, &str); 3] = [
    (PlatformResourceKind::WritableDisk, "nvme1n1"),
    (PlatformResourceKind::WritableDisk, "nvme2n1"),
    (PlatformResourceKind::StorageController, "ctrl0"),
];
const OWNERS: [OwnerId; 5] = [
    OwnerId::NONE,
    OwnerId::NVSTX,
    OwnerId::PLATFORM_OS,
    // cluster-allocated ids (SEAM-26 §3.4: 0x0004-0x7FFF), clear of the well-known 1-3 whatever their constants hold
    OwnerId(0x10),
    OwnerId(0x11),
];
const RIGHTS: [DelegatedRights; 3] = [
    DelegatedRights::Observe,
    DelegatedRights::Use,
    DelegatedRights::Own,
];
const OPS: [&str; 9] = [
    "assign",
    "delegate",
    "revoke",
    "release",
    "begin_release",
    "finish_release",
    "transfer",
    "dispute",
    "resolve",
];

fn record_gen(s: &RegistrySnapshot, kind: PlatformResourceKind, res: &str) -> Option<u64> {
    s.records
        .iter()
        .find(|r| r.kind == kind && r.resource.as_str() == res)
        .map(|r| r.generation)
}

/// CT-NVP-02: over random sequences, at most one owner per resource (an owner exactly when not `Unassigned`, and one
/// delegation per delegate), generations strictly increasing on every change and unchanged on every refusal, and no
/// listed delegation granted by anyone but the record's current owner.
#[test]
fn ct_nvp_02_random_sequences_keep_one_owner_and_increasing_generations() {
    let mut ok = [0u32; OPS.len()];
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut reg = Registry::default();
        // shadow oracle: (resource index, delegate) -> who granted the listed delegation
        let mut granted: BTreeMap<(usize, OwnerId), OwnerId> = BTreeMap::new();
        for step in 0..200 {
            let ri = usize::try_from(rng.below(3)).unwrap();
            let (kind, name) = RESOURCES[ri];
            let res = id(name);
            let a = OWNERS[usize::try_from(rng.below(5)).unwrap()];
            let b = OWNERS[usize::try_from(rng.below(5)).unwrap()];
            let flag = rng.below(4) != 0; // mostly true: fenced / competitor fenced
            let op = usize::try_from(rng.below(OPS.len() as u64)).unwrap();
            let before = reg.snapshot();
            let result: Result<(), NvpError> = match op {
                0 => reg.assign(kind, &res, a).map(|_| ()),
                1 => reg.delegate(
                    kind,
                    &res,
                    a,
                    b,
                    RIGHTS[usize::try_from(rng.below(3)).unwrap()],
                ),
                2 => reg.revoke(kind, &res, a, b),
                3 => reg.release_delegation(kind, &res, b, flag),
                4 => reg.begin_release(kind, &res, a),
                5 => reg.finish_release(kind, &res, a),
                6 => reg.transfer(
                    kind,
                    &res,
                    b,
                    if flag {
                        TransferBasis::ReleaseConfirmed
                    } else {
                        TransferBasis::OldOwnerFenced
                    },
                ),
                7 => reg.dispute(kind, &res),
                _ => reg.resolve_dispute(kind, &res, a, flag),
            };
            let after = reg.snapshot();
            let ctx = format!("seed {seed} step {step} {} {name}: {result:?}", OPS[op]);
            match result {
                Err(_) => assert_eq!(before, after, "a refusal changed the registry: {ctx}"),
                Ok(()) => {
                    ok[op] += 1;
                    if op == 1 {
                        granted.insert((ri, b), a);
                    }
                    if op == 3 {
                        granted.remove(&(ri, b));
                    }
                    if before != after {
                        assert!(
                            after.registry_generation > before.registry_generation,
                            "registry generation did not increase: {ctx}"
                        );
                        let (g0, g1) = (
                            record_gen(&before, kind, name),
                            record_gen(&after, kind, name).unwrap(),
                        );
                        assert!(
                            g0.is_none_or(|g0| g1 > g0),
                            "record generation did not increase: {ctx}"
                        );
                    }
                }
            }
            for (i, (k, n)) in RESOURCES.iter().enumerate() {
                let Some(r) = after
                    .records
                    .iter()
                    .find(|r| r.kind == *k && r.resource.as_str() == *n)
                else {
                    continue;
                };
                // one owner, and exactly when the record is not Unassigned
                assert_eq!(
                    r.owner == OwnerId::NONE,
                    r.state == OwnershipState::Unassigned,
                    "owner/state mismatch on {n}: {ctx}"
                );
                if r.state == OwnershipState::Unassigned {
                    assert!(
                        r.delegations.is_empty(),
                        "delegation on an unassigned {n}: {ctx}"
                    );
                }
                // §3.5: a record that left Assigned holds no Active delegation
                if r.state != OwnershipState::Assigned {
                    assert!(
                        r.delegations.iter().all(|d| !d.active),
                        "an active delegation on a {:?} {n}: {ctx}",
                        r.state
                    );
                }
                let mut seen = std::collections::BTreeSet::new();
                for d in &r.delegations {
                    assert!(
                        seen.insert(d.delegate),
                        "two delegations to one delegate on {n}: {ctx}"
                    );
                    assert_ne!(
                        d.delegate, r.owner,
                        "owner delegated to itself on {n}: {ctx}"
                    );
                    assert_ne!(
                        d.delegate,
                        OwnerId::NONE,
                        "delegation to no owner on {n}: {ctx}"
                    );
                    assert_eq!(
                        granted.get(&(i, d.delegate)),
                        Some(&r.owner),
                        "a delegation on {n} was not granted by its current owner: {ctx}"
                    );
                }
            }
        }
    }
    // not vacuous: every transition kind succeeded somewhere
    for (op, n) in OPS.iter().zip(ok) {
        assert!(
            n > 0,
            "{op} never succeeded; the sequences do not exercise it"
        );
    }
}

/// CT-NVP-03 DENY: a second assignment conflicts and changes nothing; a transfer outside `Releasing`, with a
/// delegation outstanding, or after a release without DMA fencing is refused.
#[test]
fn ct_nvp_03_deny_second_assignment_and_unreleased_transfer() {
    let mut reg = Registry::default();
    let res = id("nvme1n1");
    reg.assign(DISK, &res, OwnerId::PLATFORM_OS).unwrap();
    let before = reg.snapshot();
    assert_eq!(
        reg.assign(DISK, &res, OwnerId::NVSTX).map(|_| ()),
        Err(NvpError::Conflict)
    );
    assert_eq!(
        reg.snapshot(),
        before,
        "a refused assignment changed nothing"
    );
    // a transfer straight from Assigned: no release was requested
    assert_eq!(
        reg.transfer(DISK, &res, OwnerId(0x10), TransferBasis::ReleaseConfirmed),
        Err(NvpError::Conflict)
    );
    reg.delegate(
        DISK,
        &res,
        OwnerId::PLATFORM_OS,
        OwnerId::NVSTX,
        DelegatedRights::Use,
    )
    .unwrap();
    reg.begin_release(DISK, &res, OwnerId::PLATFORM_OS).unwrap();
    // leaving Assigned took the delegation to Revoking (§3.5), so there is nothing left to revoke
    let d = reg.get(DISK, &res).unwrap().delegations[0];
    assert_eq!((d.delegate, d.active), (OwnerId::NVSTX, false));
    assert_eq!(
        reg.revoke(DISK, &res, OwnerId::PLATFORM_OS, OwnerId::NVSTX),
        Err(NvpError::NotDelegated)
    );
    // Revoking: the delegate has not released yet
    assert_eq!(
        reg.transfer(DISK, &res, OwnerId(0x10), TransferBasis::OldOwnerFenced),
        Err(NvpError::Conflict)
    );
    assert_eq!(
        reg.transfer(DISK, &res, OwnerId(0x10), TransferBasis::ReleaseConfirmed),
        Err(NvpError::Conflict)
    );
    // a release without the DMA fence is no release (INV-NVP-45)
    assert_eq!(
        reg.release_delegation(DISK, &res, OwnerId::NVSTX, false),
        Err(NvpError::Conflict)
    );
    // and nothing new is granted while Releasing
    assert_eq!(
        reg.delegate(
            DISK,
            &res,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use
        ),
        Err(NvpError::NotDelegated),
        "Releasing grants nothing new"
    );
    assert_eq!(
        reg.transfer(DISK, &res, OwnerId(0x10), TransferBasis::ReleaseConfirmed),
        Err(NvpError::Conflict)
    );
}

/// CT-NVP-03 ALLOW: after the delegate's fenced release, the transfer is one generation step to the new owner; the
/// same holds on the administrator's fencing basis, and a release without transfer ends `Unassigned`.
#[test]
fn ct_nvp_03_allow_transfer_after_release_or_fencing() {
    let mut reg = Registry::default();
    let res = id("nvme1n1");
    reg.assign(DISK, &res, OwnerId::PLATFORM_OS).unwrap();
    reg.delegate(
        DISK,
        &res,
        OwnerId::PLATFORM_OS,
        OwnerId::NVSTX,
        DelegatedRights::Use,
    )
    .unwrap();
    reg.begin_release(DISK, &res, OwnerId::PLATFORM_OS).unwrap();
    reg.release_delegation(DISK, &res, OwnerId::NVSTX, true)
        .unwrap();
    let g = reg.get(DISK, &res).unwrap().generation;
    reg.transfer(DISK, &res, OwnerId(0x10), TransferBasis::ReleaseConfirmed)
        .unwrap();
    let r = reg.get(DISK, &res).unwrap();
    assert_eq!(
        (r.state, r.owner, r.generation, r.delegations.len()),
        (OwnershipState::Assigned, OwnerId(0x10), g + 1, 0)
    );

    let other = id("nvme2n1");
    reg.assign(DISK, &other, OwnerId::PLATFORM_OS).unwrap();
    reg.begin_release(DISK, &other, OwnerId::PLATFORM_OS)
        .unwrap();
    reg.transfer(DISK, &other, OwnerId::NVSTX, TransferBasis::OldOwnerFenced)
        .unwrap();
    assert_eq!(reg.get(DISK, &other).unwrap().owner, OwnerId::NVSTX);

    reg.begin_release(DISK, &other, OwnerId::NVSTX).unwrap();
    reg.finish_release(DISK, &other, OwnerId::NVSTX).unwrap();
    let r = reg.get(DISK, &other).unwrap();
    assert_eq!(
        (r.state, r.owner),
        (OwnershipState::Unassigned, OwnerId::NONE)
    );
    // and an unassigned resource can be assigned again
    reg.assign(DISK, &other, OwnerId(0x11)).unwrap();
}

/// CT-NVP-04: an action without a delegation is refused; a proof goes stale when its delegation is revoked or its
/// record disputed, and the guard grants nothing more until the record is back to `Assigned` with a covering
/// delegation. ALLOW: the delegate acts while its delegation is active; after a dispute is resolved the owner acts at
/// once, and the delegate only after its fenced release and a new grant.
#[test]
fn ct_nvp_04_no_delegation_no_action_and_stale_proofs() {
    let res = id("nvme1n1");
    let mut reg = Registry::default();
    reg.assign(DISK, &res, OwnerId::PLATFORM_OS).unwrap();
    let g = RegistryGuard::new(reg);
    let nv = ActorRef {
        owner: OwnerId::NVSTX,
    };
    assert_eq!(
        g.check(&nv, DISK, &res, ResourceAction::Use),
        Err(NvpError::NotDelegated)
    );
    g.update(|r| {
        r.delegate(
            DISK,
            &res,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
    })
    .unwrap();
    let proof = g.check(&nv, DISK, &res, ResourceAction::Use).unwrap();
    g.revalidate(&proof).unwrap();

    g.update(|r| r.revoke(DISK, &res, OwnerId::PLATFORM_OS, OwnerId::NVSTX))
        .unwrap();
    assert_eq!(g.revalidate(&proof), Err(NvpError::Stale));
    assert_eq!(
        g.check(&nv, DISK, &res, ResourceAction::Use),
        Err(NvpError::NotDelegated),
        "a Revoking delegation no longer counts"
    );
    // re-delegating cannot replace a Revoking delegation: it leaves only on its fenced release (INV-NVP-45)
    assert_eq!(
        g.update(|r| r.delegate(
            DISK,
            &res,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use
        )),
        Err(NvpError::Conflict)
    );
    g.update(|r| r.release_delegation(DISK, &res, OwnerId::NVSTX, true))
        .unwrap();
    g.update(|r| {
        r.delegate(
            DISK,
            &res,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
    })
    .unwrap();
    let proof = g.check(&nv, DISK, &res, ResourceAction::Use).unwrap();

    // a dispute: the proof goes stale and nothing is granted, even to the owner
    g.update(|r| r.dispute(DISK, &res)).unwrap();
    assert_eq!(g.revalidate(&proof), Err(NvpError::Stale));
    assert_eq!(
        g.check(&nv, DISK, &res, ResourceAction::Use),
        Err(NvpError::NotDelegated)
    );
    let os = ActorRef {
        owner: OwnerId::PLATFORM_OS,
    };
    assert_eq!(
        g.check(&os, DISK, &res, ResourceAction::Use),
        Err(NvpError::NotDelegated)
    );
    assert_eq!(
        g.update(|r| r.begin_release(DISK, &res, OwnerId::PLATFORM_OS)),
        Err(NvpError::Disputed)
    );
    assert_eq!(
        g.update(|r| r.assign(DISK, &res, OwnerId(0x10)).map(|_| ())),
        Err(NvpError::Disputed)
    );
    // only an administrator's resolution with the competitor fenced clears it (INV-NVP-04)
    assert_eq!(
        g.update(|r| r.resolve_dispute(DISK, &res, OwnerId::PLATFORM_OS, false)),
        Err(NvpError::Conflict)
    );
    g.update(|r| r.resolve_dispute(DISK, &res, OwnerId::PLATFORM_OS, true))
        .unwrap();
    // the owner acts again; the delegate's delegation went Revoking with the dispute and is not revived (§3.5)
    g.check(&os, DISK, &res, ResourceAction::Use).unwrap();
    assert_eq!(
        g.check(&nv, DISK, &res, ResourceAction::Use),
        Err(NvpError::NotDelegated),
        "a resolution revives no delegation"
    );
    // ALLOW: after the delegate's fenced release, a new grant counts
    g.update(|r| r.release_delegation(DISK, &res, OwnerId::NVSTX, true))
        .unwrap();
    g.update(|r| {
        r.delegate(
            DISK,
            &res,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
    })
    .unwrap();
    g.check(&nv, DISK, &res, ResourceAction::Use).unwrap();
}
