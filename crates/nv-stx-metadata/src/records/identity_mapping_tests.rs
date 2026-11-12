//! CT-AUZ-24 (unit part) and the 0x07 bodies' codec rules. DENY: a SID another subject holds or held is
//! `SidInUse`, a retired SID is never re-pointed, a delete of nothing is `NotFound`, a malformed body never decodes.
//! ALLOW: create, change (the old SID retired), delete (retired), re-activation for the same subject, an idempotent
//! re-put.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::super::publication::{decode_body, encode_body};
use super::*;

const ALICE: [u8; 16] = [0xA1; 16];
const BOB: [u8; 16] = [0xB0; 16];
const ADMIN: [u8; 16] = [0xAD; 16];

/// `S-1-5-21-1-2-3-<rid>` in binary form.
fn sid(rid: u32) -> Vec<u8> {
    let mut s = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 1, 2, 3, rid] {
        s.extend_from_slice(&sub.to_le_bytes());
    }
    s
}

fn req(subject: [u8; 16], sid: &[u8]) -> MappingRequest<'_> {
    MappingRequest {
        kind: SubjectKind::Principal,
        subject,
        sid,
        valid_from_ms: 1_000,
        valid_until_ms: 0,
        admin: ADMIN,
    }
}

/// A store of one namespace: subject rows and SID rows, applied plan by plan.
#[derive(Default)]
struct Ns {
    subjects: Vec<IdentityMapping>,
    sids: Vec<(Vec<u8>, SidLookup)>,
}

impl Ns {
    fn subject(&self, s: &[u8; 16]) -> Option<&IdentityMapping> {
        self.subjects.iter().find(|m| m.subject_id.as_slice() == s)
    }
    fn sid_row(&self, sid: &[u8]) -> Option<&SidLookup> {
        self.sids.iter().find(|(k, _)| k == sid).map(|(_, r)| r)
    }
    fn put(&mut self, r: &MappingRequest<'_>) -> Result<MappingPlan, MappingRefused> {
        let cur = self.subject(&r.subject).cloned();
        let cur_row = cur.as_ref().and_then(|c| self.sid_row(&c.sid)).cloned();
        let plan = plan_put(r, cur.as_ref(), cur_row.as_ref(), self.sid_row(r.sid))?;
        self.apply(&r.subject, &plan);
        Ok(plan)
    }
    fn delete(&mut self, s: [u8; 16]) -> Result<MappingPlan, MappingRefused> {
        let cur = self.subject(&s).cloned();
        let cur_row = cur.as_ref().and_then(|c| self.sid_row(&c.sid)).cloned();
        let plan = plan_delete(SubjectKind::Principal, &s, cur.as_ref(), cur_row.as_ref())?;
        self.apply(&s, &plan);
        Ok(plan)
    }
    fn apply(&mut self, s: &[u8; 16], plan: &MappingPlan) {
        self.subjects.retain(|m| m.subject_id.as_slice() != s);
        self.subjects.extend(plan.subject_row.clone());
        for (k, r) in &plan.sid_rows {
            self.sids.retain(|(x, _)| x != k);
            self.sids.push((k.clone(), r.clone()));
        }
        for m in &self.subjects {
            encode_body(m).unwrap();
        }
        for (_, r) in &self.sids {
            encode_body(r).unwrap();
        }
    }
    /// Lookup by SID: the SID row, then its subject row; `None` unless the row is Active and agrees.
    fn by_sid(&self, sid: &[u8]) -> Option<&IdentityMapping> {
        let r = self.sid_row(sid)?;
        if r.sid_state() != Some(SidState::Active) {
            return None;
        }
        let m = self.subject(r.subject_id.as_slice().try_into().unwrap())?;
        (m.sid == sid).then_some(m)
    }
}

#[test]
fn allow_create_change_delete_and_reactivate_for_the_same_subject() {
    let mut ns = Ns::default();
    let p = ns.put(&req(ALICE, &sid(1001))).unwrap();
    assert_eq!(p.subject_row.as_ref().unwrap().generation, 1);
    // lookup by subject and by SID return the same mapping
    assert_eq!(ns.by_sid(&sid(1001)), ns.subject(&ALICE));
    // an identical re-put changes nothing
    assert!(ns.put(&req(ALICE, &sid(1001))).unwrap().sid_rows.is_empty());
    // a move: the new SID active, the old one retired, generation 2
    let p = ns.put(&req(ALICE, &sid(1002))).unwrap();
    assert_eq!(p.sid_rows.len(), 2);
    assert_eq!(ns.subject(&ALICE).unwrap().generation, 2);
    assert_eq!(
        ns.sid_row(&sid(1001)).unwrap().sid_state(),
        Some(SidState::Retired)
    );
    assert!(ns.by_sid(&sid(1001)).is_none());
    // the retired SID may return to Active for the subject it names
    ns.put(&req(ALICE, &sid(1001))).unwrap();
    assert_eq!(ns.by_sid(&sid(1001)), ns.subject(&ALICE));
    // delete: the subject row goes, its SID row stays retired
    let p = ns.delete(ALICE).unwrap();
    assert!(p.subject_row.is_none());
    assert!(ns.subject(&ALICE).is_none());
    assert_eq!(
        ns.sid_row(&sid(1001)).unwrap().sid_state(),
        Some(SidState::Retired)
    );
}

#[test]
fn deny_a_sid_another_subject_holds_or_held() {
    let mut ns = Ns::default();
    ns.put(&req(ALICE, &sid(1001))).unwrap();
    // held now
    assert_eq!(ns.put(&req(BOB, &sid(1001))), Err(MappingRefused::SidInUse));
    // held before (moved away), and after a delete: the retired row is never re-pointed
    ns.put(&req(ALICE, &sid(1002))).unwrap();
    assert_eq!(ns.put(&req(BOB, &sid(1001))), Err(MappingRefused::SidInUse));
    ns.delete(ALICE).unwrap();
    assert_eq!(ns.put(&req(BOB, &sid(1002))), Err(MappingRefused::SidInUse));
    // so an ACE naming a former subject's SID never resolves to the new subject
    assert!(ns.by_sid(&sid(1002)).is_none());
    // a group with the principal's ID bytes is another subject
    let s1001 = sid(1001);
    let mut g = req(ALICE, &s1001);
    g.kind = SubjectKind::Group;
    assert_eq!(ns.put(&g), Err(MappingRefused::SidInUse));
    // ALLOW control: Bob takes a fresh SID
    ns.put(&req(BOB, &sid(1003))).unwrap();
    assert_eq!(ns.by_sid(&sid(1003)), ns.subject(&BOB));
}

#[test]
fn deny_delete_of_nothing_and_a_broken_pair() {
    let mut ns = Ns::default();
    assert_eq!(ns.delete(ALICE), Err(MappingRefused::NotFound));
    ns.put(&req(ALICE, &sid(1001))).unwrap();
    let cur = ns.subject(&ALICE).cloned();
    let bob_row = SidLookup {
        subject_kind: 1,
        subject_id: BOB.to_vec(),
        mapping_generation: 1,
        state: 1,
    };
    assert_eq!(
        plan_delete(SubjectKind::Principal, &ALICE, cur.as_ref(), Some(&bob_row)),
        Err(MappingRefused::Inconsistent)
    );
    assert_eq!(
        plan_put(&req(ALICE, &sid(1002)), cur.as_ref(), None, None),
        Err(MappingRefused::Inconsistent)
    );
}

#[test]
fn bodies_round_trip_and_refuse_malformed() {
    let mut ns = Ns::default();
    ns.put(&req(ALICE, &sid(1001))).unwrap();
    let m = ns.subject(&ALICE).unwrap().clone();
    let r = ns.sid_row(&sid(1001)).unwrap().clone();
    assert_eq!(
        decode_body::<IdentityMapping>(&encode_body(&m).unwrap()).unwrap(),
        m
    );
    assert_eq!(
        decode_body::<SidLookup>(&encode_body(&r).unwrap()).unwrap(),
        r
    );
    let bad_m = [
        IdentityMapping {
            subject_kind: 3,
            ..m.clone()
        },
        IdentityMapping {
            subject_id: vec![0; 16],
            ..m.clone()
        },
        IdentityMapping {
            sid: vec![1, 0, 0, 0, 0, 0, 0, 5],
            ..m.clone()
        },
        IdentityMapping {
            sid: sid(1)[..20].to_vec(),
            ..m.clone()
        },
        IdentityMapping {
            valid_until_ms: 1_000,
            ..m.clone()
        },
        IdentityMapping {
            generation: 0,
            ..m.clone()
        },
    ];
    for b in bad_m {
        assert!(encode_body(&b).is_err(), "{b:?}");
    }
    for b in [
        SidLookup {
            state: 0,
            ..r.clone()
        },
        SidLookup {
            subject_kind: 0,
            ..r.clone()
        },
        SidLookup {
            mapping_generation: 0,
            ..r.clone()
        },
    ] {
        assert!(encode_body(&b).is_err(), "{b:?}");
    }
    // the SID shape: revision 1, 1..=15 sub-authorities, exactly 8 + 4n bytes
    assert!(is_binary_sid(&sid(1)));
    let mut max = vec![1, 15, 0, 0, 0, 0, 0, 5];
    max.extend_from_slice(&[0; 60]);
    assert!(is_binary_sid(&max) && max.len() == MAX_SID_BYTES);
    let mut over = max.clone();
    over[1] = 16;
    over.extend_from_slice(&[0; 4]);
    assert!(!is_binary_sid(&over));
    let mut rev2 = sid(1);
    rev2[0] = 2;
    assert!(!is_binary_sid(&rev2));
}
