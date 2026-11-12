//! S6.28 L1: [`publish_group_paced`], several publications in one transaction (`GuardedTxn::commit_many`).

use super::*;

/// `n` cases of distinct keys whose outbox partitions are pairwise distinct ([`may_group`]), generations from 0x41
/// and commits from 0xC1, each with its own event IDs.
fn cases(n: usize) -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    let mut i = 0u32;
    let ctx = context();
    while out.len() < n {
        let g = 0x41 + u8::try_from(out.len()).unwrap();
        let mut c = Case::new(g, 0xC1 + u8::try_from(out.len()).unwrap(), &[5]);
        c.put.key = ObjectKey::from_wire_bytes(format!("group/{i}").as_bytes()).unwrap();
        i += 1;
        let r = req(&c, &ctx, out.len());
        if out
            .iter()
            .enumerate()
            .all(|(j, o)| may_group(&req(o, &ctx, j), &r))
        {
            out.push(c);
        }
    }
    out
}

/// Member `j`'s request, with event IDs of its own.
fn req<'a>(c: &'a Case, ctx: &'a RequestContext, j: usize) -> PublishRequest<'a> {
    let j = u8::try_from(j).unwrap();
    PublishRequest {
        audit_event_id: nv_stx_types::id::AuditEventId::from_bytes([0xB0 + j; 16]).unwrap(),
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x30 + j; 16]).unwrap(),
        handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x50 + j; 16]).unwrap(),
        staged_event_id: Some(nv_stx_types::id::OutboxEventId::from_bytes([0x70 + j; 16]).unwrap()),
        ..c.req(ctx)
    }
}

fn reqs<'a>(cs: &'a [Case], ctx: &'a RequestContext) -> Vec<PublishRequest<'a>> {
    cs.iter().enumerate().map(|(j, c)| req(c, ctx, j)).collect()
}

fn group(md: &Mem, ctx: &RequestContext, rs: &[PublishRequest<'_>]) -> GroupOutcome {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    block_on(publish_group_paced(
        md,
        &scope,
        rs,
        &TestPacer::new(),
        Metering::Disabled,
    ))
}

/// The current generation of `c`'s key (empty when none).
fn current_of(md: &Mem, ctx: &RequestContext, c: &Case) -> Vec<u8> {
    read::<ObjectHead>(
        md,
        ctx,
        &ObjectHeadKey {
            bucket: c.put.bucket,
            key: c.put.key.clone(),
        },
    )
    .map(|h| h.record.current)
    .unwrap_or_default()
}

fn committed_markers(md: &Mem) -> Vec<Vec<u8>> {
    md.0.lock()
        .unwrap()
        .markers
        .iter()
        .filter(|m| m.outcome == MarkerOutcome::Committed as i32)
        .map(|m| m.commit_id.clone())
        .collect()
}

/// ALLOW: four PUTs of distinct keys publish in ONE transaction (one begin, one group commit of four markers); every
/// key's version is current and every member's own marker is committed, each outcome naming its own commit.
#[test]
fn a_group_of_distinct_keys_publishes_in_one_transaction() {
    let ctx = context();
    let md = Mem::default();
    let cs = cases(4);
    let rs = reqs(&cs, &ctx);
    let GroupOutcome::Committed(outs) = group(&md, &ctx, &rs) else {
        panic!("the group commits");
    };
    let s = md.0.lock().unwrap();
    assert_eq!((s.begins, s.commits), (1, 1), "one transaction");
    assert_eq!(s.group_commits, vec![4]);
    drop(s);
    let markers = committed_markers(&md);
    for (c, o) in cs.iter().zip(&outs) {
        assert_eq!(o.commit_id, c.commit);
        assert_eq!(o.generation, c.put.generation);
        assert!(o.audit.is_some(), "its own T1 audit event");
        assert_eq!(
            current_of(&md, &ctx, c),
            c.put.generation.as_bytes().to_vec()
        );
        assert!(markers.contains(&c.commit.as_bytes().to_vec()));
    }
}

/// DENY: a member whose own guard refuses (G3: If-None-Match on a key already current) fails the group with ITS index
/// and nothing of any member commits; the rest, grouped again, commit, and the refused one alone still refuses.
#[test]
fn a_refused_member_is_named_and_the_rest_commit_without_it() {
    let ctx = context();
    let md = Mem::default();
    let mut cs = cases(3);
    // key 1 already has a current version (its own earlier PUT)
    let mut earlier = Case::new(0x3F, 0x99, &[5]); // records of its own (0x3F mod 16)
    earlier.put.key = cs[1].put.key.clone();
    block_on(publish(&md, &earlier.req(&ctx))).unwrap();
    let before = md.0.lock().unwrap().markers.len();
    let refused = cs.remove(1).with(PutCondition::IfNoneMatchAny);
    cs.insert(1, refused);
    let rs = reqs(&cs, &ctx);
    match group(&md, &ctx, &rs) {
        GroupOutcome::Member(1, e) => assert_eq!(e.code(), io::IO_PRECONDITION_FAILED),
        other => panic!("member 1 refuses: {other:?}"),
    }
    assert_eq!(
        md.0.lock().unwrap().markers.len(),
        before,
        "nothing committed"
    );
    assert!(current_of(&md, &ctx, &cs[0]).is_empty());
    assert!(current_of(&md, &ctx, &cs[2]).is_empty());
    let rest = vec![req(&cs[0], &ctx, 0), req(&cs[2], &ctx, 2)];
    match group(&md, &ctx, &rest) {
        GroupOutcome::Committed(o) => assert_eq!(o.len(), 2),
        other => panic!("the rest commits: {other:?}"),
    }
    assert_eq!(
        current_of(&md, &ctx, &cs[0]),
        cs[0].put.generation.as_bytes().to_vec()
    );
    assert_eq!(
        current_of(&md, &ctx, &cs[2]),
        cs[2].put.generation.as_bytes().to_vec()
    );
    assert_eq!(
        current_of(&md, &ctx, &cs[1]),
        earlier.put.generation.as_bytes().to_vec(),
        "the refused member changed nothing"
    );
}

/// An ambiguous group commit (applied, ack lost) is given back as `IO_COMMIT_AMBIGUOUS` and never retried as a group;
/// every member's own marker is committed, so each one's marker read settles it (and a replay of one conflicts on its
/// marker, never publishes twice).
#[test]
fn an_ambiguous_group_commit_is_settled_by_each_members_marker() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().applied_ambiguous_on.insert(1);
    let cs = cases(3);
    let rs = reqs(&cs, &ctx);
    match group(&md, &ctx, &rs) {
        GroupOutcome::Failed(e) => assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS),
        other => panic!("ambiguous: {other:?}"),
    }
    assert_eq!(md.0.lock().unwrap().commits, 1, "not retried");
    let markers = committed_markers(&md);
    for c in &cs {
        assert!(
            markers.contains(&c.commit.as_bytes().to_vec()),
            "its own marker"
        );
    }
    assert!(
        block_on(publish(&md, &req(&cs[0], &ctx, 0))).is_err(),
        "no second publication"
    );
}

/// A group commit that does not land (ambiguous, nothing applied) leaves every member unpublished, so each publishes
/// alone afterwards.
#[test]
fn a_group_commit_not_applied_leaves_each_member_to_publish_alone() {
    let ctx = context();
    let md = Mem::default();
    md.0.lock().unwrap().ambiguous_on.insert(1);
    let cs = cases(2);
    let rs = reqs(&cs, &ctx);
    assert!(matches!(group(&md, &ctx, &rs), GroupOutcome::Failed(_)));
    assert!(committed_markers(&md).is_empty());
    for (j, c) in cs.iter().enumerate() {
        block_on(publish(&md, &req(c, &ctx, j))).unwrap();
        assert_eq!(
            current_of(&md, &ctx, c),
            c.put.generation.as_bytes().to_vec()
        );
    }
}

/// Members that may not share a transaction (the same key, or the same outbox partition) and more than
/// [`MAX_GROUP`] members are refused before any transaction.
#[test]
fn members_that_may_not_share_a_transaction_are_refused_before_it() {
    let ctx = context();
    let md = Mem::default();
    let a = Case::new(0x41, 0xC1, &[5]);
    let b = Case::new(0x42, 0xC2, &[5]);
    let same_key = vec![req(&a, &ctx, 0), req(&b, &ctx, 1)];
    assert!(!may_group(&same_key[0], &same_key[1]));
    assert!(matches!(
        group(&md, &ctx, &same_key),
        GroupOutcome::Failed(_)
    ));
    let many = cases(MAX_GROUP + 1);
    assert!(matches!(
        group(&md, &ctx, &reqs(&many, &ctx)),
        GroupOutcome::Failed(_)
    ));
    assert_eq!(md.0.lock().unwrap().begins, 0);
}
