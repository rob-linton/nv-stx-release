//! `GET /v1/system/plugin-installations` (`system.plugin_installations.list`; SEAM-17 §3.14.3 "GET lists/reads",
//! nv-stx3's SEAM-17 ruling): locally as the node administrator and through the card's real console channel (group
//! `observe`) as a binding's delegate, over a real packages store and host journal the fake helper settles.
//!
//! The fleet ([`fleet`]): BINDING's delegate installs `cp-023` (A, generation 1), OTHER's delegate installs it again
//! (B, 2), the node administrator installs `cp-020` (C, 1) and `cp-023` (D, 3). The list's order is `target_instance`,
//! then generation descending: C, D, B, A.
//!
//! - DENY: a delegate never sees another binding's or the node administrator's installations: they are absent, and
//!   their IDs are in neither the body's raw bytes nor the encoded response (SEAM-17 INV-MGT-09); a successor another
//!   binding or the administrator created is not named in `superseded_by`; without `observe`, or with a query, the
//!   channel refuses `CON_ACTION_NOT_DELEGATED`; the restricted claim session is 403. A delegate's cursor that names
//!   another binding's installation is the same `MGT_INVALID_CURSOR` as one naming no installation.
//! - ALLOW: the node administrator lists all four in the stated order, each item byte for byte its own GET's body;
//!   each delegate lists its own; once BINDING installs again (E, 4) it lists E then A, with A's `superseded_by` = E.
//! - Paging: `page_size` and the cursor walk every installation exactly once in the unpaged order, at every size; a
//!   walk interrupted by a new installation still returns every earlier one once; bad sizes, words and cursors are
//!   refused.

use nv_stx_mgmt_api::installation::{InstallationList, LIST_CURSOR_DOMAIN};

use super::*;
use crate::mgmt::installations;
use crate::mgmt::session::Answer;

impl ConsoleEnd {
    /// `GET /v1/system/plugin-installations` in `group`, with `query` as the request's query.
    async fn list(&mut self, group: ActionGroup, query: Option<&str>) -> ChannelResponse {
        let mut r = self.request(
            HttpMethod::Get,
            INSTALLATIONS_PATH.to_owned(),
            group,
            None,
            None,
            Vec::new(),
        );
        if let ChannelOp::Http { query: q, .. } = &mut r.op {
            *q = query.map(str::to_owned);
        }
        self.ask(r).await
    }
}

/// The installations of [`fleet`], by their IDs' text.
struct Fleet {
    d: TmpDir,
    h: Arc<ClaimHost>,
    admin: String,
    restricted: String,
    helper: FakeHelper,
    /// BINDING's `cp-023`, generation 1.
    a: String,
    /// OTHER's `cp-023`, generation 2.
    b: String,
    /// The node administrator's `cp-020`, generation 1.
    c: String,
    /// The node administrator's `cp-023`, generation 3.
    dd: String,
}

/// The node administrator installs `instance` from generation `expected` under `key`; its operation settles
/// `succeeded`. Returns the installation's ID.
fn admin_install(
    h: &Arc<ClaimHost>,
    admin: &str,
    key: &str,
    instance: &str,
    expected: &str,
) -> String {
    let (s, _, r) = create(h, admin, key, &body(&provider(), instance, expected));
    assert_eq!(s, 202, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    v["installation_id"].as_str().unwrap().to_owned()
}

/// Binding `b`'s delegate installs `cp-023` from generation `n` under `key` over the channel; returns its ID.
fn bound_install_from(
    h: &Arc<ClaimHost>,
    d: &Path,
    b: [u8; 16],
    key: &'static str,
    n: u64,
) -> String {
    let groups = [ActionGroup::Observe, ActionGroup::Installations];
    let (a, op) = session(h, d, b, &groups, move |mut c| async move {
        let out = c.install(key, n).await;
        (c, out)
    });
    assert_eq!(op.state, OperationState::Succeeded);
    a.installation_id.to_text()
}

/// The four installations of the module doc, the helper still running.
fn fleet(tag: &str) -> Fleet {
    let d = tmp(tag);
    stage(&d.0);
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let (a, _) = bound_install(&h, &d.0, BINDING);
    let b = bound_install_from(&h, &d.0, OTHER, "ik_chan_list_other_01", 1);
    let c = admin_install(&h, &admin, "ik_list_admin_cp020_01", "cp-020", "0");
    let dd = admin_install(&h, &admin, "ik_list_admin_cp023_01", "cp-023", "2");
    Fleet {
        d,
        h,
        admin,
        restricted,
        helper,
        a,
        b,
        c,
        dd,
    }
}

/// `GET /v1/system/plugin-installations<q>` on `agent.mgmt` with `token`.
fn local_list(h: &Arc<ClaimHost>, token: &str, q: &str) -> (u16, String, String) {
    ask(
        h,
        request(
            "GET",
            &format!("{INSTALLATIONS_PATH}{q}"),
            Some(token),
            "",
            b"",
        ),
    )
}

/// The node administrator's whole list, unpaged at the default size: the items' JSON values.
fn admin_items(f: &Fleet) -> Vec<serde_json::Value> {
    let (s, _, r) = local_list(&f.h, &f.admin, "");
    assert_eq!(s, 200, "{r}");
    let v = json(&r);
    assert!(v["next_cursor"].is_null(), "{v}");
    v["items"].as_array().unwrap().clone()
}

/// The IDs of `items`, in order.
fn ids(items: &[serde_json::Value]) -> Vec<String> {
    items
        .iter()
        .map(|i| i["installation_id"].as_str().unwrap().to_owned())
        .collect()
}

/// Binding `b`'s delegate lists in `group` (with `query`) over the channel, delegating `groups`.
fn channel_list(
    f: &Fleet,
    b: [u8; 16],
    groups: &[ActionGroup],
    group: ActionGroup,
    query: Option<&'static str>,
) -> ChannelResponse {
    session(&f.h, &f.d.0, b, groups, move |mut c| async move {
        let r = c.list(group, query).await;
        (c, r)
    })
}

/// A delegate's 200 list: the decoded page, after the response is checked to name none of `hidden`, in the body's
/// raw bytes or in the encoded response.
fn delegate_page(r: &ChannelResponse, hidden: &[&str]) -> InstallationList {
    assert_eq!((r.http_status, code(r)), (200, None), "{r:?}");
    let raw = r.body.bytes();
    let wire = r.encode().unwrap();
    for id in hidden {
        assert!(
            !raw.windows(id.len()).any(|w| w == id.as_bytes()),
            "{id} is in the delegate's body: {}",
            String::from_utf8_lossy(raw)
        );
        assert!(
            !wire.windows(id.len()).any(|w| w == id.as_bytes()),
            "{id} is in the delegate's response"
        );
    }
    serde_json::from_slice(raw).unwrap()
}

/// DENY (SEAM-17 INV-MGT-09): BINDING's delegate lists only A, OTHER's only B: another binding's and the node
/// administrator's installations are absent, their IDs nowhere in the response, and the successor D (the
/// administrator's) is not named. Without `observe`, or with a query, the channel refuses; the restricted claim session
/// is 403 locally. Nothing is journalled by any of it.
#[test]
fn a_delegate_lists_only_its_own_bindings_installations() {
    let f = fleet("chan-list-deny");
    let before = journal_frames(&f.h).len();
    let observe = [ActionGroup::Observe];
    let mine = delegate_page(
        &channel_list(&f, BINDING, &observe, ActionGroup::Observe, None),
        &[&f.b, &f.c, &f.dd],
    );
    assert_eq!(
        mine.items
            .iter()
            .map(|v| v.installation_id.to_text())
            .collect::<Vec<_>>(),
        [f.a.as_str()]
    );
    assert!(!mine.items[0].current, "A is superseded");
    assert_eq!(
        mine.items[0].superseded_by, None,
        "the administrator's successor is not named"
    );
    assert_eq!(mine.next_cursor, None);
    let other = delegate_page(
        &channel_list(&f, OTHER, &observe, ActionGroup::Observe, None),
        &[&f.a, &f.c, &f.dd],
    );
    assert_eq!(
        other
            .items
            .iter()
            .map(|v| v.installation_id.to_text())
            .collect::<Vec<_>>(),
        [f.b.as_str()]
    );
    assert_eq!(other.items[0].superseded_by, None);
    // a binding that installed nothing lists nothing, and is told no ID
    let none_bound = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x64];
    let empty = delegate_page(
        &channel_list(&f, none_bound, &observe, ActionGroup::Observe, None),
        &[&f.a, &f.b, &f.c, &f.dd],
    );
    assert!(empty.items.is_empty());
    // the group is observe only; and no query crosses the channel
    let r = channel_list(
        &f,
        BINDING,
        &[ActionGroup::Installations],
        ActionGroup::Installations,
        None,
    );
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    let r = channel_list(
        &f,
        BINDING,
        &observe,
        ActionGroup::Observe,
        Some("page_size=1"),
    );
    refused(&r, con::CON_ACTION_NOT_DELEGATED);
    // the restricted claim session is refused before anything is read
    let (s, _, r) = local_list(&f.h, &f.restricted, "");
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()), "{r}");
    assert!(!r.contains("items"), "{r}");
    assert_eq!(
        journal_frames(&f.h).len(),
        before,
        "a list journals nothing"
    );
    drop(f.helper);
}

/// ALLOW: the node administrator lists C, D, B, A (`cp-020` before `cp-023`, then generation descending), each item
/// exactly its own GET's body (the one serializer), D current and A and B superseded by D. Once BINDING installs again
/// (E, generation 4), its delegate lists E then A with A's `superseded_by` = E (its own binding's successor), and the
/// administrator lists C, E, D, B, A.
#[test]
fn the_admin_lists_every_installation_in_order_and_a_delegate_its_own() {
    let f = fleet("chan-list-allow");
    let items = admin_items(&f);
    assert_eq!(
        ids(&items),
        [f.c.clone(), f.dd.clone(), f.b.clone(), f.a.clone()]
    );
    for item in &items {
        let id = item["installation_id"].as_str().unwrap();
        let (s, _, r) = super::super::updates::view(&f.h, &f.admin, id);
        assert_eq!(s, 200, "{r}");
        assert_eq!(*item, json(&r), "the list's item is the item route's view");
    }
    assert_eq!(
        items
            .iter()
            .map(|i| (
                i["target_instance"].as_str().unwrap(),
                i["generation"].as_str().unwrap(),
                i["current"].as_bool().unwrap(),
                i["superseded_by"].as_str()
            ))
            .collect::<Vec<_>>(),
        [
            ("cp-020", "1", true, None),
            ("cp-023", "3", true, None),
            ("cp-023", "2", false, Some(f.dd.as_str())),
            ("cp-023", "1", false, Some(f.dd.as_str())),
        ]
    );
    // BINDING installs cp-023 again: generation 4 supersedes everything on the instance
    let e = bound_install_from(&f.h, &f.d.0, BINDING, "ik_chan_list_again_01", 3);
    let mine = delegate_page(
        &channel_list(
            &f,
            BINDING,
            &[ActionGroup::Observe],
            ActionGroup::Observe,
            None,
        ),
        &[&f.b, &f.c, &f.dd],
    );
    let got: Vec<_> = mine
        .items
        .iter()
        .map(|v| {
            (
                v.installation_id.to_text(),
                v.current,
                v.superseded_by.map(|s| s.to_text()),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (e.clone(), true, None),
            (f.a.clone(), false, Some(e.clone())),
        ]
    );
    let items = admin_items(&f);
    assert_eq!(
        ids(&items),
        [
            f.c.clone(),
            e.clone(),
            f.dd.clone(),
            f.b.clone(),
            f.a.clone()
        ]
    );
    assert!(
        items[2..]
            .iter()
            .all(|i| i["superseded_by"] == e.as_str() && i["current"] == false),
        "{items:?}"
    );
    drop(f.helper);
}

/// Walks the node administrator's list at `size` from `cursor`, returning the IDs in page order and the pages' count.
fn walk(f: &Fleet, size: usize, mut cursor: Option<String>) -> (Vec<String>, usize) {
    let (mut seen, mut pages) = (Vec::new(), 0);
    loop {
        let q = match &cursor {
            None => format!("?page_size={size}"),
            Some(c) => format!("?page_size={size}&cursor={c}"),
        };
        let (s, _, r) = local_list(&f.h, &f.admin, &q);
        assert_eq!(s, 200, "{q}: {r}");
        let page: InstallationList = serde_json::from_str(&r).unwrap();
        pages += 1;
        seen.extend(page.items.iter().map(|v| v.installation_id.to_text()));
        match page.next_cursor {
            Some(c) => {
                assert_eq!(page.items.len(), size, "only a full page has a next cursor");
                cursor = Some(c);
            }
            None => break,
        }
        assert!(pages <= 20, "the walk ends");
    }
    (seen, pages)
}

/// Paging: at every `page_size` the cursor walk returns every installation exactly once, in the unpaged order, and
/// walks twice alike (a stable order). A walk interrupted by a new installation (E, which sorts before the cursor)
/// still returns every earlier installation once, with no repeat. DENY: a size outside 1..=500, not a decimal or
/// given twice, and an unknown word are 422 `MGT_FIELD_INVALID`; a cursor that does not decode, another list's (the
/// audit list's form under its domain) and another principal's are the one 400 `MGT_INVALID_CURSOR`.
#[test]
fn the_list_pages_walk_every_installation_once_in_a_stable_order() {
    let f = fleet("chan-list-paging");
    let all = ids(&admin_items(&f));
    assert_eq!(all.len(), 4);
    for size in 1..=5 {
        let (seen, pages) = walk(&f, size, None);
        assert_eq!(seen, all, "page_size={size}");
        assert_eq!(pages, all.len().div_ceil(size).max(1), "page_size={size}");
        assert_eq!(walk(&f, size, None).0, seen, "stable at page_size={size}");
    }
    // an interrupted walk: the first page of two (C, D), then E (cp-023, generation 4) sorts between C and D
    let (s, _, r) = local_list(&f.h, &f.admin, "?page_size=2");
    assert_eq!(s, 200, "{r}");
    let first: InstallationList = serde_json::from_str(&r).unwrap();
    let cursor = first.next_cursor.clone().unwrap();
    let e = admin_install(&f.h, &f.admin, "ik_list_admin_cp023_02", "cp-023", "3");
    let (rest, _) = walk(&f, 2, Some(cursor.clone()));
    let mut walked: Vec<String> = first
        .items
        .iter()
        .map(|v| v.installation_id.to_text())
        .collect();
    walked.extend(rest);
    assert_eq!(walked, all, "every earlier installation once, in its order");
    assert!(!walked.contains(&e), "E sorts before the cursor");
    let (now, _) = walk(&f, 2, None);
    assert_eq!(
        now,
        [
            f.c.clone(),
            e.clone(),
            f.dd.clone(),
            f.b.clone(),
            f.a.clone()
        ]
    );

    for q in [
        "?page_size=0",
        "?page_size=501",
        "?page_size=ten",
        "?page_size=",
        "?page_size=1&page_size=2",
        "?kind=x",
        "?page_size",
    ] {
        let (s, _, r) = local_list(&f.h, &f.admin, q);
        assert_eq!(
            (s, detail(&r)),
            (422, "MGT_FIELD_INVALID".to_owned()),
            "{q}: {r}"
        );
        assert!(!r.contains("items"), "{r}");
    }
    for q in ["?page_size=1", "?page_size=500"] {
        assert_eq!(local_list(&f.h, &f.admin, q).0, 200, "{q}");
    }
    let position = u64::from_str_radix(&cursor[2..18], 16).unwrap();
    let audit_form = crate::mgmt::audit_read::cursor(position, &[0x77; 16], node().as_bytes());
    let other_principal = crate::mgmt::audit_read::cursor_in(
        LIST_CURSOR_DOMAIN,
        position,
        &[0x77; 16],
        node().as_bytes(),
    );
    let mut refusals = Vec::new();
    for c in [
        audit_form.as_str(),
        other_principal.as_str(),
        "garbage",
        "01",
        &cursor.to_ascii_uppercase(),
    ] {
        let (s, _, r) = local_list(&f.h, &f.admin, &format!("?cursor={c}"));
        assert_eq!(
            (s, detail(&r)),
            (400, "MGT_INVALID_CURSOR".to_owned()),
            "{c}: {r}"
        );
        refusals.push(json(&r)["detail_code"].clone());
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "{refusals:?}");
    drop(f.helper);
}

/// The journal seq of installation `id`'s first `0x8032` record: the position its list cursor carries.
fn first_seq(h: &Arc<ClaimHost>, id: &str) -> u64 {
    journal_frames(h)
        .iter()
        .find(|fr| {
            fr.record_type == irec::RECORD_TYPE
                && irec::decode(&fr.payload, fr.payload_version)
                    .unwrap()
                    .installation_id
                    .to_text()
                    == id
        })
        .unwrap()
        .seq
}

/// The list's answer for `principal` as a delegate (never admin) with `query`: the status and the body, or the
/// refusal.
fn delegate_answer(
    h: &Arc<ClaimHost>,
    principal: PrincipalId,
    query: &str,
) -> Result<(u16, InstallationList), Refusal> {
    match installations::list(h.packages.as_ref().unwrap(), principal, false, Some(query)) {
        Answer::Json(s, b) => Ok((s, serde_json::from_slice(&b).unwrap())),
        Answer::Refused(r) => Err(r),
        _ => panic!("neither a page nor a refusal"),
    }
}

/// DENY (SEAM-17 INV-MGT-09): a delegate's cursor resolves only among the installations its own binding created. One
/// that names OTHER's installation, the administrator's, or a position no installation has is the same
/// `MGT_INVALID_CURSOR`, so a forged cursor tells a foreign installation from an absent one by nothing. ALLOW: one that
/// names its own installation is a page (the next one after it).
#[test]
fn a_delegate_cursor_naming_another_installation_is_refused_as_an_absent_one() {
    let f = fleet("chan-list-cursor");
    let e = bound_install_from(&f.h, &f.d.0, BINDING, "ik_chan_list_again_01", 3);
    let delegate = delegate_principal(ConsoleBindingId::from_bytes(BINDING).unwrap()).unwrap();
    let forged = |position: u64| {
        format!(
            "cursor={}",
            crate::mgmt::audit_read::cursor_in(
                LIST_CURSOR_DOMAIN,
                position,
                delegate.as_bytes(),
                node().as_bytes()
            )
        )
    };
    let mut refusals = Vec::new();
    for position in [
        first_seq(&f.h, &f.b),
        first_seq(&f.h, &f.dd),
        first_seq(&f.h, &f.c),
        999_999,
    ] {
        let r = delegate_answer(&f.h, delegate, &forged(position)).unwrap_err();
        assert_eq!(r, Refusal::problem(nv_stx_errors::mgt::MGT_INVALID_CURSOR));
        refusals.push(r);
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]));
    // its own: after E comes A; after A nothing
    let (s, page) = delegate_answer(&f.h, delegate, &forged(first_seq(&f.h, &e))).unwrap();
    assert_eq!(s, 200);
    assert_eq!(
        page.items
            .iter()
            .map(|v| v.installation_id.to_text())
            .collect::<Vec<_>>(),
        [f.a.as_str()]
    );
    assert_eq!(page.next_cursor, None);
    let (_, first) = delegate_answer(&f.h, delegate, "page_size=1").unwrap();
    assert_eq!(first.items[0].installation_id.to_text(), e);
    assert_eq!(
        first.next_cursor.map(|c| format!("cursor={c}")),
        Some(forged(first_seq(&f.h, &e)))
    );
    drop(f.helper);
}
