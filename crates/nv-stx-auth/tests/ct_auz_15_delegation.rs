//! CT-AUZ-15: the delegation table (SEAM-14 §3.9 delegation rules; INV-AUZ-17).
//!
//! Self-grant, a group containing the granter, a non-delegable source, a wider scope, a tenant user given a system
//! role and an unknown role field are all `AUZ_ESCALATION_REJECTED` and audited as
//! `auz.privilege.escalation_rejected`; the legitimate grants beside them still pass.
//!
//! Oracle: the golden table `tests/vectors/auz-delegation-v1.json`, printed by the standard-library reference
//! `tools/fixture-ref/auz_delegation_ref.py` from the seam text (M0 rule F24; it shares no code with `rbac`). Names in
//! the table stand for IDs; this test gives each name its own ID of the right kind.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_auth::error::AuthError;
use nv_stx_auth::rbac::{
    Condition, ESCALATION_AUDIT_KIND, Escalation, PolicySnapshot, ResourceScope, Role, RoleBinding,
    RoleBindingSpec, Subject, may_grant,
};
use nv_stx_types::action::ActionId;
use nv_stx_types::id::{BucketId, GroupId, NamespaceId, NodeId, PrincipalId, RoleId, TenantId};
use nv_stx_types::principal::PrincipalHome;
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/auz-delegation-v1.json");

/// One ID per (kind, name): the kind tag in byte 0, the name's index in byte 1.
#[derive(Default)]
struct Ids(BTreeMap<(u8, String), u8>);

impl Ids {
    fn bytes(&mut self, kind: u8, name: &str) -> [u8; 16] {
        let n = u8::try_from(self.0.len() + 1).unwrap();
        let i = *self.0.entry((kind, name.to_owned())).or_insert(n);
        let mut b = [0u8; 16];
        b[0] = kind;
        b[1] = i;
        b
    }
    fn principal(&mut self, n: &str) -> PrincipalId {
        PrincipalId::from_bytes(self.bytes(1, n)).unwrap()
    }
    fn group(&mut self, n: &str) -> GroupId {
        GroupId::from_bytes(self.bytes(2, n)).unwrap()
    }
    fn tenant(&mut self, n: &str) -> TenantId {
        TenantId::from_bytes(self.bytes(3, n)).unwrap()
    }
    fn namespace(&mut self, n: &str) -> NamespaceId {
        NamespaceId::from_bytes(self.bytes(4, n)).unwrap()
    }
    fn bucket(&mut self, n: &str) -> BucketId {
        BucketId::from_bytes(self.bytes(5, n)).unwrap()
    }
    fn role(&mut self, n: &str) -> RoleId {
        RoleId::from_bytes(self.bytes(6, n)).unwrap()
    }
    fn node(&mut self, n: &str) -> NodeId {
        NodeId::from_bytes(self.bytes(7, n)).unwrap()
    }

    fn home(&mut self, v: &Value) -> PrincipalHome {
        match v.as_str().unwrap() {
            "system" => PrincipalHome::System,
            t => PrincipalHome::Tenant(self.tenant(t)),
        }
    }

    fn scope(&mut self, v: &Value) -> ResourceScope {
        let a: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        match a.as_slice() {
            ["system"] => ResourceScope::System,
            ["tenant", t] => ResourceScope::Tenant(self.tenant(t)),
            ["namespace", t, n] => ResourceScope::Namespace(self.tenant(t), self.namespace(n)),
            ["bucket", t, n, b] => {
                ResourceScope::Bucket(self.tenant(t), self.namespace(n), self.bucket(b))
            }
            ["prefix", t, n, b, p] => ResourceScope::Prefix(
                self.tenant(t),
                self.namespace(n),
                self.bucket(b),
                (*p).to_owned(),
            ),
            ["node", x] => ResourceScope::Node(self.node(x)),
            other => panic!("scope {other:?}"),
        }
    }

    fn subject(&mut self, v: &Value) -> Subject {
        match (v[0].as_str().unwrap(), v[1].as_str().unwrap()) {
            ("principal", p) => Subject::Principal(self.principal(p)),
            ("group", g) => Subject::Group(self.group(g)),
            other => panic!("subject {other:?}"),
        }
    }
}

fn conditions(v: &Value) -> Vec<Condition> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| match (c[0].as_str().unwrap(), &c[1]) {
            ("not_after", ms) => Condition::NotAfter(ms.as_u64().unwrap()),
            ("not_before", ms) => Condition::NotBefore(ms.as_u64().unwrap()),
            other => panic!("condition {other:?}"),
        })
        .collect()
}

fn snapshot(ids: &mut Ids, s: &Value) -> PolicySnapshot {
    let mut snap = PolicySnapshot::default();
    for (p, home) in s["principals"].as_object().unwrap() {
        let (id, h) = (ids.principal(p), ids.home(home));
        snap.principal_homes.insert(id, h);
    }
    for (g, v) in s["groups"].as_object().unwrap() {
        let id = ids.group(g);
        let h = ids.home(&v["home"]);
        snap.group_homes.insert(id, h);
        let members: BTreeSet<PrincipalId> = v["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| ids.principal(m.as_str().unwrap()))
            .collect();
        snap.group_members.insert(id, members);
    }
    for (r, actions) in s["roles"].as_object().unwrap() {
        let actions = actions
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap().parse::<ActionId>().unwrap())
            .collect();
        snap.roles.insert(ids.role(r), Role { actions });
    }
    for (n, t) in s["namespaces"].as_object().unwrap() {
        let (n, t) = (ids.namespace(n), ids.tenant(t.as_str().unwrap()));
        snap.namespace_tenant.insert(n, t);
    }
    for (b, n) in s["buckets"].as_object().unwrap() {
        let (b, n) = (ids.bucket(b), ids.namespace(n.as_str().unwrap()));
        snap.bucket_namespace.insert(b, n);
    }
    for b in s["bindings"].as_array().unwrap() {
        snap.bindings.push(RoleBinding {
            subject: ids.subject(&b["subject"]),
            role: ids.role(b["role"].as_str().unwrap()),
            scope: ids.scope(&b["scope"]),
            conditions: conditions(&b["conditions"]),
            delegable: b["delegable"].as_bool().unwrap(),
            active: b["active"].as_bool().unwrap(),
        });
    }
    snap
}

fn reason(e: Escalation) -> &'static str {
    match e {
        Escalation::UnknownField => "unknown_field",
        Escalation::SelfGrant => "self_grant",
        Escalation::GroupContainsGranter => "group_contains_granter",
        Escalation::NestedIdOutsideChain => "nested_id_outside_chain",
        Escalation::TenantSubjectOutsideTenant => "tenant_subject_outside_tenant",
        Escalation::UnknownRole => "unknown_role",
        Escalation::NonDelegableSource => "non_delegable_source",
        Escalation::WiderScope => "wider_scope",
        Escalation::ConditionsDropped => "conditions_dropped",
        Escalation::ActionsNotCovered => "actions_not_covered",
    }
}

#[test]
fn ct_auz_15_delegation_table_matches_the_reference() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let mut ids = Ids::default();
    let snap = snapshot(&mut ids, &v["snapshot"]);
    let cases = v["cases"].as_array().unwrap();
    let (mut allowed, mut refused) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let r = &c["request"];
        let fields: Vec<&str> = c["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        let spec = RoleBindingSpec {
            subject: ids.subject(&r["subject"]),
            role: ids.role(r["role"].as_str().unwrap()),
            scope: ids.scope(&r["scope"]),
            conditions: conditions(&r["conditions"]),
            delegable: r["delegable"].as_bool().unwrap(),
        };
        let granter = ids.principal(c["granter"].as_str().unwrap());
        let got =
            RoleBindingSpec::check_fields(fields).and_then(|()| may_grant(granter, &spec, &snap));
        match (c["expect"].as_str().unwrap(), got) {
            ("ok", Ok(())) => allowed += 1,
            (want, Err(e)) => {
                assert_eq!(reason(e), want, "{name}");
                // every refusal is AUZ_ESCALATION_REJECTED and audited
                assert_eq!(e.error().code(), c["code"].as_str(), "{name}");
                assert_eq!(AuthError::from(e), AuthError::EscalationRejected, "{name}");
                assert_eq!(Some(e.audit_kind()), c["audit_kind"].as_str(), "{name}");
                refused += 1;
            }
            (want, got) => panic!("{name}: want {want}, got {got:?}"),
        }
    }
    assert!(
        allowed >= 6 && refused >= 15,
        "allowed {allowed}, refused {refused}"
    );
}

/// The six CT-AUZ-15 rows by name, so a fixture edit cannot quietly drop one.
#[test]
fn ct_auz_15_every_named_row_is_present_and_refused() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let by_name: BTreeMap<&str, &str> = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c["expect"].as_str().unwrap()))
        .collect();
    for (row, want) in [
        ("self-grant", "self_grant"),
        ("group-containing-granter", "group_contains_granter"),
        ("non-delegable-source", "non_delegable_source"),
        ("wider-scope", "wider_scope"),
        (
            "tenant-user-given-system-role",
            "tenant_subject_outside_tenant",
        ),
        ("unknown-role-field", "unknown_field"),
    ] {
        assert_eq!(by_name.get(row).copied(), Some(want), "{row}");
    }
    assert_eq!(ESCALATION_AUDIT_KIND, "auz.privilege.escalation_rejected");
    assert_eq!(
        AuthError::EscalationRejected.code(),
        Some("AUZ_ESCALATION_REJECTED")
    );
}

#[test]
fn scope_containment() {
    let mut ids = Ids::default();
    let (t1, t2) = (ids.tenant("t1"), ids.tenant("t2"));
    let (n1, b1, x) = (ids.namespace("n1"), ids.bucket("b1"), ids.node("x"));
    let ns = ResourceScope::Namespace(t1, n1);
    let pre = |p: &str| ResourceScope::Prefix(t1, n1, b1, p.to_owned());
    assert!(ResourceScope::System.contains(&ns));
    assert!(!ResourceScope::System.contains(&ResourceScope::Node(x)));
    assert!(ResourceScope::Node(x).contains(&ResourceScope::Node(x)));
    assert!(ResourceScope::Tenant(t1).contains(&pre("a/")));
    assert!(!ResourceScope::Tenant(t2).contains(&ns));
    assert!(ns.contains(&ResourceScope::Bucket(t1, n1, b1)));
    assert!(!ResourceScope::Bucket(t1, n1, b1).contains(&ns));
    assert!(pre("logs/").contains(&pre("logs/2026/")));
    assert!(!pre("logs/2026/").contains(&pre("logs/")));
}
