//! The node's diagnostics (SEAM-17 §3.12 `GET /v1/system/diagnostics`, "node-scoped, bounded", ADMIN §1.1 L31, §3
//! L104; S1.6 task 5, the SEAM-17 owner's ruling of 16 November 2026, "diagnostics view v1"): view v1.
//!
//! The smallest honest view: facts the agent already holds in memory and already reports on other routes, gathered
//! into one bounded list. No SCC message is sent (the `DiagnosticsQuery`/`DiagnosticsResult` role fan-out of SEAM-17
//! §3.21.1 is a later slice), and no file, log or journal is read. Each component is built from the same values the
//! owning route serves:
//!
//! - `service`: the services list (`GET /v1/system/nodes/{node_id}/services`); `detail` is the service's unit;
//! - `role`: the role list (`GET /v1/system/nodes/{node_id}/roles`): `not_assigned`, else `ready` or `not_ready`;
//! - `health`: the health inventory (`GET /v1/system/health`): its components (`detail` the component's kind) and its
//!   dependencies (`detail` `dependency`);
//! - `provider`: the supervised provider processes' states, the services list's words;
//! - `scc`: whether the agent holds a storage SCC handle (`connected`) or not (`absent`); no query is sent.
//!
//! A source that is not available reads one component `{kind, name: <the source>, state: "unavailable"}`, never
//! invented and never omitted. With no source at all there is no view (the route answers 503, never an empty 200).
//! Components are sorted by `(kind, name)`, at most [`MAX_COMPONENTS`]; more are cut there and `truncated` is `true`
//! (absent otherwise). A `detail` is at most [`MAX_DETAIL_BYTES`] printable ASCII bytes, and only text another route
//! already publishes (SEAM-18 INV-TEL-07, INV-TEL-10: no customer data paths, object keys, bucket names, tokens or keys).
//!
//! This is a RESPONSE view: it tolerates unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The tests pin the exact member sets instead.

use serde::{Deserialize, Serialize};

use crate::discovery::{RoleReadiness, SystemHealth};
use crate::node::NodeService;

/// `GET /v1/system/diagnostics` (SEAM-17 §3.12).
pub const DIAGNOSTICS_PATH: &str = "/v1/system/diagnostics";

/// The route's operation name.
pub const OPERATION: &str = "system.diagnostics.get";

/// The most components one view carries.
pub const MAX_COMPONENTS: usize = 128;

/// The longest `detail`, bytes.
pub const MAX_DETAIL_BYTES: usize = 256;

/// `kind` of a services-list entry.
pub const KIND_SERVICE: &str = "service";
/// `kind` of a role-list entry.
pub const KIND_ROLE: &str = "role";
/// `kind` of a health-inventory entry.
pub const KIND_HEALTH: &str = "health";
/// `kind` of a supervised provider process.
pub const KIND_PROVIDER: &str = "provider";
/// `kind` of the storage SCC presence.
pub const KIND_SCC: &str = "scc";

/// `state` of a component whose source is not available.
pub const STATE_UNAVAILABLE: &str = "unavailable";
/// `state` of the storage SCC when the agent holds its handle.
pub const SCC_CONNECTED: &str = "connected";
/// `state` of the storage SCC when the agent holds none.
pub const SCC_ABSENT: &str = "absent";
/// `name` of the storage SCC component.
pub const SCC_STORAGE: &str = "storage";
/// `detail` of a health dependency.
pub const DETAIL_DEPENDENCY: &str = "dependency";

/// The exact members of view v1, in their wire order (`truncated` only when `true`).
pub const MEMBERS: [&str; 4] = ["node_id", "observed_unix_ms", "components", "truncated"];
/// The members of one component, in their wire order (`detail` absent when there is none).
pub const COMPONENT_MEMBERS: [&str; 4] = ["name", "kind", "state", "detail"];

/// One component of [`NodeDiagnosticsView`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsComponent {
    /// The component's name as its owning route publishes it, or the source's name when that is unavailable.
    pub name: String,
    /// `service`, `role`, `health`, `provider` or `scc`.
    pub kind: String,
    /// The owning route's word for its state, or `unavailable`.
    pub state: String,
    /// At most [`MAX_DETAIL_BYTES`] printable ASCII bytes the owning route already publishes; absent when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl DiagnosticsComponent {
    fn new(kind: &str, name: &str, state: &str, detail: Option<&str>) -> Self {
        Self {
            name: name.to_owned(),
            kind: kind.to_owned(),
            state: state.to_owned(),
            detail: detail.and_then(bounded_detail),
        }
    }

    fn unavailable(kind: &str, source: &str) -> Self {
        Self::new(kind, source, STATE_UNAVAILABLE, None)
    }
}

/// `text` when it is a non-empty run of at most [`MAX_DETAIL_BYTES`] printable ASCII bytes, else nothing: a detail is
/// dropped, never cut or escaped.
fn bounded_detail(text: &str) -> Option<String> {
    (!text.is_empty()
        && text.len() <= MAX_DETAIL_BYTES
        && text.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    .then(|| text.to_owned())
}

/// What the agent holds for the view, each source `None` when it is not available.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiagnosticsSources<'a> {
    /// The services list (`GET /v1/system/nodes/{node_id}/services`).
    pub services: Option<&'a [NodeService]>,
    /// The role list (`GET /v1/system/nodes/{node_id}/roles`).
    pub roles: Option<&'a [RoleReadiness]>,
    /// The health inventory (`GET /v1/system/health`).
    pub health: Option<&'a SystemHealth>,
    /// The supervised provider processes: (service name, the services list's state word).
    pub providers: Option<&'a [(&'a str, &'a str)]>,
    /// Whether the agent holds a storage SCC handle.
    pub storage_scc: Option<bool>,
}

/// No source was available: the route answers 503, never an empty 200 (SEAM-17 INV-MGT-04).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoDiagnosticsSource;

/// The role list's state word for one role: `not_assigned`, else `ready` or `not_ready`.
fn role_state(r: &RoleReadiness) -> &'static str {
    match (r.assigned, r.ready) {
        (false, _) => "not_assigned",
        (true, true) => "ready",
        (true, false) => "not_ready",
    }
}

/// `GET /v1/system/diagnostics`: this node's diagnostics, view v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDiagnosticsView {
    /// This node's ID text.
    pub node_id: String,
    /// When the view was taken, Unix milliseconds of the agent's wall clock (display only), a decimal string.
    pub observed_unix_ms: String,
    /// The components, sorted by `(kind, name)`, at most [`MAX_COMPONENTS`].
    pub components: Vec<DiagnosticsComponent>,
    /// `true` when more components existed than [`MAX_COMPONENTS`]; absent otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl NodeDiagnosticsView {
    /// The view of `sources` for node `node_id` at `observed_unix_ms`.
    ///
    /// # Errors
    /// [`NoDiagnosticsSource`] when every source is `None`.
    pub fn build(
        node_id: String,
        observed_unix_ms: u64,
        sources: &DiagnosticsSources<'_>,
    ) -> Result<Self, NoDiagnosticsSource> {
        let s = sources;
        if s.services.is_none()
            && s.roles.is_none()
            && s.health.is_none()
            && s.providers.is_none()
            && s.storage_scc.is_none()
        {
            return Err(NoDiagnosticsSource);
        }
        let mut c = Vec::new();
        match s.services {
            Some(list) => c.extend(list.iter().map(|x| {
                DiagnosticsComponent::new(KIND_SERVICE, &x.service, &x.state, Some(x.unit.as_str()))
            })),
            None => c.push(DiagnosticsComponent::unavailable(KIND_SERVICE, "services")),
        }
        match s.roles {
            Some(list) => c.extend(
                list.iter()
                    .map(|r| DiagnosticsComponent::new(KIND_ROLE, &r.role, role_state(r), None)),
            ),
            None => c.push(DiagnosticsComponent::unavailable(KIND_ROLE, "roles")),
        }
        match s.health {
            Some(h) => {
                c.extend(h.components.iter().map(|x| {
                    DiagnosticsComponent::new(
                        KIND_HEALTH,
                        &x.name,
                        &x.status,
                        Some(x.kind.as_str()),
                    )
                }));
                c.extend(h.dependencies.iter().map(|d| {
                    DiagnosticsComponent::new(
                        KIND_HEALTH,
                        &d.name,
                        &d.status,
                        Some(DETAIL_DEPENDENCY),
                    )
                }));
            }
            None => c.push(DiagnosticsComponent::unavailable(KIND_HEALTH, "health")),
        }
        match s.providers {
            Some(list) => {
                c.extend(list.iter().map(|(name, state)| {
                    DiagnosticsComponent::new(KIND_PROVIDER, name, state, None)
                }))
            }
            None => c.push(DiagnosticsComponent::unavailable(
                KIND_PROVIDER,
                "providers",
            )),
        }
        let scc = match s.storage_scc {
            Some(true) => SCC_CONNECTED,
            Some(false) => SCC_ABSENT,
            None => STATE_UNAVAILABLE,
        };
        c.push(DiagnosticsComponent::new(KIND_SCC, SCC_STORAGE, scc, None));
        c.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
        let truncated = c.len() > MAX_COMPONENTS;
        c.truncate(MAX_COMPONENTS);
        Ok(Self {
            node_id,
            observed_unix_ms: observed_unix_ms.to_string(),
            components: c,
            truncated,
        })
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::meta::Rfc3339Millis;
    use crate::node::{
        CP006_PROVIDER_SERVICE, CP020_PROVIDER_SERVICE, CP023_PROVIDER_SERVICE, empty_host_roles,
        empty_host_services,
    };

    /// The empty host's view with CP-023 running and a storage SCC held, written here as literal wire text.
    const FULL: &str = concat!(
        r#"{"node_id":"nd_x","observed_unix_ms":"1762400000123","components":["#,
        r#"{"name":"cluster","kind":"health","state":"not_associated","detail":"dependency"},"#,
        r#"{"name":"kms","kind":"health","state":"not_assigned","detail":"role"},"#,
        r#"{"name":"lb","kind":"health","state":"not_assigned","detail":"role"},"#,
        r#"{"name":"nv-stx-agent","kind":"health","state":"pass","detail":"service"},"#,
        r#"{"name":"nv-stx-provider@cp-023","kind":"health","state":"pass","detail":"service"},"#,
        r#"{"name":"storage","kind":"health","state":"not_assigned","detail":"role"},"#,
        r#"{"name":"nv-stx-provider@cp-006","kind":"provider","state":"not_installed"},"#,
        r#"{"name":"nv-stx-provider@cp-020","kind":"provider","state":"not_installed"},"#,
        r#"{"name":"nv-stx-provider@cp-023","kind":"provider","state":"running"},"#,
        r#"{"name":"kms","kind":"role","state":"not_assigned"},"#,
        r#"{"name":"lb","kind":"role","state":"not_assigned"},"#,
        r#"{"name":"storage","kind":"role","state":"not_assigned"},"#,
        r#"{"name":"storage","kind":"scc","state":"connected"},"#,
        r#"{"name":"nv-stx-agent","kind":"service","state":"running","detail":"nv-stx-agent.service"},"#,
        r#"{"name":"nv-stx-kms","kind":"service","state":"not_installed","detail":"nv-stx-kms.service"},"#,
        r#"{"name":"nv-stx-lb","kind":"service","state":"not_installed","detail":"nv-stx-lb.service"},"#,
        r#"{"name":"nv-stx-provider@cp-006","kind":"service","state":"not_installed","detail":"nv-stx-provider@cp-006.service"},"#,
        r#"{"name":"nv-stx-provider@cp-020","kind":"service","state":"not_installed","detail":"nv-stx-provider@cp-020.service"},"#,
        r#"{"name":"nv-stx-provider@cp-023","kind":"service","state":"running","detail":"nv-stx-provider@cp-023.service"},"#,
        r#"{"name":"nv-stx-storage","kind":"service","state":"not_installed","detail":"nv-stx-storage.service"}"#,
        r#"]}"#
    );

    fn services() -> Vec<NodeService> {
        let mut s = empty_host_services();
        for x in s.iter_mut().filter(|x| x.service == CP023_PROVIDER_SERVICE) {
            "running".clone_into(&mut x.state);
        }
        s
    }

    fn providers() -> [(&'static str, &'static str); 3] {
        [
            (CP023_PROVIDER_SERVICE, "running"),
            (CP020_PROVIDER_SERVICE, "not_installed"),
            (CP006_PROVIDER_SERVICE, "not_installed"),
        ]
    }

    fn health(services: &[NodeService], roles: &[RoleReadiness]) -> SystemHealth {
        SystemHealth::of(
            "nd_x".into(),
            Rfc3339Millis::from_unix_millis(1_762_400_000_123).unwrap(),
            services,
            roles,
        )
    }

    #[test]
    fn the_diagnostics_view_round_trips_in_its_wire_form() {
        let (s, r, p) = (services(), empty_host_roles(), providers());
        let h = health(&s, &r);
        let src = DiagnosticsSources {
            services: Some(s.as_slice()),
            roles: Some(r.as_slice()),
            health: Some(&h),
            providers: Some(p.as_slice()),
            storage_scc: Some(true),
        };
        let v = NodeDiagnosticsView::build("nd_x".into(), 1_762_400_000_123, &src).unwrap();
        assert_eq!(serde_json::to_string(&v).unwrap(), FULL);
        assert_eq!(
            serde_json::from_str::<NodeDiagnosticsView>(FULL).unwrap(),
            v
        );
        // a response view tolerates an unknown member at every level
        let extra = FULL
            .replacen(r#""node_id""#, r#""x":1,"node_id""#, 1)
            .replacen(r#""name":"cluster""#, r#""y":[2],"name":"cluster""#, 1);
        assert_ne!(extra, FULL);
        assert_eq!(
            serde_json::from_str::<NodeDiagnosticsView>(&extra).unwrap(),
            v
        );
        // an assigned role reads ready or not_ready, as the role list's two flags say
        let roles = [
            RoleReadiness {
                role: "lb".into(),
                assigned: true,
                ready: true,
            },
            RoleReadiness {
                role: "storage".into(),
                assigned: true,
                ready: false,
            },
        ];
        let v = NodeDiagnosticsView::build(
            "nd_x".into(),
            1,
            &DiagnosticsSources {
                roles: Some(roles.as_slice()),
                ..DiagnosticsSources::default()
            },
        )
        .unwrap();
        let states: Vec<(&str, &str)> = v
            .components
            .iter()
            .filter(|c| c.kind == KIND_ROLE)
            .map(|c| (c.name.as_str(), c.state.as_str()))
            .collect();
        assert_eq!(states, [("lb", "ready"), ("storage", "not_ready")]);
    }

    #[test]
    fn a_missing_source_reads_unavailable_and_none_is_no_view() {
        // every source missing: no view at all (the route's 503)
        assert_eq!(
            NodeDiagnosticsView::build("nd_x".into(), 1, &DiagnosticsSources::default()),
            Err(NoDiagnosticsSource)
        );
        // one source held: each missing one reads one unavailable component named after its source, never omitted
        let s = services();
        let v = NodeDiagnosticsView::build(
            "nd_x".into(),
            1,
            &DiagnosticsSources {
                services: Some(s.as_slice()),
                ..DiagnosticsSources::default()
            },
        )
        .unwrap();
        let unavailable: Vec<(&str, &str)> = v
            .components
            .iter()
            .filter(|c| c.state == STATE_UNAVAILABLE)
            .map(|c| (c.kind.as_str(), c.name.as_str()))
            .collect();
        assert_eq!(
            unavailable,
            [
                ("health", "health"),
                ("provider", "providers"),
                ("role", "roles"),
                ("scc", "storage"),
            ]
        );
        assert!(
            v.components
                .iter()
                .all(|c| c.state != STATE_UNAVAILABLE || c.detail.is_none())
        );
        assert_eq!(
            v.components
                .iter()
                .filter(|c| c.kind == KIND_SERVICE)
                .count(),
            s.len()
        );
        // the SCC: held is connected, not held is absent (never unavailable when the agent knows)
        let v = NodeDiagnosticsView::build(
            "nd_x".into(),
            1,
            &DiagnosticsSources {
                storage_scc: Some(false),
                ..DiagnosticsSources::default()
            },
        )
        .unwrap();
        assert!(v.components.contains(&DiagnosticsComponent {
            name: "storage".into(),
            kind: "scc".into(),
            state: "absent".into(),
            detail: None,
        }));
    }

    #[test]
    fn the_view_is_cut_at_128_sorted_and_details_are_bounded() {
        // 200 services plus the four unavailable sources: the first 128 by (kind, name), truncated true
        let many: Vec<NodeService> = (0..200)
            .map(|i| NodeService {
                service: format!("svc-{i:03}"),
                unit: if i == 0 {
                    "x".repeat(MAX_DETAIL_BYTES + 1)
                } else if i == 1 {
                    "bad\u{1b}[2J".to_owned()
                } else if i == 2 {
                    "y".repeat(MAX_DETAIL_BYTES)
                } else {
                    format!("svc-{i:03}.service")
                },
                state: "running".into(),
            })
            .collect();
        let v = NodeDiagnosticsView::build(
            "nd_x".into(),
            1,
            &DiagnosticsSources {
                services: Some(many.as_slice()),
                ..DiagnosticsSources::default()
            },
        )
        .unwrap();
        assert_eq!(v.components.len(), MAX_COMPONENTS);
        assert!(v.truncated);
        let keys: Vec<(&str, &str)> = v
            .components
            .iter()
            .map(|c| (c.kind.as_str(), c.name.as_str()))
            .collect();
        assert!(keys.windows(2).all(|w| w[0] <= w[1]), "sorted");
        // health, provider, role and scc sort before service: four of them, then 124 services
        assert_eq!(keys[..4].iter().filter(|k| k.0 != "service").count(), 4);
        assert_eq!(keys[4], ("service", "svc-000"));
        assert_eq!(keys[127], ("service", "svc-123"));
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["truncated"], true);
        // an over-long or unprintable detail is dropped, never cut; exactly 256 printable bytes stay
        assert_eq!(v.components[4].detail, None);
        assert_eq!(v.components[5].detail, None);
        assert_eq!(
            v.components[6].detail.as_deref(),
            Some("y".repeat(MAX_DETAIL_BYTES).as_str())
        );
        // exactly 128: not truncated, and the member is absent
        let fit: Vec<NodeService> = many.into_iter().take(MAX_COMPONENTS - 4).collect();
        let v = NodeDiagnosticsView::build(
            "nd_x".into(),
            1,
            &DiagnosticsSources {
                services: Some(fit.as_slice()),
                ..DiagnosticsSources::default()
            },
        )
        .unwrap();
        assert_eq!(v.components.len(), MAX_COMPONENTS);
        assert!(!v.truncated);
        assert!(serde_json::to_value(&v).unwrap().get("truncated").is_none());
    }

    #[test]
    fn the_diagnostics_words_and_members_are_pinned() {
        assert_eq!(DIAGNOSTICS_PATH, "/v1/system/diagnostics");
        assert_eq!(OPERATION, "system.diagnostics.get");
        assert_eq!(MAX_COMPONENTS, 128);
        assert_eq!(MAX_DETAIL_BYTES, 256);
        assert_eq!(
            [
                KIND_SERVICE,
                KIND_ROLE,
                KIND_HEALTH,
                KIND_PROVIDER,
                KIND_SCC
            ],
            ["service", "role", "health", "provider", "scc"]
        );
        assert_eq!(
            [STATE_UNAVAILABLE, SCC_CONNECTED, SCC_ABSENT, SCC_STORAGE],
            ["unavailable", "connected", "absent", "storage"]
        );
        let v: serde_json::Value = serde_json::from_str(FULL).unwrap();
        let keys = |v: &serde_json::Value| {
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort_unstable();
            k
        };
        let sorted = |m: &[&str]| {
            let mut m: Vec<String> = m.iter().map(|s| (*s).to_owned()).collect();
            m.sort_unstable();
            m
        };
        // truncated is absent when false
        assert_eq!(keys(&v), sorted(&MEMBERS[..3]));
        assert_eq!(keys(&v["components"][0]), sorted(&COMPONENT_MEMBERS));
        assert_eq!(keys(&v["components"][6]), sorted(&COMPONENT_MEMBERS[..3]));
        // the wire order is the MEMBERS order
        let pos = |m: &str| FULL.find(&format!("\"{m}\":")).unwrap();
        assert!(MEMBERS[..3].windows(2).all(|w| pos(w[0]) < pos(w[1])));
        assert!(COMPONENT_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        // no entity tag or revision
        for word in ["revision", "etag", "generation"] {
            assert!(!FULL.contains(word), "{word}");
        }
    }
}
