//! S5.8 slice 1 part J: the bed's system seeds over the TEST-ONLY in-memory store of `bucket_admin::tests` (never
//! integration evidence, INV-MD-46), read back through the product readers (`ingress_groups::read_ingress_group`,
//! `system_authz::read_system_authz`) under their own read scopes, never the seed's encoder.
//!
//! - ALLOW: a seeded group reads back field for field at `record_revision` 1; a seeded binding reads back as the one
//!   Active System binding of its principal to `system.infrastructure-admin`, with the principal's system-home `0x04`.
//! - Twice: the same input again is `Unchanged`, nothing written (as the TimePolicy seed); a different body under the
//!   same key is `Differs`, nothing written.
//! - DENY: a body MD's encoder refuses writes nothing; an existing `0x04` of the principal that is not Active, or not at
//!   the system home, refuses the binding seed with nothing written.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FrontendMode, FrontendSpec, MemberDesired, MemberNet, ProxyProtocol,
    RouteAlias, WeightMode,
};
use nv_stx_types::id::IngressGroupId;

const G: [u8; 16] = [0x1B; 16];
const P: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0x11; 16];
const GRANTOR: [u8; 16] = [0x6B; 16];

/// The in-memory store as one seed transaction: reads see the rows as stored, an insert of an existing key fails.
struct MemSeed<'a>(&'a Mem);

impl SeedTxn for MemSeed<'_> {
    async fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.snapshot().get(key).cloned())
    }
    async fn insert(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), MdError> {
        if self.0.snapshot().contains_key(&key) {
            return Err(NvStxError::builder(md::MD_CONFLICT).build());
        }
        self.0.insert_value(key, value);
        Ok(())
    }
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

fn group(revision: u64, weight: u32) -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: G.to_vec(),
        revision,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0xE1; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![MemberNet {
            name: "m_a1".into(),
            node_id: vec![0xA1; 16],
            s3: "198.51.100.11:9000".into(),
            s3_proxied: String::new(),
            readiness_port: 7444,
            weight,
            desired: MemberDesired::Serve as u32,
        }],
        weights: WeightMode::Equal as u32,
        slow_start_s: 60,
        proxy_protocol: ProxyProtocol::Off as u32,
        frontends: vec![FrontendSpec {
            frontend_id: "fe-public".into(),
            mode: FrontendMode::CustomerManaged as u32,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

fn seed_group(mem: &Mem, g: &IngressGroup) -> Result<SystemSeedOutcome, MdError> {
    block_on(seed_ingress_group_in(&mut MemSeed(mem), g))
}

fn binding_seed(principal: [u8; 16]) -> SystemBindingSeed {
    SystemBindingSeed {
        binding: RoleBindingId::from_bytes(B).unwrap(),
        principal: PrincipalId::from_bytes(principal).unwrap(),
        granted_by: PrincipalId::from_bytes(GRANTOR).unwrap(),
    }
}

fn seed_binding(mem: &Mem, s: &SystemBindingSeed) -> Result<SystemSeedOutcome, MdError> {
    block_on(seed_system_binding_in(&mut MemSeed(mem), s))
}

fn read_group(mem: &Mem) -> Option<(IngressGroup, u64)> {
    block_on(crate::ingress_groups::read_ingress_group(
        mem,
        &MetadataScope::for_test_ingress_groups(deadline()),
        IngressGroupId::from_bytes(G).unwrap(),
    ))
    .unwrap()
}

/// ALLOW: the seed writes one row, which `read_ingress_group` reads back field for field at revision 1. Twice: the
/// same group again is `Unchanged` and writes nothing.
#[test]
fn s58_j_a_seeded_group_reads_back_at_revision_1_and_a_second_seed_is_unchanged() {
    let mem = Mem::default();
    assert_eq!(
        seed_group(&mem, &group(1, 100)).unwrap(),
        SystemSeedOutcome::Written
    );
    assert_eq!(mem.snapshot().len(), 1, "one row");
    assert_eq!(read_group(&mem), Some((group(1, 100), 1)));
    let before = mem.snapshot();
    assert_eq!(
        seed_group(&mem, &group(1, 100)).unwrap(),
        SystemSeedOutcome::Unchanged
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// Twice, with another body under the same group: `Differs`, nothing written, the first body still reads at revision
/// 1. DENY: a body MD's encoder refuses (an IngressRevision of 0, a short group ID) writes nothing.
#[test]
fn s58_j_another_body_is_never_replaced_and_a_bad_body_writes_nothing() {
    let mem = Mem::default();
    seed_group(&mem, &group(1, 100)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        seed_group(&mem, &group(2, 50)).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(read_group(&mem), Some((group(1, 100), 1)));
    let empty = Mem::default();
    assert!(seed_group(&empty, &group(0, 100)).is_err());
    let mut short = group(1, 100);
    short.group_id = vec![0x1B; 15];
    assert!(seed_group(&empty, &short).is_err());
    assert_eq!(empty.snapshot(), BTreeMap::new(), "nothing written");
}

/// ALLOW: the binding seed writes the System `0x06` and the principal's system-home `0x04`; `read_system_authz` under the
/// principal's `RoleBindingRead` scope reads them back: the principal Active at the system home, and exactly one
/// System binding, Active, of that principal to `system.infrastructure-admin`, at revision 1. Twice: `Unchanged`.
#[test]
fn s58_j_a_seeded_binding_is_read_back_by_read_system_authz_as_active() {
    let mem = Mem::default();
    let s = binding_seed(P);
    assert_eq!(seed_binding(&mem, &s).unwrap(), SystemSeedOutcome::Written);
    assert_eq!(mem.snapshot().len(), 2, "the 0x06 and the 0x04");
    let facts = block_on(crate::system_authz::read_system_authz(
        &mem,
        &MetadataScope::for_test_role_binding_read(s.principal, deadline()),
        s.principal,
    ))
    .unwrap();
    let p = facts.principal.as_ref().unwrap();
    assert_eq!(p.record.principal_id, P.to_vec());
    assert!(p.record.home_tenant_id.is_empty(), "the system home");
    assert_eq!(p.record.state, PRINCIPAL_ACTIVE);
    let [b] = facts.bindings.as_slice() else {
        panic!("{}", facts.bindings.len())
    };
    assert_eq!(b.revision, 1);
    assert_eq!(b.record.state, RoleBindingState::Active as i32);
    assert_eq!(admin_scope_of(&b.record).unwrap(), AdminScope::System);
    assert_eq!(b.record.subject, Some(Subject::PrincipalId(P.to_vec())));
    assert_eq!(
        b.record.role_id,
        nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN.to_vec()
    );
    assert_eq!(b.record.role_id[14..], [0x01, 0x03]);
    assert_eq!(b.record.binding_id, B.to_vec());
    let before = mem.snapshot();
    assert_eq!(
        seed_binding(&mem, &s).unwrap(),
        SystemSeedOutcome::Unchanged
    );
    assert_eq!(mem.snapshot(), before, "nothing written");
}

/// Twice, with another principal under the same binding ID: `Differs`, nothing written. An existing system-home
/// `0x04` of the principal that is Active (another kind and generation) is kept and only the `0x06` is written. DENY:
/// one that is not Active refuses the seed with nothing written.
#[test]
fn s58_j_the_binding_seed_never_replaces_a_row_and_needs_an_active_principal() {
    let mem = Mem::default();
    seed_binding(&mem, &binding_seed(P)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        seed_binding(&mem, &binding_seed([0xA2; 16])).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(mem.snapshot(), before);
    // an existing Active principal row is kept as stored
    let kept = Mem::default();
    let [_, (kp, _)] = system_binding_rows(&binding_seed(P)).unwrap();
    let own = PrincipalRecord {
        kind: 2,
        state_generation: 7,
        ..system_principal(PrincipalId::from_bytes(P).unwrap())
    };
    let stored = encode_system(&kp, &own).unwrap();
    kept.insert_value(kp.clone(), stored.clone());
    assert_eq!(
        seed_binding(&kept, &binding_seed(P)).unwrap(),
        SystemSeedOutcome::Written
    );
    assert_eq!(
        kept.snapshot().get(&kp),
        Some(&stored),
        "the 0x04 as stored"
    );
    assert_eq!(kept.snapshot().len(), 2);
    // DENY: a suspended principal
    let suspended = Mem::default();
    let off = PrincipalRecord {
        state: nv_stx_metadata::records::cluster_session::PRINCIPAL_SUSPENDED,
        ..system_principal(PrincipalId::from_bytes(P).unwrap())
    };
    suspended.insert_value(kp.clone(), encode_system(&kp, &off).unwrap());
    let before = suspended.snapshot();
    assert_eq!(
        seed_binding(&suspended, &binding_seed(P)).unwrap(),
        SystemSeedOutcome::Differs
    );
    assert_eq!(suspended.snapshot(), before, "nothing written");
}
