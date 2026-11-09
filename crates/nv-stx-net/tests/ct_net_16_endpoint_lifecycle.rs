//! CT-NET-16 (SEAM-12 §3.8.2-§3.8.4, INV-NET-15, INV-NET-16; OD-NET-11): the endpoint lifecycle. The generation bump
//! table and the state diagram are read from the seam document itself (the independent oracle: a code table that
//! drifted from §3.8.3 or §3.8.4 fails here); publication preconditions, tombstones and the alias rebind rule are
//! DENY/PRESERVE pairs.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use nv_stx_net::endpoint::{
    AddressingStyles, AliasBindings, AliasConflict, AliasError, AliasName, Change, EndpointState,
    LifecycleEvent, Precondition, PublicationFacts, bump, check_publication, san_covers,
};
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{EndpointId, NamespaceId};

fn seam12() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../PLANS/architecture/seams/SEAM-12-network-topology.md");
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The body of the section starting at `heading`, up to the next heading of any level.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let start = doc
        .find(heading)
        .unwrap_or_else(|| panic!("SEAM-12 {heading}"));
    let body = &doc[start + heading.len()..];
    let end = body
        .find("\n#### ")
        .into_iter()
        .chain(body.find("\n### "))
        .min();
    &body[..end.unwrap_or(body.len())]
}

fn ep(n: u128) -> EndpointId {
    EndpointId::from_bytes(n.to_be_bytes()).expect("endpoint id")
}

fn ns(n: u128) -> NamespaceId {
    NamespaceId::from_bytes(n.to_be_bytes()).expect("namespace id")
}

fn alias(s: &str) -> AliasName {
    AliasName::new(s).expect("alias")
}

fn generation(n: u64) -> EndpointGeneration {
    EndpointGeneration::new(n).expect("generation")
}

/// §3.8.3, row by row: the `generation` and `exposure_revision` cells and the tombstone note, against [`bump`].
#[test]
fn the_bump_table_is_the_seam_table() {
    let doc = seam12();
    let rows: Vec<Vec<String>> = section(&doc, "#### 3.8.3 Generation bump rules")
        .lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| Change") && !l.starts_with("|---"))
        .map(|l| l.split('|').map(|c| c.trim().to_owned()).collect())
        .collect();
    assert_eq!(rows.len(), 6, "§3.8.3 has six rows: {rows:?}");
    for r in &rows {
        let change = match r[1].as_str() {
            c if c.starts_with("Alias added") => Change::Aliases,
            c if c.starts_with("Addressing styles") => Change::Styles,
            c if c.starts_with("Certificate replaced") => Change::Certificate,
            c if c.starts_with("VIP, member") => Change::Exposure,
            c if c.starts_with("State change") => Change::Suspension,
            "Retire" => Change::Retire,
            other => panic!("unknown §3.8.3 row {other}"),
        };
        let b = bump(change);
        assert_eq!(b.generation, r[2].starts_with("+1"), "generation, {r:?}");
        assert_eq!(
            b.exposure_revision,
            r[3].starts_with("+1"),
            "exposure_revision, {r:?}"
        );
        assert_eq!(b.tombstone, r[2].contains("tombstoned"), "tombstone, {r:?}");
    }
}

/// §3.8.4's mermaid diagram: every `A --> B` edge between states is allowed by exactly one event, and every pair not
/// in the diagram is refused.
#[test]
fn the_transitions_are_the_seam_diagram() {
    let doc = seam12();
    let state = |s: &str| match s.trim() {
        "Pending" => Some(EndpointState::Pending),
        "Active" => Some(EndpointState::Active),
        "Suspended" => Some(EndpointState::Suspended),
        "Retired" => Some(EndpointState::Retired),
        _ => None,
    };
    let edges: Vec<(EndpointState, EndpointState)> =
        section(&doc, "#### 3.8.4 Lifecycle and publication")
            .lines()
            .filter_map(|l| {
                let (a, rest) = l.trim().split_once("-->")?;
                let b = rest.split(':').next()?;
                Some((state(a)?, state(b)?))
            })
            .collect();
    assert_eq!(
        edges.len(),
        6,
        "the diagram's six state-to-state edges: {edges:?}"
    );
    let all = [
        EndpointState::Pending,
        EndpointState::Active,
        EndpointState::Suspended,
        EndpointState::Retired,
    ];
    let events = [
        LifecycleEvent::Publish,
        LifecycleEvent::Suspend,
        LifecycleEvent::Reactivate,
        LifecycleEvent::Retire,
    ];
    for from in all {
        for to in all {
            let reached: Vec<LifecycleEvent> = events
                .into_iter()
                .filter(|e| from.on(*e) == Ok(to))
                .collect();
            let want = usize::from(edges.contains(&(from, to)));
            assert_eq!(reached.len(), want, "{from:?} -> {to:?}: {reached:?}");
        }
    }
    // DENY: nothing leaves Retired
    for e in events {
        assert!(EndpointState::Retired.on(e).is_err(), "{e:?}");
    }
    assert_eq!(EndpointState::Active.code(), 2);
}

#[test]
fn alias_names_follow_section_3_8_2() {
    // PRESERVE (an IDN is stored in A-label form, which is plain ASCII)
    let s63 = "a".repeat(63);
    for ok in [
        "prod.acme.s3.example.com",
        "a",
        "x-1.y2",
        "xn--bcher-kva.example",
        s63.as_str(),
    ] {
        assert_eq!(
            AliasName::new(ok).map(|a| a.as_str().to_owned()),
            Ok(ok.to_owned())
        );
    }
    // DENY
    for (bad, why) in [
        ("", AliasError::Length),
        ("prod.acme.s3.example.com.", AliasError::TrailingDot),
        ("Prod.acme.example.com", AliasError::Label),
        ("-a.example.com", AliasError::Label),
        ("a-.example.com", AliasError::Label),
        ("a..example.com", AliasError::Label),
        ("a_b.example.com", AliasError::Label),
        ("bücher.example", AliasError::Label),
        ("10.0.0.7", AliasError::IpLiteral),
        ("::1", AliasError::IpLiteral),
    ] {
        assert_eq!(AliasName::new(bad), Err(why), "{bad}");
    }
    assert_eq!(AliasName::new(&"a".repeat(64)), Err(AliasError::Label));
    let long = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert_eq!(long.len(), 254);
    assert_eq!(AliasName::new(&long), Err(AliasError::Length));
}

fn facts<'a>(
    aliases: &'a [(AliasName, AddressingStyles)],
    sans: &'a [&'a str],
) -> PublicationFacts<'a> {
    PublicationFacts {
        logical_setup_complete: true,
        aliases,
        certificate_sans: sans,
        profile_implemented_by_every_member: true,
        ready_independent_members: 2,
        single_node_development: false,
        confidential_dependencies_pass: true,
        rack_approved: true,
    }
}

#[test]
fn publication_needs_every_precondition() {
    let a = alias("prod.acme.s3.example.com");
    let path = [(a.clone(), AddressingStyles::PATH)];
    let virt = [(a.clone(), AddressingStyles(3))];
    // PRESERVE: covered aliases, two members
    assert_eq!(
        check_publication(&facts(&path, &["prod.acme.s3.example.com"])),
        Ok(())
    );
    assert_eq!(
        check_publication(&facts(
            &virt,
            &["prod.acme.s3.example.com", "*.prod.acme.s3.example.com"]
        )),
        Ok(())
    );
    // a parent wildcard covers the alias itself (one left label)
    assert_eq!(
        check_publication(&facts(&path, &["*.acme.s3.example.com"])),
        Ok(())
    );
    // DENY (INV-NET-15): virtual-hosted without `*.{alias}`, and an uncovered alias
    assert_eq!(
        check_publication(&facts(&virt, &["prod.acme.s3.example.com"])),
        Err(vec![Precondition::CertificateCoverage])
    );
    assert_eq!(
        check_publication(&facts(&path, &["*.s3.example.com"])),
        Err(vec![Precondition::CertificateCoverage])
    );
    assert_eq!(
        Precondition::CertificateCoverage.code(),
        Some(nv_stx_errors::net::NET_ENDPOINT_CERT_COVERAGE)
    );
    // DENY: no aliases at all is no coverage
    assert_eq!(
        check_publication(&facts(&[], &["prod.acme.s3.example.com"])),
        Err(vec![Precondition::CertificateCoverage])
    );
    // members: production needs 2; single-node development accepts 1 (and never 0)
    let sans = ["prod.acme.s3.example.com"];
    let mut f = facts(&path, &sans);
    f.ready_independent_members = 1;
    assert_eq!(
        check_publication(&f),
        Err(vec![Precondition::IngressMembers])
    );
    f.single_node_development = true;
    assert_eq!(check_publication(&f), Ok(()));
    f.ready_independent_members = 0;
    assert_eq!(
        check_publication(&f),
        Err(vec![Precondition::IngressMembers])
    );
    // every failing precondition is listed, in table order
    let f = PublicationFacts {
        logical_setup_complete: false,
        aliases: &path,
        certificate_sans: &[],
        profile_implemented_by_every_member: false,
        ready_independent_members: 0,
        single_node_development: false,
        confidential_dependencies_pass: false,
        rack_approved: false,
    };
    assert_eq!(
        check_publication(&f),
        Err(vec![
            Precondition::LogicalSetup,
            Precondition::CertificateCoverage,
            Precondition::SecurityProfile,
            Precondition::IngressMembers,
            Precondition::ConfidentialDependencies,
            Precondition::ApprovedRack,
        ])
    );
}

#[test]
fn san_matching_is_single_left_label() {
    assert!(san_covers(
        "PROD.acme.s3.example.com",
        "prod.acme.s3.example.com"
    ));
    assert!(san_covers(
        "*.acme.s3.example.com",
        "prod.acme.s3.example.com"
    ));
    // DENY: a wildcard spans one label only, never two or zero
    assert!(!san_covers("*.s3.example.com", "prod.acme.s3.example.com"));
    assert!(!san_covers(
        "*.prod.acme.s3.example.com",
        "prod.acme.s3.example.com"
    ));
    // a wildcard name is covered only by the same wildcard
    assert!(san_covers(
        "*.prod.acme.s3.example.com",
        "*.prod.acme.s3.example.com"
    ));
    assert!(!san_covers(
        "*.acme.s3.example.com",
        "*.prod.acme.s3.example.com"
    ));
    // a partial-label wildcard is not RFC 6125's form
    assert!(!san_covers(
        "p*.acme.s3.example.com",
        "prod.acme.s3.example.com"
    ));
}

#[test]
fn tombstones_are_forever_and_aliases_stay_bound_once() {
    let mut b = AliasBindings::new();
    let a = alias("prod.acme.s3.example.com");
    // PRESERVE: bind, idempotent rebind of the same endpoint
    assert_eq!(b.bind(&a, ep(1), ns(1)), Ok(()));
    assert_eq!(b.bind(&a, ep(1), ns(1)), Ok(()));
    assert_eq!(b.resolve(&a), Some(ep(1)));
    // DENY: one non-retired endpoint per alias cluster-wide, whatever the namespace
    assert_eq!(b.bind(&a, ep(2), ns(1)), Err(AliasConflict::Bound));
    assert_eq!(b.bind(&a, ep(2), ns(2)), Err(AliasConflict::Bound));
    assert_eq!(
        AliasConflict::Bound.code(),
        nv_stx_errors::net::NET_ENDPOINT_ALIAS_CONFLICT
    );
    // an alias change tombstones the generation it leaves (§3.8.3), and retirement the final one
    assert!(bump(Change::Aliases).tombstone);
    b.tombstone(ep(1), generation(1));
    b.retire(ep(1), generation(2));
    assert!(b.is_tombstoned(ep(1), generation(1)));
    assert!(b.is_tombstoned(ep(1), generation(2)));
    assert!(!b.is_tombstoned(ep(1), generation(3)));
    assert_eq!(b.resolve(&a), None, "a retired endpoint resolves nothing");
    // DENY (OD-NET-11): a retired alias is quarantined for another namespace until released
    assert_eq!(b.bind(&a, ep(3), ns(2)), Err(AliasConflict::Quarantined));
    // PRESERVE: the same namespace may bind it again (a new endpoint)
    let mut same = b.clone();
    assert_eq!(same.bind(&a, ep(3), ns(1)), Ok(()));
    assert_eq!(same.release(&a), Err(AliasConflict::NotRetired));
    // PRESERVE: after an explicit release another namespace may bind it; the tombstones remain
    assert_eq!(b.release(&a), Ok(()));
    assert_eq!(b.bind(&a, ep(3), ns(2)), Ok(()));
    assert_eq!(b.resolve(&a), Some(ep(3)));
    assert!(b.is_tombstoned(ep(1), generation(1)) && b.is_tombstoned(ep(1), generation(2)));
}
