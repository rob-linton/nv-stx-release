//! The host-journal payload codec `nv_stx_auth::node::journal` (WP-D0-05 S4b): record `0x8023` `EnrollmentClaim`
//! (SEAM-17 §3.13.1, the envelope and the kind-4 `node_activation` body) and record `0x8060` `LocalAccountVerifier`
//! (SEAM-14 §3.19), against the golden vectors of the independent reference `tools/fixture-ref/auz_host_journal_ref.py`
//! (written from the CDDL, never from this codec). Valid vectors decode to the values the reference states and
//! re-encode byte for byte; each refusal vector is refused with the reference's class. The claim-kind codes are checked
//! against SEAM-17's own record table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use std::collections::BTreeMap;

use nv_stx_auth::local::{CredentialState, LocalCredentialRecord, LoginName, PhcString};
use nv_stx_auth::node::bootstrap::{ActivationClaim, ClaimState};
use nv_stx_auth::node::journal::{
    ACCOUNT_RECORD_TYPE, AccountRecord, CLAIM_RECORD_TYPE, ClaimKind, ClaimRecord,
    JournalCodecError, NODE_ADMIN_ROLE, NODE_LOCAL_ROLES, NodeActivationRecord, PAYLOAD_VERSION,
    VERIFIER_MAX, decode_account, decode_claim_record, encode_account, encode_node_activation,
};
use nv_stx_auth::token::TokenHash;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, EnrollmentClaimId, PrincipalId, RealmId};

const VECTORS: &str = include_str!("vectors/host-journal-auz-v1.txt");
const SEAM17: &str = include_str!("../../../PLANS/architecture/seams/SEAM-17-management-api.md");
const SEAM14: &str = include_str!("../../../PLANS/architecture/seams/SEAM-14-authn-authz.md");
const CDDL: &str = include_str!("../../../schemas/records/auz/host-journal-auz.v1.cddl");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex16(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

struct Vector {
    kind: String,
    record: u16,
    label: String,
    arg: String,
    bytes: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 5, "vector line {l}");
            Vector {
                kind: f[0].to_owned(),
                record: u16::from_str_radix(f[1], 16).unwrap(),
                label: f[2].to_owned(),
                arg: f[3].to_owned(),
                bytes: hex(f[4]),
            }
        })
        .collect()
}

fn of(kind: &str, record: u16) -> Vec<Vector> {
    vectors()
        .into_iter()
        .filter(|v| v.kind == kind && v.record == record)
        .collect()
}

/// The reference's `<expect>` field: `;`-joined `name=value`, split at the first `=`.
fn fields(expect: &str) -> BTreeMap<&str, &str> {
    expect
        .split(';')
        .map(|f| f.split_once('=').unwrap())
        .collect()
}

/// The value the reference states for a kind-4 record, built from its fields alone.
fn expected_claim(f: &BTreeMap<&str, &str>) -> NodeActivationRecord {
    let state = match (f["state"], f["by"]) {
        ("1", "-") => ClaimState::Open,
        ("2", by) => ClaimState::Consumed {
            by: PrincipalId::from_bytes(hex16(by)).unwrap(),
        },
        other => panic!("bad state/by in the vectors: {other:?}"),
    };
    NodeActivationRecord {
        claim: ActivationClaim {
            claim_id: EnrollmentClaimId::from_bytes(hex16(f["id"])).unwrap(),
            secret_hash: TokenHash::from_bytes(hex(f["hash"]).try_into().unwrap()),
            secret_generation: f["sgen"].parse().unwrap(),
            state,
            rev: f["rev"].parse().unwrap(),
        },
        realm: RealmId::from_bytes(hex16(f["realm"])).unwrap(),
    }
}

/// The value the reference states for a `0x8060` record, built from its fields alone.
fn expected_account(f: &BTreeMap<&str, &str>) -> AccountRecord {
    AccountRecord {
        login: LoginName::new(f["login"]).unwrap(),
        record: LocalCredentialRecord {
            credential_id: CredentialId::from_bytes(hex16(f["cred"])).unwrap(),
            principal_id: PrincipalId::from_bytes(hex16(f["pr"])).unwrap(),
            realm: RealmId::from_bytes(hex16(f["realm"])).unwrap(),
            verifier: PhcString::from_stored(f["verifier"].to_owned()),
            generation: CredentialGeneration::new(f["gen"].parse().unwrap()).unwrap(),
            must_change: match f["mc"] {
                "0" => false,
                "1" => true,
                other => panic!("bad mc {other}"),
            },
            state: match f["state"] {
                "1" => CredentialState::Active,
                "2" => CredentialState::Disabled,
                "3" => CredentialState::Revoked,
                other => panic!("bad state {other}"),
            },
        },
        roles: match f["roles"] {
            "-" => Vec::new(),
            r => r.split(',').map(str::to_owned).collect(),
        },
    }
}

#[test]
fn ct_auz_host_journal_record_types() {
    assert_eq!(CLAIM_RECORD_TYPE, 0x8023);
    assert_eq!(ACCOUNT_RECORD_TYPE, 0x8060);
    assert_eq!(PAYLOAD_VERSION, 1);
    assert_eq!(NODE_ADMIN_ROLE, "node.admin");
    assert_eq!(VERIFIER_MAX, 128);
    // bytewise strictly ascending, as the record writes them
    assert!(NODE_LOCAL_ROLES.windows(2).all(|w| w[0] < w[1]));
}

/// The node-role table of SEAM-14 §3.19: the table after "Node roles evaluated by the built-in `NodeAdminEvaluator`",
/// as (role, "Obtained by" cell) rows. The columns are found by their header names, not by position.
fn seam14_node_role_rows() -> Vec<(String, String)> {
    let mut lines = SEAM14
        .lines()
        .skip_while(|l| !l.starts_with("### 3.19 "))
        .skip_while(|l| !l.contains("Node roles evaluated by the built-in `NodeAdminEvaluator`"))
        .skip(1)
        .skip_while(|l| l.trim().is_empty());
    let cells = |l: &str| -> Vec<String> {
        let t = l.trim();
        assert!(
            t.starts_with('|') && t.ends_with('|'),
            "not a table row: {l}"
        );
        t[1..t.len() - 1]
            .split('|')
            .map(|c| c.trim().to_owned())
            .collect()
    };
    let header = cells(lines.next().expect("the §3.19 node-role table header"));
    let col = |name: &str| {
        header
            .iter()
            .position(|h| h == name)
            .unwrap_or_else(|| panic!("no {name:?} column in {header:?}"))
    };
    let (role_col, obtained_col) = (col("Role"), col("Obtained by"));
    let rule = lines.next().expect("the table's rule line");
    assert!(rule.starts_with("|---"), "{rule}");
    lines
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let c = cells(l);
            assert_eq!(c.len(), header.len(), "row {l}");
            let role = c[role_col]
                .strip_prefix('`')
                .and_then(|r| r.strip_suffix('`'))
                .unwrap_or_else(|| panic!("role cell is not one backticked name: {l}"))
                .to_owned();
            (role, c[obtained_col].clone())
        })
        .collect()
}

/// `NODE_LOCAL_ROLES` is exactly the SEAM-14 §3.19 node roles whose "Obtained by" cell begins with "node-local
/// account", read from the seam document itself (the independent oracle).
#[test]
fn ct_auz_host_journal_node_local_roles_are_seam14_table_rows() {
    let rows = seam14_node_role_rows();
    // the parse saw the whole table, so the comparison below cannot pass vacuously
    assert!(rows.len() >= 4, "node-role rows parsed: {rows:?}");
    for must in ["node.recovery", "node.console-delegate", "dev.session"] {
        assert!(
            rows.iter().any(|(r, _)| r == must),
            "the table lists {must}: {rows:?}"
        );
    }
    let mut from_doc: Vec<&str> = rows
        .iter()
        .filter(|(_, obtained)| obtained.starts_with("node-local account"))
        .map(|(r, _)| r.as_str())
        .collect();
    from_doc.sort_unstable();
    assert!(from_doc.len() >= 4, "node-local rows: {from_doc:?}");
    assert_eq!(from_doc, NODE_LOCAL_ROLES, "SEAM-14 §3.19 rows: {rows:?}");
}

/// The CDDL's `node-local-role` rule lists exactly [`NODE_LOCAL_ROLES`], in order (SEAM-14 §3.19 and the CDDL comment:
/// "the S4b codec test checks that this list equals its node-local-account rows"; nv-stx7's L4 of #613). With the
/// test above, CDDL = code = the seam table's rows.
#[test]
fn ct_auz_host_journal_cddl_node_local_role_rule_is_node_local_roles() {
    let rules: Vec<&str> = CDDL
        .lines()
        .filter(|l| l.trim_start().starts_with("node-local-role ="))
        .collect();
    assert_eq!(
        rules.len(),
        1,
        "exactly one node-local-role rule: {rules:?}"
    );
    let alternatives = rules[0]
        .split_once('=')
        .map(|(_, rhs)| rhs.split(';').next().unwrap_or(""))
        .unwrap();
    let names: Vec<&str> = alternatives
        .split('/')
        .map(|alt| {
            let alt = alt.trim();
            alt.strip_prefix('"')
                .and_then(|a| a.strip_suffix('"'))
                .unwrap_or_else(|| panic!("expected one quoted text value, got {alt:?}"))
        })
        .collect();
    // the parse found the whole list, so the comparison below cannot pass vacuously
    assert_eq!(names.len(), 4, "{names:?}");
    assert_eq!(names, NODE_LOCAL_ROLES, "the CDDL node-local-role rule");
}

#[test]
fn ct_auz_host_journal_preserve_claim_vectors_decode_and_round_trip() {
    let (mut kind4, mut other) = (0, 0);
    for v in of("accept", 0x8023) {
        let got = decode_claim_record(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| panic!("{}: refused as {e}", v.label));
        let f = fields(&v.arg);
        match f["k"] {
            "4" => {
                let want = expected_claim(&f);
                assert_eq!(
                    got,
                    ClaimRecord::NodeActivation(want.clone()),
                    "{}",
                    v.label
                );
                assert_eq!(
                    encode_node_activation(&want).unwrap(),
                    v.bytes,
                    "{}: re-encoding differs",
                    v.label
                );
                kind4 += 1;
            }
            k => {
                let kind = ClaimKind::from_code(k.parse().unwrap()).unwrap();
                assert_eq!(got, ClaimRecord::Other(kind), "{}", v.label);
                other += 1;
            }
        }
    }
    // open, consumed, renewed, renewed then consumed, the generation bounds; then kinds 1, 2, 3 and 5
    assert_eq!((kind4, other), (5, 4), "claim accept vectors read");
}

#[test]
fn ct_auz_host_journal_preserve_account_vectors_decode_and_round_trip() {
    let mut n = 0;
    for v in of("accept", 0x8060) {
        let got = decode_account(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| panic!("{}: refused as {e}", v.label));
        let want = expected_account(&fields(&v.arg));
        assert_eq!(got, want, "{}", v.label);
        assert_eq!(
            encode_account(&want).unwrap(),
            v.bytes,
            "{}: re-encoding differs",
            v.label
        );
        n += 1;
    }
    // admin (verifier at the floor), disabled with two roles, revoked with none, all four node-local roles, the
    // 64-byte login, a verifier at the ceiling, the generation bound
    assert_eq!(n, 7, "account accept vectors read");
    for label in ["all-four-node-local-roles", "verifier-at-ceiling"] {
        assert!(
            of("accept", 0x8060).iter().any(|v| v.label == label),
            "{label}"
        );
    }
}

fn refused_class(record: u16, bytes: &[u8], version: u16) -> Result<(), JournalCodecError> {
    match record {
        0x8023 => decode_claim_record(bytes, version).map(drop),
        0x8060 => decode_account(bytes, version).map(drop),
        r => panic!("record {r:#x}"),
    }
}

#[test]
fn ct_auz_host_journal_deny_refuse_vectors_by_class() {
    let mut n = BTreeMap::new();
    for v in vectors().iter().filter(|v| v.kind == "refuse") {
        let got = refused_class(v.record, &v.bytes, PAYLOAD_VERSION);
        assert_eq!(
            got.as_ref().map_err(JournalCodecError::class),
            Err(v.arg.as_str()),
            "{:x} {}: got {got:?}",
            v.record,
            v.label
        );
        *n.entry(v.record).or_insert(0) += 1;
    }
    assert_eq!(n.get(&0x8023), Some(&37), "0x8023 refuse vectors read");
    assert_eq!(n.get(&0x8060), Some(&60), "0x8060 refuse vectors read");
    // the cases the S4b plan names are each present, so a regenerated file cannot drop one silently
    let labels: Vec<(u16, &str)> = VECTORS
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.first() == Some(&"refuse")).then(|| (u16::from_str_radix(f[1], 16).unwrap(), f[2]))
        })
        .collect();
    for (record, label) in [
        (0x8023, "envelope-unknown-key-3"),
        (0x8023, "body-unknown-key-8"),
        (0x8023, "consumed-by-with-state-open"),
        (0x8023, "no-consumed-by-with-state-consumed"),
        (0x8023, "claim-id-15-bytes"),
        (0x8023, "secret-hash-31-bytes"),
        (0x8023, "secret-generation-0"),
        (0x8023, "rev-0"),
        (0x8023, "kind-6"),
        (0x8023, "envelope-keys-unsorted"),
        (0x8023, "body-keys-unsorted"),
        (0x8023, "kind-non-shortest"),
        (0x8060, "unknown-key-10"),
        (0x8060, "generation-0"),
        (0x8060, "credential-id-15-bytes"),
        (0x8060, "roles-unsorted"),
        (0x8060, "roles-duplicated"),
        (0x8060, "roles-5"),
        (0x8060, "role-node-recovery"),
        (0x8060, "role-node-x"),
        (0x8060, "verifier-129-bytes"),
        (0x8060, "verifier-m-below-floor"),
        (0x8060, "verifier-m-above-ceiling"),
        (0x8060, "verifier-argon2i"),
        (0x8060, "verifier-version-16"),
        (0x8060, "verifier-salt-15-bytes"),
        (0x8060, "verifier-hash-31-bytes"),
        // nv-stx7's MED-1 of #613: the parameter list is exactly m, t, p
        (0x8060, "verifier-only-m"),
        (0x8060, "verifier-no-params"),
        (0x8060, "verifier-m-t-only"),
        (0x8060, "verifier-m-repeated"),
        (0x8060, "verifier-params-reordered"),
        (0x8060, "keys-unsorted"),
        (0x8060, "generation-non-shortest"),
    ] {
        assert!(labels.contains(&(record, label)), "{record:#x} {label}");
    }
}

#[test]
fn ct_auz_host_journal_deny_unknown_payload_version() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-version") {
        let version: u16 = v.arg.parse().unwrap();
        assert_eq!(
            refused_class(v.record, &v.bytes, version),
            Err(JournalCodecError::UnknownPayloadVersion(version)),
            "{:x} {}",
            v.record,
            v.label
        );
        // PRESERVE: the same bytes under payload_version 1 decode
        assert_eq!(refused_class(v.record, &v.bytes, PAYLOAD_VERSION), Ok(()));
        n += 1;
    }
    assert_eq!(n, 4);
}

/// The kind codes are SEAM-17's: its `0x8023` record row lists each code and name (§3.13.1, from §3.17.1).
#[test]
fn ct_auz_host_journal_claim_kinds_are_seam17_codes() {
    let row = SEAM17
        .lines()
        .find(|l| l.starts_with("| `EnrollmentClaim` (pending, all kinds)"))
        .expect("SEAM-17 §3.13.1 EnrollmentClaim row");
    let mut table = Vec::new();
    for part in row.split(", ").flat_map(|s| s.split("§3.17.1: ")) {
        let part = part.trim_end_matches(')');
        if let Some((code, name)) = part.split_once(" `")
            && let (Ok(code), Some(name)) = (code.trim().parse::<u8>(), name.strip_suffix('`'))
        {
            table.push((code, name.to_owned()));
        }
    }
    let ours: Vec<(u8, String)> = ClaimKind::ALL
        .iter()
        .map(|k| (k.code(), k.name().to_owned()))
        .collect();
    let mut sorted = table.clone();
    sorted.sort();
    assert_eq!(ours, sorted, "SEAM-17 row: {row}");
    for k in ClaimKind::ALL {
        assert_eq!(ClaimKind::from_code(u64::from(k.code())), Some(k));
    }
    assert_eq!(ClaimKind::from_code(0), None);
    assert_eq!(ClaimKind::from_code(6), None);
}

fn sample_claim() -> NodeActivationRecord {
    NodeActivationRecord {
        claim: ActivationClaim {
            claim_id: EnrollmentClaimId::from_bytes([7; 16]).unwrap(),
            secret_hash: TokenHash::of("a claim secret that must never be printed"),
            secret_generation: 1,
            state: ClaimState::Open,
            rev: 1,
        },
        realm: RealmId::from_bytes([1; 16]).unwrap(),
    }
}

fn sample_account(roles: &[&str]) -> AccountRecord {
    AccountRecord {
        login: LoginName::new("admin1").unwrap(),
        record: LocalCredentialRecord {
            credential_id: CredentialId::from_bytes([3; 16]).unwrap(),
            principal_id: PrincipalId::from_bytes([4; 16]).unwrap(),
            realm: RealmId::from_bytes([1; 16]).unwrap(),
            verifier: PhcString::from_stored(
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
                    .to_owned(),
            ),
            generation: CredentialGeneration::FIRST,
            must_change: false,
            state: CredentialState::Active,
        },
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
    }
}

/// Each encoder refuses what its decoder refuses, so a payload the codec writes always reads back.
#[test]
fn ct_auz_host_journal_encode_refuses_what_decode_refuses() {
    // PRESERVE: valid records encode and decode back to themselves
    let c = sample_claim();
    let bytes = encode_node_activation(&c).unwrap();
    assert_eq!(
        decode_claim_record(&bytes, PAYLOAD_VERSION),
        Ok(ClaimRecord::NodeActivation(c.clone()))
    );
    let mut consumed = c.clone();
    consumed.claim.state = ClaimState::Consumed {
        by: PrincipalId::from_bytes([9; 16]).unwrap(),
    };
    consumed.claim.rev = 2;
    let bytes = encode_node_activation(&consumed).unwrap();
    assert_eq!(
        decode_claim_record(&bytes, PAYLOAD_VERSION),
        Ok(ClaimRecord::NodeActivation(consumed))
    );
    let a = sample_account(&[NODE_ADMIN_ROLE, "node.kms-officer"]);
    assert_eq!(
        decode_account(&encode_account(&a).unwrap(), PAYLOAD_VERSION),
        Ok(a)
    );
    // DENY: a generation or revision of 0
    for (sgen, rev) in [(0, 1), (1, 0)] {
        let mut bad = c.clone();
        bad.claim.secret_generation = sgen;
        bad.claim.rev = rev;
        assert_eq!(
            encode_node_activation(&bad).map_err(|e| e.class()),
            Err("Rule"),
            "sgen {sgen} rev {rev}"
        );
    }
    // DENY: roles out of order, duplicated, too many, or not a node-local-account role
    let mut five = NODE_LOCAL_ROLES.to_vec();
    five.push("node.recovery");
    for roles in [
        vec!["node.kms-officer", NODE_ADMIN_ROLE],
        vec![NODE_ADMIN_ROLE, NODE_ADMIN_ROLE],
        five,
        vec!["node.recovery"],
        vec![NODE_ADMIN_ROLE, "node.console-delegate"],
        vec!["dev.session"],
        vec!["node-root"],
        vec!["node.x"],
        vec![""],
        vec!["Node.admin"],
    ] {
        assert_eq!(
            encode_account(&sample_account(&roles)).map_err(|e| e.class()),
            Err("Rule"),
            "{roles:?}"
        );
    }
    // PRESERVE: every node-local role, alone and all four together, encodes and reads back
    for role in NODE_LOCAL_ROLES {
        let a = sample_account(&[role]);
        assert_eq!(
            decode_account(&encode_account(&a).unwrap(), PAYLOAD_VERSION),
            Ok(a)
        );
    }
    assert!(encode_account(&sample_account(&NODE_LOCAL_ROLES)).is_ok());
    // DENY: a verifier that breaks a §3.4 rule or the 128-byte bound
    const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA";
    const HASH: &str = "aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";
    let phc = |alg: &str, v: u32, mtp: &str, salt: &str, hash: &str| {
        format!("${alg}$v={v}${mtp}${salt}${hash}")
    };
    for verifier in [
        "not a phc string".to_owned(),
        String::new(),
        phc("argon2id", 19, "m=19455,t=2,p=1", SALT, HASH),
        phc("argon2id", 19, "m=262145,t=2,p=1", SALT, HASH),
        phc("argon2id", 19, "m=19456,t=1,p=1", SALT, HASH),
        phc("argon2id", 19, "m=19456,t=11,p=1", SALT, HASH),
        phc("argon2id", 19, "m=19456,t=2,p=5", SALT, HASH),
        phc("argon2i", 19, "m=19456,t=2,p=1", SALT, HASH),
        phc("argon2id", 16, "m=19456,t=2,p=1", SALT, HASH),
        // 15-byte salt, 31-byte hash
        phc(
            "argon2id",
            19,
            "m=19456,t=2,p=1",
            "c2FsdHNhbHRzYWx0c2Fs",
            HASH,
        ),
        phc(
            "argon2id",
            19,
            "m=19456,t=2,p=1",
            SALT,
            "aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhcw",
        ),
        phc("argon2id", 19, "m=19456,t=2,p=1,keyid=AAAAAA", SALT, HASH),
        // 129 bytes: a 40-byte salt
        phc(
            "argon2id",
            19,
            "m=19456,t=2,p=1",
            &"c2Fs".repeat(14)[..54],
            HASH,
        ),
    ] {
        let mut bad = sample_account(&[]);
        bad.record.verifier = PhcString::from_stored(verifier.clone());
        assert_eq!(
            encode_account(&bad).map_err(|e| e.class()),
            Err("Rule"),
            "{verifier}"
        );
    }
    // PRESERVE: a verifier at the floor (the sample) and at the ceiling encode
    let mut ceiling = sample_account(&[]);
    ceiling.record.verifier =
        PhcString::from_stored(phc("argon2id", 19, "m=262144,t=10,p=4", SALT, HASH));
    assert_eq!(
        decode_account(&encode_account(&ceiling).unwrap(), PAYLOAD_VERSION),
        Ok(ceiling)
    );
}

/// Neither a decoded record's `Debug` nor any refusal's text prints the claim secret's hash.
#[test]
fn ct_auz_host_journal_nothing_prints_the_secret_hash() {
    let c = sample_claim();
    let hash = c.claim.secret_hash;
    let renderings = [
        hash.as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        format!("{:?}", hash.as_bytes()),
    ];
    let decoded =
        decode_claim_record(&encode_node_activation(&c).unwrap(), PAYLOAD_VERSION).unwrap();
    for text in [format!("{c:?}"), format!("{decoded:?}")] {
        for r in &renderings {
            assert!(!text.contains(r.as_str()), "{text}");
        }
        assert!(
            text.contains("claim_id"),
            "the Debug still names the claim: {text}"
        );
    }
    for v in vectors().iter().filter(|v| v.kind == "refuse") {
        let e = refused_class(v.record, &v.bytes, PAYLOAD_VERSION).unwrap_err();
        let text = format!("{e} {e:?}");
        assert!(!text.contains("221cb06c"), "{}: {text}", v.label);
    }
}
