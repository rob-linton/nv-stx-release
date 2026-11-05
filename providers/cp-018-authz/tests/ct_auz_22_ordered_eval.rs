//! CT-AUZ-22 (SEAM-14 0.23, §3.14 "Access check details (0.23)"; INV-AUZ-24): the ordered DACL access check.
//!
//! The vectors come from `tools/fixture-ref/windows_sd_ref.py`, whose expected outcomes are its own walk over the
//! descriptor specs (written from the 0.23 text), never a parse of the bytes. Every DENY case has its PRESERVE on
//! the same descriptor shape. It proves the code equals the 0.23 text, not that the text equals Windows: that is
//! DEV-3 §9 Q10.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_auth::AuthError;
use nv_stx_auth::windows::{SecurityDescriptor, Sid};
use nv_stx_cp_018_authz::access::{AccessOutcome, SidToken, access_check, map_generic};

const VECTORS: &str = include_str!("vectors/windows-access-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sid(s: &str) -> Sid {
    let b = unhex(s);
    let (sid, n) = Sid::decode(&b).unwrap();
    assert_eq!(n, b.len());
    sid
}

fn render(r: Result<AccessOutcome, AuthError>) -> String {
    match r {
        Ok(AccessOutcome::Allowed) => "allow".to_owned(),
        Ok(AccessOutcome::Denied { ungranted }) => format!("deny:{ungranted:08x}"),
        Err(AuthError::InvalidInput) => "invalid".to_owned(),
        Err(e) => format!("error:{e:?}"),
    }
}

#[test]
fn ct_auz_22_ordered_evaluation_matches_the_oracle() {
    let mut n = 0;
    let mut declared = None;
    let (mut allows, mut denies) = (0, 0);
    for line in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let t: Vec<&str> = line.split(' ').collect();
        if t[0] == "count" {
            declared = Some(t[1].to_owned());
            continue;
        }
        assert_eq!(t[0], "case", "unknown vector line kind");
        let (name, sd_hex, user, groups, req, want) = (t[1], t[2], t[3], t[4], t[5], t[6]);
        let sd = SecurityDescriptor::from_self_relative(&unhex(sd_hex))
            .unwrap_or_else(|e| panic!("{name}: descriptor refused {e:?}"));
        let token = SidToken {
            user: sid(user),
            groups: if groups == "-" {
                Vec::new()
            } else {
                groups.split(',').map(sid).collect()
            },
        };
        let req = u32::from_str_radix(req, 16).unwrap();
        assert_eq!(render(access_check(&sd, &token, req)), want, "{name}");
        match want {
            "allow" => allows += 1,
            w if w.starts_with("deny:") => denies += 1,
            _ => {}
        }
        n += 1;
    }
    // NO DATA guard
    assert_eq!(declared, Some(format!("case={n}")), "NO DATA: case count");
    assert!(
        n >= 40 && allows >= 10 && denies >= 10,
        "NO DATA: {n} cases, {allows} allow, {denies} deny"
    );
}

/// Every single-bit request against literal expectations (#684 review): the valid bits are FILE_ALL (0x001F01FF),
/// ACCESS_SYSTEM_SECURITY (0x01000000) and the four generic bits (0xF0000000); every other bit, MAXIMUM_ALLOWED
/// (0x02000000) included, is `InvalidInput`. On a null DACL every valid bit but ACCESS_SYSTEM_SECURITY is allowed;
/// on an empty DACL with another owner every valid bit is denied with exactly its mapped bits ungranted.
#[test]
fn ct_auz_22_every_single_bit_request() {
    const VALID: u32 = 0x001F_01FF | 0x0100_0000 | 0xF000_0000;
    // the owner S-1-5-21-111-222-333-1003, someone other than the caller S-1-5-21-111-222-333-1001
    let other = "0105000000000005150000006f000000de0000004d010000eb030000";
    let caller = sid("0105000000000005150000006f000000de0000004d010000e9030000");
    let token = SidToken {
        user: caller,
        groups: Vec::new(),
    };
    // control SE_SELF_RELATIVE | SE_DACL_PRESENT; null DACL (offset 0), then empty DACL (an 8-byte ACL)
    let header = |dacl_at: u32, owner_at: u32| {
        let mut b = vec![1u8, 0, 0x04, 0x80];
        for off in [owner_at, 0, 0, dacl_at] {
            b.extend_from_slice(&off.to_le_bytes());
        }
        b
    };
    let mut null_dacl = header(0, 20);
    null_dacl.extend_from_slice(&unhex(other));
    let mut empty_dacl = header(20, 28);
    empty_dacl.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]);
    empty_dacl.extend_from_slice(&unhex(other));
    let null_sd = SecurityDescriptor::from_self_relative(&null_dacl).unwrap();
    let empty_sd = SecurityDescriptor::from_self_relative(&empty_dacl).unwrap();
    assert!(null_sd.dacl().is_none() && empty_sd.dacl().is_some_and(|d| d.aces().is_empty()));
    let mut valid_bits = 0;
    for bit in 0..32 {
        let req = 1u32 << bit;
        let on_null = render(access_check(&null_sd, &token, req));
        let on_empty = render(access_check(&empty_sd, &token, req));
        if VALID & req == 0 {
            assert_eq!(on_null, "invalid", "bit {bit} on a null DACL");
            assert_eq!(on_empty, "invalid", "bit {bit} on an empty DACL");
            continue;
        }
        valid_bits += 1;
        if req == 0x0100_0000 {
            assert_eq!(
                on_null, "deny:01000000",
                "ACCESS_SYSTEM_SECURITY on a null DACL"
            );
        } else {
            assert_eq!(on_null, "allow", "bit {bit} on a null DACL");
        }
        // the file generic mapping as literals (SEAM-14 §3.14), not through the code under test
        let mapped: u32 = match req {
            0x8000_0000 => 0x0012_0089,
            0x4000_0000 => 0x0012_0116,
            0x2000_0000 => 0x0012_00A0,
            0x1000_0000 => 0x001F_01FF,
            other => other,
        };
        assert_eq!(
            on_empty,
            format!("deny:{mapped:08x}"),
            "bit {bit} on an empty DACL"
        );
    }
    // NO DATA guard: 9 FILE_ALL low bits, 5 standard rights, ACCESS_SYSTEM_SECURITY, 4 generic bits
    assert_eq!(valid_bits, 19, "NO DATA: valid bit count");
}

/// The generic mapping of the §3.14 matrix, as literals.
#[test]
fn ct_auz_22_generic_mapping() {
    assert_eq!(map_generic(0x8000_0000), 0x0012_0089);
    assert_eq!(map_generic(0x4000_0000), 0x0012_0116);
    assert_eq!(map_generic(0x2000_0000), 0x0012_00A0);
    assert_eq!(map_generic(0x1000_0000), 0x001F_01FF);
    assert_eq!(
        map_generic(0x8000_0001 | 0x0004_0000),
        0x0012_0089 | 0x0004_0000
    );
    assert_eq!(map_generic(0x0000_0002), 0x0000_0002);
}
