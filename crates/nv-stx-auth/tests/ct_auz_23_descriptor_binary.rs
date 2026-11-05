//! CT-AUZ-23, binary half (SEAM-14 0.23, §3.14 "Binary form (0.23)"; INV-AUZ-25).
//!
//! The vectors come from the independent `tools/fixture-ref/windows_sd_ref.py`. Its two packers are transcribed
//! from two open-source layout sources (impacket 0.12.0, Linux v6.8 `cifsacl.h`) and must agree. Each accepted
//! descriptor keeps its bytes exactly, decodes to the oracle's fields and re-encodes as the oracle says. Each
//! rejected one fails with its oracle reason, maps to `AUZ_DESCRIPTOR_UNSUPPORTED` and leaves the input unchanged.
//! The known-answer constants below are literals from neither the oracle nor the code. The SDDL half follows with
//! the SDDL codec.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_auth::AuthError;
use nv_stx_auth::windows::{
    Ace, Acl, DescriptorError, SecurityDescriptor, Sid, ace_flags, ace_type, control, rights,
    well_known,
};

const VECTORS: &str = include_str!("vectors/windows-sd-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sid_hex(s: &Sid) -> String {
    let mut v = Vec::new();
    s.encode_into(&mut v);
    hex(&v)
}

fn acl_text(a: Option<&Acl>) -> String {
    match a {
        None => "null".to_owned(),
        Some(a) => {
            let aces: Vec<String> = a
                .aces()
                .iter()
                .map(|e| {
                    format!(
                        "{:02x}:{:02x}:{:08x}:{}",
                        e.ace_type(),
                        e.flags(),
                        e.mask(),
                        sid_hex(e.sid())
                    )
                })
                .collect();
            format!("[{}]", aces.join(";"))
        }
    }
}

/// The oracle's field string, rebuilt from the parse.
fn fields(sd: &SecurityDescriptor) -> String {
    let s = |x: Option<&Sid>| x.map_or_else(|| "-".to_owned(), sid_hex);
    format!(
        "control={:04x},owner={},group={},sacl={},dacl={}",
        sd.control(),
        s(sd.owner()),
        s(sd.group()),
        acl_text(sd.sacl()),
        acl_text(sd.dacl())
    )
}

struct Vectors {
    accept: Vec<(String, Vec<u8>, String, bool)>,
    reject: Vec<(String, Vec<u8>, String)>,
}

fn vectors() -> Vectors {
    let mut v = Vectors {
        accept: Vec::new(),
        reject: Vec::new(),
    };
    let mut counts = None;
    for line in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let t: Vec<&str> = line.split(' ').collect();
        match t[0] {
            "accept" => v.accept.push((
                t[1].to_owned(),
                unhex(t[2]),
                t[3].to_owned(),
                match t[4] {
                    "reencode=same" => true,
                    "reencode=differs" => false,
                    other => panic!("bad reencode field {other}"),
                },
            )),
            "reject" => v
                .reject
                .push((t[1].to_owned(), unhex(t[2]), t[3].to_owned())),
            "count" => counts = Some((t[1].to_owned(), t[2].to_owned())),
            other => panic!("unknown vector line kind {other}"),
        }
    }
    // NO DATA guard: an empty or half-read vector file must not pass vacuously
    let (a, r) = counts.expect("the vector file has no count line: NO DATA");
    assert_eq!(
        a,
        format!("accept={}", v.accept.len()),
        "NO DATA: accept count"
    );
    assert_eq!(
        r,
        format!("reject={}", v.reject.len()),
        "NO DATA: reject count"
    );
    assert!(
        v.accept.len() >= 10 && v.reject.len() >= 50,
        "NO DATA: too few vectors"
    );
    v
}

fn reencode(sd: &SecurityDescriptor) -> Result<SecurityDescriptor, DescriptorError> {
    SecurityDescriptor::encode(sd.control(), sd.owner(), sd.group(), sd.sacl(), sd.dacl())
}

/// PRESERVE: every accepted descriptor keeps its bytes, decodes to the oracle's fields and re-encodes as stated.
#[test]
fn ct_auz_23_accepted_descriptors_round_trip_byte_exact() {
    let v = vectors();
    for (name, bytes, want, same) in &v.accept {
        let sd = SecurityDescriptor::from_self_relative(bytes)
            .unwrap_or_else(|e| panic!("{name}: refused {e:?}"));
        assert_eq!(sd.canonical(), bytes.as_slice(), "{name}: canonical bytes");
        assert_eq!(&fields(&sd), want, "{name}: decoded fields");
        let again = reencode(&sd).unwrap_or_else(|e| panic!("{name}: re-encode refused {e:?}"));
        assert_eq!(fields(&again), *want, "{name}: re-encoded fields");
        if *same {
            assert_eq!(
                again.canonical(),
                bytes.as_slice(),
                "{name}: re-encode bytes"
            );
        } else {
            assert_ne!(
                again.canonical(),
                bytes.as_slice(),
                "{name}: another layout re-encodes differently"
            );
        }
    }
}

/// DENY: each rejected vector fails with the oracle's reason, as AUZ_DESCRIPTOR_UNSUPPORTED, and the input is
/// untouched. The paired PRESERVE is the accepted set above, from the same oracle.
#[test]
fn ct_auz_23_unsupported_forms_are_refused_losslessly() {
    let v = vectors();
    for (name, bytes, reason) in &v.reject {
        let before = bytes.clone();
        let e = SecurityDescriptor::from_self_relative(bytes)
            .err()
            .unwrap_or_else(|| panic!("{name}: accepted"));
        assert_eq!(e.reason(), reason, "{name}: reason ({e:?})");
        assert_eq!(
            AuthError::from(e),
            AuthError::DescriptorUnsupported,
            "{name}"
        );
        assert_eq!(
            AuthError::from(e).code(),
            Some("AUZ_DESCRIPTOR_UNSUPPORTED"),
            "{name}"
        );
        assert_eq!(*bytes, before, "{name}: input changed");
    }
}

/// DENY: every proper prefix of every accepted descriptor is refused (a truncated descriptor never parses).
#[test]
fn ct_auz_23_every_truncation_is_refused() {
    let v = vectors();
    let mut n = 0;
    for (name, bytes, _, _) in &v.accept {
        for k in 0..bytes.len() {
            assert!(
                SecurityDescriptor::from_self_relative(&bytes[..k]).is_err(),
                "{name}: prefix of {k} bytes accepted"
            );
            n += 1;
        }
    }
    assert!(n > 500, "NO DATA: {n} prefixes");
}

/// A deterministic byte-flip sweep (#684 review): every byte of every accepted descriptor replaced by 0x00, 0xFF and
/// its value ^ 0x01. Decoding never panics (a panic fails this test). Whatever it accepts keeps the input as its
/// canonical bytes (INV-AUZ-25: nothing is normalised), and what it refuses leaves the input unchanged: both hold by
/// construction today and stay as regression guards.
#[test]
fn ct_auz_23_byte_flips_never_panic_and_stay_lossless() {
    let v = vectors();
    let (mut tried, mut accepted, mut refused) = (0usize, 0usize, 0usize);
    for (name, bytes, _, _) in &v.accept {
        for at in 0..bytes.len() {
            for value in [0x00, 0xFF, bytes[at] ^ 0x01] {
                if value == bytes[at] {
                    continue;
                }
                let mut b = bytes.clone();
                b[at] = value;
                let before = b.clone();
                match SecurityDescriptor::from_self_relative(&b) {
                    Ok(sd) => {
                        assert_eq!(
                            sd.canonical(),
                            &b[..],
                            "{name}: byte {at} = {value:02x} not lossless"
                        );
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
                assert_eq!(
                    b, before,
                    "{name}: byte {at} = {value:02x} changed the input"
                );
                tried += 1;
            }
        }
    }
    // NO DATA guard: the sweep ran, and both outcomes occurred (a flipped mask or SID byte is still a valid descriptor)
    assert!(
        tried > 2000 && accepted > 0 && refused > 0,
        "NO DATA: {tried} flips, {accepted} accepted, {refused} refused"
    );
}

/// Known answers from neither the oracle nor the code: the well-known SID encodings and text, the generic mapping
/// of the §3.14 matrix, and the bit values.
#[test]
fn ct_auz_23_known_answers() {
    assert_eq!(sid_hex(&well_known::EVERYONE), "010100000000000100000000");
    assert_eq!(
        sid_hex(&well_known::AUTHENTICATED_USERS),
        "01010000000000050b000000"
    );
    assert_eq!(
        sid_hex(&well_known::CREATOR_OWNER),
        "010100000000000300000000"
    );
    assert_eq!(
        sid_hex(&well_known::OWNER_RIGHTS),
        "010100000000000304000000"
    );
    let admins = Sid::new([0, 0, 0, 0, 0, 5], &[32, 544]).unwrap();
    assert_eq!(sid_hex(&admins), "01020000000000052000000020020000");
    assert_eq!(admins.to_string(), "S-1-5-32-544");
    assert_eq!(well_known::EVERYONE.to_string(), "S-1-1-0");
    assert_eq!(well_known::AUTHENTICATED_USERS.to_string(), "S-1-5-11");
    let (d, n) = Sid::decode(&unhex("01020000000000052000000020020000")).unwrap();
    assert_eq!((d, n), (admins, 16));
    assert_eq!(
        rights::FILE_GENERIC_MAPPING,
        [
            (0x8000_0000, 0x0012_0089),
            (0x4000_0000, 0x0012_0116),
            (0x2000_0000, 0x0012_00A0),
            (0x1000_0000, 0x001F_01FF),
        ]
    );
    assert_eq!(
        control::SUPPORTED,
        0x0004 | 0x0010 | 0x0400 | 0x0800 | 0x1000 | 0x2000 | 0x8000
    );
    assert_eq!(ace_flags::SUPPORTED, 0xDF);
    assert_eq!(rights::ACCESS_SYSTEM_SECURITY, 0x0100_0000);
    assert_eq!(rights::MAXIMUM_ALLOWED, 0x0200_0000);
}

/// A SID holds at most 15 sub-authorities (DENY 16, PRESERVE 15 and 0).
#[test]
fn ct_auz_23_sid_bounds() {
    let subs: Vec<u32> = (1..=16).collect();
    assert!(Sid::new([0, 0, 0, 0, 0, 5], &subs).is_none());
    let s15 = Sid::new([0, 0, 0, 0, 0, 5], &subs[..15]).unwrap();
    assert_eq!(s15.sub_authorities().len(), 15);
    assert_eq!(s15.encoded_len(), 68);
    let s0 = Sid::new([0, 0, 0, 0, 0, 5], &[]).unwrap();
    assert_eq!(s0.to_string(), "S-1-5");
    assert_eq!(s0.encoded_len(), 8);
}

/// `encode` refuses what decoding refuses, and its output re-parses (DENY and PRESERVE on the same parts).
#[test]
fn ct_auz_23_encode_refuses_what_decode_refuses() {
    let u = Sid::new([0, 0, 0, 0, 0, 5], &[21, 1, 2, 3, 1001]).unwrap();
    let dacl = Acl::new(vec![Ace::new(
        ace_type::ACCESS_ALLOWED,
        0,
        rights::FILE_READ_DATA,
        u,
    )]);
    let ok = control::SELF_RELATIVE | control::DACL_PRESENT;
    // PRESERVE
    let sd = SecurityDescriptor::encode(ok, Some(&u), None, None, Some(&dacl)).unwrap();
    assert_eq!(
        SecurityDescriptor::from_self_relative(sd.canonical()).unwrap(),
        sd
    );
    // DENY: a present DACL without SE_DACL_PRESENT
    let e = SecurityDescriptor::encode(control::SELF_RELATIVE, Some(&u), None, None, Some(&dacl))
        .unwrap_err();
    assert_eq!(e.reason(), "PresentFlag");
    // DENY: no SE_SELF_RELATIVE
    let e = SecurityDescriptor::encode(control::DACL_PRESENT, Some(&u), None, None, Some(&dacl))
        .unwrap_err();
    assert_eq!(e.reason(), "NotSelfRelative");
    // DENY: an allow ACE in a SACL
    let e = SecurityDescriptor::encode(
        ok | control::SACL_PRESENT,
        Some(&u),
        None,
        Some(&dacl),
        Some(&dacl),
    )
    .unwrap_err();
    assert_eq!(e.reason(), "AceTypeInWrongList");
    // DENY: an unsupported ACE flag
    let bad = Acl::new(vec![Ace::new(
        ace_type::ACCESS_ALLOWED,
        0x20,
        rights::FILE_READ_DATA,
        u,
    )]);
    let e = SecurityDescriptor::encode(ok, Some(&u), None, None, Some(&bad)).unwrap_err();
    assert_eq!(e.reason(), "AceFlags");
}

#[test]
fn ct_auz_23_the_64_kib_bound_is_exact() {
    // An ACE is 16 + 4 * k bytes for a SID of k sub-authorities. 20 (header) + 12 (owner, k = 1) + 8 (DACL header)
    // + 861 * 76 (k = 15) + 60 (k = 11) = 65,536 bytes; the DACL is then 65,504 bytes, under its own 65,535 bound.
    let sid = |k: usize| Sid::new([0, 0, 0, 0, 0, 5], &[21; 15][..k]).unwrap();
    let ace = |k: usize| Ace::new(ace_type::ACCESS_ALLOWED, 0, rights::FILE_READ_DATA, sid(k));
    let mut aces: Vec<Ace> = (0..861).map(|_| ace(15)).collect();
    aces.push(ace(11));
    let ok = control::SELF_RELATIVE | control::DACL_PRESENT;
    let owner = sid(1);
    // PRESERVE: exactly 65,536 bytes encodes, is accepted and round-trips byte for byte
    let sd =
        SecurityDescriptor::encode(ok, Some(&owner), None, None, Some(&Acl::new(aces.clone())))
            .unwrap();
    assert_eq!(sd.canonical().len(), 65_536);
    let back = SecurityDescriptor::from_self_relative(sd.canonical()).unwrap();
    assert_eq!(back.canonical(), sd.canonical());
    assert_eq!(back.dacl().unwrap().aces().len(), 862);
    // DENY: the same descriptor with an 8-byte group SID is 65,544 bytes
    let e = SecurityDescriptor::encode(
        ok,
        Some(&owner),
        Some(&sid(0)),
        None,
        Some(&Acl::new(aces.clone())),
    )
    .unwrap_err();
    assert_eq!(e.reason(), "TooLarge");
    // DENY: one more ACE makes the DACL 65,580 bytes, over AclSize's u16
    aces.push(ace(15));
    let e = SecurityDescriptor::encode(ok, Some(&owner), None, None, Some(&Acl::new(aces)))
        .unwrap_err();
    assert_eq!(e.reason(), "TooLarge");
    // DENY: 65,537 bytes are refused before any field is read, and the input is unchanged
    let big = vec![0u8; 65_537];
    let e = SecurityDescriptor::from_self_relative(&big).unwrap_err();
    assert_eq!(e.reason(), "TooLarge");
    assert!(big.iter().all(|b| *b == 0));
}
