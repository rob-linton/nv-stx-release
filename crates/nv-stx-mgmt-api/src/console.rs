//! Console registration (SEAM-17 §3.17.2, SEAM-23 §3.4.1): the wire types of `POST /v1/system/console-bindings`
//! (MASTER_PLAN §9.4.19 task 1, slice 1).
//!
//! Slice-1 interim (nv-stx3's rulings R2 and R4 of 7 November 2026; the seam rows go to the docs PR):
//! - the route reserves a pending binding and its `console_pairing` claim on the card and sets no `Location`;
//! - the body is [`RegisterConsoleRequest`]; [`RegisterConsoleRequest::validate`] checks every member and names the
//!   first bad one, never echoing its value. The action-group names are checked by the agent against SEAM-23 §3.5.3
//!   (this L1 crate has no edge to `nv-stx-console-proto`).
//!
//! Slice 2a (rulings G2 and "Response shape" of 7 November 2026): the card contacts the console synchronously before it
//! answers (SEAM-17 §3.17.3 order), so the `202` [`RegisterConsoleAccepted`] carries the operator's display fields
//! (verification URI, user code, console identity, card fingerprint) and never the `device_code`. `expected_trust`
//! must name `ca_sha256` (G2: provisioned trust, trust-ref 0, is refused for now).

use nv_stx_types::id::{ConsoleBindingId, ConsoleId, EnrollmentClaimId};
use serde::{Deserialize, Serialize};

/// The registration collection (SEAM-17 §3.17.2).
pub const CONSOLE_BINDINGS_PATH: &str = "/v1/system/console-bindings";
/// The longest `console_url`, in bytes (SEAM-23 §3.5.1 key 2).
pub const MAX_CONSOLE_URL: usize = 2048;
/// The longest console host, in bytes (SEAM-23 §3.5.1 key 3, a DNS name).
pub const MAX_CONSOLE_HOST: usize = 253;
/// The most `requested_groups` a request may name.
pub const MAX_REQUESTED_GROUPS: usize = 16;
/// The longest group name a request may carry, in bytes (bounds the work before the agent's name check).
pub const MAX_GROUP_NAME: usize = 64;

/// `expected_trust`: what the card will pin when it first meets the console (SEAM-23 §3.5.1 key 4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedTrust {
    /// The lowercase hex SHA-256 of the anchor certificate's DER, which the console must present (G2). Required:
    /// absent (the provisioned trust, trust-ref 0) is refused as `expected_trust`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_sha256: Option<String>,
    /// The lowercase hex SHA-256 of the console's SPKI (pin key 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

/// `POST /v1/system/console-bindings` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterConsoleRequest {
    /// `https://` only, at most [`MAX_CONSOLE_URL`] bytes, with a host and no userinfo.
    pub console_url: String,
    /// Required, even when both members are absent.
    pub expected_trust: ExpectedTrust,
    /// SEAM-23 §3.5.3 group names, unique, at most [`MAX_REQUESTED_GROUPS`]; absent means the default ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_groups: Option<Vec<String>>,
    /// Default `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_enabled: Option<bool>,
}

/// A request that passed [`RegisterConsoleRequest::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidRegistration {
    /// The URL as sent.
    pub console_url: String,
    /// The URL's host, lowercased: SEAM-23 §3.5.1 key 3.
    pub console_identity: String,
    /// `expected_trust.ca_sha256`, decoded (required, G2).
    pub ca_sha256: [u8; 32],
    /// `expected_trust.spki_sha256`, decoded.
    pub spki_sha256: Option<[u8; 32]>,
    /// The names as sent (unique), or `None` for the default ceiling.
    pub requested_groups: Option<Vec<String>>,
    /// `channel_enabled`, defaulted.
    pub channel_enabled: bool,
}

/// Why a body is refused: the member that is wrong (SEAM-17 §3.10.5 names the field, never its value).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterRefused(pub &'static str);

impl RegisterConsoleRequest {
    /// Checks every member, in body order.
    ///
    /// # Errors
    /// [`RegisterRefused`] naming `console_url`, `expected_trust` or `requested_groups`.
    pub fn validate(&self) -> Result<ValidRegistration, RegisterRefused> {
        let console_identity =
            console_host(&self.console_url).ok_or(RegisterRefused("console_url"))?;
        // G2: the card stores no CA bytes and has no provisioned console trust yet, so the anchor hash is required
        let ca_sha256 = digest(self.expected_trust.ca_sha256.as_deref())?
            .ok_or(RegisterRefused("expected_trust"))?;
        let spki_sha256 = digest(self.expected_trust.spki_sha256.as_deref())?;
        if let Some(groups) = &self.requested_groups {
            let bad = groups.len() > MAX_REQUESTED_GROUPS
                || groups
                    .iter()
                    .any(|g| g.is_empty() || g.len() > MAX_GROUP_NAME)
                || groups
                    .iter()
                    .enumerate()
                    .any(|(i, g)| groups.iter().skip(i.saturating_add(1)).any(|h| h == g));
            if bad {
                return Err(RegisterRefused("requested_groups"));
            }
        }
        Ok(ValidRegistration {
            console_url: self.console_url.clone(),
            console_identity,
            ca_sha256,
            spki_sha256,
            requested_groups: self.requested_groups.clone(),
            channel_enabled: self.channel_enabled.unwrap_or(true),
        })
    }
}

/// The lowercased host of an `https://` URL, or `None` when the URL is refused: longer than [`MAX_CONSOLE_URL`], a
/// byte outside printable ASCII, a scheme other than lowercase `https`, userinfo, an empty host, a host over
/// [`MAX_CONSOLE_HOST`] bytes or outside `[A-Za-z0-9.-]` (no IP-literal brackets), or a port that is not 1-65535.
fn console_host(url: &str) -> Option<String> {
    if url.len() > MAX_CONSOLE_URL || !url.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        let ok = !p.is_empty()
            && p.len() <= 5
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n));
        if !ok {
            return None;
        }
    }
    let host_ok = !host.is_empty()
        && host.len() <= MAX_CONSOLE_HOST
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..");
    host_ok.then(|| host.to_ascii_lowercase())
}

/// A 64-character lowercase hex SHA-256, decoded; absent stays absent.
fn digest(hex: Option<&str>) -> Result<Option<[u8; 32]>, RegisterRefused> {
    let Some(hex) = hex else { return Ok(None) };
    let bad = RegisterRefused("expected_trust");
    let b = hex.as_bytes();
    if b.len() != 64 {
        return Err(bad);
    }
    let mut out = [0u8; 32];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, &[h, l]) in out.iter_mut().zip(pairs) {
        let nib = |c: u8| match c {
            b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
            _ => None,
        };
        let (Some(hi), Some(lo)) = (nib(h), nib(l)) else {
            return Err(bad);
        };
        *o = (hi << 4) | lo;
    }
    Ok(Some(out))
}

/// The `202` body: the reserved binding and claim, and the operator's display fields from the console's checked `201`
/// (SEAM-23 §3.4.1 "operation pending + display fields (device_code withheld)"). `binding_generation` is the
/// reservation g, as a decimal string (SEAM-17 §3.4: generations in JSON are decimal strings); `state` is the
/// binding's, `pending` until redeem. There is no `device_code` member, by construction (SEAM-23 INV-CON-05).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterConsoleAccepted {
    pub binding_id: ConsoleBindingId,
    pub claim_id: EnrollmentClaimId,
    pub binding_generation: String,
    pub state: String,
    /// `XXXX-XXXX`, as the console issued it.
    pub user_code: String,
    /// On the console's origin (checked by the card).
    pub verification_uri: String,
    /// On the console's origin (checked by the card).
    pub verification_uri_complete: String,
    /// Seconds, from the console's `201`.
    pub expires_in: u32,
    pub console_id: ConsoleId,
    /// Equal to the binding's key 3 (checked by the card).
    pub console_identity: String,
    /// `production` or `pdk`.
    pub console_role: String,
    /// The card's `nvfp1:` fingerprint (SEAM-13 §3.5), for the approver to compare.
    pub fingerprint: String,
}

/// The item route of one binding (slice 3b): `GET /v1/system/console-bindings/{binding_id}`.
pub const CONSOLE_BINDING_ITEM_PATH: &str = "/v1/system/console-bindings/{binding_id}";

/// The enrollment claim of a binding, as [`ConsoleBindingView`] shows it (slice 3b, flat view).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentView {
    pub claim_id: EnrollmentClaimId,
    /// `pending`, `authorized`, `failed` or `consumed` (the claim's latest `0x8023` state, or `consumed` once an
    /// `0x8020` names it).
    pub state: String,
    /// The failed claim's cause (`denied`, `expired`, `consumed`, `owner_conflict`, `unknown`, `pop_refused`,
    /// `unsealable`, `expired_local`); absent in every other state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
}

/// `GET /v1/system/console-bindings/{binding_id}` (slice 3b; SEAM-17 §3.17.2's `ConsoleBindingView`, flat interim
/// form): the binding's latest `0x8021` record and its claim. Never a certificate, a key, a trust digest, the device code
/// or a nonce. The established members are present exactly when the binding has been active.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleBindingView {
    pub binding_id: ConsoleBindingId,
    /// `pending`, `active`, `transferring`, `revoked` or `removed`.
    pub state: String,
    /// Decimal string (SEAM-17 §3.4).
    pub binding_generation: String,
    pub console_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_id: Option<ConsoleId>,
    /// `production` or `pdk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_role: Option<String>,
    /// Decimal string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_generation: Option<String>,
    /// Decimal string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_revision: Option<String>,
    /// The last accepted desired-state revision (SEAM-23 §3.15.3, `0x8021` key 19), a decimal string; absent while
    /// the card has accepted no receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state_revision: Option<String>,
    /// The credential leaf's `notAfter` (the console's clock).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_not_after: Option<crate::meta::Rfc3339Millis>,
    /// SEAM-23 §3.5.3 names, ascending by code; empty until the binding is established.
    pub delegated_actions: Vec<String>,
    /// SEAM-23 §3.5.3 names, ascending by code (the card-side ceiling).
    pub card_ceiling: Vec<String>,
    /// SEAM-23 R-C8: `connected` or `disconnected` for an active binding whose channel is enabled, `disabled` otherwise.
    pub channel: String,
    /// The binding's claim; absent when no claim names the binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment: Option<EnrollmentView>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11
    use super::*;

    const D: &str = "e37b6574983fcb24336256fc232e63a303cb84c0c319991dd0a10a85d0345209";

    fn req(url: &str) -> RegisterConsoleRequest {
        RegisterConsoleRequest {
            console_url: url.to_owned(),
            expected_trust: ExpectedTrust {
                ca_sha256: Some(D.to_owned()),
                spki_sha256: None,
            },
            requested_groups: None,
            channel_enabled: None,
        }
    }

    fn field(r: &RegisterConsoleRequest) -> &'static str {
        r.validate().unwrap_err().0
    }

    /// PRESERVE: a plain URL, a port, a path and query, an upper-case host (lowercased into the identity), both
    /// digests, unique groups and the defaults.
    #[test]
    fn a_valid_body_yields_the_lowercased_host_and_decoded_digests() {
        let v = req("https://Console.Example.com:8443/enroll?x=1")
            .validate()
            .unwrap();
        assert_eq!(v.console_identity, "console.example.com");
        assert_eq!(v.console_url, "https://Console.Example.com:8443/enroll?x=1");
        assert!(v.channel_enabled);
        assert_eq!(v.ca_sha256[0], 0xe3);
        assert_eq!((v.spki_sha256, v.requested_groups), (None, None));
        let mut r = req("https://c.test");
        r.expected_trust.spki_sha256 = Some(D.to_owned());
        r.requested_groups = Some(vec!["observe".to_owned(), "packages".to_owned()]);
        r.channel_enabled = Some(false);
        let v = r.validate().unwrap();
        assert_eq!(v.ca_sha256[31], 0x09);
        assert_eq!(v.spki_sha256.unwrap()[31], 0x09);
        assert!(!v.channel_enabled);
        let mut long = "https://".to_owned();
        long.push_str(&"a".repeat(MAX_CONSOLE_HOST));
        long.push('/');
        long.push_str(&"p".repeat(MAX_CONSOLE_URL - long.len()));
        assert_eq!(long.len(), MAX_CONSOLE_URL);
        assert_eq!(req(&long).validate().unwrap().console_identity.len(), 253);
    }

    /// DENY: every refused URL names `console_url`.
    #[test]
    fn bad_urls_are_refused_as_console_url() {
        let mut over = "https://c.test/".to_owned();
        over.push_str(&"p".repeat(MAX_CONSOLE_URL + 1 - over.len()));
        let long_host = format!("https://{}", "a".repeat(MAX_CONSOLE_HOST + 1));
        for url in [
            "http://c.test",
            "HTTPS://c.test",
            "https://",
            "https:///path",
            "https://user@c.test",
            "https://user:pw@c.test/",
            "https://c.test:0",
            "https://c.test:65536",
            "https://c.test:",
            "https://c.test:80a",
            "https://[::1]/",
            "https://c test/",
            "https://c.test/\u{e9}",
            "https://.c.test",
            "https://c..test",
            "c.test",
            &over,
            &long_host,
        ] {
            assert_eq!(field(&req(url)), "console_url", "{url}");
        }
    }

    /// DENY: a digest that is not 64 lowercase hex characters names `expected_trust`.
    #[test]
    fn bad_digests_are_refused_as_expected_trust() {
        for d in [
            &D[..63],
            &D.to_uppercase(),
            &format!("{}g", &D[..63]),
            &format!("{D}0"),
            "",
        ] {
            let mut r = req("https://c.test");
            r.expected_trust.ca_sha256 = Some(d.to_owned());
            assert_eq!(field(&r), "expected_trust", "ca {d}");
            let mut r = req("https://c.test");
            r.expected_trust.spki_sha256 = Some(d.to_owned());
            assert_eq!(field(&r), "expected_trust", "spki {d}");
        }
    }

    /// DENY (G2): an absent `ca_sha256` (the provisioned trust) names `expected_trust`, with or without an SPKI pin;
    /// PRESERVE: the same body with the anchor hash validates.
    #[test]
    fn a_missing_anchor_hash_is_refused_as_expected_trust() {
        let mut r = req("https://c.test");
        r.expected_trust.ca_sha256 = None;
        assert_eq!(field(&r), "expected_trust");
        r.expected_trust.spki_sha256 = Some(D.to_owned());
        assert_eq!(field(&r), "expected_trust");
        r.expected_trust.ca_sha256 = Some(D.to_owned());
        assert!(r.validate().is_ok());
    }

    /// DENY: more than 16 groups, a duplicate, an empty or over-long name name `requested_groups`; PRESERVE 16.
    #[test]
    fn bad_group_lists_are_refused_as_requested_groups() {
        let names = |n: usize| (0..n).map(|i| format!("g{i}")).collect::<Vec<_>>();
        let mut r = req("https://c.test");
        r.requested_groups = Some(names(16));
        assert!(r.validate().is_ok());
        for groups in [
            names(17),
            vec!["observe".to_owned(), "observe".to_owned()],
            vec![String::new()],
            vec!["x".repeat(MAX_GROUP_NAME + 1)],
        ] {
            let mut r = req("https://c.test");
            r.requested_groups = Some(groups);
            assert_eq!(field(&r), "requested_groups");
        }
    }

    /// DENY: an unknown member, a missing `expected_trust` and an unknown trust member fail to parse.
    #[test]
    fn unknown_or_missing_members_fail_to_parse() {
        let ok = r#"{"console_url":"https://c.test","expected_trust":{}}"#;
        assert!(serde_json::from_str::<RegisterConsoleRequest>(ok).is_ok());
        for body in [
            r#"{"console_url":"https://c.test","expected_trust":{},"extra":1}"#,
            r#"{"console_url":"https://c.test"}"#,
            r#"{"console_url":"https://c.test","expected_trust":{"sha":"x"}}"#,
            r#"{"console_url":"https://c.test","expected_trust":{},"channel_enabled":"yes"}"#,
        ] {
            assert!(
                serde_json::from_str::<RegisterConsoleRequest>(body).is_err(),
                "{body}"
            );
        }
    }

    /// The 202 body's JSON shape: text IDs, a decimal-string generation, the display fields, and no `device_code`.
    #[test]
    fn the_accepted_body_serializes_with_text_ids() {
        let a = RegisterConsoleAccepted {
            binding_id: ConsoleBindingId::from_bytes([0x40; 16]).unwrap(),
            claim_id: EnrollmentClaimId::from_bytes([0x41; 16]).unwrap(),
            binding_generation: "2".to_owned(),
            state: "pending".to_owned(),
            user_code: "BCDF-GHJK".to_owned(),
            verification_uri: "https://c.test/device".to_owned(),
            verification_uri_complete: "https://c.test/device?user_code=BCDF-GHJK".to_owned(),
            expires_in: 900,
            console_id: ConsoleId::from_bytes([0x42; 16]).unwrap(),
            console_identity: "c.test".to_owned(),
            console_role: "production".to_owned(),
            fingerprint: "nvfp1:AAAA".to_owned(),
        };
        let v: serde_json::Value = serde_json::to_value(&a).unwrap();
        let o = v.as_object().unwrap();
        assert_eq!(o.len(), 12);
        assert!(o["binding_id"].as_str().unwrap().starts_with("cb_"));
        assert!(o["claim_id"].as_str().unwrap().starts_with("nc_"));
        assert!(o["console_id"].as_str().unwrap().starts_with("cs_"));
        assert_eq!(o["binding_generation"], "2");
        assert_eq!(o["state"], "pending");
        assert_eq!(o["expires_in"], 900);
        assert!(!o.contains_key("device_code"));
        assert_eq!(
            serde_json::from_value::<RegisterConsoleAccepted>(v).unwrap(),
            a
        );
    }

    /// The flat binding view: a pending binding omits every established member and the cause; an active one carries
    /// them, generations as decimal strings; no member names a certificate, key, trust digest or secret; an unknown
    /// member is refused on read.
    #[test]
    fn the_binding_view_is_flat_and_omits_absent_members() {
        let pending = ConsoleBindingView {
            binding_id: ConsoleBindingId::from_bytes([0x40; 16]).unwrap(),
            state: "pending".to_owned(),
            binding_generation: "2".to_owned(),
            console_identity: "c.test".to_owned(),
            console_id: None,
            console_role: None,
            credential_generation: None,
            delegation_revision: None,
            desired_state_revision: None,
            credential_not_after: None,
            delegated_actions: Vec::new(),
            card_ceiling: vec!["observe".to_owned()],
            channel: "disabled".to_owned(),
            enrollment: Some(EnrollmentView {
                claim_id: EnrollmentClaimId::from_bytes([0x41; 16]).unwrap(),
                state: "authorized".to_owned(),
                cause: None,
            }),
        };
        let v = serde_json::to_value(&pending).unwrap();
        let o = v.as_object().unwrap();
        for absent in [
            "console_id",
            "console_role",
            "credential_generation",
            "delegation_revision",
            "desired_state_revision",
            "credential_not_after",
        ] {
            assert!(!o.contains_key(absent), "{absent}");
        }
        assert!(!o["enrollment"].as_object().unwrap().contains_key("cause"));
        let active = ConsoleBindingView {
            state: "active".to_owned(),
            console_id: Some(ConsoleId::from_bytes([0x42; 16]).unwrap()),
            console_role: Some("pdk".to_owned()),
            credential_generation: Some("1".to_owned()),
            delegation_revision: Some("1".to_owned()),
            desired_state_revision: Some("3".to_owned()),
            credential_not_after: crate::meta::Rfc3339Millis::from_unix_millis(1_762_604_800_000),
            delegated_actions: vec!["observe".to_owned()],
            ..pending
        };
        let v = serde_json::to_value(&active).unwrap();
        let o = v.as_object().unwrap();
        assert_eq!(o["credential_generation"], "1");
        // the accepted desired-state revision (§3.15.3) is a decimal string
        assert_eq!(o["desired_state_revision"], "3");
        assert_eq!(o["credential_not_after"], "2025-11-08T12:26:40.000Z");
        assert!(o["console_id"].as_str().unwrap().starts_with("cs_"));
        for k in o.keys() {
            assert!(
                !["chain", "cert", "key", "sha256", "device_code", "nonce"]
                    .iter()
                    .any(|w| k.contains(w)),
                "{k}"
            );
        }
        assert_eq!(
            serde_json::from_value::<ConsoleBindingView>(v.clone()).unwrap(),
            active
        );
        let mut extra = v;
        extra
            .as_object_mut()
            .unwrap()
            .insert("chain".to_owned(), serde_json::json!([]));
        assert!(serde_json::from_value::<ConsoleBindingView>(extra).is_err());
    }
}
