//! CT-DM-02, CT-DM-16 and CT-DM-22 (golden halves) for DM slice 2: TypedId text and DM-CBE, Generation text, JSON
//! and DM-CBE, and a DM-CBE/1 composite, against fixtures from the independent reference
//! `tools/fixture-ref/dm_slice2.py` (F24). Every invalid case is rejected with the error the fixture names.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file (SEAM-01 §3.11)

use nv_stx_types::canon::{Reader, Writer};
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{KeyId, NamespaceId, RewrapCampaignId, TenantId};
use nv_stx_types::{
    Cbe, DomainError, Generation, NamespaceScope, ProfileRef, ServiceRole, StructCode, TypedId,
};

fn fixture(rel: &str) -> serde_json::Value {
    let path = format!(
        "{}/../../schemas/records/dm/fixtures/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn err_name(e: DomainError) -> String {
    format!("{e:?}")
}

fn check_id<K: nv_stx_types::IdKind>(case: &serde_json::Value) {
    let raw: [u8; 16] = unhex(case["bytes_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let text = case["text"].as_str().unwrap();
    let id = TypedId::<K>::from_bytes(raw).unwrap();
    assert_eq!(id.to_text(), text, "{case}");
    assert_eq!(TypedId::<K>::parse_text(text), Ok(id), "{case}");
    assert_eq!(id.to_cbe_vec(), raw.to_vec(), "{case}");
    assert_eq!(
        serde_json::to_value(id).unwrap(),
        serde_json::Value::from(text)
    );
}

#[test]
fn ct_dm_02_typed_id_golden() {
    let f = fixture("id/typed-id.v1.json");
    let valid = f["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 15);
    for case in valid {
        match case["kind"].as_str().unwrap() {
            "TenantId" => check_id::<nv_stx_types::id::TenantKind>(case),
            "KeyId" => check_id::<nv_stx_types::id::KeyKind>(case),
            "RewrapCampaignId" => check_id::<nv_stx_types::id::RewrapCampaignKind>(case),
            other => panic!("unexpected kind {other}"),
        }
    }
    let invalid = f["invalid"].as_array().unwrap();
    assert!(invalid.len() >= 10);
    for case in invalid {
        let text = case["text"].as_str().unwrap();
        let want = case["error"].as_str().unwrap();
        let got = TenantId::parse_text(text).map(|_| ()).map_err(err_name);
        assert_eq!(got, Err(want.to_string()), "{case}");
        // JSON rejects the same strings
        assert!(
            serde_json::from_value::<TenantId>(serde_json::Value::from(text)).is_err(),
            "{case}"
        );
    }
    // kinds never mix: a KeyId text is not a TenantId or a RewrapCampaignId
    let key = valid.iter().find(|c| c["kind"] == "KeyId").unwrap()["text"]
        .as_str()
        .unwrap();
    assert!(KeyId::parse_text(key).is_ok());
    assert!(TenantId::parse_text(key).is_err());
    assert!(RewrapCampaignId::parse_text(key).is_err());
    assert!(NamespaceId::parse_text(key).is_err());
}

#[test]
fn ct_dm_16_generation_golden() {
    let f = fixture("generation/generation.v1.json");
    for case in f["valid"].as_array().unwrap() {
        let text = case["value"].as_str().unwrap();
        let g: NamespaceEpoch = text.parse().unwrap();
        assert_eq!(g.to_string(), text);
        assert_eq!(g.to_cbe_vec(), unhex(case["cbe_hex"].as_str().unwrap()));
        assert_eq!(NamespaceEpoch::from_cbe_slice(&g.to_cbe_vec()), Ok(g));
        let json = case["json"].as_str().unwrap();
        assert_eq!(serde_json::to_string(&g).unwrap(), json);
        assert_eq!(serde_json::from_str::<NamespaceEpoch>(json).unwrap(), g);
    }
    for bad in f["invalid_text"].as_array().unwrap() {
        let s = bad.as_str().unwrap();
        assert_eq!(
            s.parse::<NamespaceEpoch>(),
            Err(DomainError::NonCanonicalText),
            "{s:?}"
        );
    }
    for bad in f["invalid_json"].as_array().unwrap() {
        let s = bad.as_str().unwrap();
        assert!(serde_json::from_str::<NamespaceEpoch>(s).is_err(), "{s}");
    }
    for bad in f["invalid_cbe_hex"].as_array().unwrap() {
        let b = unhex(bad.as_str().unwrap());
        assert_eq!(
            NamespaceEpoch::from_cbe_slice(&b),
            Err(DomainError::MalformedEncoding),
            "{bad}"
        );
    }
}

const CODE: u16 = 0x0201;

fn encode_composite() -> Vec<u8> {
    let mut w = Writer::new();
    w.struct_header(StructCode::new(CODE).unwrap(), 1);
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
    .encode(&mut w);
    w.option(Some(&NamespaceEpoch::new(7).unwrap()));
    w.bool(true);
    ProfileRef {
        id: "hybrid-kms".parse().unwrap(),
        version: 1,
    }
    .encode(&mut w);
    w.set([&ServiceRole::Kms, &ServiceRole::Agent]).unwrap();
    w.into_bytes()
}

type Composite = (
    u16,
    NamespaceScope,
    Option<NamespaceEpoch>,
    bool,
    ProfileRef,
    Vec<ServiceRole>,
);

fn decode_composite(b: &[u8]) -> Result<Composite, DomainError> {
    let mut r = Reader::new(b);
    let version = r.struct_header(StructCode::new(CODE).unwrap())?;
    let scope = NamespaceScope::decode(&mut r)?;
    let epoch = r.option::<NamespaceEpoch>()?;
    let flag = r.bool()?;
    let profile = ProfileRef::decode(&mut r)?;
    let roles = r.set::<ServiceRole>()?;
    r.finish()?;
    Ok((version, scope, epoch, flag, profile, roles))
}

#[test]
fn ct_dm_22_canon_composite_golden() {
    let f = fixture("canon/canon.v1.json");
    let want = unhex(f["valid_hex"].as_str().unwrap());
    assert_eq!(encode_composite(), want);
    let (version, scope, epoch, flag, profile, roles) = decode_composite(&want).unwrap();
    assert_eq!(version, 1);
    assert_eq!(scope.tenant.as_bytes(), &[0x11; 16]);
    assert_eq!(epoch.map(Generation::get), Some(7));
    assert!(flag);
    assert_eq!(profile.id.as_str(), "hybrid-kms");
    assert_eq!(roles, vec![ServiceRole::Agent, ServiceRole::Kms]);
    let invalid = f["invalid"].as_array().unwrap();
    assert!(invalid.len() >= 10);
    for case in invalid {
        let b = unhex(case["hex"].as_str().unwrap());
        let got = decode_composite(&b).map(|_| ()).map_err(err_name);
        assert_eq!(
            got,
            Err(case["error"].as_str().unwrap().to_string()),
            "{}",
            case["case"]
        );
    }
}
