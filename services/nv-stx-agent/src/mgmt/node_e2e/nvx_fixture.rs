//! S2.19 plan slice 15 part (ii): signed generic-host `.nvx` test packages for the node real stack, built at test time
//! with ephemeral keys.
//!
//! - **Keys.** One publisher and one builder Ed25519 key, from fresh `SystemRandom` seeds when the stack starts
//!   ([`Fixtures::write`]). They live in memory only for that call: no private key is written or committed. The node's
//!   trust policy (`stack_tests::policy_json`) lists their public halves ([`Fixtures::publisher`],
//!   [`Fixtures::builder`]) as one more publisher and the one builder, beside the committed fixture key.
//! - **Target.** Every package targets the stack's generic-host facts (`stack_tests::host_facts`: x86_64, glibc 2.35,
//!   kernel 6.8, host class `generic-x86_64-nvme`) with an x86-64 ELF entrypoint and a `generic-host` build record, and
//!   carries a release envelope by the publisher key and a provenance envelope by the builder key. The agent verifies
//!   them in production mode (the stack has no development-mode state machine) under the policy in force; nothing about
//!   verification is loosened for them.
//! - **Set.** [`Fixtures::core`] (`plugins upload`), a profile bundle directory ([`Fixtures::bundle`]: the core
//!   [`Fixtures::pin`], the [`Fixtures::profile`] pinning it, and one trust timestamp envelope, `plugins import-dir`),
//!   and the [`Fixtures::refused`] packages: signed by a key the policy does not list, signed by another key under the
//!   listed key ID, and a payload byte changed after signing. Each refused package has its own name, so its digest is
//!   never one an admitted package staged.
//! - **Oracle.** A refused package's code and step are SEAM-19's, as the committed goldens state them
//!   (`schemas/formats/fixtures/artifact/wrong-key-under-listed-id.expect.json`, `file-digest-mismatch.expect.json`),
//!   never what the verifier under test returns.

use std::path::{Path, PathBuf};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use nv_stx_mgmt_api::package::{
    ReleaseIdentity, UploadBytes, UploadReservation, reserve_idempotency_key,
};
use nv_stx_package::digest::hex;
use nv_stx_package::dsse::{PROVENANCE_TYPE, RELEASE_STATEMENT_TYPE, b64_encode, pae};
use nv_stx_package::manifest::FileMode;
use nv_stx_package::{
    ArtifactDigest, ArtifactManifest, ArtifactWriter, BUILD_TYPE_XTASK_DIST, WriterFile, sha256,
};
use serde_json::{Value, json};

/// The publisher the ephemeral key signs as (the manifests' `publisher.id`).
pub(crate) const PUBLISHER_ID: &str = "node-e2e-test";
/// The ephemeral publisher key's ID (never `fixture-`: the stack's policy is `pre-release`, INV-DEP-52).
pub(crate) const PUBLISHER_KEY_ID: &str = "node-e2e-ephemeral-publisher";
const BUILDER_ID: &str = "node-e2e-test-builder";
const BUILDER_KEY_ID: &str = "node-e2e-ephemeral-builder";
/// The key ID of the key no policy lists ([`Fixtures::refused`]).
const UNLISTED_KEY_ID: &str = "node-e2e-unlisted-publisher";
const REPO: &str = "https://nv-stx.invalid/node-e2e/source.git";
const REV: &str = "0123456789abcdef0123456789abcdef01234567";
const RUSTC: &str = "rustc 1.98.1 (48a229cea 2026-09-01)";
const X86_64: &str = "x86_64-unknown-linux-gnu";
/// The entrypoint's text after the ELF header; the tampered package changes one byte of it.
const ENTRY_TEXT: &[u8] = b"node-e2e generic-host entrypoint\n";
/// The configuration descriptor of a configless package (an empty schema, JCS).
const CONFIG: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;
/// The trust timestamp envelope's `payloadType` (SEAM-19 §3.15).
const TRUST_TIMESTAMP_TYPE: &str = "application/vnd.nv-stx.trust-timestamp.v1+json";

/// One written package.
pub(crate) struct Nvx {
    /// The file.
    pub(crate) path: PathBuf,
    /// Its bytes.
    pub(crate) bytes: Vec<u8>,
    /// SEAM-19's artifact digest (SHA-256 of its `manifest.json`).
    pub(crate) digest: ArtifactDigest,
    /// The reservation its manifest names (SEAM-17 §3.14.2), as a client reads it from the artifact.
    pub(crate) reservation: UploadReservation,
}

impl Nvx {
    /// The reservation's `Idempotency-Key` for these bytes (SEAM-17 §3.14.2, `nv-stx-mgmt-api`'s derivation).
    pub(crate) fn reserve_key(&self) -> String {
        let stream = sha256(&self.bytes);
        reserve_idempotency_key(&UploadBytes {
            digest: &self.digest,
            total_size: self.size(),
            stream_sha256: &stream,
        })
    }

    /// The reservation's JSON body.
    pub(crate) fn reserve_body(&self) -> Vec<u8> {
        serde_json::to_vec(&self.reservation).unwrap()
    }

    fn size(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap()
    }
}

/// A package the agent must refuse, with the SEAM-19 code and step that refuse it.
pub(crate) struct Refused {
    /// What is wrong with it.
    pub(crate) what: &'static str,
    pub(crate) nvx: Nvx,
    pub(crate) code: &'static str,
    pub(crate) step: u8,
}

/// The stack's packages and the policy entries that admit the good ones.
pub(crate) struct Fixtures {
    /// A core release, `plugins upload`'s artifact.
    pub(crate) core: Nvx,
    /// The profile bundle directory, `plugins import-dir`'s operand.
    pub(crate) bundle: PathBuf,
    /// The bundle's pinned core release.
    pub(crate) pin: Nvx,
    /// The bundle's profile, pinning [`Self::pin`].
    pub(crate) profile: Nvx,
    /// Packages refused at verification.
    pub(crate) refused: Vec<Refused>,
    /// The trust-policy publisher rule of the ephemeral publisher key (kinds and classes `core` and `profile`).
    pub(crate) publisher: Value,
    /// The trust-policy builder rule of the ephemeral builder key.
    pub(crate) builder: Value,
}

/// An Ed25519 key from a fresh random seed.
fn ephemeral_key() -> Ed25519KeyPair {
    let mut seed = [0u8; 32];
    SystemRandom::new().fill(&mut seed).unwrap();
    Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}

/// A trust-policy key entry for `kp`'s public key.
fn key_json(id: &str, kp: &Ed25519KeyPair) -> Value {
    let pk = kp.public_key().as_ref();
    json!({"key_id": id, "alg": "ed25519", "public_key": b64_encode(pk),
           "fingerprint": format!("sha256:{}", hex(&sha256(pk)))})
}

/// A DSSE envelope over `body` signed by `kp` under `key_id`.
fn envelope(payload_type: &str, body: &[u8], key_id: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
    serde_json::to_vec(&json!({"payloadType": payload_type, "payload": b64_encode(body),
        "signatures": [{"keyid": key_id, "sig": b64_encode(kp.sign(&pae(payload_type, body)).as_ref())}]}))
    .unwrap()
}

/// A static x86-64 ELF executable header and [`ENTRY_TEXT`].
fn entrypoint() -> Vec<u8> {
    let mut h = vec![0u8; 64];
    h[..4].copy_from_slice(b"\x7fELF");
    h[4] = 2; // ELFCLASS64
    h[5] = 1; // little-endian
    h[6] = 1; // EV_CURRENT
    h[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    h[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    h.extend_from_slice(ENTRY_TEXT);
    h
}

/// The SEAM-01 build record of `bin`, built on x86_64 for the generic host, from a clean tree.
fn build_record(bin: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "tool", "package": "tool", "version": "1.0.0",
        "artifact_class": "card", "profile": "release", "target": X86_64, "deployment_profile": "generic-host",
        "cpu_baseline": "sse2", "features": [], "source": {"revision": REV, "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": RUSTC, "cargo": "cargo 1.98.1", "host": X86_64, "linker": "cc"},
        "builder": {"image": "node-e2e", "network": "offline", "kind": "x86_64-native"}, "native_sdk": null,
        "binary": {"sha256": hex(&sha256(bin)), "size_bytes": bin.len(), "build_id": "44".repeat(20),
                   "elf_machine": "X86-64", "glibc_max": "GLIBC_2.34", "needed": ["libc.so.6"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)}, "checks": {"elf": "pass"}
    }))
    .unwrap()
}

/// The manifest template of a generic-host x86_64 release `name` of `kind` (execution class `class`) pinning `deps`.
fn template(name: &str, kind: &str, class: &str, deps: &[&Nvx]) -> ArtifactManifest {
    let deps: Vec<Value> = deps
        .iter()
        .map(|d| {
            json!({"name": d.reservation.release.package_id, "artifact_kind": d.reservation.artifact_kind.as_str(),
                   "artifact_digest": d.digest.to_string()})
        })
        .collect();
    serde_json::from_value(json!({
        "schema": "nv-stx.artifact.v1", "artifact_kind": kind, "name": name, "version": "1.0.0",
        "release_id": format!("{name}-1.0.0"), "publisher": {"id": PUBLISHER_ID, "display": "node e2e test publisher"},
        "execution_class": class,
        "target": {"triple": X86_64, "deployment_profile": "generic-host", "cpu_features": [], "glibc_max": "2.35",
                   "kernel_min": "5.15", "os": [], "bsp": [], "cards": []},
        "abi": {}, "entrypoints": [{"name": "tool", "path": "bin/tool", "kind": "tool"}],
        "files": [], "dependencies": deps, "privileges": {},
        "resources": {"memory_bytes": 16 << 20, "memlock_bytes": 0, "cpu_milli": 100, "hugepages_2m": 0, "disk_bytes": 0},
        "config": {"descriptor_path": "share/config.json", "schema_sha256": hex(&sha256(CONFIG))},
        "build": {"source_revision": REV, "source_tree_sha256": "11".repeat(32), "lockfile_sha256": "22".repeat(32),
                  "toolchain_rustc": RUSTC, "records": [{"entrypoint": "tool", "path": "share/build-record.json"}]},
        "sbom": {"path": "share/sbom.json", "format": "cyclonedx-json"},
        "license": {"spdx": "LicenseRef-node-e2e", "redistribution": false},
        "development_only": false, "security_version": 1, "total_size_bytes": 0
    }))
    .unwrap()
}

/// The keys a package is signed with.
struct Keys {
    publisher: Ed25519KeyPair,
    builder: Ed25519KeyPair,
}

/// Who signs a package's release statement.
enum Release<'k> {
    /// The listed publisher key.
    Listed,
    /// `kp`, under the listed publisher key's ID.
    UnderListedId(&'k Ed25519KeyPair),
    /// `kp`, under a key ID the policy does not list.
    Unlisted(&'k Ed25519KeyPair),
}

impl Keys {
    /// Writes the package `file` of release `name` (`kind`, `class`, pinning `deps`) into `dir`; its release statement
    /// signed as `release` says, its provenance by the builder key.
    fn write(
        &self,
        dir: &Path,
        file: &str,
        name: &str,
        (kind, class): (&str, &str),
        deps: &[&Nvx],
        release: &Release<'_>,
    ) -> Nvx {
        let (bin, sbom) = (entrypoint(), br#"{"bomFormat":"CycloneDX"}"#.to_vec());
        let (rec, cfg) = (build_record(&bin), CONFIG.to_vec());
        let files = vec![
            WriterFile {
                path: "bin/tool".into(),
                mode: FileMode::Executable,
                source: &bin,
            },
            WriterFile {
                path: "share/build-record.json".into(),
                mode: FileMode::ReadOnly,
                source: &rec,
            },
            WriterFile {
                path: "share/sbom.json".into(),
                mode: FileMode::ReadOnly,
                source: &sbom,
            },
            WriterFile {
                path: "share/config.json".into(),
                mode: FileMode::ReadOnly,
                source: &cfg,
            },
        ];
        let w = ArtifactWriter::new(template(name, kind, class, deps), files).unwrap();
        let digest = w.artifact_digest();
        let statement = w.release_statement_payload().unwrap();
        let (key_id, kp) = match release {
            Release::Listed => (PUBLISHER_KEY_ID, &self.publisher),
            Release::UnderListedId(kp) => (PUBLISHER_KEY_ID, *kp),
            Release::Unlisted(kp) => (UNLISTED_KEY_ID, *kp),
        };
        let provenance = serde_json::to_vec(&json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": name, "digest": {"sha256": hex(digest.as_bytes())}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": BUILD_TYPE_XTASK_DIST,
                                              "externalParameters": {"source_repository": REPO, "source_revision": REV}},
                          "runDetails": {"builder": {"id": BUILDER_ID}}}
        }))
        .unwrap();
        let envelopes = vec![
            envelope(RELEASE_STATEMENT_TYPE, &statement, key_id, kp),
            envelope(PROVENANCE_TYPE, &provenance, BUILDER_KEY_ID, &self.builder),
        ];
        let mut bytes = Vec::new();
        w.write_to(&mut bytes, &envelopes).unwrap();
        let m = w.manifest();
        let reservation = UploadReservation {
            artifact_kind: m.artifact_kind,
            release: ReleaseIdentity {
                package_id: m.name.clone(),
                release_id: m.release_id.clone(),
                version: m.version.clone(),
            },
            expected_digest: digest,
            total_size: u64::try_from(bytes.len()).unwrap(),
            expires_in_s: None,
        };
        let path = dir.join(file);
        std::fs::write(&path, &bytes).unwrap();
        Nvx {
            path,
            bytes,
            digest,
            reservation,
        }
    }
}

impl Fixtures {
    /// Generates the ephemeral keys and writes every package under `dir` (created); the keys are dropped on return.
    pub(crate) fn write(dir: &Path) -> Self {
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let keys = Keys {
            publisher: ephemeral_key(),
            builder: ephemeral_key(),
        };
        let core_class = ("core", "core");
        let core = keys.write(
            dir,
            "core.nvx",
            "node-e2e-core",
            core_class,
            &[],
            &Release::Listed,
        );
        let pin = keys.write(
            &bundle,
            "pin.nvx",
            "node-e2e-pin",
            core_class,
            &[],
            &Release::Listed,
        );
        let profile = keys.write(
            &bundle,
            "profile.nvx",
            "node-e2e-profile",
            ("profile", "profile"),
            &[&pin],
            &Release::Listed,
        );
        // one trust timestamp envelope: import-dir checks its shape and never sends it (import_dir.rs TRUST_REASON)
        let issued = super::stack::FRESH_FROM_S;
        let ts = serde_json::to_vec(
            &json!({"expires_at_s": issued + 86_400, "issued_at_s": issued,
            "min_security_version": {}, "revoked_digests": [], "revoked_keys": [],
            "schema": "nv-stx.trust-timestamp.v1", "sequence": 1}),
        )
        .unwrap();
        std::fs::write(
            bundle.join("trust.dsse.json"),
            envelope(TRUST_TIMESTAMP_TYPE, &ts, PUBLISHER_KEY_ID, &keys.publisher),
        )
        .unwrap();
        let stranger = ephemeral_key();
        let unlisted = keys.write(
            dir,
            "unlisted.nvx",
            "node-e2e-unlisted",
            core_class,
            &[],
            &Release::Unlisted(&stranger),
        );
        let other_key = keys.write(
            dir,
            "other-key.nvx",
            "node-e2e-other-key",
            core_class,
            &[],
            &Release::UnderListedId(&stranger),
        );
        let mut tampered = keys.write(
            dir,
            "tampered.nvx",
            "node-e2e-tampered",
            core_class,
            &[],
            &Release::Listed,
        );
        let at = tampered
            .bytes
            .windows(ENTRY_TEXT.len())
            .position(|w| w == ENTRY_TEXT)
            .unwrap();
        // the first byte of the entrypoint's text, after the manifest and both envelopes were made
        tampered.bytes[at] ^= 0x20;
        std::fs::write(&tampered.path, &tampered.bytes).unwrap();
        Self {
            core,
            bundle,
            pin,
            profile,
            refused: vec![
                Refused {
                    what: "release signed by a key the policy does not list",
                    nvx: unlisted,
                    code: "DEP_SIGNER_NOT_TRUSTED",
                    step: 10,
                },
                Refused {
                    what: "release signed by another key under the listed key ID",
                    nvx: other_key,
                    code: "DEP_SIGNER_NOT_TRUSTED",
                    step: 10,
                },
                Refused {
                    what: "a payload byte changed after signing",
                    nvx: tampered,
                    code: "DEP_ARTIFACT_DIGEST_MISMATCH",
                    step: 4,
                },
            ],
            publisher: json!({"publisher_id": PUBLISHER_ID, "keys": [key_json(PUBLISHER_KEY_ID, &keys.publisher)],
                              "allowed_kinds": ["core", "profile"], "allowed_classes": ["core", "profile"]}),
            builder: json!({"builder_id": BUILDER_ID, "keys": [key_json(BUILDER_KEY_ID, &keys.builder)],
                            "allowed_source_repos": [REPO]}),
        }
    }

    /// The bundle's packages in `plugins import-dir`'s order: the pin, then the profile.
    pub(crate) fn bundle_order(&self) -> [&Nvx; 2] {
        [&self.pin, &self.profile]
    }
}

/// The packages against the verifier itself, no stack: under the trust policy the stack writes and the platform facts it
/// verifies with, in production mode at the stack's clock. ALLOW: the core, the pin, and the profile with its pin
/// supplied are verified, signature and provenance `verified`, by the ephemeral publisher key, under both the policy in
/// force and the one `trust update` installs. DENY: the profile without its pin is `DEP_DEPENDENCY_MISSING` (step 7), and
/// each refused package is refused with its golden's code at its step.
#[test]
fn the_generic_host_fixtures_verify_or_are_refused_under_the_stack_policy() {
    use nv_stx_package::{
        AbiBasis, AdmissionMode, InstallAuthority, ProvenanceStatus, SignatureStatus, TrustPolicy,
        VerificationPolicy, verify_slice,
    };
    let dir = super::stack::tmp_dir("nvx-fixture");
    let fx = Fixtures::write(&dir);
    let facts = super::stack::host_facts();
    let release = std::collections::BTreeMap::new();
    let verify = |n: &Nvx, policy: &TrustPolicy, supplied: &[&Nvx]| {
        let mut pf = facts.clone();
        pf.installed_dependencies = supplied.iter().map(|d| d.digest).collect();
        verify_slice(
            &n.bytes,
            &VerificationPolicy {
                mode: AdmissionMode::Production,
                trust: Some(policy),
                platform: &pf,
                abi_basis: AbiBasis::PlatformRelease(&release),
                staging_budget_bytes: 1 << 30,
                expected_digest: Some(n.digest),
                now_unix_s: Some(super::stack::FRESH_FROM_S + 60),
                install_authority: InstallAuthority::Node,
                // core and profile artifacts: step 8's extension checks never run
                ceilings: None,
            },
        )
    };
    for generation in [
        super::stack::TRUST_GENERATION,
        super::stack::TRUST_GENERATION + 1,
    ] {
        let policy = TrustPolicy::from_json(&super::stack::policy_json(generation, &fx)).unwrap();
        for (n, supplied) in [
            (&fx.core, &[][..]),
            (&fx.pin, &[][..]),
            (&fx.profile, &[&fx.pin][..]),
        ] {
            let v = verify(n, &policy, supplied)
                .unwrap_or_else(|e| panic!("{}: {e:?}", n.path.display()));
            assert_eq!(v.artifact_digest, n.digest);
            assert_eq!(
                v.signature_status,
                SignatureStatus::Verified,
                "{}",
                n.path.display()
            );
            assert_eq!(
                v.provenance_status,
                ProvenanceStatus::Verified,
                "{}",
                n.path.display()
            );
            assert_eq!(
                v.signers
                    .iter()
                    .map(|s| s.key_id.as_str())
                    .collect::<Vec<_>>(),
                [PUBLISHER_KEY_ID]
            );
        }
        let code = |r: Result<nv_stx_package::Verified, nv_stx_package::VerifyError>| {
            let e = r.expect_err("refused");
            let r = e.rejection().expect("a rejection");
            (r.code.as_str(), r.step())
        };
        assert_eq!(
            code(verify(&fx.profile, &policy, &[])),
            ("DEP_DEPENDENCY_MISSING", 7)
        );
        for r in &fx.refused {
            assert_eq!(
                code(verify(&r.nvx, &policy, &[])),
                (r.code, r.step),
                "{}",
                r.what
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
