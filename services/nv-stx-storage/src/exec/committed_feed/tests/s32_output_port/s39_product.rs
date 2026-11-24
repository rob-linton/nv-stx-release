//! S3.9 product (the XO's MAJOR: the S3.9 outcome on the shipped build). The reference plugin CP-008, built from the
//! checked-in `plugins/cp-008-derived-output` (`--offline --locked`), on a product start's shape: installed as a
//! release in a real release tree (its manifest requesting `derived.create` and `source.read`, as CP-008's own
//! `nv-stx-plugin.toml` does), resolved for its binding by the product `Resolver` under the operator's grant (the
//! release's requests ∩ `[plugins] capabilities`), with the unit grant the product slots install (`grant_of`), and
//! delivered its job by the product port (`ResolverDeliver`) under its binding's own field 17 grant.
//!
//! The one harness stand-in is the launch: each slot's worker is a local development launch of the release's pinned
//! executable (`LocalDevLauncher`, pinned to the executable's `files[]` digest) that answers as the release, as
//! `SystemdLauncher::for_release` does on a card; never isolation evidence (SEAM-16 §3.21).

use std::path::PathBuf;

use nv_stx_extension::broker::job::JobLease;
use nv_stx_extension::sandbox::unit_launch::PinnedExecutable;
use nv_stx_extension::supervisor::{
    BindingConfigOffer, LiveWorker, LocalDevLauncher, ObservedObject, WorkerKey, WorkerLauncher,
};
use nv_stx_extension_api::dispatch::MetadataView;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_types::id::DestinationGrantId;

use super::*;
use crate::config::PRODUCT_PLUGIN_CAPABILITIES;
use crate::exec::binding_gate::Bound;
use crate::exec::committed_feed::ResolverDeliver;
use crate::exec::resolver::{Resolver, SlotLaunch, StateGrant, grant_of};
use crate::releases::ReleaseTree;
use crate::releases::tests::{Plugin, me, scratch};

/// The product slots, launched locally (module doc): each launcher installs exactly the unit grant the product slots
/// install for the capabilities the resolver granted.
struct LocalSlots {
    work: PathBuf,
}

impl SlotLaunch for LocalSlots {
    fn launcher(
        &self,
        _slot: u32,
        exe: PinnedExecutable,
        granted: &[String],
        state: Option<StateGrant>,
    ) -> Result<Box<dyn WorkerLauncher>, ExtError> {
        let local = LocalDevLauncher::new(exe.path.clone(), self.work.clone())
            .map_err(|_| ExtError::ProviderUnavailable)?;
        let local = match grant_of(granted, None, state) {
            Some(g) => local.with_grants(g),
            None => local,
        };
        Ok(Box::new(AsRelease { local, exe }))
    }
}

/// A local launch of a release's executable: the bytes are pinned to its `files[]` digest, and the worker answers as
/// the release the key pins.
struct AsRelease {
    local: LocalDevLauncher,
    exe: PinnedExecutable,
}

impl WorkerLauncher for AsRelease {
    fn launch(
        &self,
        key: &WorkerKey,
        config: &BindingConfigOffer,
    ) -> Result<Box<dyn LiveWorker>, ExtError> {
        // as `SystemdLauncher::for_release`: never a worker for a key that pins another release
        if key.digest != self.exe.release {
            return Err(ExtError::ProviderUnavailable);
        }
        let bytes = WorkerKey {
            digest: self.exe.file_digest,
            ..*key
        };
        let worker = self.local.launch(&bytes, config)?;
        Ok(Box::new(Released {
            worker,
            release: self.exe.release,
        }))
    }
}

struct Released {
    worker: Box<dyn LiveWorker>,
    release: [u8; 32],
}

impl LiveWorker for Released {
    fn digest(&self) -> [u8; 32] {
        self.release
    }
    fn pid(&self) -> i32 {
        self.worker.pid()
    }
    fn gate(
        &mut self,
        hook: HookId,
        input: MetadataView<'_>,
        deadline: std::time::Duration,
    ) -> Result<GateOutcome, ExtError> {
        self.worker.gate(hook, input, deadline)
    }
    fn observe(
        &mut self,
        hook: HookId,
        object: ObservedObject<'_>,
        deadline: std::time::Duration,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError> {
        self.worker.observe(hook, object, deadline, lease)
    }
    fn kill(&mut self) {
        self.worker.kill();
    }
}

/// S3.9 product. ALLOW: under the product operator grant ([`PRODUCT_PLUGIN_CAPABILITIES`]), CP-008's job reads its
/// source through the job's lease (two sequential reads: 1 MiB, then the rest) and stages its JSON summary as the job's
/// one derived output, byte for byte the canonical summary written here by hand (its `sha256` the body's hash as
/// aws-lc computes it, an oracle independent of the plugin), at `.nvstx-derived/cp-008/k1/v2.summary.json`, with its
/// binding's grant read at begin and at finish; the feed then publishes it through the product sink.
/// DENY (SEAM-16 INV-EXT-14: the grant is the release's requests ∩ the operator's grant): an operator grant without
/// `derived.create` refuses `begin_output` (an author error, nothing staged, no grant read); one without `source.read`
/// gives the worker no Source handle (the lease's source read is never asked, nothing staged); the S3.8 grant
/// (`log.emit`, `metric.emit`, `state.private`) stages nothing and reads nothing.
#[test]
fn s39_product_cp008_publishes_its_summary_under_the_operators_grant_only() {
    const SIZE: u64 = (1 << 20) + 4096;
    let (exe, _) =
        crate::exec::tests::put_admit_gate::build_plugin("cp-008-derived-output", "s3-9-cp008");
    let root = scratch("s39-product-cp008");
    let mut plugin = Plugin::new(&std::fs::read(&exe).unwrap());
    plugin.manifest["extension"]["capabilities"] = serde_json::json!([
        {"name": "derived.create", "version": "1", "reason": "the summary"},
        {"name": "source.read", "version": "1", "reason": "the source's hash"},
    ]);
    let release = plugin.install(&root);
    // a body no chunk of which repeats another
    let body: Vec<u8> = (0..SIZE)
        .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
        .collect();
    let oracle: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let bucket_text = String::from_utf8(hex(bucket().as_bytes())).unwrap();
    let expected = format!(
        "{{\"bucket\":\"{bucket_text}\",\"content_type\":\"\",\"format\":\"cp-008.summary.v4\",\"key\":\"k1\",\"sha256\":\"{oracle}\",\"size\":{SIZE},\"version_kind\":\"versioned\",\"version_seq\":2}}"
    );
    let ev = event(SIZE);
    // the event's bucket's binding, pinning the installed release, its field 17 naming GRANT
    let ev = CommittedEvent {
        binding: Some(std::sync::Arc::new(Bound {
            binding: [0x0B; 16],
            generation: 1,
            release,
            settings: None,
            output: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
            set_generation: 1,
            namespace: Some(ev.namespace),
            tenant: None,
            bucket: None,
        })),
        ..ev
    };
    let mut grant = live(1);
    grant.release_digest = release.to_vec();
    let run = |tag: &str, operator: Vec<String>| {
        let work = scratch(&format!("s39-product-{tag}"));
        let resolver = Resolver::new(
            std::sync::Arc::new(ReleaseTree::at(&root, me())),
            std::sync::Arc::new(LocalSlots { work: work.clone() }),
            1_000_000..1_000_001,
        )
        .with_operator_grant(operator);
        let port = ResolverDeliver::new(std::sync::Arc::new(resolver))
            .unwrap()
            .with_output(128 * 1024, now_ms);
        let feed = Feed {
            body: Some(body.clone()),
            ..Feed::with([Some(grant.clone())])
        };
        let got = port.deliver_job(&ev, &feed);
        // ends the worker before its scratch goes
        drop(port);
        let _ = std::fs::remove_dir_all(&work);
        (got, feed.reads(), feed.source_reads())
    };
    let product = || -> Vec<String> {
        PRODUCT_PLUGIN_CAPABILITIES
            .iter()
            .map(|c| (*c).to_owned())
            .collect()
    };
    let without = |c: &str| -> Vec<String> { product().into_iter().filter(|x| x != c).collect() };

    // ALLOW
    let ((d, o, out), reads, sourced) = run("allow", product());
    assert_eq!((d, o), (Delivery::Delivered, ACK));
    let summary = out.expect("the summary is staged");
    assert_eq!(summary.key, b".nvstx-derived/cp-008/k1/v2.summary.json");
    assert_eq!(summary.content_type, b"application/json");
    assert_eq!(String::from_utf8(summary.body).unwrap(), expected);
    assert_eq!(reads, 2, "the binding's grant read at begin and at finish");
    assert_eq!(sourced, 2, "the source read through the job's lease");

    // DENY: no derived.create in the operator's grant
    let ((d, o, out), reads, _) = run("no-derived", without("derived.create"));
    assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
    assert!(out.is_none(), "begin_output refused: no output");
    assert_eq!(reads, 0, "refused before the grant is read");

    // DENY: no source.read in the operator's grant
    let ((d, o, out), reads, sourced) = run("no-source", without("source.read"));
    assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
    assert!(out.is_none(), "no source.read: no summary");
    assert_eq!(sourced, 0, "no source read is asked without source.read");
    assert_eq!(reads, 0, "nothing begun");

    // DENY: the S3.8 grant, before this change
    let s38 = ["log.emit", "metric.emit", "state.private"]
        .map(str::to_owned)
        .to_vec();
    let ((_, _, out), reads, sourced) = run("s38", s38);
    assert!(out.is_none(), "the S3.8 grant stages nothing");
    assert_eq!((reads, sourced), (0, 0));
    let _ = std::fs::remove_dir_all(&root);
}
