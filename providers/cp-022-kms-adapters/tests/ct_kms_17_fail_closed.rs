//! A `local-software` session whose arena cannot be locked is refused, never opened on unlocked memory (SEAM-22
//! INV-KMS-31). Its own test binary, so lowering this process's RLIMIT_MEMLOCK cannot disturb another test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_022_kms_adapters::software::LocalSoftwareProvider;
use nv_stx_kms_core::custody::{
    ArenaError, CustodyError, CustodyProviderId, KeyStatus, NamespaceId, NamespaceScope,
    NamespaceSession, ProviderCredentialRef, TenantId,
};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

fn id16(tag: u8, b: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = tag;
    a[15] = b;
    a
}

#[test]
#[allow(clippy::print_stderr)] // reports why the refusal half could not run on a host without a memlock limit
fn ct_kms_17_open_namespace_fails_closed_when_arena_cannot_be_locked() {
    struct Restore(Rlimit);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = setrlimit(Resource::Memlock, self.0);
        }
    }
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x01, 7)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x02, 1)).unwrap(),
    };
    let id = CustodyProviderId::from_bytes(id16(0x71, 1)).unwrap();
    let host = getrlimit(Resource::Memlock);
    let restore = Restore(host);
    // Same pattern as kms-core's secret_memory test: a soft limit of at most 8 MiB (lowering needs no privilege), and a
    // session arena two pages above it. The refused mapping is never written, so it costs no page faults.
    if host.current.is_some_and(|c| c > 8 << 20) {
        setrlimit(
            Resource::Memlock,
            Rlimit {
                current: Some(8 << 20),
                maximum: host.maximum,
            },
        )
        .expect("HARNESS: lowering the soft memlock limit needs no privilege");
    }
    let Some(soft) = getrlimit(Resource::Memlock).current else {
        eprintln!("memlock limit unlimited here; the refusal half cannot be exercised");
        return;
    };
    let too_big = usize::try_from(soft).unwrap() + 2 * 4096;
    // DENY: the session is refused with the arena's lock failure.
    let p = LocalSoftwareProvider::with_session_arena(id, too_big);
    let e = NamespaceSession::open(&p, &scope, &ProviderCredentialRef::None).unwrap_err();
    assert_eq!(e, CustodyError::SecretMemory(ArenaError::LockFailed));
    assert_eq!(e.key_status(), KeyStatus::KeyUnavailable);
    // ALLOW: a default-sized session opens under the same limit.
    let p = LocalSoftwareProvider::new(id);
    assert!(NamespaceSession::open(&p, &scope, &ProviderCredentialRef::None).is_ok());
    drop(restore);
}
