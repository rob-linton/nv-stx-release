//! Console key custody (WP-D3-29 task 7a; SEAM-23 INV-CON-48, OD-CON-13 default (a); nv-stx3's rulings D329k-K1..K6).
//!
//! - The console holds four keys in its file key store ([`CONSOLE_KEYS`]): the `console.api` TLS key, the TLS anchor
//!   that signs its leaves, the device-management CA key and the desired-state key. They are separate roots: no two
//!   may share a public key. [`first_shared_pair`] is the one place that rule is computed; `serve` refuses to start on
//!   any equal pair (K1) and the issuer applies it to its own two keys.
//! - [`show`] is `nv-stx-console keys show` (K2): read-only over [`FileKeyStore::open`] and
//!   [`ServiceKeyStore::public_key_spki`], so every custody rule of the store applies and a refusal is reported, never
//!   bypassed. It creates nothing (K3): a missing key is `absent`. It prints names, the algorithm, SPKI hashes and
//!   custody verdicts only, never private bytes or a path.
//! - Not covered here (K5): that these keys cannot sign releases needs the console's release trust policy, which main
//!   does not have yet; that comparison is owed after it lands.

use std::path::Path;

use nv_stx_identity::keystore::{FileKeyStore, KEY_ALGORITHM, KeyStoreError, ServiceKeyStore};

use crate::api::issuer::{DESIRED_STATE_KEY, DEVICE_CA_KEY};
use crate::{ANCHOR_KEY, EX_CONFIG, EX_IOERR, Failure, KEYS_DIR, TLS_KEY, hex_sha256};

/// The console's keys, in the order `serve` checks and `keys show` prints them.
pub(crate) const CONSOLE_KEYS: [&str; 4] = [TLS_KEY, ANCHOR_KEY, DEVICE_CA_KEY, DESIRED_STATE_KEY];

/// The first pair of names, in list order, whose SubjectPublicKeyInfo DER is equal; `None` when all are distinct.
pub(crate) fn first_shared_pair<'a>(keys: &[(&'a str, &[u8])]) -> Option<(&'a str, &'a str)> {
    keys.iter().enumerate().find_map(|(i, (a, sa))| {
        keys.iter()
            .skip(i + 1)
            .find(|(_, sb)| sa == sb)
            .map(|(b, _)| (*a, *b))
    })
}

/// `serve`'s check, after every key exists and before any certificate is issued: the SPKIs of all [`CONSOLE_KEYS`]
/// are pairwise distinct. An equal pair refuses with the key-store exit code (78) and names the two keys.
pub(crate) fn require_distinct(keys: &dyn ServiceKeyStore) -> Result<(), Failure> {
    let mut spkis = Vec::with_capacity(CONSOLE_KEYS.len());
    for name in CONSOLE_KEYS {
        let spki = keys
            .public_key_spki(name)
            .map_err(|e| Failure(EX_CONFIG, format!("console key store: {name} key: {e}")))?;
        spkis.push((name, spki));
    }
    let view: Vec<(&str, &[u8])> = spkis.iter().map(|(n, s)| (*n, s.as_slice())).collect();
    if let Some((a, b)) = first_shared_pair(&view) {
        // SEAM-23 INV-CON-48: the console's TLS, anchor, device-management CA and desired-state keys are separate roots
        // (the names go in non-key field names and the message: the SEAM-18 log encoder redacts any `key` field)
        tracing::error!(
            f.name = a,
            f.other_name = b,
            "console: the {a} and {b} keys are the same key; refusing to serve"
        );
        return Err(Failure(
            EX_CONFIG,
            format!("console key store: the {a} and {b} keys are the same key; refusing to serve"),
        ));
    }
    Ok(())
}

/// The DER prefix of an ECDSA P-256 SubjectPublicKeyInfo with an uncompressed point (RFC 5480): SEQUENCE,
/// AlgorithmIdentifier { id-ecPublicKey 1.2.840.10045.2.1, prime256v1 1.2.840.10045.3.1.7 }, BIT STRING of 66 bytes,
/// 0 unused bits, point form 0x04. The whole SPKI is 91 bytes.
const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Whether `spki` encodes an ECDSA P-256 public key (K4: the store's algorithm claim is checked against the bytes it
/// returns, never assumed).
fn is_p256(spki: &[u8]) -> bool {
    spki.len() == 91 && spki.starts_with(&P256_SPKI_PREFIX)
}

/// One key's line of `keys show`.
enum Line {
    /// Read through the store's custody checks: its SPKI.
    Readable(Vec<u8>),
    /// No such key yet.
    Absent,
    /// The store refused it (or it is not what the store claims): why, naming the key, never bytes or paths.
    Refused(String),
}

/// A per-key refusal's text. The store's per-key messages name only the key; nothing here carries a path.
fn refusal(e: &KeyStoreError) -> String {
    match e {
        KeyStoreError::Io(io) => format!("key store I/O: {}", io.kind()),
        other => other.to_string(),
    }
}

/// `keys show`'s report (stdout) and its verdict. The verdict is `Err` on a custody refusal or a duplicate (exit 78) and
/// when the key store cannot be opened; absent keys alone are not an error.
pub(crate) fn show(state_dir: &Path) -> (String, Result<(), Failure>) {
    // K2: the store's own open, so the directory's custody rules apply; nothing is created (K3)
    let keys = match FileKeyStore::open(state_dir.join(KEYS_DIR)) {
        Ok(k) => k,
        Err(KeyStoreError::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => {
            return (
                String::new(),
                Err(Failure(
                    EX_CONFIG,
                    "console key store: no key store in the state directory (run init first)"
                        .into(),
                )),
            );
        }
        Err(KeyStoreError::Insecure(_)) => {
            // the store's directory message carries its path: report the refusal without it
            return (
                String::new(),
                Err(Failure(
                    EX_CONFIG,
                    "console key store: custody refused: the key store directory is not private to the process uid \
                     (owner, mode, symlink or file type), or ownership cannot be established"
                        .into(),
                )),
            );
        }
        Err(KeyStoreError::Io(io)) => {
            return (
                String::new(),
                Err(Failure(
                    EX_IOERR,
                    format!("console key store: I/O: {}", io.kind()),
                )),
            );
        }
        Err(e) => {
            return (
                String::new(),
                Err(Failure(
                    EX_CONFIG,
                    format!("console key store: {}", refusal(&e)),
                )),
            );
        }
    };
    let lines: Vec<(&str, Line)> = CONSOLE_KEYS
        .iter()
        .map(|&name| {
            let line = match keys.public_key_spki(name) {
                Ok(spki) if is_p256(&spki) => Line::Readable(spki),
                Ok(_) => Line::Refused("the public key is not ECDSA P-256".into()),
                Err(KeyStoreError::NotFound) => Line::Absent,
                Err(e) => Line::Refused(refusal(&e)),
            };
            (name, line)
        })
        .collect();
    let mut out = String::new();
    for (name, line) in &lines {
        match line {
            Line::Readable(spki) => out.push_str(&format!(
                "{name} {KEY_ALGORITHM} spki_sha256 {} custody ok\n",
                hex_sha256(spki)
            )),
            Line::Absent => out.push_str(&format!("{name} absent\n")),
            Line::Refused(why) => out.push_str(&format!("{name} custody refused: {why}\n")),
        }
    }
    let refused: Vec<&str> = lines
        .iter()
        .filter(|(_, l)| matches!(l, Line::Refused(_)))
        .map(|(n, _)| *n)
        .collect();
    let present: Vec<(&str, &[u8])> = lines
        .iter()
        .filter_map(|(n, l)| match l {
            Line::Readable(spki) => Some((*n, spki.as_slice())),
            _ => None,
        })
        .collect();
    let shared = first_shared_pair(&present);
    // a duplicate among the readable keys is reported even beside a refusal; with a refusal and no duplicate the
    // distinctness of the refused key is unknown, never claimed
    let verdict = match (shared, refused.is_empty()) {
        (Some((a, b)), _) => {
            out.push_str(&format!("distinct: no ({a} = {b})\n"));
            Err(Failure(
                EX_CONFIG,
                format!("console key store: the {a} and {b} keys are the same key"),
            ))
        }
        (None, true) => {
            out.push_str("distinct: yes\n");
            Ok(())
        }
        (None, false) => {
            out.push_str("distinct: unknown (custody refused)\n");
            Err(Failure(
                EX_CONFIG,
                format!(
                    "console key store: custody refused for {}",
                    refused.join(", ")
                ),
            ))
        }
    };
    (out, verdict)
}

#[cfg(test)]
mod pair_tests {
    use super::first_shared_pair;

    #[test]
    fn the_first_equal_pair_in_list_order_or_none() {
        let (a, b, c) = (&[1u8][..], &[2u8][..], &[3u8][..]);
        assert_eq!(first_shared_pair(&[("x", a), ("y", b), ("z", c)]), None);
        assert_eq!(first_shared_pair(&[]), None);
        assert_eq!(first_shared_pair(&[("x", a)]), None);
        assert_eq!(
            first_shared_pair(&[("x", a), ("y", b), ("z", a)]),
            Some(("x", "z"))
        );
        assert_eq!(
            first_shared_pair(&[("x", a), ("y", b), ("z", b)]),
            Some(("y", "z"))
        );
        assert_eq!(
            first_shared_pair(&[("w", c), ("x", a), ("y", a), ("z", c)]),
            Some(("w", "z"))
        );
    }
}
