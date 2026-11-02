//! The per-process resolver: a static endpoint-alias → address map, so the target host's `/etc/hosts` and system DNS
//! are never consulted or changed (DEV-0 OQ-D0-11).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use aws_smithy_runtime_api::client::dns::{DnsFuture, ResolveDns, ResolveDnsError};

/// A static alias → address map. A name that is not in the map is an error.
#[derive(Debug, Clone, Default)]
pub(crate) struct Resolver {
    map: Arc<BTreeMap<String, IpAddr>>,
}

/// The one spelling the map is keyed by: ASCII lower case, without a trailing root dot.
fn normalise(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl Resolver {
    /// A resolver over `entries`. An empty name, or one name mapped twice, is refused.
    pub(crate) fn new(entries: impl IntoIterator<Item = (String, IpAddr)>) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (name, ip) in entries {
            let key = normalise(&name);
            if key.is_empty() {
                return Err("resolver: empty alias".to_owned());
            }
            if map.insert(key.clone(), ip).is_some() {
                return Err(format!("resolver: alias {key:?} is mapped twice"));
            }
        }
        Ok(Self { map: Arc::new(map) })
    }

    /// The address of `name`.
    pub(crate) fn lookup(&self, name: &str) -> Result<IpAddr, String> {
        // SEAM-01 INV-WS-59: the test driver resolves endpoint aliases only through this per-process map; a miss is an
        // error, never a system-DNS or default fallback (OQ-D0-11 working default: per-process resolver, AWS SDK test
        // driver; XO ruling 3 November 2026)
        self.map.get(&normalise(name)).copied().ok_or_else(|| {
            format!(
                "alias {name:?} is not in the per-process resolver map (no system-DNS fallback)"
            )
        })
    }
}

impl ResolveDns for Resolver {
    fn resolve_dns<'a>(&'a self, name: &'a str) -> DnsFuture<'a> {
        DnsFuture::ready(
            self.lookup(name)
                .map(|ip| vec![ip])
                .map_err(ResolveDnsError::new),
        )
    }
}
