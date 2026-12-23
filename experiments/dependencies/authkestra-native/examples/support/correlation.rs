//! Preview-only, bounded in-memory association. Never persist or emit fingerprints.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use url::Url;

const MAX_PENDING: usize = 128;
type Fingerprint = [u8; 32];

pub(super) fn fingerprint(code: &str) -> Option<Fingerprint> {
    if code.is_empty() || code.len() > 512 {
        return None;
    }
    Some(Sha256::digest(code.as_bytes()).into())
}

#[derive(Default)]
pub(super) struct Correlation {
    pending: HashMap<Fingerprint, (u64, Instant)>,
}

impl Correlation {
    fn prune(&mut self, now: Instant) {
        self.pending.retain(|_, (_, expiry)| *expiry > now);
    }

    pub(super) fn issued(&mut self, redirect: &str, operation: u64, ttl: Duration) {
        let now = Instant::now();
        self.prune(now);
        let Ok(url) = Url::parse(redirect) else {
            return;
        };
        let mut code = None;
        for (name, value) in url.query_pairs() {
            if name == "error" {
                return;
            }
            if name == "code" {
                if code.is_some() {
                    return;
                }
                code = fingerprint(&value);
                if code.is_none() {
                    return;
                }
            }
        }
        let Some(key) = code else { return };
        if operation == 0 {
            return;
        }
        // Never overwrite an earlier mapping. Duplicate issued fingerprints are
        // ambiguous; forget the mapping rather than choosing an identity.
        if self.pending.remove(&key).is_some() {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            return;
        }
        if let Some(expiry) = now.checked_add(ttl) {
            self.pending.insert(key, (operation, expiry));
        }
    }

    /// Called only *after* the engine accepts a code exchange.
    pub(super) fn accepted(&mut self, key: Fingerprint) -> Option<u64> {
        self.prune(Instant::now());
        self.pending.remove(&key).map(|(operation, _)| operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_one_time_mapping_independent_of_completion_order() {
        let mut pending = Correlation::default();
        let ttl = Duration::from_secs(60);
        pending.issued("http://localhost/c?code=first", 1, ttl);
        pending.issued("http://localhost/c?code=second", 2, ttl);
        assert_eq!(pending.accepted(fingerprint("second").unwrap()), Some(2));
        assert_eq!(pending.accepted(fingerprint("first").unwrap()), Some(1));
        assert_eq!(pending.accepted(fingerprint("first").unwrap()), None);
        pending.issued("http://localhost/c?error=denied&code=bad", 3, ttl);
        pending.issued("http://localhost/c?code=expired", 4, Duration::ZERO);
        pending.issued("http://localhost/c?code=a&code=b", 5, ttl);
        pending.issued("http://localhost/c?code=dup", 6, ttl);
        pending.issued("http://localhost/c?code=dup", 7, ttl);
        for unknown in ["bad", "expired", "a", "b", "dup"] {
            assert!(pending.accepted(fingerprint(unknown).unwrap()).is_none());
        }
        for i in 0..MAX_PENDING + 1 {
            pending.issued(
                &format!("http://localhost/c?code=key{i}"),
                i as u64 + 1,
                ttl,
            );
        }
        assert_eq!(pending.pending.len(), MAX_PENDING);
        assert_eq!(
            pending.accepted(fingerprint(&format!("key{MAX_PENDING}")).unwrap()),
            None
        );
    }
}
