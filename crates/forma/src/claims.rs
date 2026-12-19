use crate::{LocalError, SyntheticContext, SyntheticIdentity};
use std::{collections::BTreeMap, future::Future};

/// Scalar and string-list values supported by the synthetic preview.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClaimValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    TextList(Vec<String>),
}

// These names are owned by the protocol/assurance layer, not enrichment.
const PROTECTED_NAMES: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "nonce",
    "azp",
    "auth_time",
    "acr",
    "amr",
    "at_hash",
    "c_hash",
    "s_hash",
    "sid",
    "cnf",
    "act",
    "may_act",
    "scope",
    "client_id",
    "token_type",
    "typ",
];

/// A preview destination, not a token or a grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimTarget {
    AccessToken,
    IdToken,
}

/// Proposed custom claims. Targets are independent; no token is issued.
///
/// The reserved-name checks are preview safeguards, not a production
/// allowlist. Actual issuance must independently enforce the selected
/// token profile and per-client/scope claim policy.
#[derive(Default)]
pub struct SyntheticClaims {
    access: BTreeMap<String, ClaimValue>,
    id: BTreeMap<String, ClaimValue>,
}

impl SyntheticClaims {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reject malformed, protected and duplicate names before changing state.
    pub fn insert(
        &mut self,
        target: ClaimTarget,
        name: impl Into<String>,
        value: ClaimValue,
    ) -> Result<(), LocalError> {
        let name = name.into();
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(LocalError::InvalidClaimName);
        }
        if PROTECTED_NAMES.contains(&name.as_str()) {
            return Err(LocalError::ProtectedClaim);
        }
        let claims = match target {
            ClaimTarget::AccessToken => &mut self.access,
            ClaimTarget::IdToken => &mut self.id,
        };
        use std::collections::btree_map::Entry;
        match claims.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert(value);
                Ok(())
            }
            Entry::Occupied(_) => Err(LocalError::DuplicateClaim),
        }
    }

    /// Inspect proposed values without granting mutation access.
    pub fn get(&self, target: ClaimTarget, name: &str) -> Option<&ClaimValue> {
        match target {
            ClaimTarget::AccessToken => self.access.get(name),
            ClaimTarget::IdToken => self.id.get(name),
        }
    }
}

/// Application-owned enrichment of a successful synthetic identity.
///
/// This contract exposes no protocol-engine types or raw token object.
pub trait SyntheticClaimEnrichment: Send + Sync {
    fn enrich(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<SyntheticClaims, LocalError>> + Send;
}

/// A local synthetic authentication result with proposed custom claims.
///
/// Not an OAuth grant, signed token, or real authentication assertion.
pub struct SyntheticEnrichedIdentity {
    pub(crate) identity: SyntheticIdentity,
    pub(crate) claims: SyntheticClaims,
}

impl SyntheticEnrichedIdentity {
    pub fn identity(&self) -> &SyntheticIdentity {
        &self.identity
    }

    pub fn claims(&self) -> &SyntheticClaims {
        &self.claims
    }
}
