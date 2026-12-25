use crate::{LocalClient, LocalError, LocalScope, SyntheticContext, SyntheticIdentity};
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
    "authorization_details",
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

    // Merge into an owned, unpublished result. A collision stops the entire
    // enrichment operation; the caller never receives a partial claim set.
    fn append(&mut self, other: Self) -> Result<(), LocalError> {
        if other.access.keys().any(|key| self.access.contains_key(key))
            || other.id.keys().any(|key| self.id.contains_key(key))
        {
            return Err(LocalError::DuplicateClaim);
        }
        for (name, value) in other.access {
            self.insert(ClaimTarget::AccessToken, name, value)?;
        }
        for (name, value) in other.id {
            self.insert(ClaimTarget::IdToken, name, value)?;
        }
        Ok(())
    }

    /// Inspect proposed values without granting mutation access.
    pub fn get(&self, target: ClaimTarget, name: &str) -> Option<&ClaimValue> {
        match target {
            ClaimTarget::AccessToken => self.access.get(name),
            ClaimTarget::IdToken => self.id.get(name),
        }
    }

    /// Enumerate proposed values so adapters can reject every unapproved claim.
    pub fn iter(&self, target: ClaimTarget) -> impl Iterator<Item = (&str, &ClaimValue)> {
        let claims = match target {
            ClaimTarget::AccessToken => &self.access,
            ClaimTarget::IdToken => &self.id,
        };
        claims.iter().map(|(name, value)| (name.as_str(), value))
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

/// Synthetic token-phase input from a trusted protocol adapter after grant
/// validation. Constructing this value does not authenticate anyone and is
/// not proof that an OAuth grant was validated.
pub struct SyntheticGrantContext<'a> {
    client: &'a LocalClient,
    identity: &'a SyntheticIdentity,
    scopes: &'a [LocalScope],
}

impl<'a> SyntheticGrantContext<'a> {
    /// Check the local registration snapshot and exact granted scope set.
    /// The adapter remains responsible for actual grant validation.
    pub fn from_adapter(
        client: &'a LocalClient,
        identity: &'a SyntheticIdentity,
        scopes: &'a [LocalScope],
    ) -> Result<Self, LocalError> {
        if !scopes.contains(&LocalScope::OpenId)
            || scopes
                .iter()
                .enumerate()
                .any(|(i, scope)| !client.scopes().contains(scope) || scopes[..i].contains(scope))
        {
            return Err(LocalError::EnrichmentDenied);
        }
        Ok(Self {
            client,
            identity,
            scopes,
        })
    }

    pub fn client(&self) -> &LocalClient {
        self.client
    }

    pub fn identity(&self) -> &SyntheticIdentity {
        self.identity
    }

    pub fn scopes(&self) -> &[LocalScope] {
        self.scopes
    }
}

/// Application-owned token-phase enrichment, invoked by a trusted adapter
/// only after the actual grant passed. No raw tokens or engine types.
pub trait SyntheticGrantEnrichment: Send + Sync {
    fn enrich_grant(
        &self,
        context: SyntheticGrantContext<'_>,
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

/// Explicitly ordered, reusable synthetic claim enrichers.
///
/// Every component is required. Later components run only after earlier
/// components succeed; a duplicate claim in the same target fails the entire
/// operation. Separate targets may use the same name. This is not a token
/// issuance policy and does not authorize any claim for a real grant.
pub struct SyntheticClaimPipeline<E> {
    enrichment: E,
}

impl<E: SyntheticClaimEnrichment> SyntheticClaimPipeline<E> {
    pub fn new(enrichment: E) -> Self {
        Self { enrichment }
    }

    /// Append another required, independently reusable component.
    #[must_use]
    pub fn then<N: SyntheticClaimEnrichment>(
        self,
        next: N,
    ) -> SyntheticClaimPipeline<impl SyntheticClaimEnrichment> {
        SyntheticClaimPipeline::new(Combined {
            first: self.enrichment,
            next,
        })
    }
}

impl<E: SyntheticClaimEnrichment> SyntheticClaimEnrichment for SyntheticClaimPipeline<E> {
    fn enrich(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<SyntheticClaims, LocalError>> + Send {
        self.enrichment.enrich(context, identity)
    }
}

struct Combined<F, N> {
    first: F,
    next: N,
}

impl<F: SyntheticClaimEnrichment, N: SyntheticClaimEnrichment> SyntheticClaimEnrichment
    for Combined<F, N>
{
    async fn enrich(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<SyntheticClaims, LocalError> {
        let mut claims = self.first.enrich(context, identity).await?;
        claims.append(self.next.enrich(context, identity).await?)?;
        Ok(claims)
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    #[test]
    fn id_collision_leaves_both_targets_unchanged() -> Result<(), LocalError> {
        use ClaimTarget::{AccessToken, IdToken};
        let mut claims = SyntheticClaims::new();
        claims.insert(IdToken, "team", ClaimValue::Integer(1))?;
        let mut next = SyntheticClaims::new();
        next.insert(AccessToken, "team", ClaimValue::Integer(2))?;
        next.insert(IdToken, "team", ClaimValue::Integer(3))?;

        assert!(matches!(
            claims.append(next),
            Err(LocalError::DuplicateClaim)
        ));
        assert!(claims.get(AccessToken, "team").is_none());
        assert_eq!(claims.get(IdToken, "team"), Some(&ClaimValue::Integer(1)));
        Ok(())
    }
}
