use crate::JourneyError;
use crate::{SyntheticClaimEnrichment, SyntheticEnrichedIdentity};
use std::{collections::BTreeMap, error::Error, fmt, future::Future, net::SocketAddr};

/// Errors in the local synthetic application contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalError {
    InvalidClientId,
    InvalidRedirect,
    DuplicateClient,
    UnknownClient,
    RedirectMismatch,
    InvalidSubject,
    AuthenticationDenied,
    InvalidClaimName,
    InvalidFlowLabel,
    ProtectedClaim,
    DuplicateClaim,
    EnrichmentDenied,
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidClientId => "invalid local client identifier",
            Self::InvalidRedirect => "invalid local loopback callback",
            Self::DuplicateClient => "client identifier already registered",
            Self::UnknownClient => "unknown local client",
            Self::RedirectMismatch => "callback does not match registered redirect",
            Self::InvalidSubject => "invalid synthetic subject",
            Self::AuthenticationDenied => "synthetic authentication denied",
            Self::InvalidClaimName => "invalid custom claim name",
            Self::InvalidFlowLabel => "invalid static flow label (1–40 ASCII letters, digits, spaces, hyphens or underscores)",
            Self::ProtectedClaim => "claim name is owned by the protocol",
            Self::DuplicateClaim => "custom claim already exists for the target",
            Self::EnrichmentDenied => "synthetic claim enrichment denied",
        })
    }
}

impl Error for LocalError {}

/// A bounded identifier in the local preview namespace.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ClientId(String);

impl ClientId {
    pub fn new(value: impl Into<String>) -> Result<Self, LocalError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(LocalError::InvalidClientId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A deliberately narrow local callback, constructed from typed socket and path.
///
/// Not a general-purpose URL parser or a production redirect policy. The
/// preview allows only explicit loopback hosts, nonzero ports, and plain path
/// segments. It accepts neither query strings nor wildcard/encoded segments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoopbackRedirect(String);

impl LoopbackRedirect {
    pub fn new(address: SocketAddr, path: &str) -> Result<Self, LocalError> {
        if !address.ip().is_loopback()
            || address.port() == 0
            || matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
            || path.len() > 256
            || !path.starts_with('/')
            || path[1..].split('/').any(|segment| {
                segment.is_empty()
                    || matches!(segment, "." | "..")
                    || !segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(LocalError::InvalidRedirect);
        }
        Ok(Self(format!("http://{address}{path}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Scopes expressible in the initial local demo; not a scope policy engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalScope {
    OpenId,
    Profile,
    OfflineAccess,
}

impl LocalScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenId => "openid",
            Self::Profile => "profile",
            Self::OfflineAccess => "offline_access",
        }
    }
}

/// A code-owned, public local client. Confidential client credentials,
/// dynamic registrations and production policies are outside this slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalClient {
    id: ClientId,
    redirect: LoopbackRedirect,
    scopes: Vec<LocalScope>,
}

impl LocalClient {
    pub fn new(id: ClientId, redirect: LoopbackRedirect) -> Self {
        Self {
            id,
            redirect,
            scopes: vec![LocalScope::OpenId],
        }
    }

    /// Explicitly enable the optional profile scope for the preview.
    #[must_use]
    pub fn with_profile(mut self) -> Self {
        if !self.scopes.contains(&LocalScope::Profile) {
            self.scopes.push(LocalScope::Profile);
        }
        self
    }

    /// Explicitly let this client ask for refresh tokens.
    #[must_use]
    pub fn with_offline_access(mut self) -> Self {
        if !self.scopes.contains(&LocalScope::OfflineAccess) {
            self.scopes.push(LocalScope::OfflineAccess);
        }
        self
    }

    pub fn id(&self) -> &ClientId {
        &self.id
    }

    pub fn redirect(&self) -> &LoopbackRedirect {
        &self.redirect
    }

    pub fn scopes(&self) -> &[LocalScope] {
        &self.scopes
    }
}

/// Read-only context supplied by Forma following its local registration checks.
/// This is not a validated OAuth grant and carries no protocol or token objects.
#[derive(Clone, Copy)]
pub struct SyntheticContext<'a> {
    client: &'a LocalClient,
    observation: Option<(&'a crate::preview_inspector::PreviewTrace, u64)>,
    reason: Option<&'a crate::preview_inspector::ReasonSlot>,
}

impl<'a> SyntheticContext<'a> {
    pub fn client(&self) -> &LocalClient {
        self.client
    }

    pub(crate) fn without_observation(self) -> Self {
        Self {
            observation: None,
            reason: None,
            ..self
        }
    }

    pub(crate) fn explaining<'b>(
        self,
        reason: &'b crate::preview_inspector::ReasonSlot,
    ) -> SyntheticContext<'b>
    where
        'a: 'b,
    {
        SyntheticContext {
            reason: Some(reason),
            ..self
        }
    }

    pub(crate) fn explain(&self, reason: crate::preview_inspector::FlowReason) {
        if let Some(slot) = self.reason {
            slot.set(reason);
        }
    }

    pub(crate) fn explain_condition(&self, name: String) {
        if let Some(slot) = self.reason {
            slot.set_condition(name);
        }
    }

    pub(crate) fn record_condition(&self, stage: usize, name: &str) {
        if let Some((trace, operation)) = self.observation {
            trace.record_condition(operation, stage, name);
        }
    }

    pub(crate) fn record_flow(
        &self,
        stage: usize,
        phase: crate::preview_inspector::FlowPhase,
        result: crate::preview_inspector::FlowResult,
        elapsed: std::time::Duration,
        reason: Option<crate::preview_inspector::FlowReason>,
    ) {
        if let Some((trace, operation)) = self.observation {
            trace.record_component(operation, stage, phase, result, elapsed, reason);
        }
    }
}

/// A synthetic subject, never a production authentication assertion.
#[derive(Clone, Eq, PartialEq)]
pub struct SyntheticIdentity(String);

impl SyntheticIdentity {
    pub fn new(subject: impl Into<String>) -> Result<Self, LocalError> {
        let subject = subject.into();
        if subject.trim().is_empty() || subject.len() > 256 || subject.chars().any(char::is_control)
        {
            return Err(LocalError::InvalidSubject);
        }
        Ok(Self(subject))
    }

    pub fn subject(&self) -> &str {
        &self.0
    }
}

/// App-owned async component with no protocol-engine types.
///
/// The preview uses static dispatch; transport and object-safe adapters for
/// later SDKs are separate design work. Implementations must not use real
/// credentials or return real identities in this synthetic contract.
pub trait SyntheticAuthentication: Send + Sync {
    /// Synthetic preview composition metadata. Plain components remain opaque.
    #[doc(hidden)]
    fn preview_flow(&self) -> Option<&[crate::preview_inspector::FlowKind]> {
        None
    }
    #[doc(hidden)]
    fn preview_labels(&self) -> Option<&[Option<crate::preview_inspector::FlowLabel>]> {
        None
    }
    fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send;
}

/// A sign-in method the developer declares to be at least as strong as the
/// external provider it can stand in for. Forma cannot verify that claim.
pub struct EquivalentAlternative<A>(A);

impl<A: SyntheticAuthentication> EquivalentAlternative<A> {
    pub fn declare_equally_strong(authentication: A) -> Self {
        Self(authentication)
    }
}

/// A developer-owned local preview application and immutable registrations.
///
/// Registration is explicit, with no configuration file or external services.
/// This object has no HTTP listener, session store or token issuer.
pub struct LocalApplication<A> {
    authentication: A,
    clients: BTreeMap<ClientId, LocalClient>,
}

impl<A: SyntheticAuthentication> LocalApplication<A> {
    pub fn new(authentication: A) -> Self {
        Self {
            authentication,
            clients: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, client: LocalClient) -> Result<(), LocalError> {
        use std::collections::btree_map::Entry;
        match self.clients.entry(client.id.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(client);
                Ok(())
            }
            Entry::Occupied(_) => Err(LocalError::DuplicateClient),
        }
    }

    pub fn client(&self, id: &ClientId) -> Option<&LocalClient> {
        self.clients.get(id)
    }

    /// Invoke only a synthetic component, after exact local registration checks.
    /// No OAuth request, grant, session or token can be produced by this method.
    pub async fn authenticate_synthetic(
        &self,
        client: &ClientId,
        redirect: &str,
    ) -> Result<SyntheticIdentity, LocalError> {
        self.authenticate_synthetic_observed(client, redirect, None)
            .await
    }

    /// Local bridge instrumentation only; does not change authentication semantics.
    #[doc(hidden)]
    pub async fn authenticate_synthetic_observed(
        &self,
        client: &ClientId,
        redirect: &str,
        observation: Option<(&crate::preview_inspector::PreviewTrace, u64)>,
    ) -> Result<SyntheticIdentity, LocalError> {
        let client = self.client(client).ok_or(LocalError::UnknownClient)?;
        if client.redirect().as_str() != redirect {
            return Err(LocalError::RedirectMismatch);
        }
        let observation = observation.filter(|(trace, operation)| {
            self.authentication.preview_flow().is_some_and(|plan| {
                trace.record_plan(*operation, plan, self.authentication.preview_labels())
            })
        });
        self.authentication
            .authenticate(SyntheticContext {
                client,
                observation,
                reason: None,
            })
            .await
    }

    /// Offer another sign-in method after an external-provider outage.
    ///
    /// Only [`JourneyError::ProviderFailure`] (the provider is down) and
    /// [`JourneyError::Expired`] (it timed out) permit this. A rejection and
    /// every other error deny without invoking the alternative. The usual
    /// client and redirect checks apply. Checks composed into the primary
    /// flow are not run: compose what you require into the alternative.
    ///
    /// The caller must pass the error its own journey returned.
    pub async fn authenticate_equivalent_alternative<B: SyntheticAuthentication>(
        &self,
        outage: JourneyError,
        alternative: &EquivalentAlternative<B>,
        client: &ClientId,
        redirect: &str,
    ) -> Result<SyntheticIdentity, LocalError> {
        if !matches!(
            outage,
            JourneyError::ProviderFailure | JourneyError::Expired
        ) {
            return Err(LocalError::AuthenticationDenied);
        }
        let client = self.client(client).ok_or(LocalError::UnknownClient)?;
        if client.redirect().as_str() != redirect {
            return Err(LocalError::RedirectMismatch);
        }
        alternative
            .0
            .authenticate(SyntheticContext {
                client,
                observation: None,
                reason: None,
            })
            .await
    }

    /// Propose custom claims only after the registered synthetic flow succeeds.
    /// No grant, token or production assurance is produced.
    pub async fn authenticate_and_enrich_synthetic<E: SyntheticClaimEnrichment>(
        &self,
        client: &ClientId,
        redirect: &str,
        enrichment: &E,
    ) -> Result<SyntheticEnrichedIdentity, LocalError> {
        let identity = self.authenticate_synthetic(client, redirect).await?;
        let client = self.client(client).ok_or(LocalError::UnknownClient)?;
        let claims = enrichment
            .enrich(
                SyntheticContext {
                    client,
                    observation: None,
                    reason: None,
                },
                &identity,
            )
            .await?;
        Ok(SyntheticEnrichedIdentity { identity, claims })
    }
}
