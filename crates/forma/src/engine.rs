//! Forma-owned protocol capability contract.
//!
//! The contract is deliberately the narrowest set an application needs for the
//! local authorization-code slice: an authorization code, S256 PKCE and an
//! optional ID token, explicit profile scope and public OIDC metadata. It is not a
//! generic OAuth/OIDC abstraction. Anything an
//! engine does not advertise is unsupported and [`GuardedEngine`] refuses it
//! before the engine is called, so adapters cannot silently degrade.
//!
//! No engine-native type appears here. Adapters live in separate crates.

use crate::{ClientId, LocalScope, SyntheticIdentity};
use std::{error::Error, fmt, future::Future, num::NonZeroU64};

/// A protocol feature an engine may or may not provide.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Capability {
    /// Authorization code issuance and single-use redemption.
    AuthorizationCode,
    /// Proof Key for Code Exchange with the `S256` method only.
    PkceS256,
    /// A signed OpenID Connect ID token alongside the access token.
    IdToken,
    /// Explicit OIDC `profile` scope in addition to `openid`.
    OidcProfile,
    /// Local OIDC issuer, endpoint locations and public signing key.
    OidcMetadata,
    /// The `refresh_token` grant, with rotation and reuse detection.
    RefreshToken,
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthorizationCode => "authorization code",
            Self::PkceS256 => "PKCE S256",
            Self::IdToken => "ID token",
            Self::OidcProfile => "OIDC profile scope",
            Self::OidcMetadata => "OIDC metadata",
            Self::RefreshToken => "refresh tokens",
        })
    }
}

/// Errors from the engine contract.
///
/// Grant failures are intentionally indistinguishable (`InvalidGrant`), as in
/// OAuth `invalid_grant`: a wrong verifier, a replayed code and a redirect
/// mismatch must not tell a caller which check failed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineError {
    /// The engine does not provide this capability; the request was refused.
    Unsupported(Capability),
    /// A request value failed Forma's own syntax checks.
    InvalidRequest,
    /// The code, verifier, client or redirect did not match an unused grant.
    InvalidGrant,
    /// The engine failed internally. Details stay inside the adapter.
    Failed,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(capability) => write!(f, "unsupported capability: {capability}"),
            Self::InvalidRequest => f.write_str("invalid engine request"),
            Self::InvalidGrant => f.write_str("invalid grant"),
            Self::Failed => f.write_str("engine failure"),
        }
    }
}

impl Error for EngineError {}

fn is_base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// An S256 PKCE challenge: base64url of a SHA-256 digest, 43 characters.
#[derive(Clone, Eq, PartialEq)]
pub struct PkceChallenge(String);

impl PkceChallenge {
    pub fn s256(value: impl Into<String>) -> Result<Self, EngineError> {
        let value = value.into();
        if value.len() != 43 || !is_base64url(&value) {
            return Err(EngineError::InvalidRequest);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PkceChallenge(..)")
    }
}

/// A PKCE code verifier (43 to 128 unreserved characters). Never printed.
#[derive(Clone, Eq, PartialEq)]
pub struct PkceVerifier(String);

impl PkceVerifier {
    pub fn new(value: impl Into<String>) -> Result<Self, EngineError> {
        let value = value.into();
        let valid = (43..=128).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid {
            return Err(EngineError::InvalidRequest);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PkceVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PkceVerifier(..)")
    }
}

/// An OpenID Connect nonce: 1 to 256 visible ASCII characters. Never printed.
#[derive(Clone, Eq, PartialEq)]
pub struct Nonce(String);

impl Nonce {
    pub fn new(value: impl Into<String>) -> Result<Self, EngineError> {
        let value = value.into();
        if value.is_empty() || value.len() > 256 || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(EngineError::InvalidRequest);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce(..)")
    }
}

/// An opaque, single-use authorization code. Never printed.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthorizationCode(String);

impl AuthorizationCode {
    pub fn new(value: impl Into<String>) -> Result<Self, EngineError> {
        let value = value.into();
        if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
            return Err(EngineError::InvalidRequest);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AuthorizationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationCode(..)")
    }
}

/// Request to issue an authorization code for an already authenticated subject.
#[derive(Clone)]
pub struct AuthorizationRequest {
    client: ClientId,
    redirect: String,
    subject: SyntheticIdentity,
    challenge: PkceChallenge,
    id_token: bool,
    profile_scope: bool,
    offline_access: bool,
    nonce: Option<Nonce>,
}

impl AuthorizationRequest {
    pub fn new(
        client: ClientId,
        redirect: impl Into<String>,
        subject: SyntheticIdentity,
        challenge: PkceChallenge,
    ) -> Self {
        Self {
            client,
            redirect: redirect.into(),
            subject,
            challenge,
            id_token: false,
            profile_scope: false,
            offline_access: false,
            nonce: None,
        }
    }

    /// Require an ID token at redemption; refused if the engine lacks one.
    #[must_use]
    pub fn with_id_token(mut self) -> Self {
        self.id_token = true;
        self
    }

    /// Bind the ID token to a client-supplied nonce. Implies an ID token, so
    /// it is refused if the engine cannot issue one.
    #[must_use]
    pub fn with_nonce(mut self, nonce: Nonce) -> Self {
        self.id_token = true;
        self.nonce = Some(nonce);
        self
    }

    /// Request the OIDC profile scope as well as openid. The adapter must
    /// validate the exact requested scopes against the registered client.
    #[must_use]
    pub fn with_profile_scope(mut self) -> Self {
        self.id_token = true;
        self.profile_scope = true;
        self
    }

    pub fn wants_profile_scope(&self) -> bool {
        self.profile_scope
    }

    /// Ask for a refresh token. Engines without refresh support refuse it.
    #[must_use]
    pub fn with_offline_access(mut self) -> Self {
        self.offline_access = true;
        self
    }

    pub fn wants_offline_access(&self) -> bool {
        self.offline_access
    }

    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    pub fn client(&self) -> &ClientId {
        &self.client
    }

    pub fn redirect(&self) -> &str {
        &self.redirect
    }

    pub fn subject(&self) -> &SyntheticIdentity {
        &self.subject
    }

    pub fn challenge(&self) -> &PkceChallenge {
        &self.challenge
    }

    pub fn wants_id_token(&self) -> bool {
        self.id_token
    }
}

impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("client", &self.client)
            .field("id_token", &self.id_token)
            .finish_non_exhaustive()
    }
}

/// Redemption of an authorization code with its PKCE verifier.
#[derive(Clone, Debug)]
pub struct CodeExchange {
    client: ClientId,
    redirect: String,
    code: AuthorizationCode,
    verifier: PkceVerifier,
}

impl CodeExchange {
    pub fn new(
        client: ClientId,
        redirect: impl Into<String>,
        code: AuthorizationCode,
        verifier: PkceVerifier,
    ) -> Self {
        Self {
            client,
            redirect: redirect.into(),
            code,
            verifier,
        }
    }

    pub fn client(&self) -> &ClientId {
        &self.client
    }

    pub fn redirect(&self) -> &str {
        &self.redirect
    }

    pub fn code(&self) -> &AuthorizationCode {
        &self.code
    }

    pub fn verifier(&self) -> &PkceVerifier {
        &self.verifier
    }
}

/// A public RS256 verification key from the active signing provider.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rs256PublicKey {
    pub kid: String,
    /// Unpadded base64url RSA modulus.
    pub modulus: String,
    /// Unpadded base64url RSA public exponent.
    pub exponent: String,
}

/// Public metadata for the narrow local OIDC preview. No engine-native types,
/// private key material, credentials or unsupported endpoint URLs are exposed.
/// A transport must mount the advertised endpoints before serving discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub scopes_supported: Vec<LocalScope>,
    pub signing_key: Rs256PublicKey,
}

/// Engine-returned metadata for the local bearer-token response.
/// Never infer granted scopes or token lifetime from the client's request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BearerTokenMetadata {
    expires_in: NonZeroU64,
    granted_scopes: Vec<LocalScope>,
}

impl BearerTokenMetadata {
    pub fn new(
        expires_in: NonZeroU64,
        granted_scopes: Vec<LocalScope>,
    ) -> Result<Self, EngineError> {
        if granted_scopes.is_empty()
            || granted_scopes
                .iter()
                .enumerate()
                .any(|(i, scope)| granted_scopes[..i].contains(scope))
        {
            return Err(EngineError::Failed);
        }
        Ok(Self {
            expires_in,
            granted_scopes,
        })
    }

    pub fn expires_in(&self) -> NonZeroU64 {
        self.expires_in
    }

    pub fn granted_scopes(&self) -> &[LocalScope] {
        &self.granted_scopes
    }
}

/// Tokens returned by a successful exchange. Never printed.
#[derive(Clone, Eq, PartialEq)]
pub struct IssuedTokens {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
    bearer_metadata: Option<BearerTokenMetadata>,
}

impl IssuedTokens {
    pub fn new(access_token: impl Into<String>, id_token: Option<String>) -> Self {
        Self {
            access_token: access_token.into(),
            id_token,
            refresh_token: None,
            bearer_metadata: None,
        }
    }

    #[must_use]
    pub fn with_refresh_token(mut self, token: impl Into<String>) -> Self {
        self.refresh_token = Some(token.into());
        self
    }

    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }

    /// Add verified response metadata supplied by the adapter. Engines that
    /// do not expose it must leave it absent rather than invent values.
    #[must_use]
    pub fn with_bearer_metadata(mut self, metadata: BearerTokenMetadata) -> Self {
        self.bearer_metadata = Some(metadata);
        self
    }

    pub fn bearer_metadata(&self) -> Option<&BearerTokenMetadata> {
        self.bearer_metadata.as_ref()
    }

    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    pub fn id_token(&self) -> Option<&str> {
        self.id_token.as_deref()
    }
}

impl fmt::Debug for IssuedTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedTokens")
            .field("id_token", &self.id_token.is_some())
            .finish_non_exhaustive()
    }
}

/// What an adapter implements. Engine types stay inside the adapter crate.
///
/// Adapters must verify PKCE, consume the code atomically before issuing and
/// answer every grant failure with [`EngineError::InvalidGrant`]. Call through
/// [`GuardedEngine`], not directly, so unsupported capabilities fail closed.
pub trait ProtocolEngine: Send + Sync {
    /// Capabilities this adapter really provides. Omit anything unproven.
    fn capabilities(&self) -> &[Capability];

    /// Public OIDC metadata; unsupported by default.
    fn oidc_metadata(&self) -> Result<OidcMetadata, EngineError> {
        Err(EngineError::Unsupported(Capability::OidcMetadata))
    }

    fn authorize(
        &self,
        request: AuthorizationRequest,
    ) -> impl Future<Output = Result<AuthorizationCode, EngineError>> + Send;

    fn exchange(
        &self,
        exchange: CodeExchange,
    ) -> impl Future<Output = Result<IssuedTokens, EngineError>> + Send;

    /// Exchange a refresh token for new tokens; unsupported by default.
    fn refresh(
        &self,
        client: &ClientId,
        refresh_token: &str,
    ) -> impl Future<Output = Result<IssuedTokens, EngineError>> + Send {
        let _ = (client, refresh_token);
        std::future::ready(Err(EngineError::Unsupported(Capability::RefreshToken)))
    }
}

/// Wraps an engine and refuses requests it has not advertised support for.
pub struct GuardedEngine<E> {
    engine: E,
}

impl<E: ProtocolEngine> GuardedEngine<E> {
    pub fn new(engine: E) -> Self {
        Self { engine }
    }

    pub fn supports(&self, capability: Capability) -> bool {
        self.engine.capabilities().contains(&capability)
    }

    fn require(&self, capability: Capability) -> Result<(), EngineError> {
        if self.supports(capability) {
            Ok(())
        } else {
            Err(EngineError::Unsupported(capability))
        }
    }

    pub fn oidc_metadata(&self) -> Result<OidcMetadata, EngineError> {
        self.require(Capability::OidcMetadata)?;
        self.require(Capability::AuthorizationCode)?;
        self.require(Capability::PkceS256)?;
        self.require(Capability::IdToken)?;
        self.engine.oidc_metadata()
    }

    pub async fn authorize(
        &self,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationCode, EngineError> {
        self.require(Capability::AuthorizationCode)?;
        self.require(Capability::PkceS256)?;
        if request.wants_id_token() {
            self.require(Capability::IdToken)?;
        }
        if request.wants_profile_scope() {
            self.require(Capability::OidcProfile)?;
        }
        if request.wants_offline_access() {
            self.require(Capability::RefreshToken)?;
        }
        self.engine.authorize(request).await
    }

    pub async fn exchange(&self, exchange: CodeExchange) -> Result<IssuedTokens, EngineError> {
        self.require(Capability::AuthorizationCode)?;
        self.require(Capability::PkceS256)?;
        self.engine.exchange(exchange).await
    }

    pub async fn refresh(
        &self,
        client: &ClientId,
        refresh_token: &str,
    ) -> Result<IssuedTokens, EngineError> {
        self.require(Capability::RefreshToken)?;
        self.engine.refresh(client, refresh_token).await
    }
}
