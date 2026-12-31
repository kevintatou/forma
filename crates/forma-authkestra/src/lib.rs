//! Authkestra OP behind Forma's [`forma::ProtocolEngine`] contract.
//!
//! Local developer preview only, never production: it depends on a fork pinned
//! by commit (ADR 0007, `docs/engineering/engine-pin-policy.md`) and refuses any
//! issuer or redirect outside explicit HTTP loopback. State is in memory. All
//! Authkestra types stay in this crate. It advertises authorization code,
//! PKCE S256, ID token and explicit OIDC profile scope. Optional construction
//! with a required synthetic enricher applies the preview policy before signing.

use authkestra_engine::{
    auth::state::Identity,
    store::{KvStore, memory::MemoryStore},
    token::TokenManager,
};
use authkestra_op::{
    ClientRegistration, GrantType, OpConfig, OpStore,
    handlers::{AuthorizeOutcome, AuthorizeRequest, TokenRequest, handle_authorize, handle_token},
    store::{CompositeOpStore, PreSignHook},
};
use forma::{
    AuthorizationCode, AuthorizationRequest, BearerTokenMetadata, Capability, ClientId,
    CodeExchange, EngineError, IssuedTokens, LocalClient, LocalScope, OidcMetadata, ProtocolEngine,
    Rs256PublicKey, SyntheticGrantEnrichment,
};
use std::{collections::HashMap, num::NonZeroU64, time::Duration};
use tokio::sync::Mutex;
use url::{Host, Url};

mod enrichment;
mod refresh;
pub use refresh::AccessCheck;
pub mod wire;

/// Registrations live as long as the process; the engine's store needs a TTL.
const REGISTRATION_TTL: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Only `http` on an explicit loopback IP and port, without credentials, query
/// or fragment. Hostnames, including `localhost`, are refused.
fn is_local(value: &str) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    // Reject parser-normalized aliases before registration. A bare origin
    // serializes with a trailing slash; preserve that issuer spelling too.
    if url.as_str() != value && url.origin().ascii_serialization() != value {
        return false;
    }
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    loopback
        && url.scheme() == "http"
        && url.port().is_some_and(|port| port != 0)
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

// The local HTTP transport mounts routes at the origin root. Do not silently
// canonicalize a configured issuer or advertise endpoints at an unmounted path.
fn is_local_issuer(value: &str) -> bool {
    is_local(value)
        && Url::parse(value).is_ok_and(|url| url.origin().ascii_serialization() == value)
}

fn local_scope(value: &str) -> Result<LocalScope, EngineError> {
    match value {
        "openid" => Ok(LocalScope::OpenId),
        "profile" => Ok(LocalScope::Profile),
        "offline_access" => Ok(LocalScope::OfflineAccess),
        _ => Err(EngineError::Failed),
    }
}

/// An in-memory Authkestra OP with explicitly registered public clients.
pub struct AuthkestraEngine {
    config: OpConfig,
    registered_redirects: HashMap<String, String>,
    store: Mutex<Box<dyn OpStore>>,
    tokens: TokenManager,
    enrichment_required: bool,
    /// Present only when refresh tokens were turned on.
    refresh: Option<refresh::Families>,
}

impl AuthkestraEngine {
    /// Register `(client id, exact redirect)` pairs as public code+PKCE
    /// clients. `private_key_pem` is a development RSA key; never a real one.
    ///
    /// # Errors
    ///
    /// [`EngineError::InvalidRequest`] for missing or duplicate clients, or an
    /// issuer that is not a canonical HTTP loopback origin or redirect outside
    /// explicit HTTP loopback. [`EngineError::Failed`] if the engine rejects the key.
    pub async fn new(
        issuer: &str,
        private_key_pem: &[u8],
        clients: &[(&str, &str)],
    ) -> Result<Self, EngineError> {
        const DEFAULT_SCOPES: &[LocalScope] = &[LocalScope::OpenId, LocalScope::Profile];
        let clients: Vec<_> = clients
            .iter()
            .map(|&(id, redirect)| (id, redirect, DEFAULT_SCOPES))
            .collect();
        Self::new_inner(issuer, private_key_pem, &clients, None, None).await
    }

    /// Like [`Self::new`], and clients may ask for `offline_access`. Refresh
    /// tokens work once, a reused one ends its family, a family lasts 12 hours
    /// and `still_allowed` is asked about the subject on every refresh. It is
    /// called while the engine is busy, so keep it quick. In memory: a restart
    /// ends every family.
    pub async fn new_with_refresh(
        issuer: &str,
        private_key_pem: &[u8],
        clients: &[(&str, &str)],
        still_allowed: AccessCheck,
    ) -> Result<Self, EngineError> {
        const SCOPES: &[LocalScope] = &[
            LocalScope::OpenId,
            LocalScope::Profile,
            LocalScope::OfflineAccess,
        ];
        let clients: Vec<_> = clients
            .iter()
            .map(|&(id, redirect)| (id, redirect, SCOPES))
            .collect();
        let families = refresh::Families::new(still_allowed);
        Self::new_inner(issuer, private_key_pem, &clients, None, Some(families)).await
    }

    /// End every refresh token family of a subject, on logout or revocation.
    pub fn revoke_refresh(&self, subject: &str) {
        if let Some(families) = &self.refresh {
            families.revoke_subject(subject);
        }
    }

    /// The `refresh_token` grant. Every rejection is the same invalid grant.
    pub async fn refresh(
        &self,
        client: &str,
        refresh_token: &str,
    ) -> Result<IssuedTokens, EngineError> {
        if self.refresh.is_none() {
            return Err(EngineError::InvalidGrant);
        }
        let mut native = TokenRequest::new("refresh_token".into());
        native.client_id = Some(client.into());
        native.refresh_token = Some(refresh_token.into());
        self.token(native).await
    }

    async fn token(&self, request: TokenRequest) -> Result<IssuedTokens, EngineError> {
        let mut store = self.store.lock().await;
        if let Some(families) = &self.refresh {
            families.begin_request();
        }
        // Every token-endpoint rejection is a grant failure; do not say which.
        let response = handle_token(request, None, &self.config, store.as_mut(), &self.tokens)
            .await
            .map_err(|_| EngineError::InvalidGrant)?;
        // Do not silently downgrade an unexpected response to a bearer token.
        if response.token_type != "Bearer"
            || (response.refresh_token.is_some() && self.refresh.is_none())
            || response.issued_token_type.is_some()
        {
            return Err(EngineError::Failed);
        }
        let expires_in = NonZeroU64::new(response.expires_in).ok_or(EngineError::Failed)?;
        let granted_scopes = response
            .scope
            .as_deref()
            .ok_or(EngineError::Failed)?
            .split_ascii_whitespace()
            .map(local_scope)
            .collect::<Result<Vec<_>, _>>()?;
        let metadata = BearerTokenMetadata::new(expires_in, granted_scopes)?;
        let tokens = IssuedTokens::new(response.access_token, response.id_token)
            .with_bearer_metadata(metadata);
        Ok(match response.refresh_token {
            Some(refresh) => tokens.with_refresh_token(refresh),
            None => tokens,
        })
    }

    /// Preview-only OIDC engine for one explicitly registered synthetic client,
    /// with a required pre-sign claim provider. Only the access membership and
    /// ID display_tier claims are allowed, and only with a granted profile scope.
    /// No OAuth-only grants, optional providers, refresh or production keys.
    pub async fn new_with_enrichment<E: SyntheticGrantEnrichment + 'static>(
        issuer: &str,
        private_key_pem: &[u8],
        client: &LocalClient,
        provider: E,
    ) -> Result<Self, EngineError> {
        Self::new_with_enrichment_observer(issuer, private_key_pem, client, provider, |_, _| {})
            .await
    }

    /// The local host can observe the entire enrichment policy outcome, not
    /// the claims or token values. The callback runs after projection.
    pub async fn new_with_enrichment_observer<E, O>(
        issuer: &str,
        private_key_pem: &[u8],
        client: &LocalClient,
        provider: E,
        observer: O,
    ) -> Result<Self, EngineError>
    where
        E: SyntheticGrantEnrichment + 'static,
        O: Fn(bool, Duration) + Send + Sync + 'static,
    {
        let clients = [(
            client.id().as_str(),
            client.redirect().as_str(),
            client.scopes(),
        )];
        let hook = enrichment::grant_hook(client.clone(), provider, observer);
        Self::new_inner(issuer, private_key_pem, &clients, Some(hook), None).await
    }

    async fn new_inner(
        issuer: &str,
        private_key_pem: &[u8],
        clients: &[(&str, &str, &[LocalScope])],
        hook: Option<PreSignHook>,
        refresh: Option<refresh::Families>,
    ) -> Result<Self, EngineError> {
        if !is_local_issuer(issuer)
            || clients.is_empty()
            || clients.iter().any(|(_, redirect, _)| !is_local(redirect))
        {
            return Err(EngineError::InvalidRequest);
        }
        let registrations = MemoryStore::<ClientRegistration>::new();
        let mut registered_redirects = HashMap::new();
        for (id, redirect, scopes) in clients {
            if registered_redirects
                .insert((*id).into(), (*redirect).into())
                .is_some()
            {
                return Err(EngineError::InvalidRequest);
            }
            #[allow(deprecated)]
            let registration = ClientRegistration {
                client_id: (*id).into(),
                client_secret_hash: None,
                redirect_uris: vec![(*redirect).into()],
                grant_types: if refresh.is_some() {
                    vec![GrantType::AuthorizationCode, GrantType::RefreshToken]
                } else {
                    vec![GrantType::AuthorizationCode]
                },
                scopes: scopes.iter().map(|scope| scope.as_str().into()).collect(),
                require_pkce: true,
                allowed_audiences: vec![],
                token_endpoint_auth_method: None,
                jwks: None,
            };
            registrations
                .set(id, registration, REGISTRATION_TTL)
                .await
                .map_err(|_| EngineError::Failed)?;
        }
        let mut store = CompositeOpStore::new(
            registrations,
            MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
            refresh
                .clone()
                .unwrap_or_else(|| refresh::Families::new(std::sync::Arc::new(|_| false))),
            MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
        );
        let enrichment_required = hook.is_some();
        if let Some(hook) = hook {
            store = store.with_pre_sign_hook(hook);
        }
        let scopes_supported = [
            LocalScope::OpenId,
            LocalScope::Profile,
            LocalScope::OfflineAccess,
        ]
        .into_iter()
        .filter(|scope| clients.iter().any(|(_, _, scopes)| scopes.contains(scope)))
        .map(|scope| scope.as_str().into())
        .collect();
        let config = OpConfig {
            issuer: issuer.into(),
            scopes_supported,
            response_types_supported: vec!["code".into()],
            grant_types_supported: vec!["authorization_code".into()],
            id_token_signing_alg: "RS256".into(),
            authorization_code_ttl_secs: 60,
            access_token_ttl_secs: 300,
            device_code_ttl_secs: 600,
            token_exchange_enabled: false,
        };
        let tokens = TokenManager::new_asymmetric(
            private_key_pem,
            Some(issuer.into()),
            Some("ephemeral-key".into()),
        )
        .map_err(|_| EngineError::Failed)?;
        Ok(Self {
            config,
            registered_redirects,
            store: Mutex::new(Box::new(store)),
            tokens,
            enrichment_required,
            refresh,
        })
    }

    fn signing_key(&self) -> Result<Rs256PublicKey, EngineError> {
        let jwk = self.tokens.public_jwk().ok_or(EngineError::Failed)?;
        if jwk.kty != "RSA"
            || jwk.alg.as_deref() != Some("RS256")
            || !jwk.is_usable_for_signature_verification()
        {
            return Err(EngineError::Failed);
        }
        Ok(Rs256PublicKey {
            kid: jwk
                .kid
                .filter(|value| !value.is_empty())
                .ok_or(EngineError::Failed)?,
            modulus: jwk
                .n
                .filter(|value| !value.is_empty())
                .ok_or(EngineError::Failed)?,
            exponent: jwk
                .e
                .filter(|value| !value.is_empty())
                .ok_or(EngineError::Failed)?,
        })
    }

    /// Public JWK components for independent verification of issued tokens.
    pub fn public_jwk(&self) -> Option<(String, String)> {
        let key = self.signing_key().ok()?;
        Some((key.modulus, key.exponent))
    }
}

impl ProtocolEngine for AuthkestraEngine {
    fn capabilities(&self) -> &[Capability] {
        const ALL: &[Capability] = &[
            Capability::AuthorizationCode,
            Capability::PkceS256,
            Capability::IdToken,
            Capability::OidcProfile,
            Capability::OidcMetadata,
            Capability::RefreshToken,
        ];
        // Only an engine built with refresh claims it.
        match self.refresh {
            Some(_) => ALL,
            None => &ALL[..ALL.len() - 1],
        }
    }

    async fn refresh(
        &self,
        client: &ClientId,
        refresh_token: &str,
    ) -> Result<IssuedTokens, EngineError> {
        AuthkestraEngine::refresh(self, client.as_str(), refresh_token).await
    }

    fn oidc_metadata(&self) -> Result<OidcMetadata, EngineError> {
        Ok(OidcMetadata {
            issuer: self.config.issuer.clone(),
            authorization_endpoint: self.config.authorization_endpoint(),
            token_endpoint: self.config.token_endpoint(),
            jwks_uri: self.config.jwks_url(),
            scopes_supported: self
                .config
                .scopes_supported
                .iter()
                .map(|scope| local_scope(scope))
                .collect::<Result<Vec<_>, _>>()?,
            signing_key: self.signing_key()?,
        })
    }

    async fn authorize(
        &self,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationCode, EngineError> {
        // Forma's local preview requires exact registration matches, even for
        // loopback port changes that engines may allow under RFC 8252.
        if !self
            .registered_redirects
            .get(request.client().as_str())
            .is_some_and(|redirect| redirect.as_str() == request.redirect())
        {
            return Err(EngineError::InvalidRequest);
        }
        if self.enrichment_required && !request.wants_id_token() {
            return Err(EngineError::InvalidRequest);
        }
        let scope = if request.wants_profile_scope() {
            "openid profile"
        } else if request.wants_id_token() {
            "openid"
        } else {
            "profile"
        };
        let scope = if request.wants_offline_access() {
            format!("{scope} offline_access")
        } else {
            scope.to_owned()
        };
        let mut fields = serde_json::json!({
            "client_id": request.client().as_str(),
            "redirect_uri": request.redirect(),
            "response_type": "code",
            "scope": scope,
            "state": "forma-state",
            "code_challenge": request.challenge().as_str(),
            "code_challenge_method": "S256",
        });
        if let Some(nonce) = request.nonce() {
            fields["nonce"] = nonce.expose().into();
        }
        let native: AuthorizeRequest =
            serde_json::from_value(fields).map_err(|_| EngineError::InvalidRequest)?;
        let identity = Identity {
            provider_id: "forma-synthetic".into(),
            external_id: request.subject().subject().into(),
            email: None,
            username: None,
            attributes: HashMap::new(),
        };
        let mut store = self.store.lock().await;
        match handle_authorize(native, identity, &self.config, store.as_mut()).await {
            AuthorizeOutcome::Redirect(location) => {
                let url = Url::parse(&location).map_err(|_| EngineError::Failed)?;
                let code = url
                    .query_pairs()
                    .find(|(name, _)| name == "code")
                    .map(|(_, value)| value.into_owned())
                    .ok_or(EngineError::InvalidRequest)?;
                AuthorizationCode::new(code)
            }
            _ => Err(EngineError::InvalidRequest),
        }
    }

    async fn exchange(&self, exchange: CodeExchange) -> Result<IssuedTokens, EngineError> {
        let mut native = TokenRequest::new("authorization_code".into());
        native.code = Some(exchange.code().expose().into());
        native.client_id = Some(exchange.client().as_str().into());
        native.redirect_uri = Some(exchange.redirect().into());
        native.code_verifier = Some(exchange.verifier().expose().into());
        self.token(native).await
    }
}

#[cfg(test)]
mod redirect_tests {
    use super::is_local;

    #[test]
    fn loopback_registration_rejects_normalized_aliases() {
        assert!(is_local("http://127.0.0.1:8080"));
        assert!(is_local("http://[::1]:8080/callback"));
        for alias in [
            "http://127.1:8080/callback",
            "http://2130706433:8080/callback",
            "http://127.0.0.1:8080/a/../callback",
            "http://127.0.0.1:8080/call\nback",
            "http://@127.0.0.1:8080/callback",
        ] {
            assert!(!is_local(alias));
        }
    }
}

// The public adapter keeps its fixed 60 s code lifetime. This test shortens it
// privately so the shipped exchange path is proven to reject an expired code.
#[cfg(test)]
mod expiry_tests {
    use super::*;
    use forma::{ClientId, PkceChallenge, PkceVerifier, SyntheticIdentity};

    #[tokio::test]
    async fn expired_authorization_code_is_an_invalid_grant() {
        const ISSUER: &str = "http://127.0.0.1:8081";
        const REDIRECT: &str = "http://127.0.0.1:8080/callback";
        const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let key = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt"])
            .arg("rsa_keygen_bits:2048")
            .output()
            .unwrap();
        assert!(key.status.success());
        let mut engine = AuthkestraEngine::new(ISSUER, &key.stdout, &[("web", REDIRECT)])
            .await
            .unwrap();
        assert_eq!(engine.config.authorization_code_ttl_secs, 60);
        engine.config.authorization_code_ttl_secs = 1;
        let client = ClientId::new("web").unwrap();
        let code = engine
            .authorize(AuthorizationRequest::new(
                client.clone(),
                REDIRECT,
                SyntheticIdentity::new("synthetic-demo").unwrap(),
                PkceChallenge::s256(CHALLENGE).unwrap(),
            ))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let result = engine
            .exchange(CodeExchange::new(
                client,
                REDIRECT,
                code,
                PkceVerifier::new(VERIFIER).unwrap(),
            ))
            .await;
        assert_eq!(result.err(), Some(EngineError::InvalidGrant));
    }
}

#[cfg(test)]
mod refresh_tests {
    use super::*;
    use forma::{PkceChallenge, PkceVerifier, SyntheticIdentity};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    const ISSUER: &str = "http://127.0.0.1:8081";
    const REDIRECT: &str = "http://127.0.0.1:8080/callback";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    async fn engine() -> (AuthkestraEngine, Arc<AtomicBool>) {
        let key = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt"])
            .arg("rsa_keygen_bits:2048")
            .output()
            .unwrap();
        assert!(key.status.success());
        let allowed = Arc::new(AtomicBool::new(true));
        let check = allowed.clone();
        let engine = AuthkestraEngine::new_with_refresh(
            ISSUER,
            &key.stdout,
            &[("web", REDIRECT), ("other", REDIRECT)],
            Arc::new(move |_| check.load(Ordering::SeqCst)),
        )
        .await
        .unwrap();
        (engine, allowed)
    }

    async fn sign_in(engine: &AuthkestraEngine, subject: &str) -> String {
        let client = ClientId::new("web").unwrap();
        let code = engine
            .authorize(
                AuthorizationRequest::new(
                    client.clone(),
                    REDIRECT,
                    SyntheticIdentity::new(subject).unwrap(),
                    PkceChallenge::s256(CHALLENGE).unwrap(),
                )
                .with_profile_scope()
                .with_offline_access(),
            )
            .await
            .unwrap();
        let exchange =
            CodeExchange::new(client, REDIRECT, code, PkceVerifier::new(VERIFIER).unwrap());
        let tokens = engine.exchange(exchange).await.unwrap();
        tokens.refresh_token().unwrap().to_owned()
    }

    async fn next(engine: &AuthkestraEngine, token: &str) -> Option<String> {
        let tokens = engine.refresh("web", token).await.ok()?;
        tokens.refresh_token().map(str::to_owned)
    }

    #[tokio::test]
    async fn rotation_works_and_reuse_ends_only_that_family() {
        let (engine, _) = engine().await;
        let first = sign_in(&engine, "ada").await;
        let elsewhere = sign_in(&engine, "ada").await;
        let second = next(&engine, &first).await.unwrap();
        let third = next(&engine, &second).await.unwrap();
        assert!(next(&engine, &first).await.is_none());
        assert!(next(&engine, &third).await.is_none());
        assert!(next(&engine, &elsewhere).await.is_some());
    }

    #[tokio::test]
    async fn two_uses_at_once_give_one_successor_and_then_nothing() {
        let (engine, _) = engine().await;
        let token = sign_in(&engine, "ada").await;
        let (a, b) = tokio::join!(next(&engine, &token), next(&engine, &token));
        assert!(a.is_some() != b.is_some());
        assert!(next(&engine, &a.or(b).unwrap()).await.is_none());
    }

    #[tokio::test]
    async fn another_client_cannot_use_or_spoil_a_token() {
        let (engine, _) = engine().await;
        let token = sign_in(&engine, "ada").await;
        assert!(engine.refresh("other", &token).await.is_err());
        assert!(next(&engine, &token).await.is_some());
    }

    #[tokio::test]
    async fn lost_access_logout_and_age_each_end_a_family() {
        let (engine, allowed) = engine().await;
        let token = sign_in(&engine, "ada").await;
        allowed.store(false, Ordering::SeqCst);
        assert!(next(&engine, &token).await.is_none());
        allowed.store(true, Ordering::SeqCst);
        assert!(next(&engine, &token).await.is_none());

        let ada = sign_in(&engine, "ada").await;
        let eve = sign_in(&engine, "eve").await;
        engine.revoke_refresh("ada");
        assert!(next(&engine, &ada).await.is_none());
        assert!(next(&engine, &eve).await.is_some());

        let old = sign_in(&engine, "ada").await;
        engine.refresh.as_ref().unwrap().expire_all();
        assert!(next(&engine, &old).await.is_none());
    }
}
