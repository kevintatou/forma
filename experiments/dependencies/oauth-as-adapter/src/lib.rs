//! `oauth-as` behind Forma's [`forma::ProtocolEngine`] contract.
//!
//! Experiment only: it is not an approved production adapter and sits outside
//! the root workspace on purpose, so engine dependencies stay out of Forma's
//! core graph. All `oauth-as` types stay in this crate.
//!
//! `oauth-as` has no OpenID Connect support (see issue #10 results), so this
//! adapter advertises only authorization code and PKCE S256. ID token requests
//! are refused by [`forma::GuardedEngine`] before reaching it.

use forma::{
    AuthorizationCode, AuthorizationRequest, Capability, CodeExchange, EngineError, IssuedTokens,
    ProtocolEngine,
};
use oauth_as::{
    AuthorizationRequest as OAuthRequest, AuthorizationServer, Client, ClientAuth, ClientId,
    GrantType, MemoryStorage, ScopeSet, ServerConfig, TokenRequest, UserApproval,
};

const ISSUER: &str = "https://issuer.example.test";
const SCOPE: &str = "profile";

/// An in-memory `oauth-as` server with explicitly registered public clients.
pub struct OAuthAsEngine {
    server: AuthorizationServer<MemoryStorage>,
}

impl OAuthAsEngine {
    /// Register `(client id, exact redirect)` pairs as public code+PKCE clients.
    pub async fn new(clients: &[(&str, &str)]) -> Result<Self, EngineError> {
        let config = ServerConfig::new(ISSUER, format!("{ISSUER}/device"));
        let server = AuthorizationServer::new(config, MemoryStorage::new());
        for (id, redirect) in clients {
            let scopes = ScopeSet::parse(SCOPE).map_err(|_| EngineError::Failed)?;
            let client = Client {
                client_id: ClientId::new(*id),
                auth: ClientAuth::Public,
                grant_types: vec![GrantType::AuthorizationCode],
                redirect_uris: vec![(*redirect).to_owned()],
                allowed_scopes: scopes.clone(),
                default_scopes: scopes,
                name: None,
                registration: None,
            };
            server
                .register_client(client)
                .await
                .map_err(|_| EngineError::Failed)?;
        }
        Ok(Self { server })
    }

    /// The underlying server, for independent checks such as introspection.
    pub fn server(&self) -> &AuthorizationServer<MemoryStorage> {
        &self.server
    }
}

impl ProtocolEngine for OAuthAsEngine {
    fn capabilities(&self) -> &[Capability] {
        &[Capability::AuthorizationCode, Capability::PkceS256]
    }

    async fn authorize(
        &self,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationCode, EngineError> {
        {
            let mut native = OAuthRequest::default();
            native.response_type = Some("code".into());
            native.client_id = Some(request.client().as_str().into());
            native.redirect_uri = Some(request.redirect().into());
            native.scope = Some(SCOPE.into());
            native.code_challenge = Some(request.challenge().as_str().into());
            native.code_challenge_method = Some("S256".into());
            let validated = self
                .server
                .validate_authorization_request(&native)
                .await
                .map_err(|_| EngineError::InvalidRequest)?;
            let approval = UserApproval::granted(&validated, request.subject().subject());
            let response = self
                .server
                .issue_authorization_code(approval)
                .await
                .map_err(|_| EngineError::Failed)?;
            AuthorizationCode::new(response.code)
        }
    }

    async fn exchange(&self, exchange: CodeExchange) -> Result<IssuedTokens, EngineError> {
        {
            let token = TokenRequest::AuthorizationCode {
                client_id: ClientId::new(exchange.client().as_str()),
                client_secret: None,
                code: exchange.code().expose().to_owned(),
                redirect_uri: Some(exchange.redirect().to_owned()),
                code_verifier: Some(exchange.verifier().expose().to_owned()),
            };
            // Every token-endpoint rejection is a grant failure; do not tell
            // the caller which check failed.
            let response = self
                .server
                .token(token)
                .await
                .map_err(|_| EngineError::InvalidGrant)?;
            Ok(IssuedTokens::new(response.access_token, None))
        }
    }
}
