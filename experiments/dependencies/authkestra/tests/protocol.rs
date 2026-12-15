use authkestra_engine::{
    auth::state::Identity,
    store::{KvStore, memory::MemoryStore},
    token::TokenManager,
};
use authkestra_op::{
    ClientRegistration, GrantType, OpConfig, OpStore,
    handlers::{
        AuthorizeOutcome, AuthorizeRequest, JwksResponse, OidcDiscovery, TokenErrorResponse,
        TokenRequest, TokenResponse, handle_authorize, handle_token,
    },
    store::CompositeOpStore,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::{Value, json};
use std::{collections::HashMap, process::Command, time::Duration};
use url::Url;

const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "forma-demo";
const OTHER: &str = "other-demo";
const REDIRECT: &str = "https://client.example.test/callback";
const STATE: &str = "synthetic-state";
const NONCE: &str = "synthetic-nonce";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Forma-owned input boundary: no Authkestra types in the application component.
struct AuthenticatedUser {
    subject: String,
}

fn synthetic_login() -> AuthenticatedUser {
    AuthenticatedUser {
        subject: "synthetic-user".into(),
    }
}

fn identity(user: AuthenticatedUser) -> Identity {
    Identity {
        provider_id: "forma-fixture".into(),
        external_id: user.subject,
        email: None,
        username: None,
        attributes: HashMap::new(),
    }
}

struct Fixture {
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
}

impl Fixture {
    async fn new() -> Self {
        let clients = MemoryStore::<ClientRegistration>::new();
        for client_id in [CLIENT, OTHER] {
            #[allow(deprecated)]
            let registration = ClientRegistration {
                client_id: client_id.into(),
                client_secret_hash: None,
                redirect_uris: vec![REDIRECT.into()],
                grant_types: vec![GrantType::AuthorizationCode],
                scopes: vec!["openid".into(), "profile".into()],
                require_pkce: true,
                allowed_audiences: vec![],
                token_endpoint_auth_method: None,
                jwks: None,
            };
            assert!(
                clients
                    .set(client_id, registration, Duration::from_secs(3600))
                    .await
                    .is_ok(),
                "register synthetic client"
            );
        }
        let store = CompositeOpStore::new(
            clients,
            MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
            MemoryStore::<authkestra_op::refresh::RefreshToken>::new(),
            MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
        );
        let config = OpConfig {
            issuer: ISSUER.into(),
            scopes_supported: vec!["openid".into(), "profile".into(), "admin".into()],
            response_types_supported: vec!["code".into()],
            grant_types_supported: vec!["authorization_code".into()],
            id_token_signing_alg: "RS256".into(),
            authorization_code_ttl_secs: 60,
            access_token_ttl_secs: 300,
            device_code_ttl_secs: 600,
            token_exchange_enabled: false,
        };
        // Ephemeral test key, never written to disk or printed.
        let key = Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"])
            .output()
            .expect("OpenSSL available");
        assert!(key.status.success(), "generate fixture signing key");
        let tokens = TokenManager::new_asymmetric(
            &key.stdout,
            Some(ISSUER.into()),
            Some("ephemeral-test-key".into()),
        )
        .expect("construct token manager");
        Self {
            config,
            store: Box::new(store),
            tokens,
        }
    }

    async fn authorize(&mut self, req: AuthorizeRequest) -> AuthorizeOutcome {
        handle_authorize(
            req,
            identity(synthetic_login()),
            &self.config,
            self.store.as_mut(),
        )
        .await
    }

    async fn code(&mut self) -> String {
        let outcome = self.authorize(request()).await;
        let AuthorizeOutcome::Redirect(location) = outcome else {
            panic!("expected successful redirect");
        };
        let url = Url::parse(&location).expect("valid redirect location");
        assert_eq!(url.origin(), Url::parse(REDIRECT).unwrap().origin());
        assert_eq!(url.path(), "/callback");
        let parameters: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(parameters.get("state").map(String::as_str), Some(STATE));
        assert!(!parameters.contains_key("error"), "unexpected authorization error");
        parameters.get("code").expect("authorization code").clone()
    }

    async fn exchange(
        &mut self,
        code: &str,
        client: &str,
        redirect: &str,
        verifier: Option<&str>,
    ) -> Result<TokenResponse, TokenErrorResponse> {
        let mut req = TokenRequest::new("authorization_code".into());
        req.code = Some(code.into());
        req.client_id = Some(client.into());
        req.redirect_uri = Some(redirect.into());
        req.code_verifier = verifier.map(str::to_owned);
        handle_token(req, None, &self.config, self.store.as_mut(), &self.tokens).await
    }
}

fn request() -> AuthorizeRequest {
    serde_json::from_value(json!({
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": "openid profile",
        "state": STATE,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": NONCE
    }))
    .expect("synthetic authorization request")
}

fn error_redirect(outcome: AuthorizeOutcome, expected: &str) {
    let AuthorizeOutcome::Redirect(location) = outcome else {
        panic!("expected error on validated redirect URI");
    };
    let url = Url::parse(&location).expect("valid error redirect");
    assert_eq!(url.origin(), Url::parse(REDIRECT).unwrap().origin());
    assert_eq!(url.path(), "/callback");
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params.get("error").map(String::as_str), Some(expected));
    assert!(!params.contains_key("code"), "error must not issue code");
}

fn rejected(result: Result<TokenResponse, TokenErrorResponse>) {
    match result {
        Err(err) => assert_eq!(err.error, "invalid_grant"),
        Ok(_) => panic!("invalid grant unexpectedly issued tokens"),
    }
}

#[tokio::test]
async fn oidc_code_pkce_and_external_verifier() {
    let mut f = Fixture::new().await;
    let metadata = OidcDiscovery::from_config(&f.config);
    assert_eq!(metadata.issuer, ISSUER);
    assert_eq!(
        metadata.code_challenge_methods_supported,
        Some(vec!["S256".into()])
    );
    let jwks = JwksResponse::new(f.tokens.public_jwk());
    assert_eq!(jwks.keys.len(), 1);
    let public = &jwks.keys[0];
    assert_eq!(public.alg.as_deref(), Some("RS256"));
    let key = DecodingKey::from_rsa_components(
        public.n.as_deref().expect("public modulus"),
        public.e.as_deref().expect("public exponent"),
    )
    .expect("construct verifier from published public components");

    let code = f.code().await;
    let result = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await;
    assert!(result.is_ok(), "valid exchange");
    let response = result.ok().expect("token response");
    assert!(!response.access_token.is_empty());
    let id = response.id_token.expect("OIDC ID token");
    let header = decode_header(&id).expect("signed JWT header");
    assert_eq!(header.alg, Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), public.kid.as_deref());

    // Verify from public key material, not the candidate's validation API.
    // jsonwebtoken is also an upstream dependency: independent validation
    // configuration, not an independent cryptographic implementation.
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    let claims = decode::<Value>(&id, &key, &validation)
        .expect("signature and required registered claims validate")
        .claims;
    assert_eq!(claims["sub"], "synthetic-user");
    assert_eq!(claims["nonce"], NONCE);
    assert!(claims["iat"].as_u64().is_some());

    validation.set_audience(&[OTHER]);
    assert!(decode::<Value>(&id, &key, &validation).is_err());
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
}

#[tokio::test]
async fn wrong_or_missing_verifier_is_rejected() {
    let mut f = Fixture::new().await;
    let code = f.code().await;
    rejected(f.exchange(&code, CLIENT, REDIRECT, None).await);
    let code = f.code().await;
    rejected(
        f.exchange(&code, CLIENT, REDIRECT, Some("wrong-verifier-not-the-original-value-1234567"))
            .await,
    );
}

#[tokio::test]
async fn client_binding_and_redirect_binding_are_enforced() {
    let mut f = Fixture::new().await;
    let code = f.code().await;
    rejected(f.exchange(&code, OTHER, REDIRECT, Some(VERIFIER)).await);
    let code = f.code().await;
    rejected(
        f.exchange(&code, CLIENT, "https://client.example.test/other", Some(VERIFIER))
            .await,
    );
}

#[tokio::test]
async fn invalid_redirect_and_unknown_client_do_not_redirect() {
    let mut f = Fixture::new().await;
    let mut req = request();
    req.redirect_uri = "https://unregistered.example.test/callback".into();
    assert!(matches!(f.authorize(req).await, AuthorizeOutcome::DirectError(_)));
    let mut req = request();
    req.client_id = "unregistered".into();
    assert!(matches!(f.authorize(req).await, AuthorizeOutcome::DirectError(_)));
}

#[tokio::test]
async fn missing_pkce_plain_pkce_and_nonpermitted_scope_are_rejected() {
    let mut f = Fixture::new().await;
    let mut req = request();
    req.code_challenge = None;
    error_redirect(f.authorize(req).await, "invalid_request");
    let mut req = request();
    req.code_challenge_method = Some("plain".into());
    error_redirect(f.authorize(req).await, "invalid_request");
    let mut req = request();
    req.scope = "openid admin".into();
    error_redirect(f.authorize(req).await, "invalid_scope");
}

#[tokio::test]
async fn expired_code_is_rejected() {
    let mut f = Fixture::new().await;
    f.config.authorization_code_ttl_secs = 1;
    let code = f.code().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
}

#[tokio::test]
async fn protected_claim_collision_is_rejected_by_candidate_signer() {
    let f = Fixture::new().await;
    let extra = HashMap::from([("iss".into(), json!("https://untrusted.example.test"))]);
    let result = f.tokens.issue_id_token_with_extra(
        identity(synthetic_login()), CLIENT, Some(NONCE.into()), 300, extra,
    );
    assert!(result.is_err(), "issuer must not be overwritten");
}
