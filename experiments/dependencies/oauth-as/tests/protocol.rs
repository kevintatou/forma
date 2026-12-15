use oauth_as::{
    AuthorizationError, AuthorizationRequest, AuthorizationServer, Client, ClientAuth, ClientId,
    ErrorCode, GrantType, MemoryStorage, ScopeSet, ServerConfig, TokenRequest, UserApproval,
};
use std::time::Duration;

const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "forma-demo";
const OTHER: &str = "other-demo";
const REDIRECT: &str = "https://client.example.test/callback";
const STATE: &str = "synthetic-state";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

type Server = AuthorizationServer<MemoryStorage>;

async fn fixture(ttl: u64) -> Server {
    let mut config = ServerConfig::new(ISSUER, format!("{ISSUER}/device"));
    config.authorization_code_ttl = Duration::from_secs(ttl);
    let server = AuthorizationServer::new(config, MemoryStorage::new());
    for id in [CLIENT, OTHER] {
        let c = Client {
            client_id: ClientId::new(id),
            auth: ClientAuth::Public,
            grant_types: vec![GrantType::AuthorizationCode],
            redirect_uris: vec![REDIRECT.into()],
            allowed_scopes: ScopeSet::parse("profile").unwrap(),
            default_scopes: ScopeSet::parse("profile").unwrap(),
            name: None,
            registration: None,
        };
        server.register_client(c).await.expect("register");
    }
    server
}

fn request() -> AuthorizationRequest<'static> {
    let mut req = AuthorizationRequest::default();
    req.response_type = Some("code".into());
    req.client_id = Some(CLIENT.into());
    req.redirect_uri = Some(REDIRECT.into());
    req.scope = Some("profile".into());
    req.state = Some(STATE.into());
    req.code_challenge = Some(CHALLENGE.into());
    req.code_challenge_method = Some("S256".into());
    req
}

async fn code(server: &Server) -> String {
    let validated = server.validate_authorization_request(&request()).await.expect("validate");
    let response = server.issue_authorization_code(UserApproval::granted(&validated, "synthetic-user"))
        .await.expect("issue");
    assert_eq!(response.state.as_deref(), Some(STATE));
    assert_eq!(response.iss, ISSUER);
    response.code
}

fn exchange(code: &str, client: &str, redirect: &str, verifier: Option<&str>) -> TokenRequest {
    TokenRequest::AuthorizationCode {
        client_id: ClientId::new(client),
        client_secret: None,
        code: code.into(),
        redirect_uri: Some(redirect.into()),
        code_verifier: verifier.map(str::to_owned),
    }
}

#[tokio::test]
async fn oauth_code_pkce_introspection_and_replay() {
    let s = fixture(60).await;
    let c = code(&s).await;
    let response = s.token(exchange(&c, CLIENT, REDIRECT, Some(VERIFIER))).await.expect("exchange");
    let active = s.introspect(&response.access_token).await.expect("introspection").expect("active");
    assert_eq!(active.subject.as_deref(), Some("synthetic-user"));
    assert_eq!(active.client_id.as_str(), CLIENT);
    assert!(active.scope.contains("profile"));
    let replay = s.token(exchange(&c, CLIENT, REDIRECT, Some(VERIFIER))).await;
    assert!(matches!(replay, Err(e) if e.error == ErrorCode::InvalidGrant));
    assert!(s.introspect(&response.access_token).await.expect("introspection").is_none(),
        "candidate revokes access token after code replay");
}

#[tokio::test]
async fn wrong_or_missing_verifier_is_rejected() {
    let s = fixture(60).await;
    for verifier in [None, Some("wrong-verifier-not-the-original-value-1234567")] {
        let c = code(&s).await;
        assert!(matches!(s.token(exchange(&c, CLIENT, REDIRECT, verifier)).await,
            Err(e) if e.error == ErrorCode::InvalidGrant || e.error == ErrorCode::InvalidRequest));
    }
}

#[tokio::test]
async fn client_and_redirect_binding() {
    let s = fixture(60).await;
    let c = code(&s).await;
    assert!(matches!(s.token(exchange(&c, OTHER, REDIRECT, Some(VERIFIER))).await,
        Err(e) if e.error == ErrorCode::InvalidGrant));
    let c = code(&s).await;
    assert!(matches!(s.token(exchange(&c, CLIENT, "https://client.example.test/other", Some(VERIFIER))).await,
        Err(e) if e.error == ErrorCode::InvalidGrant));
}

#[tokio::test]
async fn unknown_client_and_redirect_rejected_directly() {
    let s = fixture(60).await;
    let mut req = request();
    req.redirect_uri = Some("https://unregistered.example.test/callback".into());
    assert!(matches!(s.validate_authorization_request(&req).await, Err(AuthorizationError::Direct(_))));
    let mut req = request();
    req.client_id = Some("unknown".into());
    assert!(matches!(s.validate_authorization_request(&req).await, Err(AuthorizationError::Direct(_))));
}

#[tokio::test]
async fn missing_pkce_plain_pkce_and_scope_escalation_rejected() {
    let s = fixture(60).await;
    let mut req = request();
    req.code_challenge = None;
    assert!(matches!(s.validate_authorization_request(&req).await, Err(AuthorizationError::Redirect(_))));
    let mut req = request();
    req.code_challenge_method = Some("plain".into());
    assert!(matches!(s.validate_authorization_request(&req).await, Err(AuthorizationError::Redirect(_))));
    let mut req = request();
    req.scope = Some("profile admin".into());
    assert!(matches!(s.validate_authorization_request(&req).await,
        Err(AuthorizationError::Redirect(e)) if e.error.error == ErrorCode::InvalidScope));
}

#[tokio::test]
async fn expired_code_rejected() {
    let s = fixture(1).await;
    let c = code(&s).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(matches!(s.token(exchange(&c, CLIENT, REDIRECT, Some(VERIFIER))).await,
        Err(e) if e.error == ErrorCode::InvalidGrant));
}
