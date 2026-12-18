use authkestra_engine::{
    auth::state::Identity,
    store::{KvStore, memory::MemoryStore},
    token::TokenManager,
};
use authkestra_op::{
    ClientRegistration, GrantType, OpConfig, OpStore,
    handlers::{
        AuthorizeOutcome, AuthorizeRequest, TokenRequest, TokenResponse, handle_authorize,
        handle_token,
    },
    store::CompositeOpStore,
};
use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect, SyntheticAuthentication,
    SyntheticCheck, SyntheticContext, SyntheticFlow, SyntheticIdentity,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    future::{Future, ready},
    process::Command,
    time::Duration,
};
use url::Url;

const ISSUER: &str = "http://127.0.0.1:8081";
const CLIENT: &str = "native-demo";
const REDIRECT: &str = "http://127.0.0.1:8080/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// Application-side components intentionally use only Forma contracts.
struct DemoLogin;

impl SyntheticAuthentication for DemoLogin {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(SyntheticIdentity::new("native-synthetic-user"))
    }
}

struct DemoCheck(bool);

impl SyntheticCheck for DemoCheck {
    fn check(
        &self,
        _context: SyntheticContext<'_>,
        _identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send {
        ready(if self.0 {
            Err(LocalError::AuthenticationDenied)
        } else {
            Ok(())
        })
    }
}

fn app(deny: bool) -> LocalApplication<impl SyntheticAuthentication> {
    let flow = SyntheticFlow::new(DemoLogin).then(DemoCheck(deny));
    let mut app = LocalApplication::new(flow);
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    app.register(LocalClient::new(ClientId::new(CLIENT).unwrap(), redirect).with_profile())
        .unwrap();
    app
}

// Private experiment-only translation from native registration to engine store.
async fn engine<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
) -> (OpConfig, Box<dyn OpStore>, TokenManager) {
    let local = app.client(&ClientId::new(CLIENT).unwrap()).unwrap();
    let clients = MemoryStore::<ClientRegistration>::new();
    #[allow(deprecated)]
    let registration = ClientRegistration {
        client_id: local.id().as_str().into(),
        client_secret_hash: None,
        redirect_uris: vec![local.redirect().as_str().into()],
        grant_types: vec![GrantType::AuthorizationCode],
        scopes: local
            .scopes()
            .iter()
            .map(|scope| scope.as_str().into())
            .collect(),
        require_pkce: true,
        allowed_audiences: vec![],
        token_endpoint_auth_method: None,
        jwks: None,
    };
    clients
        .set(CLIENT, registration, Duration::from_secs(3600))
        .await
        .unwrap();
    let store = CompositeOpStore::new(
        clients,
        MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
        MemoryStore::<authkestra_op::refresh::RefreshToken>::new(),
        MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
    );
    let config = OpConfig {
        issuer: ISSUER.into(),
        scopes_supported: vec!["openid".into(), "profile".into()],
        response_types_supported: vec!["code".into()],
        grant_types_supported: vec!["authorization_code".into()],
        id_token_signing_alg: "RS256".into(),
        authorization_code_ttl_secs: 60,
        access_token_ttl_secs: 300,
        device_code_ttl_secs: 600,
        token_exchange_enabled: false,
    };
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL available");
    assert!(key.status.success());
    let tokens = TokenManager::new_asymmetric(
        &key.stdout,
        Some(ISSUER.into()),
        Some("ephemeral-key".into()),
    )
    .expect("fixture key");
    (config, Box::new(store), tokens)
}

fn request() -> AuthorizeRequest {
    serde_json::from_value(json!({
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": "openid profile",
        "state": "synthetic-state",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": "synthetic-nonce"
    }))
    .unwrap()
}

// Never converts caller-supplied identity directly into an engine assertion.
// The identity can only come from the registered, successful synthetic flow.
async fn authorize<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    req: AuthorizeRequest,
    config: &OpConfig,
    store: &mut dyn OpStore,
) -> Result<AuthorizeOutcome, LocalError> {
    let id = ClientId::new(req.client_id.clone())?;
    let user = app.authenticate_synthetic(&id, &req.redirect_uri).await?;
    let identity = Identity {
        provider_id: "forma-synthetic".into(),
        external_id: user.subject().into(),
        email: None,
        username: None,
        attributes: HashMap::new(),
    };
    Ok(handle_authorize(req, identity, config, store).await)
}

async fn exchange(
    code: &str,
    verifier: &str,
    config: &OpConfig,
    store: &mut dyn OpStore,
    tokens: &TokenManager,
) -> Option<TokenResponse> {
    let mut req = TokenRequest::new("authorization_code".into());
    req.code = Some(code.into());
    req.client_id = Some(CLIENT.into());
    req.redirect_uri = Some(REDIRECT.into());
    req.code_verifier = Some(verifier.into());
    handle_token(req, None, config, store, tokens).await.ok()
}

async fn code<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    config: &OpConfig,
    store: &mut dyn OpStore,
) -> String {
    let AuthorizeOutcome::Redirect(location) =
        authorize(app, request(), config, store).await.unwrap()
    else {
        panic!("expected successful redirect");
    };
    let url = Url::parse(&location).unwrap();
    assert_eq!(url.origin(), Url::parse(REDIRECT).unwrap().origin());
    assert_eq!(url.path(), "/callback");
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("state").map(String::as_str),
        Some("synthetic-state")
    );
    params.get("code").expect("authorization code").clone()
}

#[tokio::test]
async fn native_application_identity_reaches_validated_oidc_grant() {
    let app = app(false);
    let (config, mut store, tokens) = engine(&app).await;
    let code = code(&app, &config, store.as_mut()).await;
    let result = exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
        .await
        .expect("valid token exchange");
    let id_token = result.id_token.expect("OIDC ID token");
    let public = tokens.public_jwk().expect("public key");
    let key = DecodingKey::from_rsa_components(
        public.n.as_deref().unwrap(),
        public.e.as_deref().unwrap(),
    )
    .unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    let claims = decode::<Value>(&id_token, &key, &validation)
        .unwrap()
        .claims;
    assert_eq!(claims["sub"], "native-synthetic-user");
    assert_eq!(claims["nonce"], "synthetic-nonce");
    assert!(
        exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn native_rejection_or_unknown_client_never_reaches_grant() {
    let app = app(true);
    let (config, mut store, _) = engine(&app).await;
    assert!(matches!(
        authorize(&app, request(), &config, store.as_mut()).await,
        Err(LocalError::AuthenticationDenied)
    ));
    let mut req = request();
    req.client_id = "unregistered".into();
    assert!(matches!(
        authorize(&app, req, &config, store.as_mut()).await,
        Err(LocalError::UnknownClient)
    ));
    let mut req = request();
    req.redirect_uri = "http://127.0.0.1:9999/callback".into();
    assert!(matches!(
        authorize(&app, req, &config, store.as_mut()).await,
        Err(LocalError::RedirectMismatch)
    ));
}

#[tokio::test]
async fn engine_rejects_wrong_pkce_after_native_authentication() {
    let app = app(false);
    let (config, mut store, tokens) = engine(&app).await;
    let code = code(&app, &config, store.as_mut()).await;
    assert!(
        exchange(
            &code,
            "wrong-verifier-not-the-original-value-1234567",
            &config,
            store.as_mut(),
            &tokens
        )
        .await
        .is_none()
    );
}
