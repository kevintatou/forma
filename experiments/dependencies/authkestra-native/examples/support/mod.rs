use authkestra_engine::{
    auth::state::Identity,
    store::{KvStore, memory::MemoryStore},
    token::TokenManager,
};
use authkestra_op::{
    ClientRegistration, GrantType, OpConfig, OpStore,
    handlers::{
        AuthorizeOutcome, AuthorizeRequest, JwksResponse, OidcDiscovery, TokenRequest,
        handle_authorize, handle_token,
    },
    store::CompositeOpStore,
};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect, SyntheticAuthentication,
    SyntheticCheck, SyntheticContext, SyntheticFlow, SyntheticIdentity,
};
use std::{
    collections::HashMap,
    future::{Future, ready},
    process::Command,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

pub(crate) mod resumable;
mod transport;
use forma::SyntheticJourneyStore;
use transport::WebPending;

pub(crate) const CLIENT: &str = "native-demo";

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

pub(crate) fn app_on(
    deny: bool,
    address: std::net::SocketAddr,
) -> LocalApplication<impl SyntheticAuthentication> {
    let flow = SyntheticFlow::new(DemoLogin).then(DemoCheck(deny));
    let mut app = LocalApplication::new(flow);
    let redirect = LoopbackRedirect::new(address, "/callback").unwrap();
    app.register(LocalClient::new(ClientId::new(CLIENT).unwrap(), redirect).with_profile())
        .unwrap();
    app
}

pub(crate) async fn engine_at<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    issuer: &str,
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
        issuer: issuer.into(),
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
        Some(issuer.into()),
        Some("ephemeral-key".into()),
    )
    .expect("fixture key");
    (config, Box::new(store), tokens)
}

// Never converts caller-supplied identity directly into an engine assertion.
// The identity can only come from the registered, successful synthetic flow.
pub(crate) async fn authorize<A: SyntheticAuthentication>(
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

struct Host<A> {
    app: LocalApplication<A>,
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
    resumable: bool,
    pending: HashMap<String, WebPending>,
    checkpoints: SyntheticJourneyStore<bool>,
}
type Shared<A> = Arc<Mutex<Host<A>>>;

async fn discovery<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
) -> Json<OidcDiscovery> {
    let host = host.lock().await;
    let mut metadata = OidcDiscovery::from_config(&host.config);
    metadata.userinfo_endpoint = None;
    Json(metadata)
}

async fn jwks<A: SyntheticAuthentication>(State(host): State<Shared<A>>) -> Json<JwksResponse> {
    let host = host.lock().await;
    Json(JwksResponse::new(host.tokens.public_jwk()))
}

async fn authorization<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
    headers: axum::http::HeaderMap,
    Query(req): Query<AuthorizeRequest>,
) -> Response {
    let mut host = host.lock().await;
    if host.resumable {
        return transport::begin(&mut host, &headers, req).await;
    }
    let Host {
        app, config, store, ..
    } = &mut *host;
    match authorize(app, req, config, store.as_mut()).await {
        Ok(AuthorizeOutcome::Redirect(url)) => Redirect::to(&url).into_response(),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn token<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
    Form(req): Form<TokenRequest>,
) -> Response {
    let mut host = host.lock().await;
    let Host {
        config,
        store,
        tokens,
        ..
    } = &mut *host;
    let mut res = match handle_token(req, None, config, store.as_mut(), tokens).await {
        Ok(tokens) => Json(tokens).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().unwrap());
    res
}

async fn page() -> Response {
    let mut res = Html(include_str!("../../tests/browser.html")).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    res
}

pub(crate) async fn router<A: SyntheticAuthentication + 'static>(
    app: LocalApplication<A>,
    issuer: &str,
    resumable: bool,
) -> Router {
    let (config, store, tokens) = engine_at(&app, issuer).await;
    let host = Arc::new(Mutex::new(Host {
        app,
        config,
        store,
        tokens,
        resumable,
        pending: HashMap::new(),
        checkpoints: SyntheticJourneyStore::new(),
    }));
    Router::new()
        .route("/", get(page))
        .route("/callback", get(page))
        .route("/.well-known/openid-configuration", get(discovery::<A>))
        .route("/jwks.json", get(jwks::<A>))
        .route("/authorize", get(authorization::<A>))
        .route("/token", post(token::<A>))
        .route(
            "/continue",
            post(transport::resume::<A>).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .with_state(host)
}
