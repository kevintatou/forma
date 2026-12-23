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
    store::{CompositeOpStore, PreSignClaims, PreSignClaimsError, PreSignHook},
};
use axum::{
    Form, Json, Router,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LocalScope,
    LoopbackRedirect, SyntheticAuthentication, SyntheticCheck, SyntheticClaims, SyntheticContext,
    SyntheticFlow, SyntheticGrantContext, SyntheticGrantEnrichment, SyntheticIdentity,
};
use std::{
    collections::HashMap,
    future::{Future, ready},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

mod correlation;
pub(crate) mod resumable;
mod transport;
use correlation::{Correlation, fingerprint};
use forma::SyntheticJourneyStore;
use transport::WebPending;

pub(crate) const CLIENT: &str = "native-demo";

use forma::preview_inspector::{PreviewOutcome, PreviewStep, PreviewTrace};

tokio::task_local! { static OBSERVED_OPERATION: (PreviewTrace, u64); }

async fn observe<T>(
    trace: Option<PreviewTrace>,
    operation: u64,
    future: impl Future<Output = T>,
) -> T {
    if let Some(trace) = trace {
        OBSERVED_OPERATION.scope((trace, operation), future).await
    } else {
        future.await
    }
}

fn record(step: PreviewStep, outcome: PreviewOutcome, started: Instant) {
    let _ = OBSERVED_OPERATION.try_with(|(trace, operation)| {
        trace.record(*operation, step, outcome, started.elapsed());
    });
}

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

// Developer code has no access to the engine, raw token, or signing key.
pub(crate) struct DemoGrantEnrichment;

impl SyntheticGrantEnrichment for DemoGrantEnrichment {
    async fn enrich_grant(
        &self,
        context: SyntheticGrantContext<'_>,
    ) -> Result<SyntheticClaims, LocalError> {
        let mut claims = SyntheticClaims::new();
        if context.scopes().contains(&LocalScope::Profile) {
            claims.insert(
                ClaimTarget::AccessToken,
                "membership",
                ClaimValue::Text("gold".into()),
            )?;
            claims.insert(
                ClaimTarget::IdToken,
                "display_tier",
                ClaimValue::Text("gold".into()),
            )?;
        }
        Ok(claims)
    }
}

// Experiment-only policy: one registered synthetic client, explicit profile
// scope, target-specific allowlist, bounded text payloads and deadline.
fn project(
    claims: &SyntheticClaims,
    scopes: &[LocalScope],
) -> Result<PreSignClaims, PreSignClaimsError> {
    let mut result = PreSignClaims::default();
    for (target, allowed, output) in [
        (ClaimTarget::AccessToken, "membership", &mut result.access),
        (ClaimTarget::IdToken, "display_tier", &mut result.id),
    ] {
        for (name, value) in claims.iter(target) {
            let ClaimValue::Text(value) = value else {
                return Err(PreSignClaimsError);
            };
            if name != allowed
                || !scopes.contains(&LocalScope::Profile)
                || value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(PreSignClaimsError);
            }
            output.insert(name.into(), serde_json::Value::String(value.clone()));
        }
    }
    Ok(result)
}

fn grant_hook<E: SyntheticGrantEnrichment + 'static>(
    client: LocalClient,
    provider: E,
) -> PreSignHook {
    let provider = Arc::new(provider);
    Arc::new(move |subject, client_id, granted_scope| {
        let client = client.clone();
        let provider = Arc::clone(&provider);
        Box::pin(async move {
            let started = Instant::now();
            let result = async {
                if client.id().as_str() != client_id {
                    return Err(PreSignClaimsError);
                }
                let identity = SyntheticIdentity::new(subject).map_err(|_| PreSignClaimsError)?;
                let scopes = granted_scope
                    .split_ascii_whitespace()
                    .map(|scope| match scope {
                        "openid" => Ok(LocalScope::OpenId),
                        "profile" => Ok(LocalScope::Profile),
                        _ => Err(PreSignClaimsError),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let context = SyntheticGrantContext::from_adapter(&client, &identity, &scopes)
                    .map_err(|_| PreSignClaimsError)?;
                let proposed = tokio::time::timeout(
                    Duration::from_millis(500),
                    provider.enrich_grant(context),
                )
                .await
                .map_err(|_| PreSignClaimsError)?
                .map_err(|_| PreSignClaimsError)?;
                project(&proposed, &scopes)
            }
            .await;
            record(
                PreviewStep::PreSignEnrichment,
                if result.is_ok() {
                    PreviewOutcome::Accepted
                } else {
                    PreviewOutcome::Rejected
                },
                started,
            );
            result
        })
    })
}

pub(crate) async fn engine_at<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    issuer: &str,
) -> (OpConfig, Box<dyn OpStore>, TokenManager) {
    engine_at_with_provider(app, issuer, DemoGrantEnrichment).await
}

pub(crate) async fn engine_at_with_provider<
    A: SyntheticAuthentication,
    E: SyntheticGrantEnrichment + 'static,
>(
    app: &LocalApplication<A>,
    issuer: &str,
    provider: E,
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
    )
    .with_pre_sign_hook(grant_hook(local.clone(), provider));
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
    let started = Instant::now();
    let result = async {
        let id = ClientId::new(req.client_id.clone())?;
        let observed = OBSERVED_OPERATION
            .try_with(|(trace, operation)| (trace.clone(), *operation))
            .ok();
        app.authenticate_synthetic_observed(
            &id,
            &req.redirect_uri,
            observed
                .as_ref()
                .map(|(trace, operation)| (trace, *operation)),
        )
        .await
    }
    .await;
    record(
        PreviewStep::Authentication,
        if result.is_ok() {
            PreviewOutcome::Accepted
        } else {
            PreviewOutcome::Rejected
        },
        started,
    );
    let user = result?;
    let identity = Identity {
        provider_id: "forma-synthetic".into(),
        external_id: user.subject().into(),
        email: None,
        username: None,
        attributes: HashMap::new(),
    };
    let started = Instant::now();
    let outcome = handle_authorize(req, identity, config, store).await;
    record(
        PreviewStep::AuthorizationRedirect,
        if matches!(outcome, AuthorizeOutcome::Redirect(_)) {
            PreviewOutcome::Returned
        } else {
            PreviewOutcome::Rejected
        },
        started,
    );
    Ok(outcome)
}

struct Host<A> {
    app: LocalApplication<A>,
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
    resumable: bool,
    trace: Option<PreviewTrace>,
    correlation: Correlation,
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
    // This local host registers public clients only; do not advertise other methods.
    metadata.token_endpoint_auth_methods_supported = vec!["none".into()];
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
    if !transport::own_host(&headers, &host.config.issuer)
        || !transport::exact_header(
            &headers,
            header::HeaderName::from_static("sec-fetch-site"),
            "same-origin",
        )
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Host {
        app,
        config,
        store,
        trace,
        correlation,
        ..
    } = &mut *host;
    let operation = trace.as_ref().map_or(0, PreviewTrace::operation);
    match observe(
        trace.clone(),
        operation,
        authorize(app, req, config, store.as_mut()),
    )
    .await
    {
        Ok(AuthorizeOutcome::Redirect(url)) => {
            if operation != 0 {
                correlation.issued(
                    &url,
                    operation,
                    Duration::from_secs(config.authorization_code_ttl_secs.max(0) as u64),
                );
            }
            Redirect::to(&url).into_response()
        }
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
        trace,
        correlation,
        ..
    } = &mut *host;
    let operation = trace.as_ref().map_or(0, PreviewTrace::operation);
    let key = if operation != 0 && req.grant_type == "authorization_code" {
        req.code.as_deref().and_then(fingerprint)
    } else {
        None
    };
    let result = observe(trace.clone(), operation, async {
        let started = Instant::now();
        let result = handle_token(req, None, config, store.as_mut(), tokens).await;
        record(
            PreviewStep::TokenExchange,
            if result.is_ok() {
                PreviewOutcome::Accepted
            } else {
                PreviewOutcome::Rejected
            },
            started,
        );
        result
    })
    .await;
    if result.is_ok()
        && let Some(key) = key
        && let Some(authorization) = correlation.accepted(key)
        && let Some(trace) = trace
    {
        trace.link_successful_exchange(authorization, operation);
    }
    let mut res = match result {
        Ok(tokens) => Json(tokens).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().unwrap());
    res
}

async fn page<A: SyntheticAuthentication>(State(host): State<Shared<A>>) -> Response {
    let host = host.lock().await;
    let page = include_str!("../../tests/browser.html");
    let page = if host.resumable {
        page.to_owned()
    } else {
        page.replace("data-mode=\"resumable\"", "data-mode=\"direct\"")
    };
    let mut res = Html(page).into_response();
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
    host_router(app, config, store, tokens, resumable, None)
}

pub(crate) async fn router_with_provider<
    A: SyntheticAuthentication + 'static,
    E: SyntheticGrantEnrichment + 'static,
>(
    app: LocalApplication<A>,
    issuer: &str,
    resumable: bool,
    provider: E,
) -> Router {
    let (config, store, tokens) = engine_at_with_provider(&app, issuer, provider).await;
    host_router(app, config, store, tokens, resumable, None)
}

pub(crate) async fn router_with_trace<
    A: SyntheticAuthentication + 'static,
    E: SyntheticGrantEnrichment + 'static,
>(
    app: LocalApplication<A>,
    issuer: &str,
    provider: E,
    trace: Option<PreviewTrace>,
    resumable: bool,
) -> Router {
    if trace.is_none() {
        return router_with_provider(app, issuer, resumable, provider).await;
    }
    let (config, store, tokens) = engine_at_with_provider(&app, issuer, provider).await;
    host_router(app, config, store, tokens, resumable, trace)
}

fn host_router<A: SyntheticAuthentication + 'static>(
    app: LocalApplication<A>,
    config: OpConfig,
    store: Box<dyn OpStore>,
    tokens: TokenManager,
    resumable: bool,
    trace: Option<PreviewTrace>,
) -> Router {
    let host = Arc::new(Mutex::new(Host {
        app,
        config,
        store,
        tokens,
        resumable,
        trace,
        correlation: Correlation::default(),
        pending: HashMap::new(),
        checkpoints: SyntheticJourneyStore::new(),
    }));
    Router::new()
        .route("/", get(page::<A>))
        .route("/callback", get(page::<A>))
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
