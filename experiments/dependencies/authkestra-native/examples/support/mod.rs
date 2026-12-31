use axum::{
    Json, Router,
    body::Bytes,
    extract::{RawQuery, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use forma::{
    ClaimTarget, ClaimValue, ClientId, EngineError, GuardedEngine, LocalApplication, LocalClient,
    LocalError, LocalScope, LoopbackRedirect, SyntheticAuthentication, SyntheticCheck,
    SyntheticClaims, SyntheticContext, SyntheticFlow, SyntheticGrantContext,
    SyntheticGrantEnrichment, SyntheticIdentity,
};
use forma_authkestra::{
    AuthkestraEngine,
    wire::{
        discovery_document, jwks_document,
        requests::{AuthorizationQuery, TokenForm, parse_token_request},
        token_document,
    },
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

pub(crate) type LocalEngine = GuardedEngine<AuthkestraEngine>;
const CODE_TTL: Duration = Duration::from_secs(60);

pub(crate) async fn guarded_engine_at<
    A: SyntheticAuthentication,
    E: SyntheticGrantEnrichment + 'static,
>(
    app: &LocalApplication<A>,
    issuer: &str,
    provider: E,
) -> LocalEngine {
    let client = app.client(&ClientId::new(CLIENT).unwrap()).unwrap();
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
    GuardedEngine::new(
        AuthkestraEngine::new_with_enrichment_observer(
            issuer,
            &key.stdout,
            client,
            provider,
            |accepted, duration| {
                let _ = OBSERVED_OPERATION.try_with(|(trace, operation)| {
                    trace.record(
                        *operation,
                        PreviewStep::PreSignEnrichment,
                        if accepted {
                            PreviewOutcome::Accepted
                        } else {
                            PreviewOutcome::Rejected
                        },
                        duration,
                    );
                });
            },
        )
        .await
        .expect("valid loopback preview engine"),
    )
}

async fn authorize<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    req: AuthorizationQuery,
    engine: &LocalEngine,
) -> Result<String, EngineError> {
    let started = Instant::now();
    let observed = OBSERVED_OPERATION
        .try_with(|(trace, operation)| (trace.clone(), *operation))
        .ok();
    let result = app
        .authenticate_synthetic_observed(
            req.client(),
            req.redirect(),
            observed
                .as_ref()
                .map(|(trace, operation)| (trace, *operation)),
        )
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
    let user = result.map_err(|_| EngineError::InvalidRequest)?;
    let started = Instant::now();
    let outcome = req.authorize(engine, user).await;
    record(
        PreviewStep::AuthorizationRedirect,
        if outcome.is_ok() {
            PreviewOutcome::Returned
        } else {
            PreviewOutcome::Rejected
        },
        started,
    );
    outcome
}

struct Host<A> {
    app: LocalApplication<A>,
    issuer: String,
    engine: LocalEngine,
    resumable: bool,
    trace: Option<PreviewTrace>,
    correlation: Correlation,
    pending: HashMap<String, WebPending>,
    checkpoints: SyntheticJourneyStore<bool>,
}
type Shared<A> = Arc<Mutex<Host<A>>>;

async fn discovery<A: SyntheticAuthentication>(State(host): State<Shared<A>>) -> Response {
    let host = host.lock().await;
    match host.engine.oidc_metadata() {
        Ok(metadata) => Json(discovery_document(&metadata)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn jwks<A: SyntheticAuthentication>(State(host): State<Shared<A>>) -> Response {
    let host = host.lock().await;
    match host.engine.oidc_metadata() {
        Ok(metadata) => Json(jwks_document(&metadata)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn authorization<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
    headers: axum::http::HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let mut host = host.lock().await;
    if !transport::own_host(&headers, &host.issuer)
        || !transport::exact_header(
            &headers,
            header::HeaderName::from_static("sec-fetch-site"),
            "same-origin",
        )
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(req) = AuthorizationQuery::parse(raw.as_deref().unwrap_or("").as_bytes()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !host
        .app
        .client(req.client())
        .is_some_and(|client| req.validate_client(client).is_ok())
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if host.resumable {
        return transport::begin(&mut host, &headers, req).await;
    }
    let Host {
        app,
        engine,
        trace,
        correlation,
        ..
    } = &mut *host;
    let operation = trace.as_ref().map_or(0, PreviewTrace::operation);
    match observe(trace.clone(), operation, authorize(app, req, engine)).await {
        Ok(url) => {
            if operation != 0 {
                correlation.issued(&url, operation, CODE_TTL);
            }
            Redirect::to(&url).into_response()
        }
        Err(_) => denied_page(),
    }
}

// Fixed text only: the reason stays in the redacted local Inspector.
fn denied_page() -> Response {
    let mut res = (
        StatusCode::BAD_REQUEST,
        Html(
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Forma sign-in not completed</title>\
             <h1>Sign-in not completed</h1><p>No authorization code was issued. In your project directory, run \
             <code>forma inspect</code> to see which step stopped.</p><p><a href=\"/\">Start again</a></p>",
        ),
    )
        .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res
}

fn token_response(result: Result<serde_json::Value, EngineError>) -> Response {
    let mut res = match result {
        Ok(document) => Json(document).into_response(),
        Err(error) => {
            let code = if error == EngineError::InvalidRequest {
                "invalid_request"
            } else {
                "invalid_grant"
            };
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": code})),
            )
                .into_response()
        }
    };
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert(header::PRAGMA, "no-cache".parse().unwrap());
    res
}

async fn token<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let mut host = host.lock().await;
    let content_types = headers.get_all(header::CONTENT_TYPE);
    let mut types = content_types.iter();
    let is_form = types
        .next()
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                || value.eq_ignore_ascii_case("application/x-www-form-urlencoded;charset=UTF-8")
                || value.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=UTF-8")
        })
        && types.next().is_none();
    if !transport::own_host(&headers, &host.issuer)
        || !is_form
        || headers.contains_key(header::AUTHORIZATION)
    {
        return token_response(Err(EngineError::InvalidRequest));
    }
    let req = match parse_token_request(&body) {
        Ok(req) => req,
        Err(error) => return token_response(Err(error)),
    };
    let Host {
        engine,
        trace,
        correlation,
        ..
    } = &mut *host;
    let operation = trace.as_ref().map_or(0, PreviewTrace::operation);
    let key = match &req {
        TokenForm::Code(exchange) if operation != 0 => fingerprint(exchange.code().expose()),
        _ => None,
    };
    let result = observe(trace.clone(), operation, async {
        let started = Instant::now();
        let issued = match req {
            TokenForm::Code(exchange) => engine.exchange(exchange).await,
            TokenForm::Refresh {
                client,
                refresh_token,
            } => engine.refresh(&client, &refresh_token).await,
        };
        let result = match issued {
            Ok(tokens) => token_document(&tokens),
            Err(error) => Err(error),
        };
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
    token_response(result)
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
    router_with_provider(app, issuer, resumable, DemoGrantEnrichment).await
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
    let engine = guarded_engine_at(&app, issuer, provider).await;
    host_router(app, issuer, engine, resumable, None)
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
    let engine = guarded_engine_at(&app, issuer, provider).await;
    host_router(app, issuer, engine, resumable, trace)
}

pub(crate) fn host_router<A: SyntheticAuthentication + 'static>(
    app: LocalApplication<A>,
    issuer: &str,
    engine: LocalEngine,
    resumable: bool,
    trace: Option<PreviewTrace>,
) -> Router {
    let host = Arc::new(Mutex::new(Host {
        app,
        issuer: issuer.to_owned(),
        engine,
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
        .route(
            "/token",
            post(token::<A>).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/continue",
            post(transport::resume::<A>).layer(axum::extract::DefaultBodyLimit::max(1024)),
        )
        .with_state(host)
}
