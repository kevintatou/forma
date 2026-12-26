#[path = "../examples/support/mod.rs"]
mod support;

use authkestra_engine::token::TokenManager;
use authkestra_op::{
    OpConfig, OpStore,
    handlers::{AuthorizeOutcome, AuthorizeRequest, TokenRequest, TokenResponse, handle_token},
};
use forma::{
    ClaimTarget, ClaimValue, LocalApplication, LocalError, SyntheticAuthentication,
    SyntheticClaims, SyntheticGrantContext, SyntheticGrantEnrichment,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
mod legacy_engine;
use legacy_engine::{authorize, engine_at, engine_at_with_provider};
use support::{CLIENT, DemoGrantEnrichment, app_on, guarded_engine_at, router};
use url::Url;

const ISSUER: &str = "http://127.0.0.1:8081";
const REDIRECT: &str = "http://127.0.0.1:8080/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn app(deny: bool) -> LocalApplication<impl SyntheticAuthentication> {
    app_on(deny, ([127, 0, 0, 1], 8080).into())
}

// Private experiment-only translation from native registration to engine store.
async fn engine<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
) -> (OpConfig, Box<dyn OpStore>, TokenManager) {
    engine_at(app, ISSUER).await
}

fn request() -> AuthorizeRequest {
    request_for_scope("openid profile")
}

fn request_for_scope(scope: &str) -> AuthorizeRequest {
    serde_json::from_value(json!({
        "client_id": CLIENT,
        "redirect_uri": REDIRECT,
        "response_type": "code",
        "scope": scope,
        "state": "synthetic-state",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "nonce": "synthetic-nonce"
    }))
    .unwrap()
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
    code_for_scope(app, config, store, "openid profile").await
}

async fn code_for_scope<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    config: &OpConfig,
    store: &mut dyn OpStore,
    scope: &str,
) -> String {
    let AuthorizeOutcome::Redirect(location) =
        authorize(app, request_for_scope(scope), config, store)
            .await
            .unwrap()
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
    let claims = verify(&tokens, &id_token);
    let access = verify(&tokens, &result.access_token);
    assert_eq!(claims["sub"], "native-synthetic-user");
    assert_eq!(claims["nonce"], "synthetic-nonce");
    assert_eq!(claims["display_tier"], "gold");
    assert!(claims.get("membership").is_none());
    assert_eq!(access["membership"], "gold");
    assert!(access.get("display_tier").is_none());
    assert!(
        exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
            .await
            .is_none()
    );
}

fn verify(tokens: &TokenManager, token: &str) -> Value {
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
    decode::<Value>(token, &key, &validation).unwrap().claims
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

#[tokio::test]
async fn engine_refuses_missing_and_plain_pkce() {
    let app = app(false);
    let (config, mut store, _) = engine(&app).await;
    for (challenge, method) in [
        (None, None),
        (Some(CHALLENGE.into()), None),
        (Some(VERIFIER.into()), Some("plain".into())),
    ] {
        let mut req = request();
        req.code_challenge = challenge;
        req.code_challenge_method = method;
        match authorize(&app, req, &config, store.as_mut()).await.unwrap() {
            AuthorizeOutcome::Redirect(location) => {
                let url = Url::parse(&location).unwrap();
                assert!(url.query_pairs().any(|(name, _)| name == "error"));
                assert!(!url.query_pairs().any(|(name, _)| name == "code"));
            }
            AuthorizeOutcome::DirectError(_) => {}
            _ => panic!("unexpected outcome for invalid PKCE request"),
        }
    }
}

#[tokio::test]
async fn engine_refuses_missing_verifier_and_expired_code() {
    let app = app(false);
    let (mut config, mut store, tokens) = engine(&app).await;
    let issued = code(&app, &config, store.as_mut()).await;
    let mut req = TokenRequest::new("authorization_code".into());
    req.code = Some(issued);
    req.client_id = Some(CLIENT.into());
    req.redirect_uri = Some(REDIRECT.into());
    assert!(
        handle_token(req, None, &config, store.as_mut(), &tokens)
            .await
            .is_err()
    );

    config.authorization_code_ttl_secs = 1;
    let expired = code(&app, &config, store.as_mut()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        exchange(&expired, VERIFIER, &config, store.as_mut(), &tokens)
            .await
            .is_none()
    );
}

struct CountingProvider(Arc<AtomicUsize>);

impl SyntheticGrantEnrichment for CountingProvider {
    async fn enrich_grant(
        &self,
        context: SyntheticGrantContext<'_>,
    ) -> Result<SyntheticClaims, LocalError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        assert_eq!(context.client().id().as_str(), CLIENT);
        assert_eq!(context.identity().subject(), "native-synthetic-user");
        DemoGrantEnrichment.enrich_grant(context).await
    }
}

#[tokio::test]
async fn provider_runs_only_for_valid_grants_and_respects_granted_scope() {
    let app = app(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let (config, mut store, tokens) =
        engine_at_with_provider(&app, ISSUER, CountingProvider(calls.clone())).await;
    let wrong = code(&app, &config, store.as_mut()).await;
    assert!(
        exchange(
            &wrong,
            "wrong-verifier-not-the-original-value-1234567",
            &config,
            store.as_mut(),
            &tokens
        )
        .await
        .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let code = code_for_scope(&app, &config, store.as_mut(), "openid").await;
    let response = exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
        .await
        .unwrap();
    assert!(
        verify(&tokens, &response.access_token)
            .get("membership")
            .is_none()
    );
    assert!(
        verify(&tokens, response.id_token.as_ref().unwrap())
            .get("display_tier")
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
            .await
            .is_none()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

enum BadProvider {
    Failure,
    Protected,
    WrongTarget,
    MissingScope,
    Oversize,
    Timeout,
}

impl SyntheticGrantEnrichment for BadProvider {
    async fn enrich_grant(
        &self,
        _context: SyntheticGrantContext<'_>,
    ) -> Result<SyntheticClaims, LocalError> {
        let mut claims = SyntheticClaims::new();
        match self {
            Self::Failure => return Err(LocalError::EnrichmentDenied),
            Self::Protected => {
                claims.insert(ClaimTarget::IdToken, "iss", ClaimValue::Text("bad".into()))?
            }
            Self::WrongTarget => claims.insert(
                ClaimTarget::IdToken,
                "membership",
                ClaimValue::Text("gold".into()),
            )?,
            Self::MissingScope => claims.insert(
                ClaimTarget::AccessToken,
                "membership",
                ClaimValue::Text("gold".into()),
            )?,
            Self::Oversize => claims.insert(
                ClaimTarget::AccessToken,
                "membership",
                ClaimValue::Text("x".repeat(65)),
            )?,
            Self::Timeout => tokio::time::sleep(Duration::from_secs(2)).await,
        }
        Ok(claims)
    }
}

#[tokio::test]
async fn enrichment_failures_never_return_tokens() {
    let app = app(false);
    for (provider, scope) in [
        (BadProvider::Failure, "openid profile"),
        (BadProvider::Protected, "openid profile"),
        (BadProvider::WrongTarget, "openid profile"),
        (BadProvider::MissingScope, "openid"),
        (BadProvider::Oversize, "openid profile"),
        (BadProvider::Timeout, "openid profile"),
    ] {
        let (config, mut store, tokens) = engine_at_with_provider(&app, ISSUER, provider).await;
        let code = code_for_scope(&app, &config, store.as_mut(), scope).await;
        assert!(
            exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
                .await
                .is_none()
        );
        assert!(
            exchange(&code, VERIFIER, &config, store.as_mut(), &tokens)
                .await
                .is_none()
        );
    }
}

mod http;

mod browser {
    use super::*;
    use tokio::net::TcpListener;

    // Test-only loopback host; synthetic authentication accepts no real
    // credentials. Never serve this fixture on a public interface.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn browser_sign_in_through_native_sdk_and_independent_webcrypto() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let issuer = format!("http://{address}");
        let router = router(app_on(false, address), &issuer, true).await;
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let chrome = ["google-chrome", "google-chrome-stable", "chromium"]
            .into_iter()
            .find(|bin| {
                Command::new(bin)
                    .arg("--version")
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
            .expect("CI runner must provide Chrome/Chromium");
        let profile = std::env::temp_dir().join(format!(
            "forma-native-browser-{}-{}",
            std::process::id(),
            address.port()
        ));
        let arg = format!("--user-data-dir={}", profile.display());
        let output = Command::new("timeout")
            .args([
                "45s",
                chrome,
                "--headless",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--disable-background-networking",
                "--no-first-run",
                "--no-default-browser-check",
                "--virtual-time-budget=15000",
                "--dump-dom",
            ])
            .arg(arg)
            .arg(format!("{issuer}/?auto=1"))
            .output()
            .expect("execute browser");
        let dom = String::from_utf8_lossy(&output.stdout);
        let verified =
            dom.contains("data-result=\"verified\"") && dom.contains("data-journey=\"resumed\"");
        let reason = dom
            .split("data-reason=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("missing completion");
        let _ = std::fs::remove_dir_all(&profile);
        task.abort();
        assert!(
            output.status.success(),
            "headless browser exited unsuccessfully"
        );
        assert!(verified, "browser verification failed: {reason}");
    }
}

mod resumable;

#[tokio::test]
async fn developer_router_accepts_explicit_enrichment() {
    let address = ([127, 0, 0, 1], 8080).into();
    let _router = support::router_with_provider(
        app_on(false, address),
        REDIRECT.trim_end_matches("/callback"),
        false,
        DemoGrantEnrichment,
    )
    .await;
}

#[tokio::test]
async fn traced_router_can_run_without_storage() {
    let address = ([127, 0, 0, 1], 8080).into();
    let _router = support::router_with_trace(
        app_on(false, address),
        ISSUER,
        DemoGrantEnrichment,
        None,
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_journeys_link_reverse_order_exchanges_without_linking_replays() {
    use forma::preview_inspector::{PreviewTrace, inspect};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let issuer = format!("http://{address}");
    let redirect = format!("{issuer}/callback");
    let project = std::env::temp_dir().join(format!(
        "forma-journey-correlation-{}-{}",
        std::process::id(),
        address.port()
    ));
    std::fs::create_dir(&project).unwrap();
    let trace = PreviewTrace::create(&project).unwrap();
    let router = support::router_with_trace(
        app_on(false, address),
        &issuer,
        DemoGrantEnrichment,
        Some(trace),
        false,
    )
    .await;
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let issue = || {
        let response = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--max-time",
                "10",
                "--dump-header",
                "-",
                "--output",
                "/dev/null",
                "--get",
                "--header",
                "Sec-Fetch-Site: same-origin",
            ])
            .args([
                "--data-urlencode",
                &format!("client_id={CLIENT}"),
                "--data-urlencode",
                &format!("redirect_uri={redirect}"),
                "--data-urlencode",
                "response_type=code",
                "--data-urlencode",
                "scope=openid profile",
                "--data-urlencode",
                &format!("code_challenge={CHALLENGE}"),
                "--data-urlencode",
                "code_challenge_method=S256",
                "--data-urlencode",
                "state=trace-test",
                "--data-urlencode",
                "nonce=trace-nonce",
            ])
            .arg(format!("{issuer}/authorize"))
            .output()
            .unwrap();
        assert!(response.status.success());
        let headers = String::from_utf8(response.stdout).unwrap();
        let location = headers
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("location").then(|| value.trim())
            })
            .expect("authorization redirect");
        Url::parse(location)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .expect("issued code")
            .1
            .into_owned()
    };
    let exchange = |code: &str| {
        let response = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--max-time",
                "10",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                "--data-urlencode",
                "grant_type=authorization_code",
                "--data-urlencode",
                &format!("code={code}"),
                "--data-urlencode",
                &format!("client_id={CLIENT}"),
                "--data-urlencode",
                &format!("redirect_uri={redirect}"),
                "--data-urlencode",
                &format!("code_verifier={VERIFIER}"),
            ])
            .arg(format!("{issuer}/token"))
            .output()
            .unwrap();
        assert!(response.status.success());
        String::from_utf8(response.stdout).unwrap()
    };
    let first = issue();
    let second = issue();
    assert_ne!(first, second);
    assert_eq!(exchange(&second), "200");
    assert_eq!(exchange(&first), "200");
    assert_eq!(exchange(&second), "400");
    assert_eq!(exchange("unknown-code"), "400");
    let output = inspect(&project).unwrap();
    assert!(output.contains("journey 2: operation 2 + operation 3 (verified exchange)"));
    assert!(output.contains("journey 1: operation 1 + operation 4 (verified exchange)"));
    assert_eq!(
        output
            .lines()
            .filter(|line| line.starts_with("journey "))
            .count(),
        2
    );
    assert!(output.contains("operation 5: token exchange — rejected"));
    assert!(output.contains("operation 6: token exchange — rejected"));
    for secret in [&first, &second, "trace-test", "trace-nonce", "unknown-code"] {
        assert!(!output.contains(secret));
    }
    task.abort();
    std::fs::remove_dir_all(project).unwrap();
}
