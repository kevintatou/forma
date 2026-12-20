#[path = "../examples/support/mod.rs"]
mod support;

use authkestra_engine::token::TokenManager;
use authkestra_op::{
    OpConfig, OpStore,
    handlers::{AuthorizeOutcome, AuthorizeRequest, TokenRequest, TokenResponse, handle_token},
};
use forma::{LocalApplication, LocalError, SyntheticAuthentication};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Value, json};
use std::{collections::HashMap, process::Command};
use support::{CLIENT, app_on, authorize, engine_at, router};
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
