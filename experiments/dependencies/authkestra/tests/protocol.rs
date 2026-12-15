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
        Self::new_with_urls(ISSUER, REDIRECT).await
    }

    async fn new_with_urls(issuer: &str, redirect: &str) -> Self {
        let clients = MemoryStore::<ClientRegistration>::new();
        for client_id in [CLIENT, OTHER] {
            #[allow(deprecated)]
            let registration = ClientRegistration {
                client_id: client_id.into(),
                client_secret_hash: None,
                redirect_uris: vec![redirect.into()],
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
            issuer: issuer.into(),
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
            Some(issuer.into()),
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

fn verify_claims(tokens: &TokenManager, token: &str) -> Value {
    let jwk = tokens.public_jwk().expect("public key");
    let key = DecodingKey::from_rsa_components(
        jwk.n.as_deref().expect("public modulus"),
        jwk.e.as_deref().expect("public exponent"),
    )
    .expect("key");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    decode::<Value>(token, &key, &validation)
        .expect("public-key verification")
        .claims
}

/// Characterization: arbitrary identity attributes are not top-level claims
/// and unknown attributes are not automatically scoped or redacted.
#[tokio::test]
async fn default_grant_attribute_visibility_is_not_a_claims_contract() {
    let mut f = Fixture::new().await;
    let mut user = identity(synthetic_login());
    user.attributes.insert("membership".into(), "gold".into());
    user.attributes.insert("internal_fixture_marker".into(), "synthetic-only".into());
    let outcome = handle_authorize(request(), user, &f.config, f.store.as_mut()).await;
    let AuthorizeOutcome::Redirect(location) = outcome else {
        panic!("expected successful redirect");
    };
    let url = Url::parse(&location).expect("redirect");
    let code = url.query_pairs().find(|(k, _)| k == "code").expect("code").1;
    let response = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await
        .ok().expect("valid exchange");
    for token in [&response.access_token, response.id_token.as_ref().expect("ID token")] {
        let claims = verify_claims(&f.tokens, token);
        assert!(claims.get("membership").is_none(), "upstream does not promote arbitrary attributes");
        assert_eq!(claims["identity"]["attributes"]["membership"], "gold");
        assert_eq!(claims["identity"]["attributes"]["internal_fixture_marker"], "synthetic-only");
    }
}

/// A tiny app-owned contract; the developer never sees the candidate's JWT types.
struct Membership(String);

fn merge_membership(
    extra: &mut HashMap<String, Value>,
    claim_name: &str,
    membership: &Membership,
) -> Result<(), &'static str> {
    // The test adapter exposes only an explicit, non-reserved claim.
    if claim_name != "membership" || extra.contains_key(claim_name) {
        return Err("unapproved or duplicate claim");
    }
    extra.insert(claim_name.into(), json!(membership.0));
    Ok(())
}

fn ttl_before(original_exp: usize) -> Result<u64, &'static str> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map_err(|_| "clock")?.as_secs();
    // Bound lifetime and verify the resulting exp after signing, even if a
    // scheduler pause crosses the time boundary. Fail closed near expiry.
    let ttl = (original_exp as u64).checked_sub(now).ok_or("expired")?;
    let ttl = ttl.checked_sub(1).ok_or("expired")?;
    if ttl == 0 { return Err("expired"); }
    Ok(ttl)
}

/// Diagnostic post-processing route: only after the actual upstream grant
/// passed. No code consumption, client checks or PKCE logic is duplicated.
/// Deliberately limited to the public-client, no-refresh, no-DPoP test shape.
/// This signs a second token, so it is NOT a recommended production hook.
fn decorate_valid_access_token(
    tokens: &TokenManager,
    original: &str,
    membership: &Membership,
    claim_name: &str,
) -> Result<String, &'static str> {
    let claims = tokens.validate_token(original, Some(CLIENT)).map_err(|_| "invalid original")?;
    let header = decode_header(original).map_err(|_| "invalid header")?;
    if header.typ.as_deref() != Some("at+jwt")
        || claims.extra.get("client_id").and_then(Value::as_str) != Some(CLIENT)
        || claims.extra.contains_key("cnf")
    { return Err("unsupported token shape"); }
    let mut extra = claims.extra;
    merge_membership(&mut extra, claim_name, membership)?;
    extra.insert("jti".into(), json!(claims.jti.ok_or("missing jti")?));
    let ttl = ttl_before(claims.exp)?;
    let token = tokens.issue_access_token(
        claims.iss.as_deref().ok_or("issuer")?,
        claims.identity.ok_or("identity")?,
        CLIENT,
        claims.aud.ok_or("audience")?,
        ttl,
        claims.scope,
        extra,
    ).map_err(|_| "signing failed")?;
    let signed = tokens.validate_token(&token, Some(CLIENT)).map_err(|_| "invalid decorated token")?;
    if signed.exp > claims.exp { return Err("lifetime increased"); }
    Ok(token)
}

fn decorate_valid_id_token(
    tokens: &TokenManager,
    original: &str,
    membership: &Membership,
) -> Result<String, &'static str> {
    let claims = tokens.validate_token(original, Some(CLIENT)).map_err(|_| "invalid original")?;
    let mut extra = claims.extra;
    merge_membership(&mut extra, "membership", membership)?;
    let nonce = extra.remove("nonce").and_then(|v| v.as_str().map(str::to_owned));
    extra.insert("jti".into(), json!(claims.jti.ok_or("missing jti")?));
    let ttl = ttl_before(claims.exp)?;
    let token = tokens.issue_id_token_with_extra(
        claims.identity.ok_or("identity")?,
        CLIENT,
        nonce,
        ttl,
        extra,
    ).map_err(|_| "signing failed")?;
    let signed = tokens.validate_token(&token, Some(CLIENT)).map_err(|_| "invalid decorated token")?;
    if signed.exp > claims.exp { return Err("lifetime increased"); }
    Ok(token)
}

#[tokio::test]
async fn delegated_grant_can_remint_custom_top_level_claims_without_reimplementing_pkce() {
    let mut f = Fixture::new().await;
    let code = f.code().await;
    let original = f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await
        .ok().expect("valid exchange");
    assert!(original.refresh_token.is_none(), "probe only supports no-refresh grants");
    let membership = Membership("gold".into());
    let access = decorate_valid_access_token(&f.tokens, &original.access_token, &membership, "membership")
        .expect("decorated access token");
    let original_id = original.id_token.as_ref().expect("ID token");
    let id = decorate_valid_id_token(&f.tokens, original_id, &membership)
        .expect("decorated ID token");
    for (before, after) in [(&original.access_token, &access), (original_id, &id)] {
        let before = verify_claims(&f.tokens, before);
        let after = verify_claims(&f.tokens, after);
        assert_eq!(after["membership"], "gold");
        for name in ["iss", "sub", "aud", "jti", "scope", "client_id", "nonce", "identity"] {
            assert_eq!(before.get(name), after.get(name), "changed protected field {name}");
        }
        assert!(after["exp"].as_u64().unwrap() <= before["exp"].as_u64().unwrap());
    }
    assert_eq!(decode_header(&access).unwrap().typ.as_deref(), Some("at+jwt"));
    assert_eq!(verify_claims(&f.tokens, &id)["nonce"], NONCE);
    assert!(decorate_valid_access_token(&f.tokens, &original.access_token, &membership, "iss").is_err());
    assert!(decorate_valid_access_token(&f.tokens, &access, &membership, "membership").is_err());
    rejected(f.exchange(&code, CLIENT, REDIRECT, Some(VERIFIER)).await);
}

mod http_probe {
    use super::*;
    use axum::{
        Form, Json, Router,
        extract::{Query, State},
        http::{StatusCode, header},
        response::{IntoResponse, Redirect, Response},
        routing::{get, post},
    };
    use std::sync::Arc;
    use tokio::{net::TcpListener, sync::Mutex};

    type Host = Arc<Mutex<Fixture>>;

    async fn discovery(State(host): State<Host>) -> Json<OidcDiscovery> {
        let f = host.lock().await;
        let mut metadata = OidcDiscovery::from_config(&f.config);
        // This isolated fixture has no userinfo route. Do not advertise one.
        metadata.userinfo_endpoint = None;
        Json(metadata)
    }

    async fn jwks(State(host): State<Host>) -> Json<JwksResponse> {
        let f = host.lock().await;
        Json(JwksResponse::new(f.tokens.public_jwk()))
    }

    async fn authorize(State(host): State<Host>, Query(req): Query<AuthorizeRequest>) -> Response {
        // The probe injects a synthetic authenticated user; it is not a
        // production login endpoint or a proof of browser authentication.
        let mut f = host.lock().await;
        match f.authorize(req).await {
            AuthorizeOutcome::Redirect(url) => Redirect::to(&url).into_response(),
            _ => StatusCode::BAD_REQUEST.into_response(),
        }
    }

    async fn token(State(host): State<Host>, Form(req): Form<TokenRequest>) -> Response {
        let mut f = host.lock().await;
        let Fixture { config, store, tokens } = &mut *f;
        let result = handle_token(req, None, config, store.as_mut(), tokens).await;
        let mut response = match result {
            Ok(tokens) => Json(tokens).into_response(),
            Err(err) => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
        };
        response.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        response.headers_mut().insert(header::PRAGMA, "no-cache".parse().unwrap());
        response
    }

    async fn callback(Query(params): Query<HashMap<String, String>>) -> Json<HashMap<String, String>> {
        Json(params)
    }

    fn curl(url: &str, args: &[&str]) -> (u16, Value) {
        let output = Command::new("curl")
            .args(["--silent", "--show-error", "--noproxy", "*", "--max-time", "10",
                   "--write-out", "\n%{http_code}"])
            .args(args).arg(url).output().expect("curl available");
        assert!(output.status.success(), "HTTP fixture request succeeded");
        let body = String::from_utf8(output.stdout).expect("UTF-8 response");
        let (body, status) = body.rsplit_once('\n').expect("status");
        (status.parse().expect("numeric HTTP status"), serde_json::from_str(body).expect("JSON response"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_loopback_http_discovery_redirect_grant_and_verification() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback bind");
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let redirect = format!("{issuer}/callback");
        let host = Arc::new(Mutex::new(Fixture::new_with_urls(&issuer, &redirect).await));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks.json", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/callback", get(callback))
            .with_state(host);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        // Exercise real HTTP wire responses; curl follows the authorization
        // redirect, while the independent client validates state and nonce.
        let (status, metadata) = curl(&format!("{issuer}/.well-known/openid-configuration"), &[]);
        assert_eq!(status, 200);
        assert_eq!(metadata["issuer"], issuer);
        assert_eq!(metadata["code_challenge_methods_supported"], json!(["S256"]));
        let (status, keys) = curl(metadata["jwks_uri"].as_str().unwrap(), &[]);
        assert_eq!(status, 200);
        let public = &keys["keys"][0];
        let key = DecodingKey::from_rsa_components(
            public["n"].as_str().expect("modulus"),
            public["e"].as_str().expect("exponent"),
        ).expect("construct public verifier");
        let mut authorize_url = Url::parse(metadata["authorization_endpoint"].as_str().unwrap()).unwrap();
        authorize_url.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT), ("redirect_uri", &redirect), ("response_type", "code"),
            ("scope", "openid profile"), ("state", STATE), ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"), ("nonce", NONCE),
        ]);
        let (status, callback) = curl(authorize_url.as_str(), &["--location", "--max-redirs", "1"]);
        assert_eq!(status, 200);
        assert_eq!(callback["state"], STATE);
        assert!(callback.get("error").is_none());
        let code = callback["code"].as_str().expect("authorization code");

        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs([
            ("grant_type", "authorization_code"), ("client_id", CLIENT), ("redirect_uri", &redirect),
            ("code", code), ("code_verifier", VERIFIER),
        ]).finish();
        let endpoint = metadata["token_endpoint"].as_str().expect("discovered token endpoint");
        let args = ["--header", "Content-Type: application/x-www-form-urlencoded", "--data", body.as_str()];
        let (status, response) = curl(endpoint, &args);
        assert_eq!(status, 200);
        assert!(response["access_token"].is_string());
        let id = response["id_token"].as_str().expect("signed ID token");
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[issuer.as_str()]);
        validation.set_audience(&[CLIENT]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.leeway = 0;
        let claims = decode::<Value>(id, &key, &validation).expect("valid HTTP-issued ID token").claims;
        assert_eq!(claims["nonce"], NONCE);
        assert_eq!(claims["sub"], "synthetic-user");
        let (status, replay) = curl(endpoint, &args);
        assert_eq!(status, 400);
        assert_eq!(replay["error"], "invalid_grant");
        task.abort();
    }
    async fn browser_callback() -> axum::response::Html<&'static str> {
        // The browser is the test RP. It uses Web Crypto, not the issuer's
        // JWT library. No actual user credentials or tokens are printed.
        axum::response::Html(r#"<!doctype html>
<html><body data-result="pending">Synthetic OIDC browser fixture
<script>
(async () => {
    const assert = (ok, msg) => { if (!ok) throw Error(msg); };
    const b64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')), c => c.charCodeAt(0));
    const obj = s => JSON.parse(new TextDecoder().decode(b64(s)));
    const q = new URLSearchParams(location.search);
    assert(q.get('state') === 'synthetic-state' && q.has('code') && !q.has('error'), 'state');
    const m = await fetch('/.well-known/openid-configuration').then(r => r.json());
    assert(m.issuer === location.origin && m.code_challenge_methods_supported.includes('S256'), 'metadata');
    const params = new URLSearchParams({grant_type:'authorization_code',client_id:'forma-demo',
        redirect_uri: location.origin + '/browser-callback',code:q.get('code'),
        code_verifier:'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'});
    const res = await fetch(m.token_endpoint, {method:'POST',body:params});
    assert(res.ok && res.headers.get('cache-control') === 'no-store', 'exchange');
    const t = await res.json();
    assert(typeof t.access_token === 'string', 'access token missing');
    const [h,p,s] = t.id_token.split('.');
    const head = obj(h), claims = obj(p);
    assert(head.alg === 'RS256', 'algorithm');
    const jwks = await fetch(m.jwks_uri).then(r => r.json());
    const jwk = jwks.keys.find(k => k.kid === head.kid && k.kty === 'RSA');
    assert(jwk, 'key selection');
    const key = await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    assert(await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,b64(s),new TextEncoder().encode(h+'.'+p)), 'signature');
    const now = Math.floor(Date.now()/1000);
    assert(claims.iss === m.issuer && (claims.aud === 'forma-demo' || (Array.isArray(claims.aud) && claims.aud.length === 1 && claims.aud[0] === 'forma-demo'))
        && claims.sub === 'synthetic-user' && claims.nonce === 'synthetic-nonce'
        && Number.isInteger(claims.exp) && claims.exp > now && Number.isInteger(claims.iat), 'claims');
    const replay = await fetch(m.token_endpoint, {method:'POST',body:params});
    assert(replay.status === 400 && (await replay.json()).error === 'invalid_grant', 'replay');
    document.body.dataset.result = 'verified';
})().catch(err => { document.body.dataset.result = 'failed'; document.body.dataset.reason = err.message; });
</script></body></html>"#)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn actual_browser_oidc_redirect_and_webcrypto_verification() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("loopback bind");
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let redirect = format!("{issuer}/browser-callback");
        let host = Arc::new(Mutex::new(Fixture::new_with_urls(&issuer, &redirect).await));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks.json", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/browser-callback", get(browser_callback))
            .with_state(host);
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut url = Url::parse(&format!("{issuer}/authorize")).unwrap();
        url.query_pairs_mut().extend_pairs([
            ("client_id", CLIENT), ("redirect_uri", &redirect), ("response_type", "code"),
            ("scope", "openid profile"), ("state", STATE), ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"), ("nonce", NONCE),
        ]);
        let chrome = ["google-chrome", "google-chrome-stable", "chromium"]
            .into_iter()
            .find(|bin| Command::new(bin).arg("--version").output().is_ok_and(|o| o.status.success()))
            .expect("CI runner must provide Chrome/Chromium for browser evidence");
        let profile = std::env::temp_dir().join(format!("forma-browser-{}-{}", std::process::id(), listener_port(&issuer)));
        let arg = format!("--user-data-dir={}", profile.display());
        let output = Command::new("timeout")
            .args(["45s", chrome, "--headless", "--no-sandbox", "--disable-gpu",
                "--disable-dev-shm-usage", "--disable-background-networking", "--no-first-run",
                "--no-default-browser-check", "--virtual-time-budget=15000", "--dump-dom"])
            .arg(arg).arg(url.as_str()).output().expect("execute browser");
        let dom = String::from_utf8_lossy(&output.stdout);
        let verified = dom.contains("data-result=\"verified\"");
        let reason = dom.split("data-reason=\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("missing completion");
        let _ = std::fs::remove_dir_all(&profile);
        task.abort();
        assert!(output.status.success(), "headless browser exited unsuccessfully");
        assert!(verified, "browser verification failed: {reason}");
    }

    fn listener_port(issuer: &str) -> u16 {
        Url::parse(issuer).unwrap().port().unwrap()
    }

}
