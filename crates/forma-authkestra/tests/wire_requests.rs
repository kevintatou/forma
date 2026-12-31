use forma::{
    ClientId, EngineError, GuardedEngine, LocalClient, LoopbackRedirect, SyntheticIdentity,
};
use forma_authkestra::{
    AuthkestraEngine,
    wire::{
        jwks_document,
        requests::{AuthorizationQuery, TokenForm, parse_token_form, parse_token_request},
        token_document,
    },
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::Value;
use std::process::Command;
use url::{Url, form_urlencoded};

const ISSUER: &str = "http://127.0.0.1:8081";
const REDIRECT: &str = "http://127.0.0.1:8080/callback";
const CLIENT: &str = "local-demo";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const STATE: &str = "client-state&next=other#fragment+%";
const NONCE: &str = "client-nonce";

fn form(fields: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish()
}

fn authorization_fields() -> [(&'static str, &'static str); 8] {
    [
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("response_type", "code"),
        ("scope", "openid profile"),
        ("state", STATE),
        ("nonce", NONCE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
}

fn token_fields(code: &str) -> [(&str, &str); 5] {
    [
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT),
        ("redirect_uri", REDIRECT),
        ("code", code),
        ("code_verifier", VERIFIER),
    ]
}

fn local() -> LocalClient {
    LocalClient::new(
        ClientId::new(CLIENT).unwrap(),
        LoopbackRedirect::new("127.0.0.1:8080".parse().unwrap(), "/callback").unwrap(),
    )
}

fn invalid_authorization(raw: &str) {
    assert_eq!(
        AuthorizationQuery::parse(raw.as_bytes()).err(),
        Some(EngineError::InvalidRequest)
    );
}

fn invalid_token(raw: &str) {
    assert_eq!(
        parse_token_form(raw.as_bytes()).err(),
        Some(EngineError::InvalidRequest)
    );
}

#[test]
fn rejects_missing_duplicate_unknown_and_malformed_fields() {
    let query = authorization_fields();
    let raw = form(&query);
    for i in 0..query.len() {
        let mut missing = query.to_vec();
        missing.remove(i);
        invalid_authorization(&form(&missing));
    }
    for suffix in [
        "&state=another",
        "&%73tate=another",
        "&subject=admin",
        "&prompt=none",
        "&",
        "&missing",
    ] {
        invalid_authorization(&format!("{raw}{suffix}"));
    }
    let encoded_state = form(&[("state", STATE)]);
    for bad in ["%", "%0", "%GG", "%FF", "%00", "%0A", "%20", ""] {
        let raw = raw.replace(&encoded_state, &format!("state={bad}"));
        invalid_authorization(&raw);
    }
    invalid_authorization(&"a".repeat(4097));
}

#[test]
fn validates_fixed_profile_pkce_and_exact_callback() {
    let base = authorization_fields();
    for (index, bad) in [
        (1, "http://127.1:8080/callback"),
        (1, "http://127.0.0.1:8080/a/../callback"),
        (1, "http://127.0.0.1:8080/callback?next=x"),
        (1, "http://127.0.0.1:8080/callback#fragment"),
        (1, "http://example.test:8080/callback"),
        (1, "http://user@127.0.0.1:8080/callback"),
        (1, "http://127.0.0.1:8080/call%62ack"),
        (2, "token"),
        (3, "profile"),
        (3, "openid openid"),
        (3, "openid email"),
        (4, " "),
        (5, ""),
        (6, "short"),
        (7, "plain"),
    ] {
        let mut query = base;
        query[index].1 = bad;
        invalid_authorization(&form(&query));
    }

    let query = AuthorizationQuery::parse(form(&base).as_bytes()).unwrap();
    assert_eq!(query.client().as_str(), CLIENT);
    assert_eq!(query.redirect(), REDIRECT);
    assert_eq!(
        query.validate_client(&local()),
        Err(EngineError::InvalidRequest)
    );
    assert!(query.validate_client(&local().with_profile()).is_ok());

    let mut unregistered = base;
    unregistered[1].1 = "http://127.0.0.1:8080/other";
    let query = AuthorizationQuery::parse(form(&unregistered).as_bytes()).unwrap();
    assert_eq!(
        query.validate_client(&local().with_profile()),
        Err(EngineError::InvalidRequest)
    );

    for scope in ["openid", "profile openid"] {
        let mut query = base;
        query[3].1 = scope;
        assert!(AuthorizationQuery::parse(form(&query).as_bytes()).is_ok());
    }
}

#[test]
fn token_form_rejects_overrides_and_unsupported_grants() {
    let fields = token_fields("single-use-code");
    let raw = form(&fields);
    for suffix in [
        "&scope=openid+profile",
        "&client_secret=secret",
        "&code=second-code",
        "&%63ode=second-code",
        "&nonce=other",
    ] {
        invalid_token(&format!("{raw}{suffix}"));
    }
    for (index, bad) in [
        (0, "refresh_token"),
        (1, ""),
        (2, "http://127.1:8080/callback"),
        (3, ""),
        (4, "short"),
    ] {
        let mut request = fields;
        request[index].1 = bad;
        invalid_token(&form(&request));
    }
    invalid_token(&form(&fields[..4]));
    invalid_token(&"a".repeat(4097));
    let exchange = parse_token_form(raw.as_bytes()).unwrap();
    assert_eq!(exchange.client().as_str(), CLIENT);
    assert_eq!(exchange.redirect(), REDIRECT);
}

#[tokio::test]
async fn wire_round_trip_preserves_state_nonce_and_real_grant() {
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    let engine = GuardedEngine::new(
        AuthkestraEngine::new(ISSUER, &key.stdout, &[(CLIENT, REDIRECT)])
            .await
            .unwrap(),
    );
    let query = AuthorizationQuery::parse(form(&authorization_fields()).as_bytes()).unwrap();
    query.validate_client(&local().with_profile()).unwrap();
    let location = query
        .authorize(&engine, SyntheticIdentity::new("synthetic-demo").unwrap())
        .await
        .unwrap();
    let mut callback = Url::parse(&location).unwrap();
    let fields: Vec<_> = callback.query_pairs().into_owned().collect();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].0, "code");
    assert_eq!(fields[1], ("state".to_owned(), STATE.to_owned()));
    callback.set_query(None);
    assert_eq!(callback.as_str(), REDIRECT);

    let form = form(&token_fields(&fields[0].1));
    let exchange = parse_token_form(form.as_bytes()).unwrap();
    let tokens = engine.exchange(exchange.clone()).await.unwrap();
    let document = token_document(&tokens).unwrap();
    assert_eq!(document["scope"], "openid profile");
    assert_eq!(document["token_type"], "Bearer");

    let jwks = jwks_document(&engine.oidc_metadata().unwrap());
    let key = DecodingKey::from_rsa_components(
        jwks["keys"][0]["n"].as_str().unwrap(),
        jwks["keys"][0]["e"].as_str().unwrap(),
    )
    .unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.leeway = 0;
    let claims = decode::<Value>(document["id_token"].as_str().unwrap(), &key, &validation)
        .unwrap()
        .claims;
    assert_eq!(claims["nonce"], NONCE);
    assert_eq!(claims["sub"], "synthetic-demo");
    assert_eq!(
        engine.exchange(exchange).await.err(),
        Some(EngineError::InvalidGrant)
    );
}

#[test]
fn the_refresh_form_takes_exactly_its_three_fields() {
    let good = "grant_type=refresh_token&client_id=local-demo&refresh_token=abc";
    assert!(matches!(
        parse_token_request(good.as_bytes()),
        Ok(TokenForm::Refresh { .. })
    ));
    for bad in [
        format!("{good}&scope=openid"),
        format!("{good}&refresh_token=def"),
        good.replace("grant_type=refresh_token", "grant_type=authorization_code"),
        good.replace("&refresh_token=abc", ""),
    ] {
        assert!(parse_token_request(bad.as_bytes()).is_err(), "{bad}");
    }
}
