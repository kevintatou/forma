use forma::{
    AuthorizationRequest, Capability, ClientId, CodeExchange, EngineError, GuardedEngine,
    PkceVerifier, ProtocolEngine, SyntheticIdentity,
};
use forma_authkestra::AuthkestraEngine;
use forma_conformance::{
    app::sign_in,
    suite::{self, CLIENT, OTHER_CLIENT, REDIRECT, challenge_for},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::Value;
use std::process::Command;

const ISSUER: &str = "http://127.0.0.1:8081";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// A fresh development-only RSA key. Never committed, never reused.
fn dev_key() -> Vec<u8> {
    let out = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL available");
    assert!(out.status.success());
    out.stdout
}

async fn raw() -> AuthkestraEngine {
    AuthkestraEngine::new(
        ISSUER,
        &dev_key(),
        &[(CLIENT, REDIRECT), (OTHER_CLIENT, REDIRECT)],
    )
    .await
    .expect("engine")
}

#[tokio::test]
async fn shared_conformance_suite_passes_on_authkestra() {
    assert_eq!(suite::run(&GuardedEngine::new(raw().await)).await, Ok(()));
}

#[tokio::test]
async fn unchanged_app_signs_in_with_an_id_token() {
    let engine = GuardedEngine::new(raw().await);
    assert!(engine.supports(Capability::IdToken));
    let tokens = sign_in(&engine, true).await.expect("sign in");
    assert!(tokens.id_token().is_some());
    let plain = sign_in(&engine, false).await.expect("sign in");
    assert!(plain.id_token().is_none());
}

#[tokio::test]
async fn id_token_is_verified_independently_of_the_engine() {
    let engine = raw().await;
    let request = AuthorizationRequest::new(
        ClientId::new(CLIENT).unwrap(),
        REDIRECT,
        SyntheticIdentity::new("synthetic-demo").unwrap(),
        challenge_for(VERIFIER),
    )
    .with_id_token();
    let code = engine.authorize(request).await.expect("authorize");
    let exchange = CodeExchange::new(
        ClientId::new(CLIENT).unwrap(),
        REDIRECT,
        code,
        PkceVerifier::new(VERIFIER).unwrap(),
    );
    let tokens = engine.exchange(exchange).await.expect("exchange");
    let id_token = tokens.id_token().expect("ID token");

    // Verify with a separate JWT library using only the public key.
    let (n, e) = engine.public_jwk().expect("public key");
    let key = DecodingKey::from_rsa_components(&n, &e).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    let claims = decode::<Value>(id_token, &key, &validation).unwrap().claims;
    assert_eq!(claims["sub"], "synthetic-demo");

    // Wrong issuer and wrong audience must fail.
    let mut wrong_iss = validation.clone();
    wrong_iss.set_issuer(&["http://127.0.0.1:9999"]);
    assert!(decode::<Value>(id_token, &key, &wrong_iss).is_err());
    let mut wrong_aud = validation.clone();
    wrong_aud.set_audience(&["someone-else"]);
    assert!(decode::<Value>(id_token, &key, &wrong_aud).is_err());

    // A token signed by a different key must not verify.
    let other = AuthkestraEngine::new(ISSUER, &dev_key(), &[(CLIENT, REDIRECT)])
        .await
        .unwrap();
    let (n2, e2) = other.public_jwk().unwrap();
    let other_key = DecodingKey::from_rsa_components(&n2, &e2).unwrap();
    assert!(decode::<Value>(id_token, &other_key, &validation).is_err());
}

#[tokio::test]
async fn nonce_is_bound_into_the_id_token_and_absent_otherwise() {
    use forma::Nonce;
    let engine = raw().await;
    let (n, e) = engine.public_jwk().expect("public key");
    let key = DecodingKey::from_rsa_components(&n, &e).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.leeway = 0;

    for nonce in [Some("client-nonce-123"), None] {
        let mut request = AuthorizationRequest::new(
            ClientId::new(CLIENT).unwrap(),
            REDIRECT,
            SyntheticIdentity::new("synthetic-demo").unwrap(),
            challenge_for(VERIFIER),
        )
        .with_id_token();
        if let Some(value) = nonce {
            request = request.with_nonce(Nonce::new(value).unwrap());
        }
        let code = engine.authorize(request).await.expect("authorize");
        let exchange = CodeExchange::new(
            ClientId::new(CLIENT).unwrap(),
            REDIRECT,
            code,
            PkceVerifier::new(VERIFIER).unwrap(),
        );
        let tokens = engine.exchange(exchange).await.expect("exchange");
        let claims = decode::<Value>(tokens.id_token().unwrap(), &key, &validation)
            .unwrap()
            .claims;
        match nonce {
            Some(value) => assert_eq!(claims["nonce"], value),
            None => assert!(claims.get("nonce").is_none()),
        }
    }
}

#[tokio::test]
async fn adapter_enforces_exact_redirect_and_registered_client() {
    let engine = GuardedEngine::new(raw().await);
    for (client, redirect) in [
        (CLIENT, "http://127.0.0.1:8082/callback"),
        (CLIENT, "http://127.0.0.1:8080/other"),
        ("not-registered", REDIRECT),
    ] {
        let request = AuthorizationRequest::new(
            ClientId::new(client).unwrap(),
            redirect,
            SyntheticIdentity::new("synthetic-demo").unwrap(),
            challenge_for(VERIFIER),
        );
        assert_eq!(
            engine.authorize(request).await.unwrap_err(),
            EngineError::InvalidRequest
        );
    }
    assert!(sign_in(&engine, true).await.is_ok());
}

#[tokio::test]
async fn adapter_refuses_everything_outside_explicit_http_loopback() {
    let key = dev_key();
    for bad in [
        "https://id.example.com",
        "http://id.example.com:8081",
        "http://localhost:8081",
        "http://0.0.0.0:8081",
        "http://192.168.1.10:8081",
        "https://127.0.0.1:8081",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1.example.com:8081",
        "http://user@127.0.0.1:8081",
        "http://127.0.0.1:8081/?next=x",
        "http://127.0.0.1:8081/#x",
        "not a url",
        "",
    ] {
        for (issuer, redirect) in [(bad, REDIRECT), (ISSUER, bad)] {
            let result = AuthkestraEngine::new(issuer, &key, &[(CLIENT, redirect)]).await;
            assert_eq!(result.err(), Some(EngineError::InvalidRequest), "{bad:?}");
        }
    }
    let v6 = AuthkestraEngine::new(
        "http://[::1]:8081",
        &key,
        &[(CLIENT, "http://[::1]:8080/callback")],
    )
    .await;
    assert!(v6.is_ok());
}
