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

mod enrichment {
    use super::*;
    use forma::{
        ClaimTarget, ClaimValue, LocalClient, LocalError, LocalScope, LoopbackRedirect, Nonce,
        SyntheticClaims, SyntheticGrantContext, SyntheticGrantEnrichment,
    };
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    fn local(profile: bool) -> LocalClient {
        let client = LocalClient::new(
            ClientId::new(CLIENT).unwrap(),
            LoopbackRedirect::new("127.0.0.1:8080".parse().unwrap(), "/callback").unwrap(),
        );
        if profile {
            client.with_profile()
        } else {
            client
        }
    }

    fn request(client: &str, profile: bool) -> AuthorizationRequest {
        let request = AuthorizationRequest::new(
            ClientId::new(client).unwrap(),
            REDIRECT,
            SyntheticIdentity::new("synthetic-demo").unwrap(),
            challenge_for(VERIFIER),
        )
        .with_nonce(Nonce::new("enriched-nonce").unwrap());
        if profile {
            request.with_profile_scope()
        } else {
            request
        }
    }

    fn exchange(code: forma::AuthorizationCode, client: &str, verifier: &str) -> CodeExchange {
        CodeExchange::new(
            ClientId::new(client).unwrap(),
            REDIRECT,
            code,
            PkceVerifier::new(verifier).unwrap(),
        )
    }

    fn verify(engine: &AuthkestraEngine, token: &str) -> Value {
        let (n, e) = engine.public_jwk().unwrap();
        let key = DecodingKey::from_rsa_components(&n, &e).unwrap();
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[CLIENT]);
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.leeway = 0;
        decode::<Value>(token, &key, &validation).unwrap().claims
    }

    struct Membership(Arc<AtomicUsize>);

    impl SyntheticGrantEnrichment for Membership {
        async fn enrich_grant(
            &self,
            context: SyntheticGrantContext<'_>,
        ) -> Result<SyntheticClaims, LocalError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            assert_eq!(context.client().id().as_str(), CLIENT);
            assert_eq!(context.identity().subject(), "synthetic-demo");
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

    #[tokio::test]
    async fn signed_claims_are_distinct_and_bound_to_the_actual_grant() {
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = AuthkestraEngine::new_with_enrichment(
            ISSUER,
            &dev_key(),
            &local(true),
            Membership(Arc::clone(&calls)),
        )
        .await
        .unwrap();

        // Incorrect client or verifier must never run the provider.
        assert_eq!(
            engine
                .authorize(request(OTHER_CLIENT, true))
                .await
                .unwrap_err(),
            EngineError::InvalidRequest
        );
        for (client, verifier) in [
            (OTHER_CLIENT, VERIFIER),
            (CLIENT, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ] {
            let code = engine.authorize(request(CLIENT, true)).await.unwrap();
            assert_eq!(
                engine
                    .exchange(exchange(code, client, verifier))
                    .await
                    .unwrap_err(),
                EngineError::InvalidGrant
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        for profile in [false, true] {
            let code = engine.authorize(request(CLIENT, profile)).await.unwrap();
            let grant = exchange(code, CLIENT, VERIFIER);
            let tokens = engine.exchange(grant.clone()).await.unwrap();
            let access = verify(&engine, tokens.access_token());
            let id = verify(&engine, tokens.id_token().unwrap());
            assert_eq!(id["nonce"], "enriched-nonce");
            assert_eq!(id["sub"], "synthetic-demo");
            assert!(id.get("membership").is_none());
            assert!(access.get("display_tier").is_none());
            if profile {
                assert_eq!(access["membership"], "gold");
                assert_eq!(id["display_tier"], "gold");
            } else {
                assert!(access.get("membership").is_none());
                assert!(id.get("display_tier").is_none());
            }
            assert_eq!(
                engine.exchange(grant).await.unwrap_err(),
                EngineError::InvalidGrant
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn registration_without_profile_refuses_profile_and_unenriched_oauth() {
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = AuthkestraEngine::new_with_enrichment(
            ISSUER,
            &dev_key(),
            &local(false),
            Membership(Arc::clone(&calls)),
        )
        .await
        .unwrap();
        assert_eq!(
            engine.oidc_metadata().unwrap().scopes_supported,
            [LocalScope::OpenId]
        );
        assert_eq!(
            engine.authorize(request(CLIENT, true)).await.unwrap_err(),
            EngineError::InvalidRequest
        );
        let oauth = AuthorizationRequest::new(
            ClientId::new(CLIENT).unwrap(),
            REDIRECT,
            SyntheticIdentity::new("synthetic-demo").unwrap(),
            challenge_for(VERIFIER),
        );
        assert_eq!(
            engine.authorize(oauth).await.unwrap_err(),
            EngineError::InvalidRequest
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let code = engine.authorize(request(CLIENT, false)).await.unwrap();
        let tokens = engine
            .exchange(exchange(code, CLIENT, VERIFIER))
            .await
            .unwrap();
        assert!(
            verify(&engine, tokens.access_token())
                .get("membership")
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
            _: SyntheticGrantContext<'_>,
        ) -> Result<SyntheticClaims, LocalError> {
            let mut claims = SyntheticClaims::new();
            match self {
                Self::Failure => return Err(LocalError::EnrichmentDenied),
                Self::Protected => {
                    claims.insert(ClaimTarget::IdToken, "iss", ClaimValue::Text("bad".into()))?;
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
    async fn required_enrichment_failure_refuses_tokens_and_retry() {
        let key = dev_key();
        for (provider, profile) in [
            (BadProvider::Failure, true),
            (BadProvider::Protected, true),
            (BadProvider::WrongTarget, true),
            (BadProvider::MissingScope, false),
            (BadProvider::Oversize, true),
            (BadProvider::Timeout, true),
        ] {
            let engine =
                AuthkestraEngine::new_with_enrichment(ISSUER, &key, &local(true), provider)
                    .await
                    .unwrap();
            let code = engine.authorize(request(CLIENT, profile)).await.unwrap();
            let grant = exchange(code, CLIENT, VERIFIER);
            assert_eq!(
                engine.exchange(grant.clone()).await.unwrap_err(),
                EngineError::InvalidGrant
            );
            assert_eq!(
                engine.exchange(grant).await.unwrap_err(),
                EngineError::InvalidGrant
            );
        }
    }
}

#[tokio::test]
async fn oidc_wire_documents_describe_and_verify_the_actual_signed_tokens() {
    use forma::{LocalScope, Nonce};
    use forma_authkestra::wire::{discovery_document, jwks_document, token_document};
    use jsonwebtoken::decode_header;
    use serde_json::json;

    let engine = GuardedEngine::new(raw().await);
    let metadata = engine.oidc_metadata().unwrap();
    let discovery = discovery_document(&metadata);
    assert_eq!(
        discovery,
        json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
            "jwks_uri": format!("{ISSUER}/jwks.json"),
            "scopes_supported": ["openid", "profile"],
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"]
        })
    );

    let jwks = jwks_document(&metadata);
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["alg"], "RS256");
    assert_eq!(key["use"], "sig");
    assert_eq!(key.as_object().unwrap().len(), 6);
    let decoder =
        DecodingKey::from_rsa_components(key["n"].as_str().unwrap(), key["e"].as_str().unwrap())
            .unwrap();

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp", "iat"]);
    validation.leeway = 0;

    // Explicit profile, openid only, and the existing plain OAuth path must
    // use actual engine-returned response scopes, never the requested scope
    // or an inferred expiry.
    for (profile, oidc, expected_scopes) in [
        (true, true, vec![LocalScope::OpenId, LocalScope::Profile]),
        (false, true, vec![LocalScope::OpenId]),
        (false, false, vec![LocalScope::Profile]),
    ] {
        let mut request = AuthorizationRequest::new(
            ClientId::new(CLIENT).unwrap(),
            REDIRECT,
            SyntheticIdentity::new("synthetic-demo").unwrap(),
            challenge_for(VERIFIER),
        );
        if oidc {
            request = request.with_nonce(Nonce::new("wire-nonce").unwrap());
        }
        if profile {
            request = request.with_profile_scope();
        }
        let code = engine.authorize(request).await.unwrap();
        let tokens = engine
            .exchange(CodeExchange::new(
                ClientId::new(CLIENT).unwrap(),
                REDIRECT,
                code,
                PkceVerifier::new(VERIFIER).unwrap(),
            ))
            .await
            .unwrap();
        let response = token_document(&tokens).unwrap();
        assert_eq!(response["token_type"], "Bearer");
        assert_eq!(response["expires_in"], 300);
        assert!(response.get("refresh_token").is_none());
        assert_eq!(
            tokens.bearer_metadata().unwrap().granted_scopes(),
            expected_scopes.as_slice()
        );
        let access = response["access_token"].as_str().unwrap();
        assert_eq!(
            decode_header(access).unwrap().kid.as_deref(),
            key["kid"].as_str()
        );
        let claims = decode::<Value>(access, &decoder, &validation)
            .unwrap()
            .claims;
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            response["expires_in"].as_u64().unwrap()
        );
        assert_eq!(claims["scope"], response["scope"]);
        if oidc {
            let id = response["id_token"].as_str().unwrap();
            let header = decode_header(id).unwrap();
            assert_eq!(header.alg, Algorithm::RS256);
            assert_eq!(header.kid.as_deref(), key["kid"].as_str());
            let claims = decode::<Value>(id, &decoder, &validation).unwrap().claims;
            assert_eq!(claims["nonce"], "wire-nonce");
            let mut wrong_audience = validation.clone();
            wrong_audience.set_audience(&[OTHER_CLIENT]);
            assert!(decode::<Value>(id, &decoder, &wrong_audience).is_err());
            let mut wrong_issuer = validation.clone();
            wrong_issuer.set_issuer(&["http://127.0.0.1:8082"]);
            assert!(decode::<Value>(id, &decoder, &wrong_issuer).is_err());

            // Change only the signature, keeping the claims and header intact.
            let (signed, signature) = id.rsplit_once('.').unwrap();
            let first = if signature.starts_with('A') { 'B' } else { 'A' };
            let altered = format!("{signed}.{first}{}", &signature[1..]);
            assert!(decode::<Value>(&altered, &decoder, &validation).is_err());
            assert_eq!(claims["sub"], "synthetic-demo");
        } else {
            assert!(response.get("id_token").is_none());
        }
    }

    assert_eq!(
        token_document(&forma::IssuedTokens::new("opaque", None)),
        Err(EngineError::Failed)
    );
}

#[tokio::test]
async fn metadata_rejects_noncanonical_or_unmounted_issuer_paths() {
    let key = dev_key();
    for issuer in [
        "http://127.0.0.1:8081/",
        "http://127.0.0.1:8081/tenant",
        "http://127.1:8081",
        "http://127.0.0.1:08081",
    ] {
        let result = AuthkestraEngine::new(issuer, &key, &[(CLIENT, REDIRECT)]).await;
        assert_eq!(result.err(), Some(EngineError::InvalidRequest), "{issuer}");
    }
    assert_eq!(
        AuthkestraEngine::new(ISSUER, &key, &[]).await.err(),
        Some(EngineError::InvalidRequest)
    );
}
