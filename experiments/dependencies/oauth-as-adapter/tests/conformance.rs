use forma::{
    AuthorizationRequest, Capability, ClientId, CodeExchange, EngineError, GuardedEngine,
    PkceVerifier, ProtocolEngine, SyntheticIdentity,
};
use forma_adapter_oauth_as::OAuthAsEngine;
use forma_conformance::{
    app::{AppError, sign_in},
    suite::{self, CLIENT, OTHER_CLIENT, REDIRECT},
};

async fn engine() -> GuardedEngine<OAuthAsEngine> {
    let inner = OAuthAsEngine::new(&[(CLIENT, REDIRECT), (OTHER_CLIENT, REDIRECT)])
        .await
        .expect("register clients");
    GuardedEngine::new(inner)
}

#[tokio::test]
async fn shared_conformance_suite_passes_on_oauth_as() {
    assert_eq!(suite::run(&engine().await).await, Ok(()));
}

#[tokio::test]
async fn unchanged_app_signs_in() {
    let tokens = sign_in(&engine().await, false).await.expect("sign in");
    assert!(!tokens.access_token().is_empty());
    assert!(tokens.id_token().is_none());
}

#[tokio::test]
async fn issued_token_is_verified_by_the_engine_independently() {
    // Drive the raw adapter, then ask oauth-as itself whether the token is
    // active for the right subject and client, without going through Forma.
    let raw = OAuthAsEngine::new(&[(CLIENT, REDIRECT)])
        .await
        .expect("register");
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let request = AuthorizationRequest::new(
        ClientId::new(CLIENT).unwrap(),
        REDIRECT,
        SyntheticIdentity::new("synthetic-demo").unwrap(),
        suite::challenge_for(verifier),
    );
    let code = raw.authorize(request).await.expect("authorize");
    let exchange = CodeExchange::new(
        ClientId::new(CLIENT).unwrap(),
        REDIRECT,
        code,
        PkceVerifier::new(verifier).unwrap(),
    );
    let tokens = raw.exchange(exchange).await.expect("exchange");
    let active = raw
        .server()
        .introspect(tokens.access_token())
        .await
        .expect("introspection")
        .expect("token is active");
    assert_eq!(active.subject.as_deref(), Some("synthetic-demo"));
    assert_eq!(active.client_id.as_str(), CLIENT);
}

#[tokio::test]
async fn unchanged_app_fails_closed_when_id_token_is_wanted() {
    let error = sign_in(&engine().await, true).await.unwrap_err();
    assert_eq!(
        error,
        AppError::Engine(EngineError::Unsupported(Capability::IdToken))
    );
}
