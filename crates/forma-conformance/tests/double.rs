use forma::{
    AuthorizationRequest, Capability, ClientId, EngineError, GuardedEngine, PkceChallenge,
    ProtocolEngine, SyntheticIdentity,
};
use forma_conformance::{
    double::InMemoryEngine,
    suite::{self, challenge_for},
};
use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

#[test]
fn suite_passes_with_id_token_support() {
    let engine = GuardedEngine::new(InMemoryEngine::new(true));
    assert_eq!(block_on(suite::run(&engine)), Ok(()));
}

#[test]
fn suite_passes_and_fails_closed_without_id_token_support() {
    let engine = GuardedEngine::new(InMemoryEngine::new(false));
    assert_eq!(block_on(suite::run(&engine)), Ok(()));
}

/// An adapter that advertises nothing must be refused before it is called.
struct Silent;

impl ProtocolEngine for Silent {
    fn capabilities(&self) -> &[Capability] {
        &[]
    }

    fn authorize(
        &self,
        _: AuthorizationRequest,
    ) -> impl Future<Output = Result<forma::AuthorizationCode, EngineError>> + Send {
        panic!("guard must refuse before calling the engine");
        #[allow(unreachable_code)]
        std::future::ready(Err(EngineError::Failed))
    }

    fn exchange(
        &self,
        _: forma::CodeExchange,
    ) -> impl Future<Output = Result<forma::IssuedTokens, EngineError>> + Send {
        panic!("guard must refuse before calling the engine");
        #[allow(unreachable_code)]
        std::future::ready(Err(EngineError::Failed))
    }
}

#[test]
fn engine_without_capabilities_is_refused_before_delegation() {
    let engine = GuardedEngine::new(Silent);
    let request = AuthorizationRequest::new(
        ClientId::new("c").unwrap(),
        "http://127.0.0.1:1/cb",
        SyntheticIdentity::new("s").unwrap(),
        challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    );
    assert_eq!(
        block_on(engine.authorize(request)).unwrap_err(),
        EngineError::Unsupported(Capability::AuthorizationCode)
    );
}

#[test]
fn pkce_values_reject_malformed_input() {
    assert!(PkceChallenge::s256("short").is_err());
    assert!(forma::PkceVerifier::new("too-short").is_err());
    assert!(forma::PkceVerifier::new("a".repeat(129)).is_err());
}

#[test]
fn unchanged_app_signs_in_and_fails_closed_on_the_double() {
    use forma_conformance::app::{AppError, sign_in};
    let with_id = GuardedEngine::new(InMemoryEngine::new(true));
    assert!(
        block_on(sign_in(&with_id, true))
            .unwrap()
            .id_token()
            .is_some()
    );
    let without = GuardedEngine::new(InMemoryEngine::new(false));
    assert!(
        block_on(sign_in(&without, false))
            .unwrap()
            .id_token()
            .is_none()
    );
    assert_eq!(
        block_on(sign_in(&without, true)).unwrap_err(),
        AppError::Engine(EngineError::Unsupported(Capability::IdToken))
    );
}

#[test]
fn nonce_implies_an_id_token_and_validates_input() {
    use forma::Nonce;
    assert!(Nonce::new("").is_err());
    assert!(Nonce::new("has space").is_err());
    assert!(Nonce::new("x".repeat(257)).is_err());
    let without = GuardedEngine::new(InMemoryEngine::new(false));
    let request = AuthorizationRequest::new(
        ClientId::new("c").unwrap(),
        "http://127.0.0.1:1/cb",
        SyntheticIdentity::new("s").unwrap(),
        challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
    )
    .with_nonce(Nonce::new("n").unwrap());
    assert!(request.wants_id_token());
    assert_eq!(
        block_on(without.authorize(request)).unwrap_err(),
        EngineError::Unsupported(Capability::IdToken)
    );
}
