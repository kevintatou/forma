//! A representative Forma application, written only against Forma types.
//!
//! It never names an engine. Running this same code against several adapters
//! is the boundary proof for #30: if it compiles and behaves the same, no
//! engine-native type reached the application.

use crate::suite::{CLIENT, REDIRECT, challenge_for};
use forma::{
    AuthorizationRequest, ClientId, CodeExchange, EngineError, GuardedEngine, IssuedTokens,
    LocalApplication, LocalClient, LocalError, LoopbackRedirect, PkceVerifier, ProtocolEngine,
    SyntheticAuthentication, SyntheticContext, SyntheticIdentity,
};
use std::{
    fmt,
    future::{Future, ready},
    net::SocketAddr,
};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// Why the application's sign-in did not complete.
#[derive(Debug, Eq, PartialEq)]
pub enum AppError {
    Local(LocalError),
    Engine(EngineError),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(error) => error.fmt(f),
            Self::Engine(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AppError {}

struct DemoLogin;

impl SyntheticAuthentication for DemoLogin {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(SyntheticIdentity::new("synthetic-demo"))
    }
}

/// Sign the demo user in through whichever engine is supplied.
pub async fn sign_in<E: ProtocolEngine>(
    engine: &GuardedEngine<E>,
    want_id_token: bool,
) -> Result<IssuedTokens, AppError> {
    let address: SocketAddr = "127.0.0.1:8080".parse().expect("fixed address");
    let redirect = LoopbackRedirect::new(address, "/callback").map_err(AppError::Local)?;
    debug_assert_eq!(redirect.as_str(), REDIRECT);
    let client_id = ClientId::new(CLIENT).map_err(AppError::Local)?;
    let mut app = LocalApplication::new(DemoLogin);
    app.register(LocalClient::new(client_id.clone(), redirect))
        .map_err(AppError::Local)?;

    let subject = app
        .authenticate_synthetic(&client_id, REDIRECT)
        .await
        .map_err(AppError::Local)?;
    let mut request = AuthorizationRequest::new(
        client_id.clone(),
        REDIRECT,
        subject,
        challenge_for(VERIFIER),
    );
    if want_id_token {
        request = request.with_id_token();
    }
    let code = engine.authorize(request).await.map_err(AppError::Engine)?;
    let verifier = PkceVerifier::new(VERIFIER).map_err(AppError::Engine)?;
    engine
        .exchange(CodeExchange::new(client_id, REDIRECT, code, verifier))
        .await
        .map_err(AppError::Engine)
}
