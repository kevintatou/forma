//! The shared cases. Each returns `Err(description)` on the first failure.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use forma::{
    AuthorizationRequest, Capability, ClientId, CodeExchange, EngineError, GuardedEngine, Nonce,
    PkceChallenge, PkceVerifier, ProtocolEngine, SyntheticIdentity,
};
use sha2::{Digest, Sha256};

pub const CLIENT: &str = "conformance-client";
pub const OTHER_CLIENT: &str = "someone-else";
pub const REDIRECT: &str = "http://127.0.0.1:8080/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

type Check = Result<(), String>;

fn client() -> ClientId {
    ClientId::new(CLIENT).expect("fixed client id is valid")
}

fn verifier(value: &str) -> PkceVerifier {
    PkceVerifier::new(value).expect("fixed verifier is valid")
}

/// S256 challenge for a verifier, computed with an audited SHA-256 library.
pub fn challenge_for(verifier: &str) -> PkceChallenge {
    let digest = Sha256::digest(verifier.as_bytes());
    PkceChallenge::s256(URL_SAFE_NO_PAD.encode(digest)).expect("S256 digest is 43 characters")
}

fn request(id_token: bool) -> AuthorizationRequest {
    let subject = SyntheticIdentity::new("synthetic-subject").expect("valid subject");
    let request = AuthorizationRequest::new(client(), REDIRECT, subject, challenge_for(VERIFIER));
    if id_token {
        request.with_id_token()
    } else {
        request
    }
}

fn expect_err<T>(result: Result<T, EngineError>, expected: EngineError, case: &str) -> Check {
    match result {
        Err(error) if error == expected => Ok(()),
        Err(error) => Err(format!("{case}: expected {expected:?}, got {error:?}")),
        Ok(_) => Err(format!("{case}: expected {expected:?}, got success")),
    }
}

/// Run every case. Cases needing capabilities the engine lacks assert that
/// the request fails closed instead of being skipped.
pub async fn run<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    happy_path(engine).await?;
    wrong_verifier(engine).await?;
    replay(engine).await?;
    unknown_code(engine).await?;
    redirect_mismatch(engine).await?;
    wrong_client(engine).await?;
    id_token(engine).await?;
    nonce(engine).await?;
    profile_scope(engine).await?;
    oidc_metadata(engine)
}

async fn happy_path<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = engine
        .authorize(request(false))
        .await
        .map_err(|e| format!("happy path authorize: {e}"))?;
    let tokens = engine
        .exchange(CodeExchange::new(
            client(),
            REDIRECT,
            code,
            verifier(VERIFIER),
        ))
        .await
        .map_err(|e| format!("happy path exchange: {e}"))?;
    if tokens.access_token().is_empty() {
        return Err("happy path: empty access token".into());
    }
    if tokens.id_token().is_some() {
        return Err("happy path: ID token issued without being requested".into());
    }
    Ok(())
}

async fn wrong_verifier<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = engine
        .authorize(request(false))
        .await
        .map_err(|e| e.to_string())?;
    let wrong = verifier("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let result = engine
        .exchange(CodeExchange::new(client(), REDIRECT, code, wrong))
        .await;
    expect_err(result, EngineError::InvalidGrant, "incorrect verifier")
}

async fn replay<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = engine
        .authorize(request(false))
        .await
        .map_err(|e| e.to_string())?;
    let first = CodeExchange::new(client(), REDIRECT, code.clone(), verifier(VERIFIER));
    engine
        .exchange(first)
        .await
        .map_err(|e| format!("replay setup: {e}"))?;
    let again = CodeExchange::new(client(), REDIRECT, code, verifier(VERIFIER));
    expect_err(
        engine.exchange(again).await,
        EngineError::InvalidGrant,
        "code replay",
    )
}

async fn unknown_code<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = forma::AuthorizationCode::new("not-issued-by-this-engine")
        .expect("valid opaque code syntax");
    let exchange = CodeExchange::new(client(), REDIRECT, code, verifier(VERIFIER));
    expect_err(
        engine.exchange(exchange).await,
        EngineError::InvalidGrant,
        "unknown code",
    )
}

async fn redirect_mismatch<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = engine
        .authorize(request(false))
        .await
        .map_err(|e| e.to_string())?;
    let other = "http://127.0.0.1:8080/other";
    let result = engine
        .exchange(CodeExchange::new(client(), other, code, verifier(VERIFIER)))
        .await;
    expect_err(result, EngineError::InvalidGrant, "redirect mismatch")
}

async fn wrong_client<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let code = engine
        .authorize(request(false))
        .await
        .map_err(|e| e.to_string())?;
    let other = ClientId::new(OTHER_CLIENT).expect("valid client id");
    let result = engine
        .exchange(CodeExchange::new(other, REDIRECT, code, verifier(VERIFIER)))
        .await;
    expect_err(result, EngineError::InvalidGrant, "client mismatch")
}

async fn id_token<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    if !engine.supports(Capability::IdToken) {
        return expect_err(
            engine.authorize(request(true)).await,
            EngineError::Unsupported(Capability::IdToken),
            "unsupported ID token must fail closed",
        );
    }
    let code = engine
        .authorize(request(true))
        .await
        .map_err(|e| format!("ID token authorize: {e}"))?;
    let tokens = engine
        .exchange(CodeExchange::new(
            client(),
            REDIRECT,
            code,
            verifier(VERIFIER),
        ))
        .await
        .map_err(|e| format!("ID token exchange: {e}"))?;
    match tokens.id_token() {
        Some(token) if !token.is_empty() => Ok(()),
        _ => Err("ID token requested and advertised but not issued".into()),
    }
}

fn nonce_request() -> AuthorizationRequest {
    request(false).with_nonce(Nonce::new("conformance-nonce").expect("valid nonce"))
}

/// A nonce implies an ID token: engines without one must refuse it, engines
/// with one must still issue it. Binding the nonce into the token is checked
/// by each adapter's own independent verifier, since tokens are opaque here.
async fn nonce<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    if !engine.supports(Capability::IdToken) {
        return expect_err(
            engine.authorize(nonce_request()).await,
            EngineError::Unsupported(Capability::IdToken),
            "nonce without ID token support must fail closed",
        );
    }
    let code = engine
        .authorize(nonce_request())
        .await
        .map_err(|e| format!("nonce authorize: {e}"))?;
    let tokens = engine
        .exchange(CodeExchange::new(
            client(),
            REDIRECT,
            code.clone(),
            verifier(VERIFIER),
        ))
        .await
        .map_err(|e| format!("nonce exchange: {e}"))?;
    if tokens.id_token().is_none() {
        return Err("nonce requested but no ID token issued".into());
    }
    let again = CodeExchange::new(client(), REDIRECT, code, verifier(VERIFIER));
    expect_err(
        engine.exchange(again).await,
        EngineError::InvalidGrant,
        "nonce-bound code replay",
    )
}

async fn profile_scope<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    let request = request(false).with_profile_scope();
    if !engine.supports(Capability::IdToken) {
        return expect_err(
            engine.authorize(request).await,
            EngineError::Unsupported(Capability::IdToken),
            "profile without ID token support must fail closed",
        );
    }
    if !engine.supports(Capability::OidcProfile) {
        return expect_err(
            engine.authorize(request).await,
            EngineError::Unsupported(Capability::OidcProfile),
            "unsupported OIDC profile scope must fail closed",
        );
    }
    let code = engine
        .authorize(request)
        .await
        .map_err(|e| format!("profile authorize: {e}"))?;
    let tokens = engine
        .exchange(CodeExchange::new(
            client(),
            REDIRECT,
            code,
            verifier(VERIFIER),
        ))
        .await
        .map_err(|e| format!("profile exchange: {e}"))?;
    if tokens.id_token().is_none() {
        return Err("profile scope requested but no ID token issued".into());
    }
    Ok(())
}

fn oidc_metadata<E: ProtocolEngine>(engine: &GuardedEngine<E>) -> Check {
    if !engine.supports(Capability::OidcMetadata) {
        return expect_err(
            engine.oidc_metadata(),
            EngineError::Unsupported(Capability::OidcMetadata),
            "unsupported OIDC metadata must fail closed",
        );
    }
    let metadata = engine.oidc_metadata().map_err(|e| e.to_string())?;
    if metadata.issuer.is_empty()
        || metadata.authorization_endpoint.is_empty()
        || metadata.token_endpoint.is_empty()
        || metadata.jwks_uri.is_empty()
        || !metadata
            .scopes_supported
            .contains(&forma::LocalScope::OpenId)
        || metadata.signing_key.kid.is_empty()
        || metadata.signing_key.modulus.is_empty()
        || metadata.signing_key.exponent.is_empty()
    {
        return Err("advertised OIDC metadata is incomplete".into());
    }
    Ok(())
}
