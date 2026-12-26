//! Legacy engine-level controls, retained as tests only. The HTTP host never
//! routes through these helpers, including the adjustable expiry fixture.
use super::{CLIENT, DemoGrantEnrichment};
use authkestra_engine::{
    auth::state::Identity,
    store::{KvStore, memory::MemoryStore},
    token::TokenManager,
};
use authkestra_op::{
    ClientRegistration, GrantType, OpConfig, OpStore,
    handlers::{AuthorizeOutcome, AuthorizeRequest, handle_authorize},
    store::{CompositeOpStore, PreSignClaims, PreSignClaimsError, PreSignHook},
};
use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LocalScope,
    SyntheticAuthentication, SyntheticClaims, SyntheticGrantContext, SyntheticGrantEnrichment,
    SyntheticIdentity,
};
use std::{collections::HashMap, process::Command, sync::Arc, time::Duration};

// Experiment-only policy: one registered synthetic client, explicit profile
// scope, target-specific allowlist, bounded text payloads and deadline.
fn project(
    claims: &SyntheticClaims,
    scopes: &[LocalScope],
) -> Result<PreSignClaims, PreSignClaimsError> {
    let mut result = PreSignClaims::default();
    for (target, allowed, output) in [
        (ClaimTarget::AccessToken, "membership", &mut result.access),
        (ClaimTarget::IdToken, "display_tier", &mut result.id),
    ] {
        for (name, value) in claims.iter(target) {
            let ClaimValue::Text(value) = value else {
                return Err(PreSignClaimsError);
            };
            if name != allowed
                || !scopes.contains(&LocalScope::Profile)
                || value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(PreSignClaimsError);
            }
            output.insert(name.into(), serde_json::Value::String(value.clone()));
        }
    }
    Ok(result)
}

fn grant_hook<E: SyntheticGrantEnrichment + 'static>(
    client: LocalClient,
    provider: E,
) -> PreSignHook {
    let provider = Arc::new(provider);
    Arc::new(move |subject, client_id, granted_scope| {
        let client = client.clone();
        let provider = Arc::clone(&provider);
        Box::pin(async move {
            if client.id().as_str() != client_id {
                return Err(PreSignClaimsError);
            }
            let identity = SyntheticIdentity::new(subject).map_err(|_| PreSignClaimsError)?;
            let scopes = granted_scope
                .split_ascii_whitespace()
                .map(|scope| match scope {
                    "openid" => Ok(LocalScope::OpenId),
                    "profile" => Ok(LocalScope::Profile),
                    _ => Err(PreSignClaimsError),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let context = SyntheticGrantContext::from_adapter(&client, &identity, &scopes)
                .map_err(|_| PreSignClaimsError)?;
            let proposed = tokio::time::timeout(
                Duration::from_millis(500),
                provider.enrich_grant(context),
            )
            .await
            .map_err(|_| PreSignClaimsError)?
            .map_err(|_| PreSignClaimsError)?;
            project(&proposed, &scopes)
        })
    })
}

pub(crate) async fn engine_at<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    issuer: &str,
) -> (OpConfig, Box<dyn OpStore>, TokenManager) {
    engine_at_with_provider(app, issuer, DemoGrantEnrichment).await
}

pub(crate) async fn engine_at_with_provider<
    A: SyntheticAuthentication,
    E: SyntheticGrantEnrichment + 'static,
>(
    app: &LocalApplication<A>,
    issuer: &str,
    provider: E,
) -> (OpConfig, Box<dyn OpStore>, TokenManager) {
    let local = app.client(&ClientId::new(CLIENT).unwrap()).unwrap();
    let clients = MemoryStore::<ClientRegistration>::new();
    #[allow(deprecated)]
    let registration = ClientRegistration {
        client_id: local.id().as_str().into(),
        client_secret_hash: None,
        redirect_uris: vec![local.redirect().as_str().into()],
        grant_types: vec![GrantType::AuthorizationCode],
        scopes: local
            .scopes()
            .iter()
            .map(|scope| scope.as_str().into())
            .collect(),
        require_pkce: true,
        allowed_audiences: vec![],
        token_endpoint_auth_method: None,
        jwks: None,
    };
    clients
        .set(CLIENT, registration, Duration::from_secs(3600))
        .await
        .unwrap();
    let store = CompositeOpStore::new(
        clients,
        MemoryStore::<authkestra_op::code::AuthorizationCode>::new(),
        MemoryStore::<authkestra_op::refresh::RefreshToken>::new(),
        MemoryStore::<authkestra_op::device::DeviceCodeSession>::new(),
    )
    .with_pre_sign_hook(grant_hook(local.clone(), provider));
    let config = OpConfig {
        issuer: issuer.into(),
        scopes_supported: vec!["openid".into(), "profile".into()],
        response_types_supported: vec!["code".into()],
        grant_types_supported: vec!["authorization_code".into()],
        id_token_signing_alg: "RS256".into(),
        authorization_code_ttl_secs: 60,
        access_token_ttl_secs: 300,
        device_code_ttl_secs: 600,
        token_exchange_enabled: false,
    };
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("OpenSSL available");
    assert!(key.status.success());
    let tokens = TokenManager::new_asymmetric(
        &key.stdout,
        Some(issuer.into()),
        Some("ephemeral-key".into()),
    )
    .expect("fixture key");
    (config, Box::new(store), tokens)
}

// Never converts caller-supplied identity directly into an engine assertion.
// The identity can only come from the registered, successful synthetic flow.
pub(crate) async fn authorize<A: SyntheticAuthentication>(
    app: &LocalApplication<A>,
    req: AuthorizeRequest,
    config: &OpConfig,
    store: &mut dyn OpStore,
) -> Result<AuthorizeOutcome, LocalError> {
    let id = ClientId::new(req.client_id.clone())?;
    let user = app
        .authenticate_synthetic_observed(&id, &req.redirect_uri, None)
        .await?;
    let identity = Identity {
        provider_id: "forma-synthetic".into(),
        external_id: user.subject().into(),
        email: None,
        username: None,
        attributes: HashMap::new(),
    };
    Ok(handle_authorize(req, identity, config, store).await)
}
