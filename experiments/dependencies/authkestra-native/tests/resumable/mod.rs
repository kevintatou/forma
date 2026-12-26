use super::*;
use forma::{JourneyError, SyntheticJourneyStore};
use forma_authkestra::wire::requests::{AuthorizationQuery, parse_token_form};
use support::resumable::{MockExternal, PendingGrant, Progress};

fn query(client: &str, redirect: &str) -> AuthorizationQuery {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client)
        .append_pair("redirect_uri", redirect)
        .append_pair("response_type", "code")
        .append_pair("scope", "openid profile")
        .append_pair("state", "synthetic-state")
        .append_pair("nonce", "synthetic-nonce")
        .append_pair("code_challenge", CHALLENGE)
        .append_pair("code_challenge_method", "S256")
        .finish();
    AuthorizationQuery::parse(encoded.as_bytes()).unwrap()
}

fn exchange_request(code: &str) -> forma::CodeExchange {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", CLIENT)
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("code", code)
        .append_pair("code_verifier", VERIFIER)
        .finish();
    parse_token_form(encoded.as_bytes()).unwrap()
}

#[tokio::test]
async fn pending_external_identity_never_dispatches_until_original_flow_completes() {
    let app = app(false);
    let engine = guarded_engine_at(&app, ISSUER, DemoGrantEnrichment).await;
    let mut pending = PendingGrant::begin(
        &app,
        query(CLIENT, REDIRECT),
        MockExternal { deny: false },
        SyntheticJourneyStore::new(),
    )
    .await
    .unwrap();
    let first = pending.ticket();
    assert!(matches!(
        pending.resume(&first, &engine).await,
        Ok(Progress::Waiting)
    ));
    assert!(matches!(
        pending.resume(&first, &engine).await,
        Err(JourneyError::UnknownCheckpoint)
    ));
    let next = pending.ticket();
    let Ok(Progress::Redirect(location)) = pending.resume(&next, &engine).await else {
        panic!("completed journey must reach the engine");
    };
    let url = Url::parse(&location).unwrap();
    assert_eq!(url.origin(), Url::parse(REDIRECT).unwrap().origin());
    assert_eq!(url.path(), "/callback");
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        params.get("state").map(String::as_str),
        Some("synthetic-state")
    );
    let code = params.get("code").expect("authorization code");
    let result = engine
        .exchange(exchange_request(code))
        .await
        .expect("original PKCE verifier");
    let public = engine.oidc_metadata().unwrap().signing_key;
    let key = DecodingKey::from_rsa_components(&public.modulus, &public.exponent).unwrap();
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[CLIENT]);
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
    validation.leeway = 0;
    let claims = decode::<Value>(result.id_token().unwrap(), &key, &validation)
        .unwrap()
        .claims;
    assert_eq!(claims["sub"], "mock-external-user");
    assert_eq!(claims["nonce"], "synthetic-nonce");
    assert!(matches!(
        pending.resume(&next, &engine).await,
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert!(engine.exchange(exchange_request(code)).await.is_err());
}

#[tokio::test]
async fn cancelled_denied_and_cross_transaction_journeys_do_not_dispatch() {
    let app = app(false);
    let engine = guarded_engine_at(&app, ISSUER, DemoGrantEnrichment).await;
    let checkpoints = SyntheticJourneyStore::new();
    let mut left = PendingGrant::begin(
        &app,
        query(CLIENT, REDIRECT),
        MockExternal { deny: false },
        checkpoints.clone(),
    )
    .await
    .unwrap();
    let mut right = PendingGrant::begin(
        &app,
        query(CLIENT, REDIRECT),
        MockExternal { deny: true },
        checkpoints,
    )
    .await
    .unwrap();
    let left_ticket = left.ticket();
    let right_ticket = right.ticket();
    assert!(matches!(
        left.resume(&right_ticket, &engine).await,
        Err(JourneyError::BindingMismatch)
    ));
    left.cancel().unwrap();
    assert!(matches!(
        left.resume(&left_ticket, &engine).await,
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert!(matches!(
        right.resume(&right_ticket, &engine).await,
        Err(JourneyError::ProviderDenied)
    ));
    assert!(matches!(
        right.resume(&right_ticket, &engine).await,
        Err(JourneyError::UnknownCheckpoint)
    ));
}

// The resume path is not a special case: it goes through the same
// Reservation/in_flight bounded store as every other journey operation,
// so a native journey resumed after an OIDC authorization request still
// respects MAX_PENDING (128 in crates/forma/src/journey.rs).
#[tokio::test]
async fn resuming_the_original_authorization_respects_journey_capacity() {
    let app = app(false);
    let engine = guarded_engine_at(&app, ISSUER, DemoGrantEnrichment).await;
    let checkpoints = SyntheticJourneyStore::new();
    let mut pending: Vec<PendingGrant> = Vec::new();
    for _ in 0..128 {
        pending.push(
            PendingGrant::begin(
                &app,
                query(CLIENT, REDIRECT),
                MockExternal { deny: false },
                checkpoints.clone(),
            )
            .await
            .unwrap(),
        );
    }
    // The store is at MAX_PENDING; a brand-new journey cannot start...
    assert!(matches!(
        PendingGrant::begin(
            &app,
            query(CLIENT, REDIRECT),
            MockExternal { deny: false },
            checkpoints.clone()
        )
        .await,
        Err(JourneyError::Capacity)
    ));
    // ...but resuming one of the already-admitted journeys is still
    // allowed: it releases its own slot before re-reserving it, so it
    // never needs headroom beyond the one slot it already holds.
    let ticket = pending[0].ticket();
    assert!(matches!(
        pending[0].resume(&ticket, &engine).await,
        Ok(Progress::Waiting)
    ));
}

#[tokio::test]
async fn invalid_local_registration_cannot_start_external_provider() {
    let app = app(false);
    let bad = query(CLIENT, "http://127.0.0.1:9999/callback");
    assert!(matches!(
        PendingGrant::begin(
            &app,
            bad,
            MockExternal { deny: false },
            SyntheticJourneyStore::new()
        )
        .await,
        Err(JourneyError::BindingMismatch)
    ));
    let bad = query("unregistered", REDIRECT);
    assert!(matches!(
        PendingGrant::begin(
            &app,
            bad,
            MockExternal { deny: false },
            SyntheticJourneyStore::new()
        )
        .await,
        Err(JourneyError::BindingMismatch)
    ));
}
