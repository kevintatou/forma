use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect,
    SyntheticAuthentication, SyntheticClaimEnrichment, SyntheticClaims, SyntheticContext,
    SyntheticIdentity,
};
use std::{
    future::{Future, ready},
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};

const CALLBACK: &str = "http://127.0.0.1:8080/callback";

struct Login(bool);

impl SyntheticAuthentication for Login {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(if self.0 {
            Err(LocalError::AuthenticationDenied)
        } else {
            SyntheticIdentity::new("synthetic-demo")
        })
    }
}

struct Enrichment {
    calls: AtomicUsize,
    deny: bool,
}

impl SyntheticClaimEnrichment for Enrichment {
    async fn enrich(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<SyntheticClaims, LocalError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(identity.subject(), "synthetic-demo");
        assert_eq!(context.client().id().as_str(), "demo");
        if self.deny {
            return Err(LocalError::EnrichmentDenied);
        }
        let mut claims = SyntheticClaims::new();
        claims.insert(
            ClaimTarget::AccessToken,
            "customer_id",
            ClaimValue::Text("synthetic-123".into()),
        )?;
        Ok(claims)
    }
}

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test fixture unexpectedly suspended"),
    }
}

fn fixture(denies: bool) -> (LocalApplication<Login>, ClientId) {
    let id = ClientId::new("demo").unwrap();
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    let mut app = LocalApplication::new(Login(denies));
    app.register(LocalClient::new(id.clone(), redirect))
        .unwrap();
    (app, id)
}

#[test]
fn targets_are_independent_and_duplicates_do_not_overwrite() {
    let mut claims = SyntheticClaims::new();
    let access = ClaimTarget::AccessToken;
    let id = ClaimTarget::IdToken;
    claims
        .insert(access, "customer_id", ClaimValue::Integer(1))
        .unwrap();
    assert_eq!(
        claims.insert(access, "customer_id", ClaimValue::Integer(2)),
        Err(LocalError::DuplicateClaim)
    );
    claims
        .insert(id, "customer_id", ClaimValue::Integer(3))
        .unwrap();
    assert_eq!(
        claims.get(access, "customer_id"),
        Some(&ClaimValue::Integer(1))
    );
    assert_eq!(claims.get(id, "customer_id"), Some(&ClaimValue::Integer(3)));
}

#[test]
fn protected_protocol_names_are_rejected_for_both_targets() {
    let mut claims = SyntheticClaims::new();
    for target in [ClaimTarget::AccessToken, ClaimTarget::IdToken] {
        for name in [
            "iss",
            "sub",
            "aud",
            "exp",
            "nonce",
            "scope",
            "acr",
            "cnf",
            "client_id",
            "authorization_details",
        ] {
            assert_eq!(
                claims.insert(target, name, ClaimValue::Boolean(true)),
                Err(LocalError::ProtectedClaim)
            );
            assert_eq!(claims.get(target, name), None);
        }
        for name in ["", "invalid name", "bad\nname"] {
            assert_eq!(
                claims.insert(target, name, ClaimValue::Boolean(true)),
                Err(LocalError::InvalidClaimName)
            );
        }
    }
}

#[test]
fn enrichment_receives_validated_local_identity_and_client() {
    let (app, id) = fixture(false);
    let enrichment = Enrichment {
        calls: AtomicUsize::new(0),
        deny: false,
    };
    let result = finish(app.authenticate_and_enrich_synthetic(&id, CALLBACK, &enrichment)).unwrap();
    assert_eq!(result.identity().subject(), "synthetic-demo");
    assert_eq!(
        result.claims().get(ClaimTarget::AccessToken, "customer_id"),
        Some(&ClaimValue::Text("synthetic-123".into()))
    );
    assert_eq!(
        result.claims().get(ClaimTarget::IdToken, "customer_id"),
        None
    );
    assert_eq!(enrichment.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn registration_or_authentication_failure_never_enriches() {
    let (app, id) = fixture(true);
    let enrichment = Enrichment {
        calls: AtomicUsize::new(0),
        deny: false,
    };
    assert!(matches!(
        finish(app.authenticate_and_enrich_synthetic(&id, CALLBACK, &enrichment)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert!(matches!(
        finish(app.authenticate_and_enrich_synthetic(&id, "wrong", &enrichment)),
        Err(LocalError::RedirectMismatch)
    ));
    assert_eq!(enrichment.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn failed_enrichment_returns_no_enriched_identity() {
    let (app, id) = fixture(false);
    let enrichment = Enrichment {
        calls: AtomicUsize::new(0),
        deny: true,
    };
    assert!(matches!(
        finish(app.authenticate_and_enrich_synthetic(&id, CALLBACK, &enrichment)),
        Err(LocalError::EnrichmentDenied)
    ));
    assert_eq!(enrichment.calls.load(Ordering::SeqCst), 1);
}
