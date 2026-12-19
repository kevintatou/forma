use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect,
    SyntheticAuthentication, SyntheticClaimEnrichment, SyntheticClaimPipeline, SyntheticClaims,
    SyntheticContext, SyntheticIdentity,
};
use std::{
    future::{Future, ready},
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

struct Login;

impl SyntheticAuthentication for Login {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(SyntheticIdentity::new("synthetic-demo"))
    }
}

struct Enricher<'a> {
    log: &'a Mutex<Vec<&'static str>>,
    name: &'static str,
    target: ClaimTarget,
    claim: &'static str,
    fail: bool,
}

impl SyntheticClaimEnrichment for Enricher<'_> {
    async fn enrich(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<SyntheticClaims, LocalError> {
        assert_eq!(context.client().id().as_str(), "demo");
        assert_eq!(identity.subject(), "synthetic-demo");
        self.log.lock().unwrap().push(self.name);
        if self.fail {
            return Err(LocalError::EnrichmentDenied);
        }
        let mut claims = SyntheticClaims::new();
        claims.insert(self.target, self.claim, ClaimValue::Text(self.name.into()))?;
        Ok(claims)
    }
}

fn immediate<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test fixture unexpectedly suspended"),
    }
}

fn application() -> (LocalApplication<Login>, ClientId, LoopbackRedirect) {
    let id = ClientId::new("demo").unwrap();
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    let mut app = LocalApplication::new(Login);
    app.register(LocalClient::new(id.clone(), redirect.clone()))
        .unwrap();
    (app, id, redirect)
}

fn component<'a>(
    log: &'a Mutex<Vec<&'static str>>,
    name: &'static str,
    target: ClaimTarget,
    claim: &'static str,
) -> Enricher<'a> {
    Enricher {
        log,
        name,
        target,
        claim,
        fail: false,
    }
}

#[test]
fn composes_in_order_and_keeps_targets_independent() {
    let (app, id, redirect) = application();
    let log = Mutex::new(Vec::new());
    let pipeline =
        SyntheticClaimPipeline::new(component(&log, "roles", ClaimTarget::AccessToken, "roles"))
            .then(component(
                &log,
                "membership",
                ClaimTarget::AccessToken,
                "tier",
            ))
            .then(component(&log, "display", ClaimTarget::IdToken, "roles"));

    let result =
        immediate(app.authenticate_and_enrich_synthetic(&id, redirect.as_str(), &pipeline))
            .unwrap();
    assert_eq!(*log.lock().unwrap(), ["roles", "membership", "display"]);
    assert_eq!(
        result.claims().get(ClaimTarget::AccessToken, "roles"),
        Some(&ClaimValue::Text("roles".into()))
    );
    assert_eq!(
        result.claims().get(ClaimTarget::AccessToken, "tier"),
        Some(&ClaimValue::Text("membership".into()))
    );
    assert_eq!(
        result.claims().get(ClaimTarget::IdToken, "roles"),
        Some(&ClaimValue::Text("display".into()))
    );
}

#[test]
fn duplicate_names_fail_closed_and_stop_later_components() {
    let (app, id, redirect) = application();
    let log = Mutex::new(Vec::new());
    let pipeline =
        SyntheticClaimPipeline::new(component(&log, "first", ClaimTarget::AccessToken, "roles"))
            .then(component(&log, "second", ClaimTarget::AccessToken, "roles"))
            .then(component(&log, "never", ClaimTarget::IdToken, "tier"));
    assert!(matches!(
        immediate(app.authenticate_and_enrich_synthetic(&id, redirect.as_str(), &pipeline)),
        Err(LocalError::DuplicateClaim)
    ));
    assert_eq!(*log.lock().unwrap(), ["first", "second"]);
}

#[test]
fn required_failure_and_protected_claims_stop_composition() {
    let (app, id, redirect) = application();
    let log = Mutex::new(Vec::new());
    let mut failing = component(&log, "fail", ClaimTarget::IdToken, "tier");
    failing.fail = true;
    let pipeline = SyntheticClaimPipeline::new(failing).then(component(
        &log,
        "never",
        ClaimTarget::IdToken,
        "roles",
    ));
    assert!(matches!(
        immediate(app.authenticate_and_enrich_synthetic(&id, redirect.as_str(), &pipeline)),
        Err(LocalError::EnrichmentDenied)
    ));
    assert_eq!(*log.lock().unwrap(), ["fail"]);

    log.lock().unwrap().clear();
    let pipeline =
        SyntheticClaimPipeline::new(component(&log, "protected", ClaimTarget::IdToken, "iss"))
            .then(component(&log, "never", ClaimTarget::IdToken, "roles"));
    assert!(matches!(
        immediate(app.authenticate_and_enrich_synthetic(&id, redirect.as_str(), &pipeline)),
        Err(LocalError::ProtectedClaim)
    ));
    assert_eq!(*log.lock().unwrap(), ["protected"]);
}

#[test]
fn rejected_registration_never_invokes_an_enricher() {
    let (app, id, _) = application();
    let log = Mutex::new(Vec::new());
    let pipeline =
        SyntheticClaimPipeline::new(component(&log, "never", ClaimTarget::IdToken, "roles"));
    assert!(matches!(
        immediate(app.authenticate_and_enrich_synthetic(
            &id,
            "http://127.0.0.1:8081/callback",
            &pipeline
        )),
        Err(LocalError::RedirectMismatch)
    ));
    assert!(log.lock().unwrap().is_empty());
}
