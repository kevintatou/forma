use forma::{
    ClientId, EquivalentAlternative, JourneyBinding, JourneyError, JourneyProgress, JourneyTicket,
    LocalApplication, LocalClient, LocalError, LoopbackRedirect, MockEid, MockEidOutcome,
    SyntheticAuthentication, SyntheticClock, SyntheticContext, SyntheticIdentity, SyntheticJourney,
    SyntheticJourneyStore,
};
use std::{
    future::Future,
    num::NonZeroU32,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("mock unexpectedly suspended"),
    }
}

fn journey(provider: MockEid, clock: &SyntheticClock) -> SyntheticJourney<MockEid> {
    let client = LocalClient::new(
        ClientId::new("demo").unwrap(),
        LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap(),
    );
    SyntheticJourney::new(
        provider,
        client,
        NonZeroU32::MIN,
        Duration::from_secs(60),
        SyntheticJourneyStore::with_clock(clock.clone()),
    )
    .unwrap()
}

fn waiting(progress: Result<JourneyProgress, JourneyError>) -> JourneyTicket {
    match progress {
        Ok(JourneyProgress::Waiting(ticket)) => ticket,
        _ => panic!("expected waiting"),
    }
}

#[test]
fn mock_approval_waits_the_scripted_number_of_polls() {
    let journey = journey(
        MockEid::new(MockEidOutcome::Approve).after_pending_polls(2),
        &SyntheticClock::new(),
    );
    let binding = JourneyBinding::new();
    let ticket = finish(journey.start(&binding)).unwrap();
    let ticket = waiting(finish(journey.resume(&ticket, &binding)));
    let ticket = waiting(finish(journey.resume(&ticket, &binding)));
    match finish(journey.resume(&ticket, &binding)) {
        Ok(JourneyProgress::Completed(identity)) => {
            assert_eq!(identity.subject(), MockEid::SUBJECT)
        }
        _ => panic!("expected completion"),
    }
}

#[test]
fn mock_rejection_and_failures_never_return_identity() {
    let binding = JourneyBinding::new();
    for (outcome, expected) in [
        (MockEidOutcome::Reject, JourneyError::ProviderDenied),
        (MockEidOutcome::Fail, JourneyError::ProviderFailure),
    ] {
        let journey = journey(MockEid::new(outcome), &SyntheticClock::new());
        let ticket = finish(journey.start(&binding)).unwrap();
        assert_eq!(
            finish(journey.resume(&ticket, &binding)).err(),
            Some(expected)
        );
    }
    let unavailable = journey(
        MockEid::new(MockEidOutcome::Unavailable),
        &SyntheticClock::new(),
    );
    assert_eq!(
        finish(unavailable.start(&binding)).err(),
        Some(JourneyError::ProviderFailure)
    );
}

#[test]
fn advanced_clock_expires_a_waiting_journey_deterministically() {
    for _ in 0..2 {
        let clock = SyntheticClock::new();
        let journey = journey(
            MockEid::new(MockEidOutcome::Approve).after_pending_polls(5),
            &clock,
        );
        let binding = JourneyBinding::new();
        let ticket = finish(journey.start(&binding)).unwrap();
        clock.advance(Duration::from_secs(59));
        let ticket = waiting(finish(journey.resume(&ticket, &binding)));
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            finish(journey.resume(&ticket, &binding)).err(),
            Some(JourneyError::Expired)
        );
    }
}

#[test]
fn extreme_clock_advance_expires_instead_of_wrapping() {
    let clock = SyntheticClock::new();
    let journey = journey(MockEid::new(MockEidOutcome::Approve), &clock);
    let binding = JourneyBinding::new();
    let ticket = finish(journey.start(&binding)).unwrap();
    clock.advance(Duration::MAX);
    clock.advance(Duration::MAX);
    assert_eq!(
        finish(journey.resume(&ticket, &binding)).err(),
        Some(JourneyError::Expired)
    );
}

struct Passkey(Arc<AtomicUsize>);

impl SyntheticAuthentication for Passkey {
    async fn authenticate(&self, _: SyntheticContext<'_>) -> Result<SyntheticIdentity, LocalError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        SyntheticIdentity::new("synthetic-alternative")
    }
}

fn alternative_attempt(error: JourneyError, redirect: &str) -> (Result<(), LocalError>, usize) {
    let calls = Arc::new(AtomicUsize::new(0));
    let id = ClientId::new("demo").unwrap();
    let mut app = LocalApplication::new(Passkey(Arc::default()));
    app.register(LocalClient::new(
        id.clone(),
        LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap(),
    ))
    .unwrap();
    let alternative = EquivalentAlternative::declare_equally_strong(Passkey(calls.clone()));
    let result =
        finish(app.authenticate_equivalent_alternative(error, &alternative, &id, redirect))
            .map(|_| ());
    (result, calls.load(Ordering::SeqCst))
}

const CALLBACK: &str = "http://127.0.0.1:8080/callback";

#[test]
fn outage_or_timeout_permits_the_declared_alternative() {
    for error in [JourneyError::ProviderFailure, JourneyError::Expired] {
        assert_eq!(alternative_attempt(error, CALLBACK), (Ok(()), 1));
    }
}

#[test]
fn rejection_and_other_errors_never_reach_the_alternative() {
    for error in [
        JourneyError::ProviderDenied,
        JourneyError::InvalidTimeout,
        JourneyError::UnknownCheckpoint,
        JourneyError::BindingMismatch,
        JourneyError::IncompatibleVersion,
        JourneyError::Capacity,
        JourneyError::StateUnavailable,
    ] {
        assert_eq!(
            alternative_attempt(error, CALLBACK),
            (Err(LocalError::AuthenticationDenied), 0)
        );
    }
}

#[test]
fn alternative_still_requires_the_registered_redirect() {
    assert_eq!(
        alternative_attempt(JourneyError::Expired, "http://127.0.0.1:9/callback"),
        (Err(LocalError::RedirectMismatch), 0)
    );
}
