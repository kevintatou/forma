use forma::{
    ClientId, JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, LocalClient,
    LoopbackRedirect, MockEid, MockEidOutcome, SyntheticClock, SyntheticJourney,
    SyntheticJourneyStore,
};
use std::{
    future::Future,
    num::NonZeroU32,
    pin::pin,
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
