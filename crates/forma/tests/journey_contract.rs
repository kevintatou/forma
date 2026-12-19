use forma::{
    ClientId, JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, LocalClient,
    LoopbackRedirect, ProviderProgress, SyntheticExternalProvider, SyntheticIdentity,
    SyntheticJourney, SyntheticJourneyStore,
};
use std::{
    future::{Future, pending},
    num::NonZeroU32,
    pin::pin,
    sync::{
        Arc, Barrier,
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
        Poll::Pending => panic!("test fixture unexpectedly suspended"),
    }
}

fn client(id: &str, port: u16) -> LocalClient {
    LocalClient::new(
        ClientId::new(id).unwrap(),
        LoopbackRedirect::new(([127, 0, 0, 1], port).into(), "/callback").unwrap(),
    )
}

#[derive(Clone, Copy)]
enum Mode {
    WaitOnce,
    Complete,
    Deny,
    StartFailure,
    StartNever,
    Never,
}

#[derive(Clone)]
struct MockExternal {
    mode: Mode,
    begins: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}

impl MockExternal {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            begins: Arc::new(AtomicUsize::new(0)),
            polls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl SyntheticExternalProvider for MockExternal {
    type Checkpoint = u8;

    async fn begin(&self, _client: &LocalClient) -> Result<u8, JourneyError> {
        self.begins.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Mode::StartFailure => Err(JourneyError::ProviderFailure),
            Mode::StartNever => pending().await,
            _ => Ok(0),
        }
    }

    async fn poll(
        &self,
        _client: &LocalClient,
        checkpoint: &mut u8,
    ) -> Result<ProviderProgress, JourneyError> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            Mode::WaitOnce if *checkpoint == 0 => {
                *checkpoint += 1;
                Ok(ProviderProgress::Waiting)
            }
            Mode::Deny => Err(JourneyError::ProviderDenied),
            Mode::Never => pending().await,
            _ => Ok(ProviderProgress::Completed(
                SyntheticIdentity::new("mock-external-user")
                    .map_err(|_| JourneyError::ProviderFailure)?,
            )),
        }
    }
}

fn runtime(
    provider: MockExternal,
    client: LocalClient,
    version: u32,
    store: SyntheticJourneyStore<u8>,
) -> SyntheticJourney<MockExternal> {
    SyntheticJourney::new(
        provider,
        client,
        NonZeroU32::new(version).unwrap(),
        Duration::from_secs(60),
        store,
    )
    .unwrap()
}

fn waiting(result: JourneyProgress) -> JourneyTicket {
    match result {
        JourneyProgress::Waiting(ticket) => ticket,
        JourneyProgress::Completed(_) => panic!("expected waiting"),
    }
}

fn assert_completed(result: JourneyProgress) {
    match result {
        JourneyProgress::Completed(identity) => {
            assert_eq!(identity.subject(), "mock-external-user")
        }
        JourneyProgress::Waiting(_) => panic!("expected completion"),
    }
}

#[test]
fn pause_reconstruct_runtime_resume_and_complete_without_restarting_provider() {
    let provider = MockExternal::new(Mode::WaitOnce);
    let store = SyntheticJourneyStore::new();
    let client = client("demo", 8080);
    let binding = JourneyBinding::new();
    let first = runtime(provider.clone(), client.clone(), 1, store.clone());
    let ticket = finish(first.start(&binding)).unwrap();
    let next = waiting(finish(first.resume(&ticket, &binding)).unwrap());
    assert!(matches!(
        finish(first.resume(&ticket, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    drop(first);

    // In-process reconstruction, with the original state store retained.
    let second = runtime(provider.clone(), client, 1, store);
    assert_completed(finish(second.resume(&next, &binding)).unwrap());
    assert!(matches!(
        finish(second.resume(&next, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert_eq!(provider.begins.load(Ordering::SeqCst), 1);
    assert_eq!(provider.polls.load(Ordering::SeqCst), 2);
}

#[test]
fn wrong_binding_client_redirect_version_or_store_never_polls_provider() {
    let provider = MockExternal::new(Mode::Complete);
    let store = SyntheticJourneyStore::new();
    let binding = JourneyBinding::new();
    let other_binding = JourneyBinding::new();
    let first = runtime(provider.clone(), client("demo", 8080), 1, store.clone());
    let ticket = finish(first.start(&binding)).unwrap();
    assert!(matches!(
        finish(first.resume(&ticket, &other_binding)),
        Err(JourneyError::BindingMismatch)
    ));
    let other_client = runtime(provider.clone(), client("other", 8080), 1, store.clone());
    assert!(matches!(
        finish(other_client.resume(&ticket, &binding)),
        Err(JourneyError::BindingMismatch)
    ));
    let other_redirect = runtime(provider.clone(), client("demo", 9000), 1, store.clone());
    assert!(matches!(
        finish(other_redirect.resume(&ticket, &binding)),
        Err(JourneyError::BindingMismatch)
    ));
    let upgraded = runtime(provider.clone(), client("demo", 8080), 2, store);
    assert!(matches!(
        finish(upgraded.resume(&ticket, &binding)),
        Err(JourneyError::IncompatibleVersion)
    ));
    let other_store = runtime(
        provider.clone(),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    assert!(matches!(
        finish(other_store.resume(&ticket, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert_eq!(provider.polls.load(Ordering::SeqCst), 0);
    assert_completed(finish(first.resume(&ticket, &binding)).unwrap());
}

#[test]
fn cancellation_invalidates_checkpoint_without_polling() {
    let provider = MockExternal::new(Mode::Complete);
    let runtime = runtime(
        provider.clone(),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let binding = JourneyBinding::new();
    let ticket = finish(runtime.start(&binding)).unwrap();
    assert_eq!(
        runtime.cancel(&ticket, &JourneyBinding::new()),
        Err(JourneyError::BindingMismatch)
    );
    runtime.cancel(&ticket, &binding).unwrap();
    assert_eq!(
        runtime.cancel(&ticket, &binding),
        Err(JourneyError::UnknownCheckpoint)
    );
    assert!(matches!(
        finish(runtime.resume(&ticket, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert_eq!(provider.polls.load(Ordering::SeqCst), 0);
}

#[test]
fn expired_checkpoint_never_invokes_provider() {
    let provider = MockExternal::new(Mode::Complete);
    let runtime = SyntheticJourney::new(
        provider.clone(),
        client("demo", 8080),
        NonZeroU32::new(1).unwrap(),
        Duration::from_secs(1),
        SyntheticJourneyStore::new(),
    )
    .unwrap();
    let binding = JourneyBinding::new();
    let ticket = finish(runtime.start(&binding)).unwrap();
    std::thread::sleep(Duration::from_millis(1050));
    assert!(matches!(
        finish(runtime.resume(&ticket, &binding)),
        Err(JourneyError::Expired)
    ));
    assert_eq!(provider.polls.load(Ordering::SeqCst), 0);
}

#[test]
fn concurrent_resume_completes_at_most_once() {
    let provider = MockExternal::new(Mode::Complete);
    let runtime = runtime(
        provider.clone(),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let binding = JourneyBinding::new();
    let ticket = finish(runtime.start(&binding)).unwrap();
    let barrier = Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            finish(runtime.resume(&ticket, &binding))
        });
        let b = scope.spawn(|| {
            barrier.wait();
            finish(runtime.resume(&ticket, &binding))
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let results = [a, b];
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Ok(JourneyProgress::Completed(_))))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(JourneyError::UnknownCheckpoint)))
            .count(),
        1
    );
    assert_eq!(provider.polls.load(Ordering::SeqCst), 1);
}

#[test]
fn provider_denial_and_start_failure_fail_closed() {
    let binding = JourneyBinding::new();
    let denied = runtime(
        MockExternal::new(Mode::Deny),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let ticket = finish(denied.start(&binding)).unwrap();
    assert!(matches!(
        finish(denied.resume(&ticket, &binding)),
        Err(JourneyError::ProviderDenied)
    ));
    assert!(matches!(
        finish(denied.resume(&ticket, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    let failed = runtime(
        MockExternal::new(Mode::StartFailure),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    assert!(matches!(
        finish(failed.start(&binding)),
        Err(JourneyError::ProviderFailure)
    ));
}

#[test]
fn abandoned_in_flight_resume_cannot_be_replayed() {
    let provider = MockExternal::new(Mode::Never);
    let runtime = runtime(
        provider.clone(),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let binding = JourneyBinding::new();
    let ticket = finish(runtime.start(&binding)).unwrap();
    {
        let mut resume = pin!(runtime.resume(&ticket, &binding));
        assert!(matches!(
            resume
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
    }
    assert!(matches!(
        finish(runtime.resume(&ticket, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert_eq!(provider.polls.load(Ordering::SeqCst), 1);
}

#[test]
fn pending_store_is_bounded_and_invalid_timeouts_are_rejected() {
    for ttl in [Duration::ZERO, Duration::from_secs(601)] {
        assert!(matches!(
            SyntheticJourney::new(
                MockExternal::new(Mode::Complete),
                client("demo", 8080),
                NonZeroU32::new(1).unwrap(),
                ttl,
                SyntheticJourneyStore::new(),
            ),
            Err(JourneyError::InvalidTimeout)
        ));
    }
    let runtime = runtime(
        MockExternal::new(Mode::Complete),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let binding = JourneyBinding::new();
    let tickets: Vec<_> = (0..128)
        .map(|_| finish(runtime.start(&binding)).unwrap())
        .collect();
    assert!(matches!(
        finish(runtime.start(&binding)),
        Err(JourneyError::Capacity)
    ));
    runtime.cancel(&tickets[0], &binding).unwrap();
    assert!(finish(runtime.start(&binding)).is_ok());
}

#[test]
fn capacity_is_reserved_before_provider_start_and_released_after_drop() {
    let store = SyntheticJourneyStore::new();
    let provider = MockExternal::new(Mode::Complete);
    let normal = runtime(provider.clone(), client("demo", 8080), 1, store.clone());
    let slow = runtime(
        MockExternal::new(Mode::StartNever),
        client("demo", 8080),
        1,
        store,
    );
    let binding = JourneyBinding::new();
    let tickets: Vec<_> = (0..127)
        .map(|_| finish(normal.start(&binding)).unwrap())
        .collect();
    {
        let mut start = pin!(slow.start(&binding));
        assert!(matches!(
            start.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        assert!(matches!(
            finish(normal.start(&binding)),
            Err(JourneyError::Capacity)
        ));
        assert_eq!(provider.begins.load(Ordering::SeqCst), 127);
    }
    let final_ticket = finish(normal.start(&binding)).unwrap();
    normal.cancel(&final_ticket, &binding).unwrap();
    normal.cancel(&tickets[0], &binding).unwrap();
}

#[test]
fn in_flight_poll_retains_capacity_until_completion_or_drop() {
    let provider = MockExternal::new(Mode::Never);
    let journey = runtime(
        provider.clone(),
        client("demo", 8080),
        1,
        SyntheticJourneyStore::new(),
    );
    let binding = JourneyBinding::new();
    let tickets: Vec<_> = (0..128)
        .map(|_| finish(journey.start(&binding)).unwrap())
        .collect();
    {
        let mut resume = pin!(journey.resume(&tickets[0], &binding));
        assert!(matches!(
            resume
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        ));
        assert!(matches!(
            finish(journey.start(&binding)),
            Err(JourneyError::Capacity)
        ));
        assert_eq!(provider.begins.load(Ordering::SeqCst), 128);
    }
    assert!(matches!(
        finish(journey.resume(&tickets[0], &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    assert!(finish(journey.start(&binding)).is_ok());
}
