use forma::{
    ClientId, JourneyError, LocalClient, LoopbackRedirect, MockEid, MockEidOutcome,
    ProviderProgress, SyntheticExternalProvider,
};
use forma_sqlite::{DurableBinding, DurableJourney, DurableProgress, DurableStore, DurableTicket};
use std::{
    fs,
    future::Future,
    num::NonZeroU32,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    pin::pin,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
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

/// A fresh directory per test, removed afterwards.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("forma-sqlite-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("journeys.sqlite")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn client(id: &str, port: u16) -> LocalClient {
    LocalClient::new(
        ClientId::new(id).unwrap(),
        LoopbackRedirect::new(([127, 0, 0, 1], port).into(), "/callback").unwrap(),
    )
}

/// Time controlled by the test, in seconds since the epoch.
fn clock(seconds: &Arc<AtomicU64>) -> impl Fn() -> SystemTime + Send + Sync + 'static {
    let seconds = seconds.clone();
    move || UNIX_EPOCH + Duration::from_secs(seconds.load(Ordering::SeqCst))
}

fn journey<P>(provider: P, store: DurableStore, version: u32) -> DurableJourney<P>
where
    P: SyntheticExternalProvider<Checkpoint = u8>,
{
    DurableJourney::new(
        provider,
        client("demo", 4000),
        NonZeroU32::new(version).unwrap(),
        Duration::from_secs(60),
        store,
    )
    .unwrap()
}

fn mock(polls: u8) -> MockEid {
    MockEid::new(MockEidOutcome::Approve).after_pending_polls(polls)
}

fn waiting(progress: Result<DurableProgress, JourneyError>) -> DurableTicket {
    match progress {
        Ok(DurableProgress::Waiting(ticket)) => ticket,
        _ => panic!("expected a waiting journey"),
    }
}

#[test]
fn a_waiting_journey_completes_once_after_reopening() {
    let scratch = Scratch::new("reopen");
    let binding = DurableBinding::generate().unwrap();
    let first = journey(mock(1), DurableStore::open(scratch.file()).unwrap(), 1);
    let ticket = finish(first.start(&binding)).unwrap();
    drop(first);

    let second = journey(mock(1), DurableStore::open(scratch.file()).unwrap(), 1);
    let next = waiting(finish(second.resume(&ticket, &binding)));
    assert!(finish(second.resume(&ticket, &binding)).is_err());
    match finish(second.resume(&next, &binding)) {
        Ok(DurableProgress::Completed(identity)) => {
            assert_eq!(identity.subject(), MockEid::SUBJECT)
        }
        _ => panic!("expected completion"),
    }
    assert_eq!(
        finish(second.resume(&next, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
}

#[test]
fn another_process_can_resume() {
    const CHILD: &str = "FORMA_SQLITE_CHILD";
    if let Ok(input) = std::env::var(CHILD) {
        let mut lines = input.lines();
        let store = DurableStore::open(lines.next().unwrap()).unwrap();
        let ticket = DurableTicket::from_secret(lines.next().unwrap()).unwrap();
        let binding = DurableBinding::from_secret(lines.next().unwrap()).unwrap();
        let progress = finish(journey(mock(0), store, 1).resume(&ticket, &binding));
        assert!(matches!(progress, Ok(DurableProgress::Completed(_))));
        return;
    }
    let scratch = Scratch::new("process");
    let binding = DurableBinding::generate().unwrap();
    let journey = journey(mock(0), DurableStore::open(scratch.file()).unwrap(), 1);
    let ticket = finish(journey.start(&binding)).unwrap();
    let input = format!(
        "{}\n{}\n{}",
        scratch.file().display(),
        ticket.to_secret(),
        binding.to_secret()
    );
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "another_process_can_resume"])
        .env(CHILD, input)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        finish(journey.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
}

#[test]
fn wrong_binding_client_or_version_leaves_the_journey_usable() {
    let scratch = Scratch::new("binding");
    let store = DurableStore::open(scratch.file()).unwrap();
    let binding = DurableBinding::generate().unwrap();
    let owner = journey(mock(0), store.clone(), 1);
    let ticket = finish(owner.start(&binding)).unwrap();

    let stranger = DurableBinding::generate().unwrap();
    assert_eq!(
        finish(owner.resume(&ticket, &stranger)).err(),
        Some(JourneyError::BindingMismatch)
    );
    for other in [client("other", 4000), client("demo", 4001)] {
        let other = DurableJourney::new(
            mock(0),
            other,
            NonZeroU32::MIN,
            Duration::from_secs(60),
            store.clone(),
        )
        .unwrap();
        assert_eq!(
            other.cancel(&ticket, &binding).err(),
            Some(JourneyError::BindingMismatch)
        );
    }
    assert_eq!(
        finish(journey(mock(0), store, 2).resume(&ticket, &binding)).err(),
        Some(JourneyError::IncompatibleVersion)
    );
    assert!(finish(owner.resume(&ticket, &binding)).is_ok());
}

#[test]
fn a_deadline_survives_reopening() {
    let scratch = Scratch::new("expiry");
    let time = Arc::new(AtomicU64::new(1_000));
    let open = || DurableStore::open_with_clock(scratch.file(), clock(&time)).unwrap();
    let binding = DurableBinding::generate().unwrap();
    let ticket = finish(journey(mock(0), open(), 1).start(&binding)).unwrap();

    time.store(1_060, Ordering::SeqCst);
    assert_eq!(
        finish(journey(mock(0), open(), 1).resume(&ticket, &binding)).err(),
        Some(JourneyError::Expired)
    );
}

#[test]
fn a_clock_set_back_discards_waiting_journeys() {
    let scratch = Scratch::new("rollback");
    let time = Arc::new(AtomicU64::new(1_000));
    let store = DurableStore::open_with_clock(scratch.file(), clock(&time)).unwrap();
    let journey = journey(mock(0), store, 1);
    let binding = DurableBinding::generate().unwrap();
    let ticket = finish(journey.start(&binding)).unwrap();
    let tolerated = finish(journey.start(&binding)).unwrap();

    // A small correction keeps the journey.
    time.store(998, Ordering::SeqCst);
    assert!(finish(journey.resume(&tolerated, &binding)).is_ok());

    time.store(100, Ordering::SeqCst);
    assert_eq!(
        finish(journey.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
    // The store works again at once.
    let fresh = finish(journey.start(&binding)).unwrap();
    assert!(finish(journey.resume(&fresh, &binding)).is_ok());
}

#[test]
fn unusual_file_names_open_the_file_that_was_checked() {
    const CHILD: &str = "FORMA_SQLITE_NAMES";
    if std::env::var_os(CHILD).is_some() {
        for name in ["file:demo.sqlite", ":memory:"] {
            DurableStore::open(name).unwrap();
            assert!(fs::metadata(name).unwrap().len() > 0, "{name}");
        }
        assert_eq!(fs::metadata("demo.sqlite").unwrap().len(), 0);
        return;
    }
    let scratch = Scratch::new("names");
    let decoy = scratch.0.join("demo.sqlite");
    fs::write(&decoy, b"").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unusual_file_names_open_the_file_that_was_checked",
        ])
        .env(CHILD, "1")
        .current_dir(&scratch.0)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_timeout_below_one_millisecond_is_refused() {
    let scratch = Scratch::new("short");
    let result = DurableJourney::new(
        mock(0),
        client("demo", 4000),
        NonZeroU32::MIN,
        Duration::from_micros(500),
        DurableStore::open(scratch.file()).unwrap(),
    );
    assert_eq!(result.err(), Some(JourneyError::InvalidTimeout));
}

#[test]
fn cancellation_and_provider_failure_remove_the_journey() {
    let scratch = Scratch::new("cancel");
    let store = DurableStore::open(scratch.file()).unwrap();
    let binding = DurableBinding::generate().unwrap();
    let approving = journey(mock(0), store.clone(), 1);
    let ticket = finish(approving.start(&binding)).unwrap();
    approving.cancel(&ticket, &binding).unwrap();
    assert_eq!(
        finish(approving.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );

    let rejecting = journey(MockEid::new(MockEidOutcome::Reject), store, 1);
    let ticket = finish(rejecting.start(&binding)).unwrap();
    assert_eq!(
        finish(rejecting.resume(&ticket, &binding)).err(),
        Some(JourneyError::ProviderDenied)
    );
    assert_eq!(
        finish(rejecting.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
}

/// Counts polls and never answers, like a provider call cut off by a crash.
struct Hanging(Arc<AtomicUsize>);

impl SyntheticExternalProvider for Hanging {
    type Checkpoint = u8;

    async fn begin(&self, _: &LocalClient) -> Result<u8, JourneyError> {
        Ok(0)
    }

    async fn poll(&self, _: &LocalClient, _: &mut u8) -> Result<ProviderProgress, JourneyError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[test]
fn an_interrupted_attempt_cannot_be_repeated() {
    let scratch = Scratch::new("interrupted");
    let polls = Arc::new(AtomicUsize::new(0));
    let binding = DurableBinding::generate().unwrap();
    let store = DurableStore::open(scratch.file()).unwrap();
    let hanging = journey(Hanging(polls.clone()), store, 1);
    let ticket = finish(hanging.start(&binding)).unwrap();
    {
        let mut attempt = pin!(hanging.resume(&ticket, &binding));
        assert!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(
        finish(hanging.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
    assert_eq!(polls.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_resumes_complete_only_once() {
    let scratch = Scratch::new("concurrent");
    let binding = DurableBinding::generate().unwrap();
    let store = DurableStore::open(scratch.file()).unwrap();
    let ticket = finish(journey(mock(0), store, 1).start(&binding)).unwrap();
    let completed = std::thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let store = DurableStore::open(scratch.file()).unwrap();
                    finish(journey(mock(0), store, 1).resume(&ticket, &binding)).is_ok()
                })
            })
            .collect();
        attempts
            .into_iter()
            .filter_map(|attempt| attempt.join().unwrap().then_some(()))
            .count()
    });
    assert_eq!(completed, 1);
}

#[test]
fn pending_journeys_are_bounded() {
    let scratch = Scratch::new("capacity");
    let binding = DurableBinding::generate().unwrap();
    let journey = journey(mock(0), DurableStore::open(scratch.file()).unwrap(), 1);
    for _ in 0..128 {
        finish(journey.start(&binding)).unwrap();
    }
    assert_eq!(
        finish(journey.start(&binding)).err(),
        Some(JourneyError::Capacity)
    );
}

#[test]
fn the_file_is_private_and_holds_no_usable_secrets() {
    let scratch = Scratch::new("private");
    let binding = DurableBinding::generate().unwrap();
    let store = DurableStore::open(scratch.file()).unwrap();
    let ticket = finish(journey(mock(0), store, 1).start(&binding)).unwrap();
    let mode = fs::metadata(scratch.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let bytes = fs::read(scratch.file()).unwrap();
    for secret in [ticket.to_secret(), binding.to_secret()] {
        let raw: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&secret[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        for needle in [secret.as_bytes(), &raw] {
            assert!(!bytes.windows(needle.len()).any(|window| window == needle));
        }
    }

    fs::set_permissions(scratch.file(), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(DurableStore::open(scratch.file()).is_err());
}
