use forma::{
    ClientId, ExtensionBudget, ExtensionCapabilities, ExtensionError, ExtensionStop,
    LocalApplication, LocalClient, LocalError, LoopbackRedirect, SyntheticAuthentication,
    SyntheticContext, SyntheticExtension, SyntheticExtensionCheck, SyntheticExtensionContext,
    SyntheticFlow, SyntheticIdentity, execute_synthetic_extension,
};
use std::{
    future::{Future, pending, poll_fn, ready},
    pin::pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture unexpectedly pending"),
    }
}

fn budget() -> ExtensionBudget {
    ExtensionBudget::new(Duration::from_secs(30)).unwrap()
}

fn client() -> ClientId {
    ClientId::new("web").unwrap()
}

fn identity() -> SyntheticIdentity {
    SyntheticIdentity::new("synthetic-demo").unwrap()
}

struct ReadBoth;

impl SyntheticExtension for ReadBoth {
    fn execute(
        &self,
        context: SyntheticExtensionContext<'_>,
    ) -> impl Future<Output = Result<(), ExtensionError>> + Send {
        // Deliberately ignore errors to prove the runtime latches denial.
        if let Ok(client) = context.client_id() {
            assert_eq!(client.as_str(), "web");
        }
        if let Ok(identity) = context.identity() {
            assert_eq!(identity.subject(), "synthetic-demo");
        }
        ready(Ok(()))
    }
}

#[test]
fn unauthorized_capability_is_latched_and_invocation_local() {
    let client = client();
    let identity = identity();
    let only_client = ExtensionCapabilities::none().with_client_id();
    for permissions in [ExtensionCapabilities::none(), only_client] {
        assert_eq!(
            finish(execute_synthetic_extension(
                &ReadBoth,
                &client,
                &identity,
                permissions,
                budget(),
                |_| pending(),
            )),
            Err(ExtensionError::CapabilityDenied)
        );
    }
    assert_eq!(
        finish(execute_synthetic_extension(
            &ReadBoth,
            &client,
            &identity,
            only_client.with_identity(),
            budget(),
            |_| pending(),
        )),
        Ok(())
    );
}

struct Count<'a>(&'a AtomicUsize);

impl SyntheticExtension for Count<'_> {
    fn execute(
        &self,
        _context: SyntheticExtensionContext<'_>,
    ) -> impl Future<Output = Result<(), ExtensionError>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        ready(Ok(()))
    }
}

#[test]
fn preexisting_stop_never_invokes_extension() {
    let calls = AtomicUsize::new(0);
    let client = client();
    let identity = identity();
    for (stop, error) in [
        (ExtensionStop::Cancelled, ExtensionError::Cancelled),
        (ExtensionStop::Deadline, ExtensionError::DeadlineExceeded),
    ] {
        assert_eq!(
            finish(execute_synthetic_extension(
                &Count(&calls),
                &client,
                &identity,
                ExtensionCapabilities::none(),
                budget(),
                |_| ready(stop),
            )),
            Err(error)
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

struct CompleteWhileStopped<'a>(&'a AtomicBool);

impl SyntheticExtension for CompleteWhileStopped<'_> {
    fn execute(
        &self,
        _context: SyntheticExtensionContext<'_>,
    ) -> impl Future<Output = Result<(), ExtensionError>> + Send {
        self.0.store(true, Ordering::SeqCst);
        ready(Ok(()))
    }
}

#[test]
fn stop_observed_during_poll_overrides_success() {
    let client = client();
    let identity = identity();
    for (stop, error) in [
        (ExtensionStop::Cancelled, ExtensionError::Cancelled),
        (ExtensionStop::Deadline, ExtensionError::DeadlineExceeded),
    ] {
        let stopped = AtomicBool::new(false);
        assert_eq!(
            finish(execute_synthetic_extension(
                &CompleteWhileStopped(&stopped),
                &client,
                &identity,
                ExtensionCapabilities::none(),
                budget(),
                |_| poll_fn(|_| {
                    if stopped.load(Ordering::SeqCst) {
                        Poll::Ready(stop)
                    } else {
                        Poll::Pending
                    }
                }),
            )),
            Err(error)
        );
    }
}

struct Dropped<'a>(&'a AtomicBool);

impl Drop for Dropped<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct Waiting<'a>(&'a AtomicBool);

impl SyntheticExtension for Waiting<'_> {
    async fn execute(&self, _context: SyntheticExtensionContext<'_>) -> Result<(), ExtensionError> {
        let _drop = Dropped(self.0);
        pending().await
    }
}

#[test]
fn cancelled_pending_extension_is_dropped() {
    let client = client();
    let identity = identity();
    let stopped = AtomicBool::new(false);
    let dropped = AtomicBool::new(false);
    let waiting = Waiting(&dropped);
    let future = execute_synthetic_extension(
        &waiting,
        &client,
        &identity,
        ExtensionCapabilities::none(),
        budget(),
        |_| {
            poll_fn(|_| {
                if stopped.load(Ordering::SeqCst) {
                    Poll::Ready(ExtensionStop::Cancelled)
                } else {
                    Poll::Pending
                }
            })
        },
    );
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    assert_eq!(future.as_mut().poll(&mut context), Poll::Pending);
    assert!(!dropped.load(Ordering::SeqCst));
    stopped.store(true, Ordering::SeqCst);
    assert_eq!(
        future.as_mut().poll(&mut context),
        Poll::Ready(Err(ExtensionError::Cancelled))
    );
    assert!(dropped.load(Ordering::SeqCst));
}

struct Login;

impl SyntheticAuthentication for Login {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(SyntheticIdentity::new("synthetic-demo"))
    }
}

struct Rejected;

impl SyntheticExtension for Rejected {
    fn execute(
        &self,
        _context: SyntheticExtensionContext<'_>,
    ) -> impl Future<Output = Result<(), ExtensionError>> + Send {
        ready(Err(ExtensionError::Rejected))
    }
}

#[test]
fn required_extension_failure_stops_identity_return() {
    let calls = AtomicUsize::new(0);
    let check = SyntheticExtensionCheck::new(
        Rejected,
        ExtensionCapabilities::none(),
        budget(),
        |_: Instant| pending::<ExtensionStop>(),
    );
    let later = SyntheticExtensionCheck::new(
        Count(&calls),
        ExtensionCapabilities::none(),
        budget(),
        |_: Instant| pending::<ExtensionStop>(),
    );
    let client = client();
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    let flow = SyntheticFlow::new(Login).then(check).then(later);
    let mut app = LocalApplication::new(flow);
    app.register(LocalClient::new(client.clone(), redirect.clone()))
        .unwrap();
    assert!(matches!(
        finish(app.authenticate_synthetic(&client, redirect.as_str())),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn invalid_budget_is_rejected() {
    for duration in [Duration::ZERO, Duration::from_secs(31)] {
        assert!(matches!(
            ExtensionBudget::new(duration),
            Err(ExtensionError::InvalidBudget)
        ));
    }
}

struct Packaged<const V: u32>;

impl<const V: u32> SyntheticExtension for Packaged<V> {
    async fn execute(&self, _: SyntheticExtensionContext<'_>) -> Result<(), ExtensionError> {
        Ok(())
    }
}

impl<const V: u32> forma::PackagedExtension for Packaged<V> {
    const CONTRACT_VERSION: u32 = V;
}

fn package<const V: u32>() -> Result<(), forma::IncompatibleContract> {
    SyntheticExtensionCheck::packaged(
        Packaged::<V>,
        ExtensionCapabilities::none(),
        budget(),
        |_: std::time::Instant| std::future::pending::<ExtensionStop>(),
    )
    .map(|_| ())
}

#[test]
fn packaged_extension_must_target_this_contract() {
    const CURRENT: u32 = forma::EXTENSION_CONTRACT_VERSION;
    assert_eq!(package::<CURRENT>(), Ok(()));
    for declared in [0, CURRENT + 1] {
        let result = match declared {
            0 => package::<0>(),
            _ => package::<{ CURRENT + 1 }>(),
        };
        assert_eq!(result, Err(forma::IncompatibleContract { declared }));
    }
}
