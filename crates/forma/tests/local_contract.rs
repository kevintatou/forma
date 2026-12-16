use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LocalScope, LoopbackRedirect,
    SyntheticAuthentication, SyntheticContext, SyntheticIdentity,
};
use std::{
    future::{Future, ready},
    net::SocketAddr,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

const CALLBACK: &str = "http://127.0.0.1:8080/callback";

struct MockLogin {
    calls: Arc<AtomicUsize>,
    deny: bool,
}

impl SyntheticAuthentication for MockLogin {
    fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(context.client().id().as_str(), "demo");
        ready(if self.deny {
            Err(LocalError::AuthenticationDenied)
        } else {
            SyntheticIdentity::new("synthetic-demo")
        })
    }
}

// These fixtures are immediately ready; no executor or busy-loop is provided.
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

fn id(value: &str) -> ClientId {
    ClientId::new(value).unwrap()
}

fn client(port: u16) -> LocalClient {
    LocalClient::new(
        id("demo"),
        LoopbackRedirect::new(SocketAddr::from(([127, 0, 0, 1], port)), "/callback").unwrap(),
    )
}

fn fixture(deny: bool) -> (LocalApplication<MockLogin>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut app = LocalApplication::new(MockLogin {
        calls: calls.clone(),
        deny,
    });
    app.register(client(8080)).unwrap();
    (app, calls)
}

#[test]
fn explicit_registration_uses_local_defaults_and_allows_profile() {
    let (mut app, _) = fixture(false);
    assert_eq!(
        app.client(&id("demo")).unwrap().scopes(),
        &[LocalScope::OpenId]
    );
    let other = LocalClient::new(id("other"), client(8081).redirect().clone())
        .with_profile()
        .with_profile();
    app.register(other).unwrap();
    assert_eq!(
        app.client(&id("other")).unwrap().scopes(),
        &[LocalScope::OpenId, LocalScope::Profile]
    );
}

#[test]
fn duplicate_registration_preserves_existing_callback() {
    let (mut app, _) = fixture(false);
    assert_eq!(app.register(client(8081)), Err(LocalError::DuplicateClient));
    assert_eq!(
        app.client(&id("demo")).unwrap().redirect().as_str(),
        CALLBACK
    );
}

#[test]
fn unsupported_client_identifiers_are_rejected() {
    for invalid in ["", " ", "a/b", "ümlaut", "a\n"] {
        assert_eq!(ClientId::new(invalid), Err(LocalError::InvalidClientId));
    }
    assert_eq!(
        ClientId::new("a".repeat(129)),
        Err(LocalError::InvalidClientId)
    );
}

#[test]
fn callback_construction_accepts_only_narrow_loopback_shape() {
    let address = SocketAddr::from(([127, 0, 0, 1], 8080));
    assert_eq!(
        LoopbackRedirect::new(address, "/callback")
            .unwrap()
            .as_str(),
        CALLBACK
    );
    assert_eq!(
        LoopbackRedirect::new("[::1]:8080".parse().unwrap(), "/callback")
            .unwrap()
            .as_str(),
        "http://[::1]:8080/callback"
    );
    for path in [
        "",
        "/",
        "//other",
        "/../callback",
        "/a/./b",
        "/callback?x=1",
        "/callback#x",
        "/%2e",
        "/a\\b",
        "callback",
    ] {
        assert_eq!(
            LoopbackRedirect::new(address, path),
            Err(LocalError::InvalidRedirect)
        );
    }
    for value in ["0.0.0.0:8080", "192.0.2.1:8080", "127.0.0.1:0", "[::]:8080"] {
        assert_eq!(
            LoopbackRedirect::new(value.parse().unwrap(), "/callback"),
            Err(LocalError::InvalidRedirect)
        );
    }
}

#[test]
fn valid_request_invokes_developer_component() {
    let (app, calls) = fixture(false);
    let response = finish(app.authenticate_synthetic(&id("demo"), CALLBACK)).unwrap();
    assert_eq!(response.subject(), "synthetic-demo");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn unknown_client_and_redirect_mismatch_never_invoke_component() {
    let (app, calls) = fixture(false);
    let response = finish(app.authenticate_synthetic(&id("unknown"), CALLBACK));
    assert!(matches!(response, Err(LocalError::UnknownClient)));
    for redirect in [
        "http://127.0.0.1:9999/callback",
        "http://localhost:8080/callback",
        "http://127.0.0.1:8080/callback?x=1",
        "http://127.0.0.1:8080/callback/",
        "https://127.0.0.1:8080/callback",
    ] {
        let response = finish(app.authenticate_synthetic(&id("demo"), redirect));
        assert!(matches!(response, Err(LocalError::RedirectMismatch)));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn developer_denial_is_not_converted_to_identity() {
    let (app, calls) = fixture(true);
    let response = finish(app.authenticate_synthetic(&id("demo"), CALLBACK));
    assert!(matches!(response, Err(LocalError::AuthenticationDenied)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn blank_or_control_subject_is_rejected() {
    for value in ["", " ", "synthetic\nuser"] {
        assert!(matches!(
            SyntheticIdentity::new(value),
            Err(LocalError::InvalidSubject)
        ));
    }
}
