use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect, SyntheticAuthentication,
    SyntheticCheck, SyntheticContext, SyntheticFlow, SyntheticIdentity,
};
use std::{
    future::{Future, ready},
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

const CALLBACK: &str = "http://127.0.0.1:8080/callback";
type Trace = Arc<Mutex<Vec<(&'static str, String)>>>;

struct Login {
    trace: Trace,
    deny: bool,
}

impl SyntheticAuthentication for Login {
    fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        self.trace
            .lock()
            .unwrap()
            .push(("login", context.client().id().as_str().to_owned()));
        ready(if self.deny {
            Err(LocalError::AuthenticationDenied)
        } else {
            SyntheticIdentity::new("synthetic-demo")
        })
    }
}

struct Check {
    trace: Trace,
    name: &'static str,
    deny: bool,
}

impl SyntheticCheck for Check {
    fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send {
        assert_eq!(identity.subject(), "synthetic-demo");
        self.trace
            .lock()
            .unwrap()
            .push((self.name, context.client().id().as_str().to_owned()));
        ready(if self.deny {
            Err(LocalError::AuthenticationDenied)
        } else {
            Ok(())
        })
    }
}

// All fixtures are immediately ready; this helper is not a runtime.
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

fn fixture(
    login_denies: bool,
    first_check_denies: bool,
    second_check_denies: bool,
) -> (LocalApplication<impl SyntheticAuthentication>, Trace) {
    let trace = Trace::default();
    let flow = SyntheticFlow::new(Login {
        trace: trace.clone(),
        deny: login_denies,
    })
    .then(Check {
        trace: trace.clone(),
        name: "risk",
        deny: first_check_denies,
    })
    .then(Check {
        trace: trace.clone(),
        name: "confirmation",
        deny: second_check_denies,
    });
    let mut app = LocalApplication::new(flow);
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    app.register(LocalClient::new(id("web"), redirect.clone()))
        .unwrap();
    app.register(LocalClient::new(id("mobile"), redirect))
        .unwrap();
    (app, trace)
}

#[test]
fn required_checks_run_in_order_and_preserve_identity_across_clients() {
    let (app, trace) = fixture(false, false, false);
    for client in ["web", "mobile"] {
        let identity = finish(app.authenticate_synthetic(&id(client), CALLBACK)).unwrap();
        assert_eq!(identity.subject(), "synthetic-demo");
    }
    assert_eq!(
        *trace.lock().unwrap(),
        [
            ("login", "web".to_owned()),
            ("risk", "web".to_owned()),
            ("confirmation", "web".to_owned()),
            ("login", "mobile".to_owned()),
            ("risk", "mobile".to_owned()),
            ("confirmation", "mobile".to_owned()),
        ]
    );
}

#[test]
fn failed_initial_authentication_never_runs_checks() {
    let (app, trace) = fixture(true, false, false);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), CALLBACK)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(*trace.lock().unwrap(), [("login", "web".to_owned())]);
}

#[test]
fn failed_first_check_stops_composition_without_returning_identity() {
    let (app, trace) = fixture(false, true, false);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), CALLBACK)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(
        *trace.lock().unwrap(),
        [("login", "web".to_owned()), ("risk", "web".to_owned())]
    );
}

#[test]
fn failed_final_check_does_not_return_identity() {
    let (app, trace) = fixture(false, false, true);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), CALLBACK)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(trace.lock().unwrap().len(), 3);
}

#[test]
fn registration_checks_precede_the_entire_flow() {
    let (app, trace) = fixture(false, false, false);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("unknown"), CALLBACK)),
        Err(LocalError::UnknownClient)
    ));
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), "http://127.0.0.1:9999/callback")),
        Err(LocalError::RedirectMismatch)
    ));
    assert!(trace.lock().unwrap().is_empty());
}

fn conditional_fixture(
    decision_error: bool,
    check_denies: bool,
) -> (LocalApplication<impl SyntheticAuthentication>, Trace) {
    let trace = Trace::default();
    let decisions = trace.clone();
    let flow = SyntheticFlow::new(Login {
        trace: trace.clone(),
        deny: false,
    })
    .then_if(
        move |context, _identity| {
            let client = context.client().id().as_str();
            decisions
                .lock()
                .unwrap()
                .push(("decision", client.to_owned()));
            if decision_error {
                Err(LocalError::AuthenticationDenied)
            } else {
                Ok(client == "web")
            }
        },
        Check {
            trace: trace.clone(),
            name: "step-up",
            deny: check_denies,
        },
    )
    .then(Check {
        trace: trace.clone(),
        name: "final",
        deny: false,
    });
    let mut app = LocalApplication::new(flow);
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    app.register(LocalClient::new(id("web"), redirect.clone()))
        .unwrap();
    app.register(LocalClient::new(id("mobile"), redirect))
        .unwrap();
    (app, trace)
}

#[test]
fn conditional_checks_are_explicit_and_evaluated_once_per_request() {
    let (app, trace) = conditional_fixture(false, false);
    for client in ["web", "mobile"] {
        let identity = finish(app.authenticate_synthetic(&id(client), CALLBACK)).unwrap();
        assert_eq!(identity.subject(), "synthetic-demo");
    }
    assert_eq!(
        *trace.lock().unwrap(),
        [
            ("login", "web".to_owned()),
            ("decision", "web".to_owned()),
            ("step-up", "web".to_owned()),
            ("final", "web".to_owned()),
            ("login", "mobile".to_owned()),
            ("decision", "mobile".to_owned()),
            ("final", "mobile".to_owned()),
        ]
    );
}

#[test]
fn conditional_decision_failure_stops_the_flow() {
    let (app, trace) = conditional_fixture(true, false);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), CALLBACK)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(
        *trace.lock().unwrap(),
        [("login", "web".to_owned()), ("decision", "web".to_owned())]
    );
}

#[test]
fn required_conditional_check_failure_stops_the_flow() {
    let (app, trace) = conditional_fixture(false, true);
    assert!(matches!(
        finish(app.authenticate_synthetic(&id("web"), CALLBACK)),
        Err(LocalError::AuthenticationDenied)
    ));
    assert_eq!(
        *trace.lock().unwrap(),
        [
            ("login", "web".to_owned()),
            ("decision", "web".to_owned()),
            ("step-up", "web".to_owned()),
        ]
    );
}

#[cfg(unix)]
#[test]
fn observed_composition_uses_real_stage_order_and_preserves_denial() {
    use forma::preview_inspector::{PreviewTrace, inspect};
    let project =
        std::env::temp_dir().join(format!("forma-composed-observed-{}", std::process::id()));
    std::fs::create_dir(&project).unwrap();
    let trace = PreviewTrace::create(&project).unwrap();
    let (app, _) = conditional_fixture(false, false);
    for client in ["mobile", "web"] {
        let operation = trace.operation();
        finish(app.authenticate_synthetic_observed(
            &id(client),
            CALLBACK,
            Some((&trace, operation)),
        ))
        .unwrap();
    }
    let (denied, _) = conditional_fixture(false, true);
    let operation = trace.operation();
    assert!(
        finish(denied.authenticate_synthetic_observed(
            &id("web"),
            CALLBACK,
            Some((&trace, operation))
        ))
        .is_err()
    );
    let output = inspect(&project).unwrap();
    assert!(output.contains("operation 1: component 2: conditional decision — skipped"));
    assert!(!output.contains("operation 1: component 2: conditional check"));
    assert!(output.contains("operation 2: component 2: conditional check — accepted"));
    assert!(output.contains("operation 3: component 2: conditional check — rejected"));
    assert!(!output.contains("operation 3: component 3:"));
    assert!(!output.contains("synthetic-demo"));
    drop(trace);
    std::fs::remove_dir_all(project).unwrap();
}
