//! Redacted policy and extension explanations in observed local traces.
#![cfg(unix)]

use forma::preview_inspector::{PreviewTrace, inspect, inspect_ui};
use forma::{
    ClientId, ExtensionBudget, ExtensionCapabilities, ExtensionError, ExtensionStop,
    LocalApplication, LocalClient, LocalError, LoopbackRedirect, NativePolicy, PolicyAction,
    PolicyValue, SyntheticAuthentication, SyntheticCheck, SyntheticContext, SyntheticExtension,
    SyntheticExtensionCheck, SyntheticExtensionContext, SyntheticFlow, SyntheticIdentity,
    SyntheticPolicyCheck, SyntheticPolicyFacts,
};
use std::{
    fs,
    future::{Future, pending, ready},
    path::PathBuf,
    pin::pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
    time::Duration,
};

const SUBJECT: &str = "sentinel-subject-7f3a";
const ROLE: &str = "sentinel-role";
const ATTRIBUTE: &str = "sentinel_attribute";
const VALUE: &str = "sentinel-value-91c2";

fn complete<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("synthetic flow must complete immediately"),
    }
}

struct Login;
impl SyntheticAuthentication for Login {
    async fn authenticate(&self, _: SyntheticContext<'_>) -> Result<SyntheticIdentity, LocalError> {
        SyntheticIdentity::new(SUBJECT)
    }
}

fn policy(actual: &'static str) -> impl SyntheticCheck {
    let action = PolicyAction::new("sign-in").unwrap();
    let rules = NativePolicy::new(action.clone())
        .require_role(ROLE)
        .unwrap()
        .require_attribute(ATTRIBUTE, PolicyValue::Text(VALUE.into()))
        .unwrap();
    SyntheticPolicyCheck::new(
        action,
        rules,
        move |client: &ClientId, subject: &SyntheticIdentity, action: &PolicyAction| {
            SyntheticPolicyFacts::new(client, subject, action)
                .with_role(ROLE)?
                .with_attribute(ATTRIBUTE, PolicyValue::Text(actual.into()))
        },
    )
}

struct Extension(Result<(), ExtensionError>);
impl SyntheticExtension for Extension {
    async fn execute(&self, _: SyntheticExtensionContext<'_>) -> Result<(), ExtensionError> {
        self.0
    }
}

fn extension(
    result: Result<(), ExtensionError>,
    stop: Option<ExtensionStop>,
) -> impl SyntheticCheck {
    SyntheticExtensionCheck::new(
        Extension(result),
        ExtensionCapabilities::none(),
        ExtensionBudget::new(Duration::from_secs(5)).unwrap(),
        move |_| async move {
            match stop {
                Some(stop) => stop,
                None => pending().await,
            }
        },
    )
}

/// Runs one observed sign-in and returns the text and HTML Inspector views.
fn observe<A: SyntheticAuthentication>(flow: A) -> (Result<(), LocalError>, String, String) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let project: PathBuf = std::env::temp_dir().join(format!(
        "forma-reasons-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&project);
    fs::create_dir(&project).unwrap();
    let client = ClientId::new("web").unwrap();
    let redirect = LoopbackRedirect::new("127.0.0.1:4100".parse().unwrap(), "/callback").unwrap();
    let mut app = LocalApplication::new(flow);
    app.register(LocalClient::new(client.clone(), redirect.clone()))
        .unwrap();
    let trace = PreviewTrace::create(&project).unwrap();
    let result = complete(app.authenticate_synthetic_observed(
        &client,
        redirect.as_str(),
        Some((&trace, trace.operation())),
    ))
    .map(|_| ());
    let text = inspect(&project).unwrap();
    let html = fs::read_to_string(inspect_ui(&project).unwrap()).unwrap();
    let raw = fs::read_dir(project.join(".forma-preview"))
        .unwrap()
        .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<String>();
    // Identities and fact values never appear anywhere.
    for secret in [SUBJECT, VALUE, "sentinel-other"] {
        assert!(!raw.contains(secret) && !text.contains(secret), "{secret}");
    }
    // A code-owned rule name is recorded only to explain a refusal, and is
    // not shown by either Inspector view.
    for name in [ROLE, ATTRIBUTE] {
        assert!(!text.contains(name) && !html.contains(name), "{name}");
        assert!(
            raw.lines()
                .filter(|line| line.contains(name))
                .all(|line| line.starts_with("condition ") && result.is_err()),
            "{name}"
        );
    }
    fs::remove_dir_all(project).unwrap();
    (result, text, html)
}

#[test]
fn policy_permit_and_deny_are_explained_without_input_values() {
    let (result, text, html) = observe(SyntheticFlow::new(Login).then(policy(VALUE)));
    assert_eq!(result, Ok(()));
    assert!(text.contains("component 2: required check — accepted"));
    assert!(text.contains("— policy permit"));
    assert!(html.contains("<span class=\"node-reason\">policy permit</span>"));

    let (result, text, html) = observe(SyntheticFlow::new(Login).then(policy("sentinel-other")));
    assert_eq!(result, Err(LocalError::AuthenticationDenied));
    assert!(text.contains("— policy deny: attribute mismatch"));
    assert!(html.contains("<dt>Reason</dt><dd>policy deny: attribute mismatch</dd>"));
}

#[test]
fn extension_outcomes_are_explained_in_the_flow() {
    for (result, stop, expected) in [
        (Ok(()), None, "extension completed"),
        (
            Err(ExtensionError::Rejected),
            None,
            "extension failed: rejected",
        ),
        (
            Ok(()),
            Some(ExtensionStop::Deadline),
            "extension failed: deadline exceeded",
        ),
        (
            Ok(()),
            Some(ExtensionStop::Cancelled),
            "extension failed: cancelled",
        ),
    ] {
        let (_, text, html) = observe(SyntheticFlow::new(Login).then(extension(result, stop)));
        assert!(text.contains(&format!("— {expected}")), "{text}");
        assert!(html.contains(&format!("<span class=\"node-reason\">{expected}</span>")));
    }
}

struct Overrides<C>(C);
impl<C: SyntheticCheck> SyntheticCheck for Overrides<C> {
    async fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<(), LocalError> {
        let _ = self.0.check(context, identity).await;
        ready(Err(LocalError::AuthenticationDenied)).await
    }
}

#[test]
fn explanation_never_contradicts_the_enforced_result_or_leaks_between_stages() {
    let (result, text, _) = observe(SyntheticFlow::new(Login).then(Overrides(policy(VALUE))));
    assert_eq!(result, Err(LocalError::AuthenticationDenied));
    assert!(text.contains("required check — rejected"));
    assert!(!text.contains("policy permit"));

    struct Plain;
    impl SyntheticCheck for Plain {
        async fn check(
            &self,
            _: SyntheticContext<'_>,
            _: &SyntheticIdentity,
        ) -> Result<(), LocalError> {
            Ok(())
        }
    }
    let (_, text, _) = observe(
        SyntheticFlow::new(Login)
            .then(policy(VALUE))
            .then_if(|_, _| Ok(true), Plain),
    );
    assert_eq!(text.matches("— policy permit").count(), 1);
}
