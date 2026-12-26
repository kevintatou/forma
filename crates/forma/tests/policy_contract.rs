use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect, NativePolicy,
    PolicyAction, PolicyDecision, PolicyDenial, PolicyError, PolicyValue, SyntheticAuthentication,
    SyntheticCheck, SyntheticContext, SyntheticFlow, SyntheticIdentity, SyntheticPolicyCheck,
    SyntheticPolicyContext, SyntheticPolicyFacts, SyntheticPolicyProvider,
    evaluate_synthetic_policy,
};
use std::{
    future::{Future, ready},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

fn id(value: &str) -> ClientId {
    ClientId::new(value).unwrap()
}

fn action(value: &str) -> PolicyAction {
    PolicyAction::new(value).unwrap()
}

fn subject(value: &str) -> SyntheticIdentity {
    SyntheticIdentity::new(value).unwrap()
}

fn native(operation: &PolicyAction) -> NativePolicy {
    NativePolicy::new(operation.clone())
        .require_role("member")
        .unwrap()
        .require_attribute("active", PolicyValue::Bool(true))
        .unwrap()
}

#[test]
fn role_and_required_attribute_must_both_match() {
    let client = id("web");
    let user = subject("synthetic-demo");
    let operation = action("sign-in");
    let policy = native(&operation);
    let roles_only = SyntheticPolicyFacts::new(&client, &user, &operation)
        .with_role("member")
        .unwrap();
    let evaluate = |facts: &SyntheticPolicyFacts| {
        evaluate_synthetic_policy(&policy, &client, &user, &operation, Some(facts))
    };
    assert_eq!(
        evaluate(&roles_only),
        PolicyDecision::Deny(PolicyDenial::MissingAttribute)
    );
    let wrong_type = roles_only
        .with_attribute("active", PolicyValue::Text("true".into()))
        .unwrap();
    assert_eq!(
        evaluate(&wrong_type),
        PolicyDecision::Deny(PolicyDenial::AttributeMismatch)
    );
    let active_only = SyntheticPolicyFacts::new(&client, &user, &operation)
        .with_attribute("active", PolicyValue::Bool(true))
        .unwrap();
    assert_eq!(
        evaluate(&active_only),
        PolicyDecision::Deny(PolicyDenial::MissingRole)
    );
    let matching = active_only.with_role("member").unwrap();
    assert_eq!(evaluate(&matching), PolicyDecision::Permit);
}

struct CountingProvider(AtomicUsize);

impl SyntheticPolicyProvider for CountingProvider {
    fn evaluate(&self, context: SyntheticPolicyContext<'_>) -> Result<PolicyDecision, PolicyError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        assert!(context.has_role("member"));
        Ok(PolicyDecision::Permit)
    }
}

#[test]
fn context_isolation_precedes_provider_invocation() {
    let web = id("web");
    let mobile = id("mobile");
    let user = subject("synthetic-demo");
    let other = subject("other-synthetic");
    let login = action("sign-in");
    let payment = action("payment");
    let provider = CountingProvider(AtomicUsize::new(0));
    let facts = SyntheticPolicyFacts::new(&web, &user, &login)
        .with_role("member")
        .unwrap();

    for (client, identity, operation) in [
        (&mobile, &user, &login),
        (&web, &other, &login),
        (&web, &user, &payment),
    ] {
        assert_eq!(
            evaluate_synthetic_policy(&provider, client, identity, operation, Some(&facts)),
            PolicyDecision::Deny(PolicyDenial::ContextMismatch)
        );
    }
    assert_eq!(
        evaluate_synthetic_policy(&provider, &web, &user, &login, None),
        PolicyDecision::Deny(PolicyDenial::MissingContext)
    );
    assert_eq!(provider.0.load(Ordering::SeqCst), 0);
    assert_eq!(
        evaluate_synthetic_policy(&provider, &web, &user, &login, Some(&facts)),
        PolicyDecision::Permit
    );
    assert_eq!(provider.0.load(Ordering::SeqCst), 1);
}

struct Failed;

impl SyntheticPolicyProvider for Failed {
    fn evaluate(
        &self,
        _context: SyntheticPolicyContext<'_>,
    ) -> Result<PolicyDecision, PolicyError> {
        Err(PolicyError::EvaluationFailed)
    }
}

#[test]
fn empty_inapplicable_and_failed_policies_deny_with_safe_reasons() {
    let client = id("web");
    let user = subject("private-synthetic-subject");
    let login = action("sign-in");
    let facts = SyntheticPolicyFacts::new(&client, &user, &login)
        .with_role("private-role")
        .unwrap();
    let empty = NativePolicy::new(login.clone());
    let wrong_action = NativePolicy::new(action("another-operation"))
        .require_role("private-role")
        .unwrap();
    for policy in [&empty, &wrong_action] {
        assert_eq!(
            evaluate_synthetic_policy(policy, &client, &user, &login, Some(&facts)),
            PolicyDecision::Deny(PolicyDenial::NoApplicablePolicy)
        );
    }
    let failure = evaluate_synthetic_policy(&Failed, &client, &user, &login, Some(&facts));
    assert_eq!(
        failure,
        PolicyDecision::Deny(PolicyDenial::EvaluationFailed)
    );
    assert_eq!(failure.enforce(), Err(LocalError::AuthenticationDenied));
    assert!(!format!("{failure:?}").contains("private"));
}

#[test]
fn invalid_duplicate_and_excess_facts_are_rejected() {
    let client = id("web");
    let user = subject("synthetic-demo");
    let op = action("sign-in");
    let empty = || SyntheticPolicyFacts::new(&client, &user, &op);
    assert!(matches!(
        PolicyAction::new(""),
        Err(PolicyError::InvalidName)
    ));
    assert!(matches!(
        empty().with_role("bad role"),
        Err(PolicyError::InvalidName)
    ));
    assert!(matches!(
        empty().with_attribute("name", PolicyValue::Text("x\n".into())),
        Err(PolicyError::InvalidValue)
    ));
    assert!(matches!(
        empty()
            .with_attribute("active", PolicyValue::Bool(true))
            .unwrap()
            .with_attribute("active", PolicyValue::Bool(false)),
        Err(PolicyError::DuplicateFact)
    ));
    assert!(matches!(
        NativePolicy::new(op.clone())
            .require_role("member")
            .unwrap()
            .require_role("member"),
        Err(PolicyError::DuplicateFact)
    ));
    let mut facts = empty();
    for n in 0..32 {
        facts = facts.with_role(&format!("role-{n}")).unwrap();
    }
    assert!(matches!(
        facts.with_role("overflow"),
        Err(PolicyError::Capacity)
    ));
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

struct After(Arc<AtomicUsize>);

impl SyntheticCheck for After {
    fn check(
        &self,
        _context: SyntheticContext<'_>,
        _identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send {
        self.0.fetch_add(1, Ordering::SeqCst);
        ready(Ok(()))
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

#[test]
fn reusable_required_policy_blocks_denied_flow_before_identity_returns() {
    let op = action("sign-in");
    let after = Arc::new(AtomicUsize::new(0));
    let check = SyntheticPolicyCheck::new(
        op.clone(),
        native(&op),
        |client: &ClientId, user: &SyntheticIdentity, action: &PolicyAction| {
            let facts = SyntheticPolicyFacts::new(client, user, action).with_role("member")?;
            if client.as_str() == "web" {
                facts.with_attribute("active", PolicyValue::Bool(true))
            } else if client.as_str() == "mobile" {
                // Role alone cannot satisfy all required conditions.
                Ok(facts)
            } else {
                Err(PolicyError::EvaluationFailed)
            }
        },
    );
    let flow = SyntheticFlow::new(Login)
        .then(check)
        .then(After(after.clone()));
    let mut app = LocalApplication::new(flow);
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    for client in ["web", "mobile", "unavailable"] {
        app.register(LocalClient::new(id(client), redirect.clone()))
            .unwrap();
    }
    assert_eq!(
        finish(app.authenticate_synthetic(&id("web"), redirect.as_str()))
            .unwrap()
            .subject(),
        "synthetic-demo"
    );
    for client in ["mobile", "unavailable"] {
        assert!(matches!(
            finish(app.authenticate_synthetic(&id(client), redirect.as_str())),
            Err(LocalError::AuthenticationDenied)
        ));
    }
    assert_eq!(after.load(Ordering::SeqCst), 1);
}
