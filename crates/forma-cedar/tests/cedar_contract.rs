use forma::{
    ClientId, PolicyAction, PolicyDecision, PolicyDenial, PolicyError, PolicyValue,
    SyntheticIdentity, SyntheticPolicyFacts, evaluate_synthetic_policy,
};
use forma_cedar::CedarPolicy;

const MEMBERS: &str = r#"
permit (principal, action == Action::"sign-in", resource == Client::"demo")
when { principal.roles.contains("member") && principal.account_active };
"#;

fn decide(
    policies: &str,
    client: &str,
    role: Option<&str>,
    active: Option<bool>,
) -> PolicyDecision {
    let client = ClientId::new(client).unwrap();
    let subject = SyntheticIdentity::new("synthetic-user").unwrap();
    let action = PolicyAction::new("sign-in").unwrap();
    let mut facts = SyntheticPolicyFacts::new(&client, &subject, &action);
    if let Some(role) = role {
        facts = facts.with_role(role).unwrap();
    }
    if let Some(active) = active {
        facts = facts
            .with_attribute("account_active", PolicyValue::Bool(active))
            .unwrap();
    }
    let policy = CedarPolicy::parse(policies).unwrap();
    evaluate_synthetic_policy(&policy, &client, &subject, &action, Some(&facts))
}

const DENY: PolicyDecision = PolicyDecision::Deny(PolicyDenial::NoApplicablePolicy);
const FAILED: PolicyDecision = PolicyDecision::Deny(PolicyDenial::EvaluationFailed);

#[test]
fn permits_only_the_matching_role_attribute_and_client() {
    assert_eq!(
        decide(MEMBERS, "demo", Some("member"), Some(true)),
        PolicyDecision::Permit
    );
    assert_eq!(decide(MEMBERS, "demo", Some("guest"), Some(true)), DENY);
    assert_eq!(decide(MEMBERS, "demo", Some("member"), Some(false)), DENY);
    assert_eq!(decide(MEMBERS, "other", Some("member"), Some(true)), DENY);
    assert_eq!(decide("", "demo", Some("member"), Some(true)), DENY);
}

#[test]
fn missing_attribute_is_a_failure_not_a_permit() {
    assert_eq!(decide(MEMBERS, "demo", Some("member"), None), FAILED);
}

#[test]
fn erroring_forbid_cannot_be_skipped_into_a_permit() {
    let policies = r#"
permit (principal, action, resource);
forbid (principal, action, resource) when { principal.suspended };
"#;
    assert_eq!(decide(policies, "demo", None, None), FAILED);
}

#[test]
fn application_attribute_cannot_replace_the_role_set() {
    let client = ClientId::new("demo").unwrap();
    let subject = SyntheticIdentity::new("synthetic-user").unwrap();
    let action = PolicyAction::new("sign-in").unwrap();
    let facts = SyntheticPolicyFacts::new(&client, &subject, &action)
        .with_attribute("roles", PolicyValue::Text("member".into()))
        .unwrap();
    let policy = CedarPolicy::parse("permit (principal, action, resource);").unwrap();
    assert_eq!(
        evaluate_synthetic_policy(&policy, &client, &subject, &action, Some(&facts)),
        FAILED
    );
}

#[test]
fn invalid_policy_text_is_rejected() {
    assert!(matches!(
        CedarPolicy::parse("permit everything"),
        Err(PolicyError::InvalidValue)
    ));
}
