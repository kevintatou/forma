//! Code-owned policy checks for the local synthetic preview.
//!
//! Facts must come from trusted application code, never unverified request
//! claims. This is not a production policy engine or an OAuth scope grant.
use crate::preview_inspector::FlowReason;
use crate::{ClientId, LocalError, SyntheticCheck, SyntheticContext, SyntheticIdentity};
use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};

const MAX_FACTS: usize = 32;

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// An explicitly named application operation, not a protocol scope.
#[derive(Clone, Eq, PartialEq)]
pub struct PolicyAction(String);

impl PolicyAction {
    pub fn new(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        if !valid_name(&value) {
            return Err(PolicyError::InvalidName);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Attribute values compare by type and value, without coercion.
/// Deliberately not Debug: text may carry sensitive application data.
#[derive(Clone, Eq, PartialEq)]
pub enum PolicyValue {
    Bool(bool),
    Integer(i64),
    Text(String),
}

impl PolicyValue {
    fn valid(&self) -> bool {
        match self {
            Self::Text(value) => {
                !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
            }
            Self::Bool(_) | Self::Integer(_) => true,
        }
    }
}

/// Safe construction and evaluation failures, without raw inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    InvalidName,
    InvalidValue,
    DuplicateFact,
    Capacity,
    EvaluationFailed,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidName => "invalid policy name",
            Self::InvalidValue => "invalid policy attribute value",
            Self::DuplicateFact => "duplicate policy fact or condition",
            Self::Capacity => "policy fact or condition capacity exceeded",
            Self::EvaluationFailed => "policy evaluation failed",
        })
    }
}

impl std::error::Error for PolicyError {}

/// Redacted, typed decisions. No subject, role, attribute or claim values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDenial {
    MissingContext,
    ContextMismatch,
    NoApplicablePolicy,
    MissingRole,
    MissingAttribute,
    AttributeMismatch,
    EvaluationFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDecision {
    Permit,
    Deny(PolicyDenial),
}

impl PolicyDecision {
    pub fn enforce(self) -> Result<(), LocalError> {
        match self {
            Self::Permit => Ok(()),
            Self::Deny(_) => Err(LocalError::AuthenticationDenied),
        }
    }
}

fn add_role(roles: &mut BTreeSet<String>, role: &str) -> Result<(), PolicyError> {
    if !valid_name(role) {
        return Err(PolicyError::InvalidName);
    }
    if roles.contains(role) {
        return Err(PolicyError::DuplicateFact);
    }
    if roles.len() >= MAX_FACTS {
        return Err(PolicyError::Capacity);
    }
    roles.insert(role.to_owned());
    Ok(())
}

fn add_attribute(
    attributes: &mut BTreeMap<String, PolicyValue>,
    name: &str,
    value: PolicyValue,
) -> Result<(), PolicyError> {
    if !valid_name(name) {
        return Err(PolicyError::InvalidName);
    }
    if !value.valid() {
        return Err(PolicyError::InvalidValue);
    }
    if attributes.contains_key(name) {
        return Err(PolicyError::DuplicateFact);
    }
    if attributes.len() >= MAX_FACTS {
        return Err(PolicyError::Capacity);
    }
    attributes.insert(name.to_owned(), value);
    Ok(())
}

/// Trusted app-supplied facts bound to a single synthetic identity, client and
/// operation. The SDK rejects use with a different binding before evaluation.
/// Binding does not establish provenance: the application is responsible for
/// sourcing and refreshing its own facts. Do not construct them from raw HTTP.
pub struct SyntheticPolicyFacts {
    client: ClientId,
    subject: SyntheticIdentity,
    action: PolicyAction,
    roles: BTreeSet<String>,
    attributes: BTreeMap<String, PolicyValue>,
}

impl SyntheticPolicyFacts {
    pub fn new(client: &ClientId, subject: &SyntheticIdentity, action: &PolicyAction) -> Self {
        Self {
            client: client.clone(),
            subject: subject.clone(),
            action: action.clone(),
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
        }
    }

    pub fn with_role(mut self, role: &str) -> Result<Self, PolicyError> {
        add_role(&mut self.roles, role)?;
        Ok(self)
    }

    pub fn with_attribute(mut self, name: &str, value: PolicyValue) -> Result<Self, PolicyError> {
        add_attribute(&mut self.attributes, name, value)?;
        Ok(self)
    }
}

/// Read-only, already bound preview context. No credentials, claims, protocol
/// artifacts, other client registry entries or mutable execution state.
pub struct SyntheticPolicyContext<'a> {
    facts: &'a SyntheticPolicyFacts,
}

impl SyntheticPolicyContext<'_> {
    pub fn client(&self) -> &ClientId {
        &self.facts.client
    }

    pub fn action(&self) -> &PolicyAction {
        &self.facts.action
    }

    /// Every role in the bound facts, for adapters to external engines.
    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.facts.roles.iter().map(String::as_str)
    }

    /// Every attribute in the bound facts, for adapters to external engines.
    pub fn attributes(&self) -> impl Iterator<Item = (&str, &PolicyValue)> {
        self.facts.attributes.iter().map(|(n, v)| (n.as_str(), v))
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.facts.roles.contains(role)
    }

    pub fn attribute(&self, name: &str) -> Option<&PolicyValue> {
        self.facts.attributes.get(name)
    }
}

/// Native, synchronous provider boundary for trusted local policy components.
/// External adapters, async execution deadlines and process isolation are
/// outside this preview. A provider must never perform unbounded blocking I/O.
pub trait SyntheticPolicyProvider: Send + Sync {
    fn evaluate(&self, context: SyntheticPolicyContext<'_>) -> Result<PolicyDecision, PolicyError>;

    /// The name of the role or attribute condition these facts fail, if the
    /// provider can tell. A code-owned name, never a fact value.
    fn unmet_condition(&self, _context: SyntheticPolicyContext<'_>) -> Option<String> {
        None
    }
}

/// Evaluate only when the supplied facts match this exact client, subject and
/// application operation. A missing context or provider error is always deny.
pub fn evaluate_synthetic_policy<P: SyntheticPolicyProvider>(
    provider: &P,
    client: &ClientId,
    subject: &SyntheticIdentity,
    action: &PolicyAction,
    facts: Option<&SyntheticPolicyFacts>,
) -> PolicyDecision {
    let Some(facts) = facts else {
        return PolicyDecision::Deny(PolicyDenial::MissingContext);
    };
    if &facts.client != client || &facts.subject != subject || &facts.action != action {
        return PolicyDecision::Deny(PolicyDenial::ContextMismatch);
    }
    provider
        .evaluate(SyntheticPolicyContext { facts })
        .unwrap_or(PolicyDecision::Deny(PolicyDenial::EvaluationFailed))
}

/// Reusable native RBAC + ABAC policy. Every specified role and attribute
/// condition must match exactly. An empty policy never grants access.
pub struct NativePolicy {
    action: PolicyAction,
    roles: BTreeSet<String>,
    attributes: BTreeMap<String, PolicyValue>,
}

impl NativePolicy {
    pub fn new(action: PolicyAction) -> Self {
        Self {
            action,
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
        }
    }

    pub fn require_role(mut self, role: &str) -> Result<Self, PolicyError> {
        add_role(&mut self.roles, role)?;
        Ok(self)
    }

    pub fn require_attribute(
        mut self,
        name: &str,
        value: PolicyValue,
    ) -> Result<Self, PolicyError> {
        add_attribute(&mut self.attributes, name, value)?;
        Ok(self)
    }
}

impl SyntheticPolicyProvider for NativePolicy {
    fn unmet_condition(&self, context: SyntheticPolicyContext<'_>) -> Option<String> {
        // Same order as `evaluate`: roles first, then attributes.
        self.roles
            .iter()
            .find(|role| !context.has_role(role))
            .or_else(|| {
                self.attributes
                    .iter()
                    .find(|(name, required)| context.attribute(name) != Some(required))
                    .map(|(name, _)| name)
            })
            .cloned()
    }

    fn evaluate(&self, context: SyntheticPolicyContext<'_>) -> Result<PolicyDecision, PolicyError> {
        if context.action() != &self.action || (self.roles.is_empty() && self.attributes.is_empty())
        {
            return Ok(PolicyDecision::Deny(PolicyDenial::NoApplicablePolicy));
        }
        if self.roles.iter().any(|role| !context.has_role(role)) {
            return Ok(PolicyDecision::Deny(PolicyDenial::MissingRole));
        }
        for (name, required) in &self.attributes {
            let Some(actual) = context.attribute(name) else {
                return Ok(PolicyDecision::Deny(PolicyDenial::MissingAttribute));
            };
            if actual != required {
                return Ok(PolicyDecision::Deny(PolicyDenial::AttributeMismatch));
            }
        }
        Ok(PolicyDecision::Permit)
    }
}

/// Compose a policy into a required synthetic authentication flow check.
/// The app supplies fresh, scoped facts for each invocation. Failure or
/// denial stops the flow before it returns identity to the protocol adapter.
pub struct SyntheticPolicyCheck<P, F> {
    action: PolicyAction,
    provider: P,
    facts: F,
}

impl<P, F> SyntheticPolicyCheck<P, F> {
    pub fn new(action: PolicyAction, provider: P, facts: F) -> Self {
        Self {
            action,
            provider,
            facts,
        }
    }
}

impl<P, F> SyntheticCheck for SyntheticPolicyCheck<P, F>
where
    P: SyntheticPolicyProvider,
    F: Fn(
            &ClientId,
            &SyntheticIdentity,
            &PolicyAction,
        ) -> Result<SyntheticPolicyFacts, PolicyError>
        + Send
        + Sync,
{
    fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send {
        let client = context.client().id();
        let decision = match (self.facts)(client, identity, &self.action) {
            Ok(facts) => {
                let decision = evaluate_synthetic_policy(
                    &self.provider,
                    client,
                    identity,
                    &self.action,
                    Some(&facts),
                );
                if matches!(
                    decision,
                    PolicyDecision::Deny(
                        PolicyDenial::MissingRole
                            | PolicyDenial::MissingAttribute
                            | PolicyDenial::AttributeMismatch
                    )
                ) && let Some(name) = self
                    .provider
                    .unmet_condition(SyntheticPolicyContext { facts: &facts })
                {
                    context.explain_condition(name);
                }
                decision
            }
            Err(_) => PolicyDecision::Deny(PolicyDenial::EvaluationFailed),
        };
        context.explain(match decision {
            PolicyDecision::Permit => FlowReason::PolicyPermit,
            PolicyDecision::Deny(denial) => match denial {
                PolicyDenial::MissingContext => FlowReason::PolicyMissingContext,
                PolicyDenial::ContextMismatch => FlowReason::PolicyContextMismatch,
                PolicyDenial::NoApplicablePolicy => FlowReason::PolicyNoApplicablePolicy,
                PolicyDenial::MissingRole => FlowReason::PolicyMissingRole,
                PolicyDenial::MissingAttribute => FlowReason::PolicyMissingAttribute,
                PolicyDenial::AttributeMismatch => FlowReason::PolicyAttributeMismatch,
                PolicyDenial::EvaluationFailed => FlowReason::PolicyEvaluationFailed,
            },
        });
        ready(decision.enforce())
    }
}
