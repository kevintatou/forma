//! Cedar as an external policy provider for the local synthetic preview.
//!
//! Each request is evaluated as principal `User::"current"` (attributes from
//! the trusted facts, plus a `roles` set), action `Action::"<action>"` and
//! resource `Client::"<client>"`. No policy store, schema or server is used.
//!
//! Cedar skips a policy that errors during evaluation, so a broken `forbid`
//! could otherwise permit. Any evaluation error here is a failure, which
//! Forma turns into a denial.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression,
};
use forma::{
    PolicyDecision, PolicyDenial, PolicyError, PolicyValue, SyntheticPolicyContext,
    SyntheticPolicyProvider,
};
use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

/// Parsed, code-owned Cedar policies.
pub struct CedarPolicy(PolicySet);

impl CedarPolicy {
    /// Parse policy text. Errors do not echo the input.
    pub fn parse(policies: &str) -> Result<Self, PolicyError> {
        PolicySet::from_str(policies)
            .map(Self)
            .map_err(|_| PolicyError::InvalidValue)
    }
}

fn uid(kind: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let kind = EntityTypeName::from_str(kind).map_err(|_| PolicyError::EvaluationFailed)?;
    Ok(EntityUid::from_type_name_and_id(kind, EntityId::new(id)))
}

impl SyntheticPolicyProvider for CedarPolicy {
    fn evaluate(&self, context: SyntheticPolicyContext<'_>) -> Result<PolicyDecision, PolicyError> {
        let principal = uid("User", "current")?;
        let mut attributes: HashMap<String, RestrictedExpression> = context
            .attributes()
            .map(|(name, value)| {
                let value = match value {
                    PolicyValue::Bool(v) => RestrictedExpression::new_bool(*v),
                    PolicyValue::Integer(v) => RestrictedExpression::new_long(*v),
                    PolicyValue::Text(v) => RestrictedExpression::new_string(v.clone()),
                };
                (name.to_owned(), value)
            })
            .collect();
        let roles = RestrictedExpression::new_set(
            context
                .roles()
                .map(|role| RestrictedExpression::new_string(role.to_owned())),
        );
        // An application attribute must not stand in for the role set.
        if attributes.insert("roles".into(), roles).is_some() {
            return Err(PolicyError::DuplicateFact);
        }
        let user = Entity::new(principal.clone(), attributes, HashSet::new())
            .map_err(|_| PolicyError::EvaluationFailed)?;
        let entities =
            Entities::from_entities([user], None).map_err(|_| PolicyError::EvaluationFailed)?;
        let request = Request::new(
            principal,
            uid("Action", context.action().as_str())?,
            uid("Client", context.client().as_str())?,
            Context::empty(),
            None,
        )
        .map_err(|_| PolicyError::EvaluationFailed)?;
        let response = Authorizer::new().is_authorized(&request, &self.0, &entities);
        if response.diagnostics().errors().next().is_some() {
            return Err(PolicyError::EvaluationFailed);
        }
        Ok(match response.decision() {
            Decision::Allow => PolicyDecision::Permit,
            Decision::Deny => PolicyDecision::Deny(PolicyDenial::NoApplicablePolicy),
        })
    }
}
