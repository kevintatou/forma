# Native synthetic authorization policy

Scoped Workshop 08 preview (#86), building on the local synthetic flow.
This is application authorization, not OAuth grant or scope evaluation.
The default generated app is unchanged.

## Compose a required policy

```rust
use forma::{
    ClientId, NativePolicy, PolicyAction, PolicyValue,
    SyntheticIdentity, SyntheticPolicyCheck, SyntheticPolicyFacts,
};

fn sign_in_policy() -> Result<impl forma::SyntheticCheck, forma::PolicyError> {
    let sign_in = PolicyAction::new("sign-in")?;
    let policy = NativePolicy::new(sign_in.clone())
        .require_role("member")?
        .require_attribute("account_active", PolicyValue::Bool(true))?;

    Ok(SyntheticPolicyCheck::new(
        sign_in,
        policy,
        |client: &ClientId, subject: &SyntheticIdentity, action: &PolicyAction| {
            // Fixed synthetic example only. Real facts would be sourced
            // by trusted application code for this exact client and subject.
            let facts = SyntheticPolicyFacts::new(client, subject, action);
            if client.as_str() != "demo" {
                return Ok(facts);
            }
            facts.with_role("member")?
                .with_attribute("account_active", PolicyValue::Bool(true))
        },
    ))
}
```

Append the returned check with `SyntheticFlow::new(login).then(check)`.
Every required role and attribute must match; values compare without type
coercion. Missing facts, a different client/subject/action binding, an
empty or inapplicable native policy, or evaluation failure cannot produce
a successful check. A required failure stops the flow before it returns an
identity to an engine. Code can test `evaluate_synthetic_policy` directly
and assert redacted denial enums. In an observed `SyntheticFlow`, the
Inspector labels the stage with the fixed decision (permit, or the denial
kind such as missing role or attribute mismatch). It never records role or
attribute names, values or the subject.

## Trust boundary and limits

- The application must supply fresh trusted facts, not raw request values,
  unsigned claims or another client's facts. Binding detects mismatched
  client/subject/action; it is not proof of fact provenance or freshness.
- Facts have no credential/token access. The provider receives only a
  read-only bound client/action, roles and attributes. Text attributes are
  bounded; avoid embedding secrets or personal data in synthetic fixtures.
- The native policy is an all-of evaluator of exact role/attribute
  conditions for one named operation. It is not a general policy language,
  resource enforcement system, multi-policy combiner or scope policy.
- Custom provider code is trusted, synchronous Rust in the local process.
  It must not block or panic. Returned errors deny; process isolation,
  async deadlines, cancellation and a concrete external policy adapter
  remain deferred. Do not treat this as an approved production boundary.
- The mock external-provider fixture is intentionally not wired to
  developer direct-flow checks. This slice does not establish policy
  enforcement across a resumed real provider journey; it must not be used
  as an alternate production path.

Verification is limited to the named policy contract tests and required
synthetic flow enforcement. External-provider conformance remains open. No real identities or production use.

## Cedar adapter (optional)

`forma-cedar` implements the same provider contract with in-process Cedar:

```rust
let policy = forma_cedar::CedarPolicy::parse(
    r#"permit (principal, action == Action::"sign-in", resource == Client::"demo")
       when { principal.roles.contains("member") };"#,
)?;
// Use it wherever `NativePolicy` is accepted.
```

Any Cedar evaluation error denies, including an erroring `forbid` that Cedar
alone would skip. No schema validation or policy store. A denial is reported
as `NoApplicablePolicy` whether a rule forbade it or none permitted it.
