## ADDED Requirements

### Requirement: Code-defined policies
<!-- requirement-id: FOR-08-001 -->
Forma SHALL support reusable authorization policies defined in application code through typed contracts.

#### Scenario: Code-defined policies
- **WHEN** two clients share a policy component
- **THEN** they can reuse its implementation while decisions use the correct isolated context

### Requirement: RBAC and ABAC
<!-- requirement-id: FOR-08-002 -->
Forma SHALL support role-based and attribute-based policy decisions using explicitly supplied, validated context.

#### Scenario: RBAC and ABAC
- **WHEN** a request has a role but lacks a required attribute
- **THEN** the policy cannot grant access solely because the role matches

### Requirement: Deny by default
<!-- requirement-id: FOR-08-003 -->
Forma SHALL deny access when no applicable policy permits it, when required context is absent, or when evaluation fails; explicit authorized alternatives SHALL NOT silently weaken policy.

#### Scenario: Deny by default
- **WHEN** the evaluator fails or returns no applicable permit
- **THEN** the operation is denied without issuing an unauthorized grant

### Requirement: Portable policy providers
<!-- requirement-id: FOR-08-004 -->
Forma SHALL expose a stable provider contract for external policy engines and support a native option; Forma SHALL provide at least one concrete external reference adapter after engine selection, without making it mandatory for local development.

#### Scenario: Portable policy providers
- **WHEN** an application replaces one supported provider with another
- **THEN** the enforcement contract and fail-closed behavior remain authoritative with provider-specific behavior documented

### Requirement: Explainable and testable decisions
<!-- requirement-id: FOR-08-005 -->
Forma SHALL expose redacted policy decisions and reasons through a typed test interface and Inspector without leaking sensitive inputs.

#### Scenario: Explainable and testable decisions
- **WHEN** a policy denies an operation
- **THEN** a developer can test and inspect the decision and safe reason without exposing protected values
