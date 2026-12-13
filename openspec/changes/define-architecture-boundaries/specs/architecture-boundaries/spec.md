## ADDED Requirements

### Requirement: Protected protocol claims
<!-- requirement-id: FOR-04-001 -->
Forma SHALL reject unauthorized modifications of protocol-controlled claims and expose only controlled APIs for permitted changes.

#### Scenario: Protected protocol claims
- **WHEN** a claims enricher attempts to overwrite the issuer claim
- **THEN** Forma rejects token issuance and reports the protected claim without exposing secrets

### Requirement: Secure failure handling
<!-- requirement-id: FOR-04-002 -->
Forma SHALL fail safely when mandatory security dependencies fail. A fallback SHALL be explicitly configured and preserve applicable security requirements.

#### Scenario: Secure failure handling
- **WHEN** a risk evaluation service becomes unavailable without a permitted secure fallback
- **THEN** authentication does not proceed by silently skipping the required check

### Requirement: Engine independence
<!-- requirement-id: FOR-04-003 -->
Business components SHALL use documented Forma contracts rather than engine internals for supported portable capabilities. Portability claims SHALL be backed by verification.

#### Scenario: Engine independence
- **WHEN** a BankID component is used with a supported engine integration
- **THEN** the component uses Forma contracts without requiring engine-specific business logic

### Requirement: Controlled advanced access
<!-- requirement-id: FOR-04-004 -->
Forma MAY expose explicitly marked engine-specific APIs within enforced security boundaries. Their portability limitations SHALL be documented and discoverable.

#### Scenario: Controlled advanced access
- **WHEN** a developer uses an engine-specific feature
- **THEN** the dependency is visible during compatibility review and cannot bypass mandatory security checks

### Requirement: Least privilege
<!-- requirement-id: FOR-04-005 -->
Extensions SHALL receive only authorized data and capabilities necessary for their declared role. Where untrusted code is supported, appropriate enforced isolation SHALL be required; interfaces alone SHALL NOT be represented as a sandbox.

#### Scenario: Least privilege
- **WHEN** a third-party claims component requests access outside its granted capabilities
- **THEN** the unauthorized access is denied and the event is reported safely

### Requirement: Replaceable infrastructure
<!-- requirement-id: FOR-04-006 -->
Supported infrastructure providers SHALL be replaceable through documented contracts and environment settings without requiring changes to application business logic. Required state migration and compatibility constraints SHALL be documented.

#### Scenario: Replaceable infrastructure
- **WHEN** an application changes between supported storage providers
- **THEN** its business components remain unchanged and any required migration is identified

### Requirement: Dependency boundaries
<!-- requirement-id: FOR-04-007 -->
Business components SHALL depend on public supported contracts rather than private runtime implementation details except through explicitly designated escape hatches.

#### Scenario: Dependency boundaries
- **WHEN** a component attempts to depend on a private engine implementation through a portable API
- **THEN** the unsupported dependency is identified by applicable validation or compatibility tooling

### Requirement: Boundary enforcement
<!-- requirement-id: FOR-04-008 -->
Forma SHALL validate composition and extension outputs at applicable startup and execution boundaries, enforce mandatory protocol and security invariants, and report violations with actionable redacted diagnostics.

#### Scenario: Boundary enforcement
- **WHEN** an extension returns output that violates a mandatory security invariant
- **THEN** the operation is rejected without issuing an invalid token or granting unauthorized access

### Requirement: Cross-language extension boundaries
<!-- requirement-id: FOR-04-009 -->
Forma SHALL preserve its public component semantics across supported SDKs and keep mandatory protocol validation, signing and security authority in the shared runtime. Any future cross-language integration SHALL enforce explicit authorization, scoped data, version compatibility, bounded execution and safe failure; the transport and isolation mechanism remain evidence-gated.

#### Scenario: Cross-language extension boundaries
- **WHEN** a future Java component returns an incompatible result or becomes unavailable
- **THEN** the runtime rejects invalid output or follows an explicitly permitted secure fallback without bypassing mandatory checks
