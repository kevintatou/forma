## ADDED Requirements

### Requirement: Application ownership
<!-- requirement-id: FOR-02-001 -->
A Forma application SHALL be a developer-owned software project with an application-controlled entry point, using Forma as a framework.

#### Scenario: Application ownership
- **WHEN** a developer creates an application
- **THEN** its source, build lifecycle and application composition remain under developer control

### Requirement: Explicit composition
<!-- requirement-id: FOR-02-002 -->
Forma SHALL support explicit, typed registration and composition of application components.

#### Scenario: Explicit composition
- **WHEN** a developer registers a claims enricher
- **THEN** its role, dependencies and applicable execution stage are identifiable

### Requirement: Optional component discovery
<!-- requirement-id: FOR-02-003 -->
Forma MAY discover components automatically. Discovered registrations SHALL be inspectable, deterministic and subject to explicit configuration or exclusion.

#### Scenario: Optional component discovery
- **WHEN** two discovered components conflict
- **THEN** Forma reports the conflict rather than silently selecting one

### Requirement: Component reusability
<!-- requirement-id: FOR-02-004 -->
Application components SHALL be independently reusable across compatible clients, flows and pipelines without duplicating implementation logic.

#### Scenario: Component reusability
- **WHEN** two clients register the same claims enricher
- **THEN** both can reuse its implementation without sharing request-specific mutable state

### Requirement: Native dependency management
<!-- requirement-id: FOR-02-005 -->
Forma SHALL integrate with conventional language-native dependency injection, package management and development tooling without requiring a proprietary dependency injection model.

#### Scenario: Native dependency management
- **WHEN** a component requires a service dependency
- **THEN** the dependency can be supplied and mocked through supported conventional tooling

### Requirement: Protected execution boundaries
<!-- requirement-id: FOR-02-006 -->
Developers SHALL be able to compose business behaviour within documented execution boundaries. Mandatory protocol and security operations SHALL remain protected.

#### Scenario: Protected execution boundaries
- **WHEN** a developer attempts to configure token issuance before mandatory validation
- **THEN** the invalid composition is rejected

### Requirement: Component lifecycle
<!-- requirement-id: FOR-02-007 -->
Forma SHALL define component initialization, execution, resource cleanup and supported lifetimes. Invalid or incompatible compositions SHALL be diagnosed.

#### Scenario: Component lifecycle
- **WHEN** a required component cannot initialize
- **THEN** the affected application or capability is not declared ready

### Requirement: Development hot reload
<!-- requirement-id: FOR-02-008 -->
Forma SHALL support incremental development updates where supported by the selected SDK and runtime. Invalid updates SHALL produce actionable diagnostics.

#### Scenario: Development hot reload
- **WHEN** an extension change fails compilation
- **THEN** the developer receives an error and the last valid development version remains available where safe

### Requirement: Production versioning
<!-- requirement-id: FOR-02-009 -->
Production component changes SHALL be authorized, versioned, reproducible and subject to compatibility checks.

#### Scenario: Production versioning
- **WHEN** an authentication flow changes during an active journey
- **THEN** Forma uses a compatible version or safely terminates the journey

### Requirement: Client composition and registration
<!-- requirement-id: FOR-02-010 -->
Forma SHALL support code-defined client capabilities and authorized dynamic client registration. Dynamic registration SHALL NOT introduce arbitrary executable code.

#### Scenario: Client composition and registration
- **WHEN** a client is dynamically registered
- **THEN** it may reference only capabilities permitted by its registration policy

### Requirement: Explicit execution state
<!-- requirement-id: FOR-02-011 -->
Forma SHALL expose typed, explicitly scoped execution state and provide runtime-managed persistence where required for resumable operations.

#### Scenario: Explicit execution state
- **WHEN** an authentication flow suspends for an external redirect
- **THEN** its authorized state can be resumed without exposing another execution's state

### Requirement: Safe failure handling
<!-- requirement-id: FOR-02-012 -->
Forma SHALL provide secure failure defaults and explicit bounded recovery policies, including applicable deadlines, retries and cancellation.

#### Scenario: Safe failure handling
- **WHEN** a mandatory authentication or authorization dependency fails
- **THEN** the operation fails safely unless an explicitly permitted secure alternative succeeds

### Requirement: Controlled engine escape hatches
<!-- requirement-id: FOR-02-013 -->
Forma MAY expose controlled engine-specific capabilities. Such capabilities SHALL be explicitly identified as nonportable and SHALL NOT bypass mandatory security invariants.

#### Scenario: Controlled engine escape hatches
- **WHEN** an application uses an engine-specific API
- **THEN** its dependency is discoverable during compatibility assessment

### Requirement: Explicit component communication
<!-- requirement-id: FOR-02-014 -->
Component communication SHALL primarily use typed inputs, outputs and explicit contracts rather than unrestricted shared mutable context.

#### Scenario: Explicit component communication
- **WHEN** an extension consumes another component's output
- **THEN** the dependency and expected contract are identifiable and testable

### Requirement: Progressive complexity
<!-- requirement-id: FOR-02-015 -->
Forma SHALL provide secure defaults for common scenarios while exposing advanced capabilities when needed. For example, adding a token claim requires the claims API, not knowledge of HSMs, database persistence, Kubernetes or the underlying OAuth engine.

#### Scenario: Progressive complexity
- **WHEN** a developer adds a simple custom claim
- **THEN** unrelated storage, orchestration and cryptographic infrastructure configuration is not required

### Requirement: Language-neutral composition semantics
<!-- requirement-id: FOR-02-016 -->
Forma SHALL define portable component roles, typed inputs and outputs, lifecycle, errors and execution-state semantics independently of Rust-specific implementation details. Native SDK APIs MAY be idiomatic and differ in syntax; the first preview need not provide a cross-language transport.

#### Scenario: Language-neutral composition semantics
- **WHEN** a portable component contract is designed for native Rust
- **THEN** its meaning can be represented in a future Java SDK without exposing Rust lifetimes, engine objects or memory layout as required cross-language semantics
