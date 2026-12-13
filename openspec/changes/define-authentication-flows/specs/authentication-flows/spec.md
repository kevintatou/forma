## ADDED Requirements

### Requirement: Code-first flows
<!-- requirement-id: FOR-06-001 -->
Forma SHALL support authentication journeys expressed in ordinary programming languages using typed SDK contracts without a mandatory proprietary DSL.

#### Scenario: Code-first flows
- **WHEN** a developer implements a BankID journey
- **THEN** the journey can be written and tested using conventional language tooling

### Requirement: Suspension
<!-- requirement-id: FOR-06-002 -->
Forma SHALL support secure durable checkpoints when a journey awaits user input or an external result, without holding a request thread for the entire wait.

#### Scenario: Suspension
- **WHEN** a journey awaits an external authentication result
- **THEN** necessary scoped state is persisted and execution resources are released

### Requirement: Resumption
<!-- requirement-id: FOR-06-003 -->
Forma SHALL securely resume compatible persisted journeys across requests and supported runtime restarts after validating the result and its binding to the journey.

#### Scenario: Resumption
- **WHEN** a valid external result arrives after a runtime restart
- **THEN** the correct unexpired journey resumes from its checkpoint without repeating completed side effects

### Requirement: Reusability
<!-- requirement-id: FOR-06-004 -->
Forma SHALL support reuse of complete flows and individual components across compatible clients with isolated execution state.

#### Scenario: Reusability
- **WHEN** two clients use the same flow
- **THEN** they share implementation but not request-specific mutable state

### Requirement: Conditional execution
<!-- requirement-id: FOR-06-005 -->
Forma SHALL support branching using ordinary code within protected security boundaries.

#### Scenario: Conditional execution
- **WHEN** risk evaluation requires additional authentication
- **THEN** the required branch executes before authentication can succeed

### Requirement: Secure alternatives
<!-- requirement-id: FOR-06-006 -->
Forma SHALL permit alternative authentication methods only when explicitly authorized and satisfying applicable assurance requirements. Dependency failures SHALL NOT silently bypass required checks.

#### Scenario: Secure alternatives
- **WHEN** BankID becomes unavailable
- **THEN** an approved equivalent alternative is offered or the journey fails safely

### Requirement: Timeouts
<!-- requirement-id: FOR-06-007 -->
Forma SHALL enforce bounded configurable journey deadlines and reject expired results.

#### Scenario: Timeouts
- **WHEN** a callback arrives after the deadline
- **THEN** resumption is rejected and no authentication success is recorded

### Requirement: Versioning
<!-- requirement-id: FOR-06-008 -->
Forma SHALL preserve compatible flow versions for active journeys or safely restart or terminate incompatible journeys; mandatory security updates SHALL take precedence.

#### Scenario: Versioning
- **WHEN** a new flow version is deployed mid-journey
- **THEN** the journey resumes compatibly or is safely restarted or terminated

### Requirement: Simulation
<!-- requirement-id: FOR-06-009 -->
Forma SHALL provide test doubles and simulated authentication outcomes for development and tests; simulation SHALL NOT satisfy real production authentication.

#### Scenario: Simulation
- **WHEN** a developer tests a BankID journey locally
- **THEN** success, failure and timeout can be simulated without real credentials or external calls

### Requirement: Visualization
<!-- requirement-id: FOR-06-010 -->
Forma SHALL expose inspectable execution paths and support flow visualization where technically possible, distinguishing observed paths from inferred structure.

#### Scenario: Visualization
- **WHEN** a conditional flow executes
- **THEN** the developer can inspect the selected branch without assuming all possible paths can be statically derived

### Requirement: Execution integrity
<!-- requirement-id: FOR-06-011 -->
Forma SHALL protect persisted state confidentiality and integrity, bind resumption to the correct request and client, validate external results, and prevent duplicate or concurrent completion and replay.

#### Scenario: Execution integrity
- **WHEN** a duplicate or unauthorized callback is received
- **THEN** it cannot advance or complete the journey again or access another journey

### Requirement: Cancellation
<!-- requirement-id: FOR-06-012 -->
Forma SHALL support safe cancellation and expiry cleanup including bounded handling of external side effects.

#### Scenario: Cancellation
- **WHEN** a user abandons or cancels authentication
- **THEN** the journey becomes non-resumable and associated resources are cleaned up according to policy

### Requirement: Multilingual authentication components
<!-- requirement-id: FOR-06-013 -->
Forma SHALL design reusable authentication component semantics so that future supported SDKs can implement authentication steps and journeys using native tooling. Runtime-managed suspension, resumption, deadlines and execution integrity SHALL remain authoritative; arbitrary cross-language call-stack persistence is not required.

#### Scenario: Multilingual authentication components
- **WHEN** a future supported Java authentication component participates in a resumable journey
- **THEN** the runtime applies the same applicable authentication, state-binding, timeout and resumption guarantees as for native Rust, with unsupported execution patterns documented
