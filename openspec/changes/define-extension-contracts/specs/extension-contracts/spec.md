## ADDED Requirements

### Requirement: Typed extension interfaces
<!-- requirement-id: FOR-09-001 -->
Forma SHALL expose strongly typed extension contracts with explicit inputs, outputs and failures.

#### Scenario: Typed extension interfaces
- **WHEN** an extension returns an unsupported result
- **THEN** the SDK or runtime rejects it without converting it into success

### Requirement: Reusable packaged extensions
<!-- requirement-id: FOR-09-002 -->
Forma SHALL support independently packaged reusable components and explicit compatibility/version requirements.

#### Scenario: Reusable packaged extensions
- **WHEN** a developer uses a compatible packaged component in two applications
- **THEN** the component can be reused without sharing mutable execution state

### Requirement: Bounded asynchronous extensions
<!-- requirement-id: FOR-09-003 -->
Forma SHALL support asynchronous extension execution with explicit deadlines and cancellation semantics; late results SHALL NOT advance cancelled or expired requests.

#### Scenario: Bounded asynchronous extensions
- **WHEN** an extension responds after its deadline
- **THEN** the result is rejected and required execution fails safely

### Requirement: Least privilege extension context
<!-- requirement-id: FOR-09-004 -->
Forma SHALL expose only authorized scoped runtime capabilities and restrict access to secrets, other clients and protected protocol state. Execution trust and isolation limits SHALL be documented.

#### Scenario: Least privilege extension context
- **WHEN** an extension requests a capability it has not been granted
- **THEN** the runtime rejects the request without exposing protected state

### Requirement: Language-independent semantics
<!-- requirement-id: FOR-09-005 -->
Forma SHALL define language-independent behavior for supported extension contracts while allowing native tooling in each supported SDK.

#### Scenario: Language-independent semantics
- **WHEN** a future Java component implements the same contract as a Rust component
- **THEN** applicable validation, failure, permission and deadline semantics remain consistent; unsupported execution patterns are documented
