## ADDED Requirements

### Requirement: Product identity
<!-- requirement-id: FOR-01-001 -->
Forma SHALL provide a framework for developing complete identity applications using conventional software engineering practices.

#### Scenario: Application ownership
- **WHEN** a developer creates a Forma application
- **THEN** the application is owned by the developer and can be versioned, built and deployed independently

### Requirement: Enterprise capability
<!-- requirement-id: FOR-01-002 -->
Forma SHALL accommodate enterprise identity requirements without requiring all enterprise capabilities in its initial release.

#### Scenario: Incremental delivery
- **WHEN** a capability is outside the current release scope
- **THEN** its status and limitations are documented without claiming implementation

### Requirement: Code-first development
<!-- requirement-id: FOR-01-003 -->
Business behaviour SHALL be expressible in ordinary programming languages. Configuration SHALL primarily describe settings and environment-specific values.

#### Scenario: Conditional authentication
- **WHEN** a developer implements a conditional authentication requirement
- **THEN** the requirement can be implemented in conventional code without a mandatory proprietary DSL

### Requirement: Explicit composition
<!-- requirement-id: FOR-01-004 -->
Application-specific behaviour SHALL be composed through explicit, typed contracts. Interception MAY be used internally where necessary but SHALL NOT be the primary application development model.

#### Scenario: Custom token enrichment
- **WHEN** a developer adds a claims enrichment component
- **THEN** its registration, dependencies and applicable execution stage are explicit

### Requirement: Open standards
<!-- requirement-id: FOR-01-005 -->
Supported identity protocols SHALL conform to their declared standards and security profiles. Nonstandard extensions SHALL be explicitly documented.

#### Scenario: Protocol verification
- **WHEN** a release claims support for a protocol profile
- **THEN** applicable conformance evidence is available

### Requirement: Developer experience
<!-- requirement-id: FOR-01-006 -->
Forma SHALL treat development, debugging, testing and maintenance workflows as first-class product capabilities with measurable acceptance criteria.

#### Scenario: DX regression
- **WHEN** a release changes a developer workflow
- **THEN** the applicable benchmark is rerun and material regressions are reviewed

### Requirement: Evidence-driven architecture
<!-- requirement-id: FOR-01-007 -->
Architecture decisions SHALL evaluate existing implementations before introducing replacement components.

#### Scenario: New engine proposal
- **WHEN** a contributor proposes a new protocol engine
- **THEN** the proposal documents reuse alternatives, evidence, security risks and justification

### Requirement: Language strategy
<!-- requirement-id: FOR-01-008 -->
Forma SHALL prioritize one high-quality SDK initially and evaluate additional languages through demonstrated compatibility and developer experience.

#### Scenario: Additional SDK
- **WHEN** a new programming language is proposed
- **THEN** its tooling, contract compatibility and operational implications are evaluated

### Requirement: Infrastructure independence
<!-- requirement-id: FOR-01-009 -->
Forma SHALL avoid mandatory coupling to a particular cloud provider or Kubernetes. Application business logic SHALL remain independent of supported hosting environments.

#### Scenario: Hosting migration
- **WHEN** an application moves between supported infrastructure environments
- **THEN** hosting changes do not require changes to its business logic

### Requirement: Security invariants
<!-- requirement-id: FOR-01-010 -->
Forma SHALL preserve mandatory protocol and security invariants independently of application extensions. Security-sensitive failures SHALL fail safely.

#### Scenario: Invalid extension output
- **WHEN** an extension attempts to violate a mandatory security invariant
- **THEN** the operation is rejected without issuing an invalid token or granting unauthorized access

### Requirement: Open-source licensing
<!-- requirement-id: FOR-01-011 -->
Forma-owned project code SHALL be licensed under Apache License 2.0. Third-party dependencies SHALL be reviewed for licensing compatibility.

#### Scenario: New dependency
- **WHEN** a contributor introduces an incompatible dependency
- **THEN** the dependency is rejected or replaced

### Requirement: Community governance
<!-- requirement-id: FOR-01-012 -->
Forma SHALL pursue transparent, community-oriented development without requiring commercialization. Sponsorship and commercial support MAY be considered without compromising the open-source core.

#### Scenario: Governance decision
- **WHEN** a material project direction changes
- **THEN** the rationale and decision are documented for contributors

### Requirement: Optional AI assistance
<!-- requirement-id: FOR-01-013 -->
Forma MAY support optional development assistance such as scaffolding, test generation or sanitized diagnostic explanations. No specific AI feature is committed. AI SHALL NOT be required to execute identity applications or determine authentication and authorization outcomes.

#### Scenario: Offline execution
- **WHEN** an AI service is unavailable
- **THEN** normal identity operations continue independently of that service

### Requirement: Honest capability reporting
<!-- requirement-id: FOR-01-014 -->
Forma SHALL distinguish proposed, implemented, verified and released capabilities. Benchmark results SHALL be reproducible and SHALL NOT be fabricated.

#### Scenario: Unverified performance
- **WHEN** a performance target has not been measured
- **THEN** it is presented as a target rather than an achieved result

### Requirement: Multilingual identity development
<!-- requirement-id: FOR-01-015 -->
Forma SHALL pursue native SDKs enabling developers to implement identity application behaviour, including authentication, claims enrichment and policies, in supported programming languages against a shared runtime. The first developer preview SHALL be Rust-only; Java SHALL be prioritized as the second SDK. Support claims SHALL require demonstrated compatibility and security evidence.

#### Scenario: Multilingual identity development
- **WHEN** a second-language SDK is evaluated for release
- **THEN** its business component capabilities, native tooling, compatibility and security are verified before being advertised; the Rust preview does not depend on it
