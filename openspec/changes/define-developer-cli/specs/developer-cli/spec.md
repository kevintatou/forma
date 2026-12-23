## ADDED Requirements

### Requirement: Runnable project scaffolding
<!-- requirement-id: FOR-17-001 -->
Forma SHALL provide a project-scaffolding command (`forma new`) that creates a complete editable runnable identity application with explicit code-defined configuration.

#### Scenario: Runnable project scaffolding
- **WHEN** a new developer scaffolds an application in a clean supported environment
- **THEN** the documented starter can be built and run without undocumented manual edits

### Requirement: Frictionless local runtime
<!-- requirement-id: FOR-17-002 -->
Forma SHALL provide `forma dev` with isolated automatic development signing keys and supported hot reload; incompatible active journeys SHALL be safely preserved, restarted or terminated. Local defaults SHALL NOT enable production mode.

#### Scenario: Frictionless local runtime
- **WHEN** a developer starts a generated local application and changes supported code
- **THEN** the local runtime starts without manual key configuration; supported reloads maintain applicable security and state guarantees

### Requirement: Integrated test command
<!-- requirement-id: FOR-17-003 -->
Forma SHALL provide `forma test` for running application authentication, authorization and security regression tests with actionable exit status.

#### Scenario: Integrated test command
- **WHEN** a required test fails
- **THEN** the command reports a failure and exits nonzero for CI

### Requirement: Inspector command
<!-- requirement-id: FOR-17-004 -->
Forma SHALL provide `forma inspect` to access interactive flow and execution evidence with redaction enforced.

#### Scenario: Inspector command
- **WHEN** a developer inspects a failing synthetic authentication journey
- **THEN** the command presents available trace and flow evidence without leaking sensitive values

### Requirement: Actionable diagnostics
<!-- requirement-id: FOR-17-005 -->
Forma SHALL provide `forma doctor` to diagnose supported environment, dependency and configuration problems with actionable suggestions, without silently changing configuration.

#### Scenario: Actionable diagnostics
- **WHEN** a required prerequisite is missing
- **THEN** the diagnostic identifies the problem and a proposed remedy without pretending execution succeeded
