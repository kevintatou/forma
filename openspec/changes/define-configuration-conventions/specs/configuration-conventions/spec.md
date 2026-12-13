## ADDED Requirements

### Requirement: Zero-configuration local development
<!-- requirement-id: FOR-03-001 -->
Forma SHALL provide safe local development defaults without requiring external infrastructure or mandatory Forma-specific configuration files for basic applications.

#### Scenario: Zero-configuration local development
- **WHEN** a developer clones a basic Forma application and starts its development runtime
- **THEN** local storage, development keys and applicable simulated dependencies are available without manual provisioning

### Requirement: Code-first application behaviour
<!-- requirement-id: FOR-03-002 -->
Business behaviour SHALL be implemented through conventional application code. Forma SHALL NOT require a proprietary configuration-based programming language.

#### Scenario: Code-first application behaviour
- **WHEN** a developer implements conditional MFA
- **THEN** the condition and resulting behaviour can be expressed in ordinary code

### Requirement: Typed configuration
<!-- requirement-id: FOR-03-003 -->
Application settings SHALL support typed contracts, validation and actionable diagnostics.

#### Scenario: Typed configuration
- **WHEN** an integer setting receives an invalid string
- **THEN** Forma identifies the setting and expected type before activating the invalid configuration

### Requirement: Environment independence
<!-- requirement-id: FOR-03-004 -->
Environment-specific settings SHALL be externally supplied without requiring application business logic changes.

#### Scenario: Environment independence
- **WHEN** the customer service URL differs between test and production
- **THEN** the same application artifact can operate using the corresponding environment values

### Requirement: Production safety
<!-- requirement-id: FOR-03-005 -->
Production execution SHALL NOT silently fall back to insecure development defaults. Required security-sensitive configuration SHALL be validated before the affected service becomes ready.

#### Scenario: Production safety
- **WHEN** a required production signing key is absent
- **THEN** Forma refuses readiness and explains the missing requirement

### Requirement: Secret management
<!-- requirement-id: FOR-03-006 -->
Forma SHALL support secrets supplied through environment variables, mounted files and supported external secret providers. Secrets SHALL be excluded from ordinary diagnostic output.

#### Scenario: Secret management
- **WHEN** a database password is supplied through a secret provider
- **THEN** diagnostic commands expose its source and availability without exposing its value

### Requirement: Explicit configurable business values
<!-- requirement-id: FOR-03-007 -->
Developers SHALL be able to expose validated business parameters without requiring changes to application code. Changes SHALL respect applicable authorization and security constraints.

#### Scenario: Explicit configurable business values
- **WHEN** an authorized operator changes an explicitly configurable risk threshold
- **THEN** Forma validates the new value and applies it according to its declared lifecycle

### Requirement: Controlled configuration updates
<!-- requirement-id: FOR-03-008 -->
Forma SHALL distinguish settings supporting live updates from settings requiring controlled restart or redeployment. Security-sensitive changes SHALL be auditable.

#### Scenario: Controlled configuration updates
- **WHEN** an operator changes a restart-required setting
- **THEN** Forma reports the required restart instead of silently applying a partial update

### Requirement: Infrastructure tooling independence
<!-- requirement-id: FOR-03-009 -->
Forma SHALL NOT mandate Terraform, Kubernetes or any particular infrastructure provisioning tool.

#### Scenario: Infrastructure tooling independence
- **WHEN** an organization deploys a supported Forma application to a conventional VM
- **THEN** neither Terraform nor Kubernetes is required

### Requirement: Predictable configuration resolution
<!-- requirement-id: FOR-03-010 -->
Forma SHALL define deterministic configuration precedence and make effective value origins discoverable. Invalid or ambiguous configuration SHALL produce actionable diagnostics.

#### Scenario: Predictable configuration resolution
- **WHEN** multiple sources define the same setting
- **THEN** the documented precedence determines its effective value and diagnostic tooling explains the result

### Requirement: Configuration diagnostics
<!-- requirement-id: FOR-03-011 -->
Forma SHALL provide tooling to validate, inspect and compare effective configuration while redacting sensitive data.

#### Scenario: Configuration diagnostics
- **WHEN** a developer validates production configuration
- **THEN** missing settings, invalid values and relevant sources are reported without deploying the application or revealing secrets

### Requirement: Minimal configuration conventions
<!-- requirement-id: FOR-03-012 -->
Forma SHALL require zero Forma-specific configuration files where code and secure defaults suffice. Additional configuration files SHALL remain optional where supported alternatives exist.

#### Scenario: Minimal configuration conventions
- **WHEN** a simple application uses only secure defaults and supported external settings
- **THEN** it can be built and executed without a Forma-specific YAML file
