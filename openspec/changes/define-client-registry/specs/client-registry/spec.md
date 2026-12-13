## ADDED Requirements

### Requirement: Registration
<!-- requirement-id: FOR-05-001 -->
Forma SHALL support client registration through code, CLI, management APIs and authorized standards-based dynamic registration for supported profiles.

#### Scenario: Registration
- **WHEN** an authorized team registers a client through a supported interface
- **THEN** the registration is validated and persisted in the logical registry

### Requirement: Client profiles
<!-- requirement-id: FOR-05-002 -->
Forma SHALL support reusable client profiles with controlled overrides that cannot weaken mandatory security requirements.

#### Scenario: Client profiles
- **WHEN** multiple clients select a shared profile
- **THEN** each retains its own identifier and registration while sharing approved behaviour

### Requirement: Independent updates
<!-- requirement-id: FOR-05-003 -->
Authorized registration metadata changes SHALL be possible without recompiling application code, subject to ownership and lifecycle constraints.

#### Scenario: Independent updates
- **WHEN** an authorized owner updates a redirect URI
- **THEN** the validated change takes effect without recompiling the application

### Requirement: Ownership
<!-- requirement-id: FOR-05-004 -->
Each client SHALL have one explicit authoritative management source: externally managed code or GitOps, or registry-managed. Ownership changes SHALL be authorized and audited.

#### Scenario: Ownership
- **WHEN** a client is externally managed
- **THEN** its authoritative owner is discoverable and only permitted ownership workflows can change managed fields

### Requirement: Conflict detection
<!-- requirement-id: FOR-05-005 -->
Forma SHALL reject conflicting writes to externally managed fields with actionable diagnostics and preserve the existing valid registration. Registry-managed writes SHALL use version checking to prevent lost updates.

#### Scenario: Conflict detection
- **WHEN** an administrator edits a GitOps-managed redirect URI outside its authorized workflow
- **THEN** the write is rejected, the owner and remediation are identified, and the existing valid client remains operational

### Requirement: Credential rotation
<!-- requirement-id: FOR-05-006 -->
Forma SHALL support authorized credential rotation with bounded overlap where safe and SHALL NOT expose existing secret values.

#### Scenario: Credential rotation
- **WHEN** a confidential client rotates a credential
- **THEN** the new credential is provisioned securely and the old credential expires or is revoked according to policy

### Requirement: Capability permissions
<!-- requirement-id: FOR-05-007 -->
Client registrations SHALL only reference scopes, flows, token behaviour and other capabilities permitted by registration policy. Dynamic registration SHALL NOT introduce arbitrary executable code.

#### Scenario: Capability permissions
- **WHEN** a team requests an unauthorized scope or capability
- **THEN** the registration change is rejected

### Requirement: Client validation
<!-- requirement-id: FOR-05-008 -->
Forma SHALL validate redirect URIs, grant types, client authentication and applicable security requirements before activating registration changes.

#### Scenario: Client validation
- **WHEN** a registration contains an invalid redirect URI or insecure grant combination
- **THEN** the invalid registration is rejected without replacing the existing valid state

### Requirement: Client lifecycle
<!-- requirement-id: FOR-05-009 -->
Forma SHALL support authorized creation, update, disablement and retirement of clients with documented effects on associated state.

#### Scenario: Client lifecycle
- **WHEN** an authorized operator retires a client
- **THEN** new use is blocked and associated state is handled according to documented lifecycle policy

### Requirement: Compromise response
<!-- requirement-id: FOR-05-010 -->
Forma SHALL permit authorized emergency disablement regardless of ownership, block new access, and revoke associated access where technically supported. Reconciliation SHALL NOT automatically clear emergency disablement; re-enablement SHALL require explicit authorized action. Limitations of revocation for already issued tokens SHALL be documented.

#### Scenario: Compromise response
- **WHEN** GitOps reconciles an emergency-disabled client whose desired configuration is enabled
- **THEN** the emergency block remains effective until explicitly cleared by an authorized actor

### Requirement: Audit history
<!-- requirement-id: FOR-05-011 -->
Forma SHALL record authorized management changes and rejected security-relevant operations with actor, time, target and outcome, without recording secrets.

#### Scenario: Audit history
- **WHEN** a client is disabled or its ownership changes
- **THEN** the audit record identifies the actor, change and outcome

### Requirement: Unified registry
<!-- requirement-id: FOR-05-012 -->
CLI, Studio, SDK and management APIs SHALL operate on the same logical client registry and enforce consistent authorization, ownership and validation rules.

#### Scenario: Unified registry
- **WHEN** a client is updated through an authorized management interface
- **THEN** other interfaces reflect the resulting registration and cannot bypass its policy
