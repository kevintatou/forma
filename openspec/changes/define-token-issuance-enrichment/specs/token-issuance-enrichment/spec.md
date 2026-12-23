## ADDED Requirements

### Requirement: Separate custom token claims
<!-- requirement-id: FOR-07-001 -->
Forma SHALL support separate developer-defined claims for access tokens and ID tokens, applied through a validated pre-sign boundary. Protocol-owned claims SHALL NOT be overwritten, and post-sign token reminting SHALL NOT be used as an enrichment mechanism.

#### Scenario: Separate custom token claims
- **WHEN** a component proposes an access-only claim and an ID-only claim or a protected claim
- **THEN** only permitted claims appear in the intended signed token; a protected claim is rejected before issuance

### Requirement: Client token lifetimes
<!-- requirement-id: FOR-07-002 -->
Forma SHALL allow explicit per-client token lifetimes within enforced deployment-wide security limits; invalid or out-of-bounds configuration SHALL fail validation.

#### Scenario: Client token lifetimes
- **WHEN** a client requests a lifetime above the deployment maximum
- **THEN** configuration is rejected rather than silently permitting the longer lifetime

### Requirement: Refresh rotation and reuse
<!-- requirement-id: FOR-07-003 -->
Forma SHALL provide built-in refresh-token rotation and reuse detection for supported refresh-token profiles; reuse SHALL be rejected and handled according to the documented revocation policy, without requiring application code to implement protocol checks.

#### Scenario: Refresh rotation and reuse
- **WHEN** an already-consumed refresh credential is presented
- **THEN** the reuse is detected, issuance is rejected, and applicable revocation policy is enforced

### Requirement: Claim eligibility
<!-- requirement-id: FOR-07-004 -->
Forma SHALL require explicit client and granted-scope eligibility for custom claims and validate both before signing.

#### Scenario: Claim eligibility
- **WHEN** a claim is proposed for an unauthorized client or scope
- **THEN** the claim cannot be issued; the configured failure behavior remains fail-closed for required eligibility

### Requirement: Signing provider contracts
<!-- requirement-id: FOR-07-005 -->
Forma SHALL expose pluggable signing-key providers for local signing and external KMS/HSM integration; automatically generated development keys SHALL be isolated to development and not enable production issuance.

#### Scenario: Signing provider contracts
- **WHEN** a production runtime has no configured usable signing provider
- **THEN** production issuance fails safely; the runtime never falls back to a development key

### Requirement: Bounded enrichment
<!-- requirement-id: FOR-07-006 -->
Forma SHALL support asynchronous external enrichment with explicit required or optional status, deadline and failure policy; failures SHALL NOT bypass required checks or grant additional claims.

#### Scenario: Bounded enrichment
- **WHEN** a required enricher fails or times out
- **THEN** issuance fails; an optional failed enricher may be omitted only according to explicit policy and never grants new privilege
