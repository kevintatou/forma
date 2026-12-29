## ADDED Requirements

### Requirement: Provider contract
<!-- requirement-id: FOR-10-001 -->
Forma SHALL express an external provider as start, collect and cancel steps with validated, request-bound results.

#### Scenario: Provider contract
- **WHEN** a result belongs to another transaction
- **THEN** it is rejected

### Requirement: BankID test environment
<!-- requirement-id: FOR-10-002 -->
Forma SHALL support BankID authentication in the official test environment and SHALL refuse production endpoints in beta.

#### Scenario: BankID test environment
- **WHEN** a production endpoint is configured
- **THEN** startup fails

### Requirement: Personal number handling
<!-- requirement-id: FOR-10-003 -->
Forma SHALL NOT persist or log the national identity number; it SHALL persist at most an application-scoped keyed identifier.

#### Scenario: Personal number handling
- **WHEN** a sign-in completes and state is inspected
- **THEN** the number is absent

### Requirement: Explicit account linking
<!-- requirement-id: FOR-10-004 -->
Forma SHALL link external identities to accounts only through an explicit, authenticated step.

#### Scenario: Explicit account linking
- **WHEN** an external identity shares an email with an account
- **THEN** no link is created automatically

### Requirement: Outage behaviour
<!-- requirement-id: FOR-10-005 -->
Forma SHALL fail closed on provider outage, timeout or cancellation, offering only alternatives the application declared equally strong.

#### Scenario: Outage behaviour
- **WHEN** BankID is unavailable
- **THEN** a weaker method is not offered

### Requirement: Test identities stay in test
<!-- requirement-id: FOR-10-006 -->
Forma SHALL allow test-environment identity results only in isolated development or test profiles and SHALL NOT issue production sessions or tokens from them.

#### Scenario: Test identities stay in test
- **WHEN** a production profile receives a test BankID result
- **THEN** no session or token is issued
