## ADDED Requirements

### Requirement: Operator keys
<!-- requirement-id: FOR-25-001 -->
Forma SHALL require an operator-supplied signing key outside local development and SHALL refuse to start without it.

#### Scenario: Operator keys
- **WHEN** a non-development profile has no key
- **THEN** startup fails without generating one

### Requirement: Rotation overlap
<!-- requirement-id: FOR-25-002 -->
Forma SHALL rotate signing keys while published verification keys cover unexpired tokens.

#### Scenario: Rotation overlap
- **WHEN** the signing key is rotated
- **THEN** earlier unexpired tokens still verify

### Requirement: External signing
<!-- requirement-id: FOR-25-003 -->
Forma SHALL support signing through a provider that never exposes private key material, failing closed when it is unavailable.

#### Scenario: External signing
- **WHEN** the signer is unreachable
- **THEN** no token is issued

### Requirement: Key secrecy
<!-- requirement-id: FOR-25-004 -->
Forma SHALL keep private keys out of logs, errors, the Inspector and the repository.

#### Scenario: Key secrecy
- **WHEN** a key error occurs
- **THEN** no key material appears

### Requirement: Compromised key withdrawal
<!-- requirement-id: FOR-25-005 -->
Forma SHALL let an operator immediately stop signing with and unpublish a compromised key, documenting that verifier caches may delay the effect.

#### Scenario: Compromised key withdrawal
- **WHEN** a key is marked compromised
- **THEN** it no longer signs and is removed from published keys
