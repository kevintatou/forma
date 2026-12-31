## ADDED Requirements

### Requirement: Recovery codes
<!-- requirement-id: FOR-16-001 -->
Forma SHALL issue single-use recovery codes shown once and stored hashed, allowing only the addition of a passkey.

#### Scenario: Recovery codes
- **WHEN** a used recovery code is presented again
- **THEN** it is refused

### Requirement: Attempt limit
<!-- requirement-id: FOR-16-002 -->
Forma SHALL limit failed recovery code attempts per account.

#### Scenario: Attempt limit
- **WHEN** five wrong codes were tried within an hour
- **THEN** further attempts are refused, including a correct code

### Requirement: No weak recovery
<!-- requirement-id: FOR-16-003 -->
Forma SHALL NOT offer recovery based only on access to an email address or phone number.

#### Scenario: No weak recovery
- **WHEN** a caller proves only control of the account's email
- **THEN** no passkey can be added

### Requirement: Old access ends
<!-- requirement-id: FOR-16-004 -->
Forma SHALL end the account's sessions and refresh tokens on recovery, and remove old passkeys on operator-assisted recovery.

#### Scenario: Old access ends
- **WHEN** an account is recovered
- **THEN** sessions and refresh tokens issued before it stop working

### Requirement: Owner notification
<!-- requirement-id: FOR-16-005 -->
Forma SHALL require the application to handle a recovery notification, carrying no secrets.

#### Scenario: Owner notification
- **WHEN** a recovery code is used
- **THEN** the application is told which account and how

### Requirement: Explicit identity linking
<!-- requirement-id: FOR-16-006 -->
Forma SHALL link identities only from a recently verified session and never by matching names or email addresses.

#### Scenario: Explicit identity linking
- **WHEN** an external identity has the same email as an account
- **THEN** nothing is linked automatically
