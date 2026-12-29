## ADDED Requirements

### Requirement: Passkey sign-in
<!-- requirement-id: FOR-14-001 -->
Forma SHALL verify passkey registration and authentication with a maintained WebAuthn implementation, checking challenge, origin, relying party and user verification.

#### Scenario: Passkey sign-in
- **WHEN** a response has a wrong or reused challenge or origin
- **THEN** authentication is rejected

### Requirement: Trusted enrollment
<!-- requirement-id: FOR-14-002 -->
Forma SHALL register a credential only for an account already verified in the current session or holding a single-use invitation.

#### Scenario: Trusted enrollment
- **WHEN** an anonymous caller tries to add a passkey to an account
- **THEN** registration is refused

### Requirement: Credential removal
<!-- requirement-id: FOR-14-003 -->
Forma SHALL let an account remove a credential and SHALL NOT silently downgrade to a weaker method.

#### Scenario: Credential removal
- **WHEN** the last passkey is removed
- **THEN** no weaker method becomes available without explicit application policy

### Requirement: Credential data protection
<!-- requirement-id: FOR-14-004 -->
Forma SHALL store only public credential data and SHALL keep credential identifiers out of logs and the Inspector.

#### Scenario: Credential data protection
- **WHEN** a passkey sign-in is inspected
- **THEN** no credential identifier or challenge is shown

### Requirement: Credential ownership
<!-- requirement-id: FOR-14-005 -->
Forma SHALL bind each credential to exactly one account and SHALL verify the returned user handle against it.

#### Scenario: Credential ownership
- **WHEN** an assertion names a different account than its credential
- **THEN** authentication is rejected

### Requirement: Recent verification for changes
<!-- requirement-id: FOR-14-006 -->
Forma SHALL require recent reauthentication to add or remove credentials or link identities, except for a short-lived, account-bound, single-use invitation.

#### Scenario: Recent verification for changes
- **WHEN** an old session tries to add a passkey
- **THEN** reauthentication is required
