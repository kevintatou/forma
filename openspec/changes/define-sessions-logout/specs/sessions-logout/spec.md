## ADDED Requirements

### Requirement: Server-side sessions
<!-- requirement-id: FOR-13-001 -->
Forma SHALL keep sessions server side behind unguessable identifiers, issuing a new identifier at authentication.

#### Scenario: Server-side sessions
- **WHEN** a pre-login identifier is presented after login
- **THEN** it grants nothing

### Requirement: Expiry
<!-- requirement-id: FOR-13-002 -->
Forma SHALL enforce bounded idle and absolute session lifetimes.

#### Scenario: Expiry
- **WHEN** a session passes either limit
- **THEN** the user must authenticate again

### Requirement: Logout and revocation
<!-- requirement-id: FOR-13-003 -->
Forma SHALL end the session and revoke its refresh tokens on logout or administrative revocation.

#### Scenario: Logout and revocation
- **WHEN** a refresh token is used after logout
- **THEN** it is refused

### Requirement: Refresh rotation
<!-- requirement-id: FOR-13-004 -->
Forma SHALL rotate refresh tokens and revoke the whole family when a used token is presented again.

#### Scenario: Refresh rotation
- **WHEN** an old refresh token is replayed
- **THEN** every token in the family stops working

### Requirement: Claims on refresh
<!-- requirement-id: FOR-13-005 -->
Forma SHALL re-evaluate mutable claims and policy on refresh, or refuse the grant.

#### Scenario: Claims on refresh
- **WHEN** access was removed since login
- **THEN** refresh does not issue the old claims

### Requirement: Request forgery protection
<!-- requirement-id: FOR-13-006 -->
Forma SHALL protect state-changing browser requests against cross-site forgery.

#### Scenario: Request forgery protection
- **WHEN** another site submits a logout or consent request
- **THEN** it is rejected
