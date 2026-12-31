# Design

## Context
Passkeys and 24-hour invitations exist in `forma-passkeys`; workshop 14 covers
them. This draft covers what happens when a passkey is lost.

## Proposed decisions
1. Three ways back, strongest first: another passkey, a recovery code, an
   operator-issued invitation after the application has verified the person.
2. Ten recovery codes, each usable once, shown once, stored hashed. A code only
   allows adding a passkey; it does not sign anyone in.
3. At most five wrong codes per account per hour.
4. No self-service recovery by email or SMS alone.
5. Recovery ends all sessions and refresh tokens. Operator recovery also
   removes the old passkeys.
6. The application must be given a notification to send the account owner.
   No waiting period in beta.
7. Identities are linked only from a freshly verified session, never because
   names or email addresses match.

## Open questions for the owner
- Waiting period (for example 24 hours) before a recovered account works?
  Safer against theft, worse for a locked-out person. Proposed: not in beta.

## Not covered
How an application verifies a person. BankID could serve once built.
