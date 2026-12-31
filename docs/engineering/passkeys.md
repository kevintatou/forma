# Passkeys (experimental)

`forma-passkeys` is an optional crate for adding and signing in with passkeys.
`webauthn-rs` does the WebAuthn verification; the crate adds the account rules.

## What it enforces
- A passkey is added only for an account verified in the same browser session
  within five minutes, for a new account, or through recovery. A plain
  invitation is only for an account with no passkey. An invitation lasts 24
  hours, survives restarts (stored as a digest) and replaces earlier ones.
  Opening it uses it up, even if adding the passkey then fails.
- A passkey belongs to one account, and a returned user handle must match it.
- Challenges are single use, expire after five minutes and are tied to the
  session. Starting again in a session replaces the earlier challenge.
- User verification (PIN or biometrics) is required.
- Removing a passkey ends what was started or proven with it. No weaker method
  takes its place.

## Recovery
Off until the application supplies `on_recovery`. That handler must end the
account's sessions and refresh tokens and notify the owner; if it fails, the
account is not recovered.

- **Recovery codes:** ten per account, 80 random bits, shown once, stored as
  digests, each usable once. Making new ones needs a recent verification and
  replaces the old. A code only adds a passkey; it signs nobody in.
- Five wrong codes in an hour block the account's codes until the hour passes.
  Anyone who knows an account name can cause that block.
- **Operator recovery:** `invite_recovery`, after the application has verified
  the person. Finishing it removes the old passkeys and codes.
- There is no email or text-message recovery and no waiting period (owner
  choice, 2026-12-31).
- Identity linking is not built; nothing links accounts by name or email.

## What it does not do yet
- With `Passkeys::new`, a restart forgets passkeys. `Passkeys::persistent`
  keeps them in a local SQLite file (one host; no Postgres, no schema migration
  yet). Challenges are always in memory, so finishing one must reach the process
  that started it.
- It is not part of a `forma new` application, and it has no browser screens or
  Inspector trace. Tests use a software passkey, not a real browser or device.
- No rate limiting. Starting a sign-in for a named account reveals whether the
  account has a passkey, and many sessions can fill the sign-in limit (1024)
  for up to five minutes.
- Removing a passkey does not end application sessions already issued.
- The application must keep recovery codes out of logs and rate limit the
  endpoint that accepts them.

## The saved file
Public credential data, account names and digests of invitations and recovery
codes are stored, unencrypted, in an owner-only file. Nothing detects edits: whoever can write the file can add
their own passkey to any account. Restoring an old copy brings back removed
passkeys.

## Using it
Session values passed to `Session::new` must be secret and random, such as an
HTTP-only session cookie. `verified_by_application` is a promise by your code
that it has just verified the account; never pass it a name from a request.

## Licence
`webauthn-rs` and its companion packages are MPL-2.0, allowed per package and
version in `deny.toml`. Changes to their files must be published under MPL-2.0,
and binary distributions must say where their source is.
