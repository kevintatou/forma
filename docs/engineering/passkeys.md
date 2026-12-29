# Passkeys (experimental)

`forma-passkeys` is an optional crate for adding and signing in with passkeys.
`webauthn-rs` does the WebAuthn verification; the crate adds the account rules.

## What it enforces
- A passkey is added only for an account verified in the same browser session
  within five minutes, or with a single-use invitation.
- A passkey belongs to one account, and a returned user handle must match it.
- Challenges are single use, expire after five minutes and are tied to the
  session. Starting again in a session replaces the earlier challenge.
- User verification (PIN or biometrics) is required.
- Removing a passkey ends what was started or proven with it. No weaker method
  takes its place.

## What it does not do yet
- **Passkeys are kept in memory.** A restart forgets them.
- It is not part of a `forma new` application, and it has no browser screens or
  Inspector trace. Tests use a software passkey, not a real browser or device.
- No rate limiting. Starting a sign-in for a named account reveals whether the
  account has a passkey, and many sessions can fill the sign-in limit (1024)
  for up to five minutes.
- Removing a passkey does not end application sessions already issued.

## Using it
Session values passed to `Session::new` must be secret and random, such as an
HTTP-only session cookie. `verified_by_application` is a promise by your code
that it has just verified the account; never pass it a name from a request.

## Licence
`webauthn-rs` and its companion packages are MPL-2.0, allowed per package and
version in `deny.toml`. Changes to their files must be published under MPL-2.0,
and binary distributions must say where their source is.
