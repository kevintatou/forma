# Sessions and logout (experimental)

`forma-sessions` is an optional crate keeping sessions in Postgres.

## What it does
- The browser holds a random secret; only its digest is stored.
- Signing in always makes a new secret and ends the one presented before.
- Sessions end after 30 minutes without use or 12 hours in total (both
  configurable within limits), on logout, or when all of an account's sessions
  are revoked. An account keeps at most 20.
- The cookie is `Secure`, `HttpOnly`, `SameSite=Lax` and `__Host-` prefixed.
- Refresh tokens work once; reusing one ends its whole chain. They stay with
  their client and scopes and end with their session. The application's access
  check runs on every refresh. A refresh does not keep an idle session alive.
- Logout requires the session's form token. Use `check_csrf` on every other
  state-changing request too.

## What it does not do yet
- **Refresh tokens are not connected to the OAuth engine:** no token endpoint
  issues or accepts them yet. `refresh` returns who and what to issue for.
- Not part of a `forma new` application; not verified in a real browser.
- Local, unencrypted database connections only; no schema migration.
- One database lock serializes every request, which limits throughput.
- Revoking sessions does not end access tokens already issued.
- Anyone who can write the database can create or extend sessions.
