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
- **The refresh tokens of `forma-sessions` are not connected to the OAuth
  engine**, which keeps its own (below). `refresh` returns who and what to
  issue for.
- Not part of a `forma new` application; not verified in a real browser.
- Local, unencrypted database connections only; no schema migration.
- One database lock serializes every request, which limits throughput.
- Revoking sessions does not end access tokens already issued.
- Anyone who can write the database can create or extend sessions.

## Refresh tokens in the protocol engine
`AuthkestraEngine::new_with_refresh` turns on the engine's refresh grant for
clients asking for `offline_access`. Its store adds reuse detection, a 12 hour
limit per sign-in, an application access check on every refresh, and
`revoke_refresh` for logout. It is separate from `forma-sessions`: it is held in
memory, and the application must call `revoke_refresh` itself on logout.

Over HTTP, `wire::requests::parse_token_request` accepts the refresh form
(`grant_type`, `client_id`, `refresh_token`; no scope change), discovery lists
the grant only when a client may use `offline_access`, and the token response
carries the new token. The local preview host handles the form, but a
`forma new` application does not turn refresh on, and it cannot yet be combined
with claim enrichment.