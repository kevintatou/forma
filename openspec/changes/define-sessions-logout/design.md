# Design

## Context
Drafted for the v0.5 beta gates in issue #141.

## Decisions (proposed)
- Defaults: 30 minutes idle, 12 hours absolute, both configurable within bounds.
- Opaque server-side sessions stored in Postgres; cookies are Secure, HttpOnly and SameSite.
- Rotate refresh tokens on every use; reuse revokes the token family. Claims are re-evaluated on refresh.
- Issued access tokens stay valid until they expire (5 minutes by default); document this.
