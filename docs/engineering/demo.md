# Passkey demo

`./scripts/demo.sh`, then open http://localhost:3000. It needs Docker (for a
throwaway Postgres) and a browser with passkey support. Ctrl+C stops it.

It shows sign-up with a passkey, log in, log out, and passkeys surviving a
restart. Sessions are in the throwaway database, so a restart logs you out.

**Local demo only:** open sign-up, no rate limiting, one request at a time, no
account recovery. It does not use the OAuth/OIDC engine or refresh tokens.

Verified on 2026-12-29 by hand-run script in Chrome with a virtual
authenticator: sign up, log out, log in after an app restart, taken name
refused. Not run in CI, and not tried with a physical device.
