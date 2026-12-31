# Passkey demo

`./scripts/demo.sh`, then open http://localhost:3000. It needs Docker (for a
throwaway Postgres) and a browser with passkey support. Ctrl+C stops it.

It shows sign-up with a passkey, recovery codes, log in, log out, and passkeys
surviving a restart. Sessions are in the throwaway database, so a restart logs
you out.

To try recovery: sign up, save a code, log out, delete the passkey in your
browser (Chrome: `chrome://settings/passkeys`), then enter your name and the
code under "Lost your passkey?". The recovery notices appear in the terminal.
With the old passkey still on the device, the browser refuses to add another.

**Local demo only:** open sign-up, no rate limiting, one request at a time, no
operator recovery. It does not use the OAuth/OIDC engine or refresh tokens.

Verified on 2026-12-29 by hand-run script in Chrome with a virtual
authenticator: sign up, log out, log in after an app restart, taken name
refused. Not run in CI, and not tried with a physical device.

Verified on 2026-12-31 the same way: recovery codes shown, a wrong code refused,
a lost passkey replaced with a code, and the earlier login ended.
