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

## BankID test sign-in
The script downloads BankID's public test certificate and shows "Sign in with
BankID (test)". To approve it you need the BankID app set to the test
environment and a test BankID: follow
<https://developers.bankid.com/test-portal/bankid-for-test>.

**Use a spare phone or tablet.** Setting up test mode means uninstalling the
BankID app, which removes the real BankID stored on that device; you would have
to get a new one from your bank. A BankID sign-in is its own user in the demo; it is not linked to
a passkey account.

**Local demo only:** open sign-up, no rate limiting, one request at a time, no
operator recovery. It does not use the OAuth/OIDC engine or refresh tokens.

Verified on 2026-12-29 by hand-run script in Chrome with a virtual
authenticator: sign up, log out, log in after an app restart, taken name
refused. Not run in CI, and not tried with a physical device.

Verified on 2026-12-31 the same way: recovery codes shown, a wrong code refused,
a lost passkey replaced with a code, and the earlier login ended.
