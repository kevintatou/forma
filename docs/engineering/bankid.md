# BankID (experimental, test environment only)

`forma-bankid` is an optional crate for signing in with Swedish BankID against
BankID's test environment. It cannot be pointed at production.

Facts checked on 2026-12-31 at developers.bankid.com: the Relying Party API 6.0
at `https://appapi2.test.bankid.com/rp/v6.0/`, `/auth`, `/collect` and
`/cancel`, the animated QR code, the autostart URL and the test certificate.

## What it enforces
- Only BankID's test CA is trusted, only the test address is called, and
  `Profile::Production` is refused at startup.
- An order belongs to the browser session that started it, is completed at most
  once and is dropped after five minutes.
- A result for another order, or for another person than required, is refused.
- Same-device starts are refused unless BankID saw the same IP address as the
  application.
- The personal number is given to the application once and not kept. The stored
  identifier is an HMAC of it under an application key.
- Outage, failure and timeout end without a sign-in.

## What it does not do
- No production use, no signing, no `/phone` endpoints, no `returnUrl`.
- No linking to accounts. Link only from an already signed-in session.
- The application chooses which other sign-in methods it offers when BankID is
  down; do not offer a weaker one.
- **A QR code can still be relayed by someone talking a person through it.**
  The animation makes that harder, not impossible.
- Orders are in memory, and nothing rate limits starting them.
- A test BankID can be made for any personal number: it proves nothing.

## Testing it
`cargo test -p forma-bankid` uses a stand-in for BankID and the published QR
example. One ignored test starts, checks and cancels an order in the real test
environment; set `FORMA_BANKID_CERT` and `FORMA_BANKID_KEY` to the PEM files
`scripts/demo.sh` writes under `target/bankid-test/` and run it with
`-- --ignored`. It is not run in CI.

Approving an order needs a test BankID on a phone, which only a person can do.
**That step has not been verified.**
