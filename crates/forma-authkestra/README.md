# forma-authkestra

Private adapter that puts the Authkestra OP behind Forma's `ProtocolEngine`
contract. It is the only crate in the root workspace allowed to depend on a
protocol engine. No Authkestra type appears in its public API.

**Local preview only.** [ADR 0007](../../docs/adr/0007-temporary-authkestra-fork.md)
allows the pinned fork commit here for synthetic loopback use. The adapter refuses
any issuer or redirect that is not `http` on an explicit loopback address, keeps
all state in memory, and is not approved for production or published.

Tested here: the shared `forma-conformance` suite, the unchanged `sign_in`
application, nonce binding, exact redirect matching, loopback refusal, and ID
token verification with a separate JWT library (wrong issuer, audience and key
all fail).

The required pre-sign enrichment constructor binds a typed local client and
applies the same narrow policy as the experimental bridge: access membership
and ID display_tier, only with granted profile scope, no protected names,
and a 500 ms deadline. Failed enrichment refuses issuance and consumes the
grant. It does not enable optional providers or a general claim policy.

Not provided here: HTTP endpoints, discovery, JWKS or expiry tests. The
generated app still gets those from the isolated
`experiments/dependencies/authkestra-native` bridge.

Tests need `openssl` for a throwaway key: `cargo test --locked -p forma-authkestra`.
