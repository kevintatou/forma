# oauth-as adapter experiment

Part of #30. Puts `oauth-as` 1.2.0 behind Forma's `ProtocolEngine` contract and runs Forma's shared conformance suite and the unchanged `forma-conformance::app::sign_in` application against it.

What it shows: the application compiles and runs without engine types, the real engine passes the same cases as the in-memory double, and `oauth-as` has no ID token support, so the ID token case fails closed through `GuardedEngine` rather than being skipped. The issued token is also checked by `oauth-as`'s own introspection, not by Forma.

What it does not show: OIDC (no ID token or nonce), production readiness, or a chosen engine. This is not an approved adapter. It lives outside the root workspace on purpose, so engine dependencies stay out of Forma's core graph and `check_engine_boundary.py` stays strict. Any production adapter needs its own crate in `APPROVED_ADAPTERS` after the selection ADR.

Run: `cargo test --locked` in this directory.
