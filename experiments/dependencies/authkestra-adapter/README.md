# Authkestra adapter experiment

Part of #13 and #30. Puts the Authkestra OP (pinned fork commit, experiments only) behind Forma's `ProtocolEngine` contract and runs the shared `forma-conformance` suite and the unchanged `sign_in` application against it.

Shown: the shared suite passes (correct login, wrong verifier, replay, redirect and client mismatch, ID token). The ID token is requested through the `openid` scope and verified by a separate JWT library using only the public key, with wrong issuer, wrong audience and wrong key all failing. Same application code as the in-memory double and oauth-as.

Not shown: nonce handling (the contract has no nonce yet), discovery and JWKS endpoints over HTTP (covered by `authkestra-native`), expiry as a shared case, or production readiness. Do not claim OIDC for a release from this experiment alone. PKCE `plain` and missing PKCE cannot be expressed through the contract's types, so they are prevented at construction rather than tested here.

The fork pin follows `docs/engineering/engine-pin-policy.md`. Needs `openssl` for a throwaway development key. Run: `cargo test --locked`.
