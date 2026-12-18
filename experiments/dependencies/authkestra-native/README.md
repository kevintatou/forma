# Native Authkestra bridge (isolated experiment)

This connects the existing native Forma application, client registry and synthetic authentication composition directly to Authkestra OP 0.16.1 through a private test translation. The developer components import only Forma. The engine is responsible for authorization code, PKCE, signing and token issuance. No permanent fork or engine dependency in the root workspace.

Three cases: successful native identity reflected in a verified OIDC ID token and code replay rejected; rejected native authentication/client/callback never invokes the protocol handler; wrong PKCE verifier fails after native authentication. The test verifies using public key material and an independent validation configuration (jsonwebtoken is also used upstream; this is not independent crypto). This is a handler-level test, not a local browser login, production-ready adapter, or certified OIDC implementation. The separate prior protocol experiment includes browser verification. Actual claims enrichment requires the upstream hook.

The initial CI run resolves a lockfile; commit the generated lock and formatting before considering merge. Strict Forma audit remains required and is expected to flag known unresolved dependencies. No security exception, production deployment, or public SDK backend commitment.
