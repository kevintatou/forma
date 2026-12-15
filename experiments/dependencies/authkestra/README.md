# Authkestra OP feasibility probe (phase 1)
Part of #10. Candidate: authkestra-op 0.15.3, source tag authkestra-op-v0.15.3. This is deliberately separate from the production workspace. Run with Rust 1.100.1, Cargo and OpenSSL available.

The first slice calls the candidate's actual protocol handlers against its in-memory stores. It tests authorization, PKCE, token exchange, redirect/client binding, replay, expiry, scope checks, metadata/JWKS construction and verification via the public RSA key. The login result crosses a tiny Forma-owned subject boundary. No listener, browser, real users, credentials or runtime dependency selection. The verifier uses jsonwebtoken, also used upstream; this is separately configured public-key validation, not an independent crypto implementation.

```sh
cargo generate-lockfile
cargo test --locked
```

CI retains the resolved lockfile and dependency tree. Commit the resolved lockfile before reproducibility is claimed. Exact direct dependency pins are provisional; do not silently select different versions if resolution fails.

Pending after this slice: independent HTTP/browser verification (including discovered endpoints), meaningful custom claim injection through the authorization-code grant, cross-provider semantic contracts, advisory/license gate, repeated benchmark, oauth-as baseline, and ADR. Source inspection suggests overriding the authorization-code grant may be necessary for arbitrary signed claims; do not classify a signer collision test as enrichment integration. No production requirements credited until the real runtime is verified.
