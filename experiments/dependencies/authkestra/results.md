# Authkestra OP phase 1 — results

Date: 2026-12-15. Actual CI run [49665198062](https://github.com/kevintatou/forma/actions/runs/49665198062), head e0bcf6368008c21a579a71841dd4a9a666be238d. Rust/Cargo 1.100.1, Ubuntu 26.04, OpenSSL 3.5.5, 284 resolved packages. Test profile compile: 56.25 seconds; 7 tests passed in 2.06 seconds (includes a deliberate 2-second expiry wait). Single observation; not a comparative benchmark. CI artifact [16938927212](https://github.com/kevintatou/forma/actions/runs/49665198062/artifacts/16938927212) SHA256 17157a21bb0e9176b60e8967a1461adec71f7a49afde678c25c114b7d5970f3a verified on download; its exact generated Cargo.lock is now committed.

| Case | Outcome |
| --- | --- |
| Code exchange + S256 PKCE, state, JWKS and discovery structures | Pass |
| ID token signature, issuer, audience, expiry, subject, nonce; wrong audience rejected | Pass |
| Consumed code replay | Pass |
| Missing/wrong verifier | Pass |
| Client and token-request redirect binding | Pass |
| Unknown client/invalid redirect not redirected | Pass |
| Missing PKCE, plain PKCE, forbidden scope | Pass |
| Expired code | Pass |
| Protected issuer collision in low-level signer | Pass |
| HTTP discovery/JWKS/authorization/token/browser flow | Not tested |
| Custom claims injection into actual standard grant | Not tested |
| Security/maintenance/license gate, memory, startup, cross-candidate benchmarks | Not tested |

The test exercises actual upstream handlers with a synthetic application-owned identity and ephemeral key. The verifier is separately configured from public key material, but uses the same JWT library as the engine. A successful collision test does not demonstrate a safe extensibility point. Do not select the engine yet: evaluate the claims insertion boundary and HTTP host duties, then compare the OAuth-only candidate. No production requirement verification credit.
