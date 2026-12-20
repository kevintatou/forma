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

## Phase 2–3: claims and real HTTP/browser (2026-12-15)

- [9 handler tests passed](https://github.com/kevintatou/forma/actions/runs/49667822786): actual ordinary-grant arbitrary attribute visibility, and delegate-then-remint for custom top-level access/ID claims.
- [10 tests passed](https://github.com/kevintatou/forma/actions/runs/49668005796): added real Axum loopback HTTP discovery, JWKS, validated redirect, form token exchange, independent client validation and replay rejection. HTTP fixture lock artifact [16940581695](https://github.com/kevintatou/forma/actions/runs/49668005796/artifacts/16940581695) SHA256 6fd022d9fd87dcc890dd4f9ecf98efd85276188a4c1eb68839fb8f5afdd075ac verified on download and committed, 289 registry packages including fixture dependencies.
- [11 tests passed on committed lock](https://github.com/kevintatou/forma/actions/runs/49668473684), head 2d476041bbe5814189ea553b7407ff0ce51466af: actual headless Chrome follows the redirect and exchanges the code; Web Crypto independently verifies RS256 signature via discovery and JWKS. Checks state, issuer, audience, subject, nonce, expiry/iat and no-store response; replay refused. Synthetic authenticated subject, not a real login system.

### Claims decision gate

Default arbitrary attributes are serialized inside the engine-specific nested identity claim; the synthetic internal marker was visible in both tokens. Arbitrary attributes do not become top-level claims. Forma must never pass general application state to the candidate identity.

The documented grant override allows delegation to existing code consumption and PKCE checks, then re-minting. The bounded test adapter adds an explicit membership claim to both valid tokens while preserving issuer, subject, audience, jti, nonce, scope, client binding and tested token type, and refuses duplicate/protected names and lifetime extension. It does NOT prove a general safe hook: signing twice introduces issuance timing/side effects, does not cover refresh, DPoP, mTLS or arbitrary future claims, and requires maintenance as the engine evolves. Do not adopt post-sign decoration or duplicate the grant for production. Prefer an upstream pre-sign claim hook, explicit approved typed claims scoped by token kind/client/scope, and test that enrichment failure returns no response token.

### Candidate comparison

[oauth-as experiment #27](https://github.com/kevintatou/forma/pull/27): six shared OAuth cases passed, opaque-token introspection confirmed and replay revokes the already issued opaque token. [Locked rerun passed](https://github.com/kevintatou/forma/actions/runs/49668512197). 28 registry packages in its smaller OAuth-only test graph. No demonstrated OIDC ID-token or nonce support, so not an equivalent protocol foundation for the required preview. Authkestra replay test verifies code cannot be redeemed again; it does not demonstrate revocation of a previously issued self-contained JWT. No comparative performance conclusion from these distinct feature graphs/runners.

Recommendation: Authkestra remains the leading provisional candidate for the synthetic OIDC walking skeleton, not a settled production selection. Resolve clean claims extension, dependency policy check, host responsibilities and scoped production conformance before the final ADR. No requirement verification credit.

## Phase 6: real fix lands, probes retired (2026-12-20)

The two local patch probes this directory used to evaluate (`upstream/01-rsa-runtime-upgrade.patch`, `upstream/02-authorization-code-presign.patch`, both applied only in a throwaway temp copy by `rsa_upgrade_probe.py`/`presign_probe.py`, never as a real dependency) are superseded: Kevin's reviewed fork `kevintatou/authkestra` now has both fixes applied for real, reviewed, built and tested on the fork itself (see #52, closed, and #56 for the fork's own remaining pre-existing/unrelated advisory gaps). This directory's `Cargo.toml` now pins `authkestra-op`/`authkestra-engine` to that fork at a fixed commit rather than the plain `0.16.0` registry release.

Both probe scripts and their CI jobs (`rsa-upgrade-probe`, the `presign_probe.py` step of `handler-tests`) are removed as dead weight now that what they were proving (a patch would fix the advisory / the pre-sign hook design works) is a real, applied, tested fix rather than a hypothesis. `upstream/` is left untouched as the historical record and a real, still-unsubmitted upstream contribution proposal — this repository does not open PRs against the real `Authkestra/authkestra` upstream; if these are to be contributed back, that is Kevin's call to make himself.

This does not change the provisional/non-selected status above, and still carries no production requirement verification credit.

## Phase 4: pre-sign claims hook (2026-12-16)

[CI evidence](https://github.com/kevintatou/forma/actions/runs/49671142409/job/152995283488), head bd9ca2bbbe7268714d3c856e22b31302dbb59bed: unmodified baseline 11/11; isolated source patch 13/13. `presign_probe.py` copies the exact published 0.15.3 crate into a temporary directory, validates patch anchors, preserves the registry lock identities/checksums and runs offline locked. The default grant calls an async hook after authorization-code validation, PKCE, client and scope checks; merges both token-kind maps before signing either token; does not remint or duplicate protocol validation. Tests independently verify signed access and ID claims, isolation, hook not called for invalid verifier/replay, and no response tokens on provider failure or protected-name collision. No refresh/device/exchange support is claimed, nor a production-ready public SDK, timeout policy or comprehensive claim namespace policy. Prefer an upstream supported extension point; temporary patch only.

[Corrected dependency audit](https://github.com/kevintatou/forma/actions/runs/49669096796/job/152988129044): advisories FAILED (RUSTSEC-2026-0543, -0387, -0620, RUSTSEC-2023-0071, RUSTSEC-2026-0592); licenses FAILED (local experiment missing license); bans and sources passed. No policy exemption or production engine selection. Evaluate upgrade/remediation and reachability before adoption.

## Phase 5: dependency remediation (2026-12-16)

Added the approved Apache-2.0 license to the local fixture and upgraded url 2.5.8 to 2.5.9. The initial proposed lock copied an upstream feature-dependent extra edge; Cargo rejected it under --locked. Resolved with Cargo and verified artifact [16996075430](https://github.com/kevintatou/forma/actions/runs/49789253051/artifacts/16996075430) SHA256 562f42c6cc9c1547039ba79e289594ade4aef101ecc94a824bcdb9a6b1dd6b01. Diff against prior verified lock changes only url version and checksum. [Handler and isolated pre-sign checks passed](https://github.com/kevintatou/forma/actions/runs/49789253051/job/153392279938). Restore locked-only baseline CI. Separate 0.16.0 resolution/compile/test/audit probe is not an engine selection. See adapter-maintenance.md for proposed maintenance strategy. Root dependency policy is unchanged.

### Upgrade outcome

[Actual upgrade job](https://github.com/kevintatou/forma/actions/runs/49789253051/job/153392280382): Authkestra OP/engine 0.16.0, jsonwebtoken 12.0.0, url 2.5.9. Baseline 11/11, isolated hook 13/13, including browser fixture; cargo-deny licenses/bans/sources pass. Only RUSTSEC-2026-0543 (chrono 0.4.46 unmaintained) and RUSTSEC-2023-0071 (rsa 0.9.10, still a direct upstream dependency despite jsonwebtoken using rsa 0.10.0) remain. The crypto-bigint and curve25519-dalek findings are absent in the evaluated graph, now using 0.7.12 and 5.1.0 respectively. Do not equate advisory absence with production readiness. The upgraded resolution is retained from [artifact 16996220742](https://github.com/kevintatou/forma/actions/runs/49789253051/artifacts/16996220742), SHA256 verified 5f8f4406c03f1fcca727d185f3ce32f290041d2aabec59159aa123ad57268a52. Promote this exact version and lock into the experiment, not the production workspace; retire duplicate unlocked upgrade job. Locked test and audit rerun required. Remaining blockers need upstream remediation, or a separately reviewed and approved documented security decision; no ignored advisories added.
