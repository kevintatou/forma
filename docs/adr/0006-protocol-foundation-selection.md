# ADR 0006 — Protocol foundation selection

Status: **Accepted**. Drafted 2026-12-21; owner approved 2026-12-22 in the Forma development review. This selects the first engine for the local developer preview, not production use or a production fork dependency. Refs #2, #10, #30; ADR 0001–0003, 0005.

## Decision

Use **Authkestra** as the first protocol engine behind Forma's own `ProtocolEngine` contract, reached only through a private adapter crate. Keep **oauth-as** as the second adapter that proves the boundary, not as a selection candidate, because it has no OpenID Connect support (no ID token or nonce), which fails the OIDC gate in the preview plan.

Forma stays an independent framework. Neither engine is a permanent dependency of the public SDK, and neither engine's types appear in Forma's public API.

## Evidence

| Candidate | Evidence | Result |
|---|---|---|
| Authkestra OP 0.16.x | OIDC provider experiment, native claims hook before token signing, loopback browser pause/resume journey, upstream-pinned fork experiments | Demonstrates OIDC feasibility in isolated experiments; product-path OIDC and dependency gates remain (below). |
| oauth-as 1.2.0 | OAuth baseline (PR #27), adapter experiment (PR #70) | Passes the shared OAuth cases and the conformance suite. No OIDC: ID token request fails closed. |

Boundary proof (PR #66, #70, #73): the same Forma application runs unchanged against an in-memory double, oauth-as and Authkestra through the Forma contract, and the shared conformance suite passes on all three. PR #73 independently verifies the Authkestra ID token and wrong issuer/audience/key rejection; PR #74 adds nonce propagation and a separate JWT-library claim check. The double is application-level evidence only. It never counts as protocol conformance.

## Known gaps and risks (Authkestra)

- The experiments pin the `kevintatou/authkestra` fork. Upstream merged [#463](https://github.com/Authkestra/authkestra/pull/463) (engine runtime RSA 0.10) and [#464](https://github.com/Authkestra/authkestra/pull/464) (Cedar policy upgrade removing one transitive Chrono path) on 2026-12-22; [#462](https://github.com/Authkestra/authkestra/pull/462) also upgraded testcontainers. A merge is not a verified published release or a change to Forma's current pins. Full workspace chrono-to-time migration and the pre-sign claims hook are separate unresolved upstream work; RSA 0.9 test dependencies and other advisories also remain to be evaluated. Reconcile the fork against upstream and verify an exact release and resolved graph before switching pins or removing any advisory exceptions. **No production dependency on a fork without a separate ADR.** See [engine pin policy](../engineering/engine-pin-policy.md).
- Remaining advisories on the fork are tracked in #56 and recorded individually in `deny.toml`. None is waived silently.
- Authkestra's public API is unstable (0.x). Pin exact releases and rerun the conformance suite on every bump.
- The OIDC claim is limited to what the experiments demonstrate. Discovery, JWKS, ID token and nonce must pass independent verification before any release says "OIDC".

## Gates from #30 and their status

- [x] Engine dependencies stay outside the public SDK; CI boundary check with failing fixtures (`scripts/check_engine_boundary.py`).
- [x] Narrowest Forma-owned capability contract; unsupported capabilities fail closed (`forma::engine`, PR #66).
- [x] Portable state separated from engine-owned artifacts, with migration and invalidation rules ([state ownership](../engineering/state-ownership-and-migration.md)).
- [x] Engine-neutral conformance suite (`forma-conformance`); real-engine run on oauth-as (PR #70).
- [x] Unchanged application on a second adapter (PR #70).
- [x] Pinning and patch-isolation rules with removal criteria ([engine pin policy](../engineering/engine-pin-policy.md)).
- [x] Isolated Authkestra adapter experiment passing the same suite plus independent token verification (#73, #74; not the product path).
- [x] Owner approval of this engine selection ADR (2026-12-22).
- [x] Private adapter crate `forma-authkestra` with a narrowly scoped `APPROVED_ADAPTERS` entry, local preview only ([ADR 0007](0007-temporary-authkestra-fork.md)).
- [ ] Generated app served through that adapter instead of the experimental bridge; production dependency and security gates (#13, #30).

## Switching cost (estimate)

One adapter crate implementing three capabilities, plus rerunning the suite. Application code is unchanged by construction. The real cost is state: engine-owned artifacts do not move, so a switch invalidates codes, refresh tokens and sessions and forces re-authentication. Signing-key continuity is possible only when keys are exportable and the key IDs are preserved. No transparent live switching is promised.

## Consequences

- #13 builds the Authkestra adapter against this contract.
- A capability the contract lacks (refresh tokens, sessions, device grant) requires a contract change with a conformance case first.
- Keep #13 and #30 open until product integration and the remaining acceptance gates pass. This decision does not waive the draft threat model review or authorize production use.
