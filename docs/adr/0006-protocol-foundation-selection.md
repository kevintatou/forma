# ADR 0006 — Protocol foundation selection

Status: **Proposed**. Drafted 2026-12-21 for owner review; not approved. No production use of any engine is approved by this ADR. Refs #2, #10, #30; ADR 0001–0003, 0005.

## Decision (proposed)

Use **Authkestra** as the first protocol engine behind Forma's own `ProtocolEngine` contract, reached only through a private adapter crate. Keep **oauth-as** as the second adapter that proves the boundary, not as a selection candidate, because it has no OpenID Connect support (no ID token or nonce), which fails the OIDC gate in the preview plan.

Forma stays an independent framework. Neither engine is a permanent dependency of the public SDK, and neither engine's types appear in Forma's public API.

## Evidence

| Candidate | Evidence | Result |
|---|---|---|
| Authkestra OP 0.16.x | OIDC provider experiment, native claims hook before token signing, loopback browser pause/resume journey, upstream-pinned fork experiments | Meets the OIDC gate for the preview. Needs fork changes (below). |
| oauth-as 1.2.0 | OAuth baseline (PR #27), adapter experiment (PR #70) | Passes the shared OAuth cases and the conformance suite. No OIDC: ID token request fails closed. |

Boundary proof (PR #66, #70): the same Forma application runs unchanged against an in-memory double and against oauth-as through `GuardedEngine`, and the shared conformance suite passes on both. The double is application-level evidence only. It never counts as protocol conformance.

## Known gaps and risks (Authkestra)

- The experiments pin the `kevintatou/authkestra` fork. It carries three changes not yet released upstream: RSA 0.10 for the engine runtime, an authorization-code pre-sign claims hook, and the chrono-to-time migration (upstream PR #464 covers the cedar-policy chrono edge). **No production dependency on a fork without a separate ADR.** See [engine pin policy](../engineering/engine-pin-policy.md).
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
- [ ] Authkestra adapter crate passing the same suite plus independent token verification (issue #13).
- [ ] Approval of this ADR and an entry in `APPROVED_ADAPTERS`.

## Switching cost (estimate)

One adapter crate implementing three capabilities, plus rerunning the suite. Application code is unchanged by construction. The real cost is state: engine-owned artifacts do not move, so a switch invalidates codes, refresh tokens and sessions and forces re-authentication. Signing-key continuity is possible only when keys are exportable and the key IDs are preserved. No transparent live switching is promised.

## Consequences

- #13 builds the Authkestra adapter against this contract.
- A capability the contract lacks (refresh tokens, sessions, device grant) requires a contract change with a conformance case first.
- If this ADR is rejected, the contract and suite still apply to whichever engine is chosen.
