# ADR 0007 — Temporary Authkestra fork in the local preview adapter

Status: proposed 2026-12-25 at the owner's direction not to wait for an upstream release; accepted when its PR is merged. Amends the [engine pin policy](../engineering/engine-pin-policy.md). Refs #10, #13, #30, #56; ADR 0002, 0003, 0005, 0006.

## Context

ADR 0006 selected Authkestra behind Forma's own contract. The official 0.17.0 release cannot be used yet:

- it depends on the unmaintained `chrono` (RUSTSEC-2026-0543), so it fails Forma's exception-free audit (evaluation in #113);
- it has no hook for adding validated claims before an authorization-code token is signed.

Both changes are proposed upstream (#472 and #473 there). Their release date is outside our control.

## Decision

Allow one private crate, `crates/forma-authkestra`, to depend on `kevintatou/authkestra` in the root workspace, **for the local developer preview only**.

- Pin a full commit whose signature GitHub reports as verified. Currently `1032885307629a9f78ee297716dedfd50ce3720a`: upstream 0.17.0 crate sources plus only the two changes above.
- `scripts/check_engine_boundary.py` enforces the crate, the engine, the fork URL and a full commit hash. No shipped first-party crate may depend on the adapter; it is a test dependency at most.
- The adapter refuses issuers and redirects outside explicit HTTP loopback, and is never published.
- No advisory exceptions. A new advisory on the pinned graph is fixed or the adapter is removed.
- No feature development on the fork beyond the two proposed changes.

## Removal

Switch to the official release, in one PR that also removes the fork pins and the `deny.toml` git source, once a release contains both changes and passes the shared conformance suite, independent token verification and the strict audit. If upstream rejects either change, or neither is released by 2027-03-31, revisit this ADR: drop the feature, propose an owned fork, or choose another engine.

## Consequences

- The conformance suite now runs against a real engine in the normal Rust quality job, and the root dependency graph and build time grow.
- We carry upstream security fixes to the fork by hand until removal.
- The generated app still runs on `experiments/dependencies/authkestra-native`. Moving it to this adapter needs contract support for claims enrichment and HTTP endpoints first.
- This does not approve production use, a release, or an OIDC conformance claim.
