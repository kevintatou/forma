# Accelerated developer preview
Adopted 2026-12-13. Goal: a compelling local developer demonstration within a 2–4 week planning window, not a promised date. Existing alpha roadmap remains; preview is a smaller local-only milestone. No production users, credentials, public listener or company systems.

## Scope and milestones
P0 foundation (days 1–3 target): EW02–04 decisions, pinned toolchain/lockfile, official OpenSpec validation, Apache-2.0 LICENSE, CI and threat model; #8–11.
P1 walking skeleton (days 4–7): #12–13, developer-owned executable, code-defined public client, synthetic authentication, authorization code with S256 PKCE, exact registered redirect, independently validated token. Demonstrate discovery/JWKS/ID token and nonce only if verified OIDC support; otherwise explicitly label OAuth-only and do not claim OIDC preview ready.
P2 differentiators (week 2): approved scoped slices of 07/08/09/17/19/20, reusable native claims component, CLI new/dev/test/inspect, redacted execution trace and testable demo. No full Studio UI required; static local browser view or CLI acceptable for first demo, user review pending.
P3 stabilization (weeks 3–4): clean installation on documented Linux target, repeatable demo, negative cases, dependency audit, docs, tagged preview artifact. No release without gates.

Defer production BankID, federation, distributed execution, HSM, multi-tenancy, full admin portal, multiple SDKs, hot reload and durable restart support from initial demo. #14 remains isolated experiment. Preserve approved requirements; deferral is not removal or verification.

## Release demonstration
From clean checkout, documented setup; scaffold/run local app; register example client in code; authenticate synthetic identity via browser; exchange code and independently verify token; modify membership claim, rebuild and observe change; inspect redacted component events; run automated regression test. Use no employer secrets or infrastructure. Record actual timings and supported features.

## Quality gates
Every PR: cargo fmt --all -- --check; cargo clippy --workspace --all-targets --locked -- -D warnings; cargo test --workspace --locked; demo end-to-end smoke; official OpenSpec validation; requirement traceability; cargo deny check against resolved graph with reviewed licenses and advisories. Pin CI actions/toolchain and commit lockfile. No secrets in repo/logs. Require review, green checks and regression test for bug fixes; stop feature work on broken demo. Configure branch protection separately and verify enforcement.
Security negatives: invalid redirect, missing/wrong PKCE, replayed/expired code, client mismatch, invalid signature/audience/issuer, protected claim mutation, unauthorized scopes, log redaction, dev-only identity on non-loopback, state/nonce validation where applicable. Threat model and relevant protocol profile tests required; do not imply formal certification. No custom crypto. No unresolved release-blocking vulnerability or security failure. Exceptions for nonblocking findings documented with owner and expiry, never bypass security gate.
Release: clean build/install, reproducible demo and tests on tagged revision, explicit local-only warnings, documented limitations and licenses, reviewed evidence and owner approval. Do not mark entire OpenSpecs verified from preview subset.

## Workshop sequence
EW02 dependency decisions (docs/engineering/ew02-dependencies.md); EW03 workspace boundaries, EW04 quality gates, EW05 release scope (docs/engineering/ew03-05-workshops.md). All priority product workshop decisions are recorded; implement and independently verify scoped required behavior before production-oriented implementation. Existing requirement IDs and cross-spec impact rules apply.

## SDK scope
Rust-only preview is explicit. Design portable component semantics without adding cross-language transport, JVM, code generation or a Java SDK to the critical path. Java is the prioritized second SDK in the later roadmap. Existing preview gates unchanged.

## Voice workshop decisions
Require developer-defined synthetic authentication component from day one, authorization code with S256 PKCE and independent token verification in CI. Rust only. See ADR 0005 and [execution order](engineering/preview-execution-order.md). No runtime implementation claimed.

## Implementation queue after priority workshop approval

P1: #13 (verified local browser OIDC), #10/#30/#56 (engine qualification and boundary), #4 (walking skeleton). P2: #85 (token claims), #86 (native authorization), #87 (typed extensions), #88 (CLI), #89 (testing), #90 (Inspector). #14 continues as a nonblocking durability experiment. The six new issues carry both the preview subset and explicitly staged full requirements; full-scope work is not required for the local preview. The #7 release gates remain authoritative, including actual cold build and time-to-first-sign-in measurements. Do not select a candidate engine solely from green experimental checks.
