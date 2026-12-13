# ADR 0001 — Rust-first embeddable framework

Status: direction approved in Engineering Workshop 01; protocol foundation and production feasibility pending prototype.

## Decision
Rust core and first native SDK; developer-owned executable embedding Forma; modular Cargo monorepo; native local development with optional containers; reuse mature protocol/crypto libraries behind Forma-owned contracts. Rust-only preview; Java prioritized as the second native SDK for business components on the shared runtime. Other languages deferred. Cargo packages and CLI binaries are proposed distribution defaults.

## Rationale
Native typing, composition, memory safety and deployment simplicity align with FOR-01-007, FOR-01-008, FOR-02-001 and FOR-04-003. Rust memory safety does not ensure protocol correctness. Avoid a proprietary DSL, arbitrary durable call-stack serialization and custom cryptography.

## Candidate foundation
Evaluate oauth-as (https://docs.rs/crate/oauth-as/latest), oxide-auth (https://docs.rs/oxide-auth/latest/oxide_auth/), and review Authkestra (https://github.com/Authkestra/authkestra) for reuse and differentiation. openidconnect is a client-side supporting library, not an authorization server. Axum/Tokio/Tower are proposed HTTP/runtime tooling, not locked dependencies. Verify license, maintenance, advisories, versions, actual OIDC coverage and independently corroborate conformance claims. Certification of a dependency does not certify Forma.

## Prototype plan
1. Create isolated Cargo workspace under experiments/ with pinned toolchain and lockfile; run cargo fmt, clippy and test in CI.
2. Build same loopback-only synthetic authorization-code + PKCE S256 journey for viable candidates. Test exact registered redirect, code expiry and single use, client binding, incorrect verifier and protected claims. For OIDC candidates also test discovery, JWKS and ID token validation including nonce where supplied. Distinguish OAuth-only from OIDC support.
3. Exercise Forma-owned typed client registration and authentication/claims component without leaking engine types; demonstrate developer-owned main. Record any custom protocol logic needed.
4. Spike explicit durable checkpoint and atomic resume separately (#14); test restart, expiry and duplicate results. No real BankID or production data.
5. Record reproducible versions, commands, changed files, cold/warm edit-to-test latency, startup, binary size and memory on same hardware. Publish missing capabilities and failed tests.
6. Gate selection on compatible license, embeddability, safe protocol behavior and maintainability. No numerical performance score can override a security failure. If no candidate meets requirements, document gaps and propose bounded reuse alternatives for approval; do not silently implement a new protocol engine.

## Proposed workspace after selection
crates/forma (public facade), forma-core (contracts), forma-runtime (execution), forma-protocol (adapter), forma-cli; examples/; tests/; experiments/. Start with only crates required for vertical slice; split when justified.

## Deliverables
Issue #10: reproducible prototype and candidate matrix; follow-up ADR choosing protocol foundation. #11 security baseline; #12 and #13 gated on selection and relevant approved specs. No production implementation or release approved by this ADR.

## Multilingual amendment
Approved product commitment FOR-01-015, FOR-02-016, FOR-04-009, FOR-06-013. Portable semantics do not require identical syntax, a stable wire protocol today or Rust ABI exposure. No RPC/JNI/FFM decision yet; later prototype and threat model required. Do not duplicate the runtime in Java.
