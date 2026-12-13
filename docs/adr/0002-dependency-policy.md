# ADR 0002 — Dependency policy

Status: approved direction; concrete versions and protocol provider pending verification.

## Decisions
- Provisionally adopt Axum, Tokio, Tower, Serde, thiserror, clap and tracing. Introduce each only when required.
- Prototype oauth-as and Authkestra OP before selection. Compare shared OAuth behavior; evaluate OIDC separately. OAuth-only support cannot pass the OIDC gate.
- In-memory storage for local synthetic preview; SQLite when persistence is needed, provider not yet selected.
- Reuse established signing and verification libraries through protocol foundation; independent verifier in tests; no custom crypto.
- Minimal dependency features, pinned Rust toolchain, committed Cargo.lock, advisory and license checks. Resolve and verify exact versions before adopting.

## Consequences
No production provider chosen. Preserve Forma-owned contracts and future multilingual component integration without committing to RPC, JNI or other transport now. No production secrets or real users in experiments. See [EW02](../engineering/ew02-dependencies.md) and [experiment runbook](../engineering/dependency-experiments.md). Requirements FOR-01-007, FOR-01-008, FOR-02-001, FOR-04-003, FOR-04-006.

## Multilingual amendment
Java prioritized after Rust-only preview. Candidate integration must preserve Forma-owned, language-neutral component semantics (FOR-02-016, FOR-04-009). Do not introduce Java runtime dependencies or cross-language transport into preview; evaluate them separately against security and DX gates.
