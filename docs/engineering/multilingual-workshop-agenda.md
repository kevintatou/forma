# Multilingual product workshop agenda

Approved direction: Rust runtime and Rust-only developer preview; Java prioritized as second native SDK for business components, not merely management API clients. Transport and isolation mechanism remain undecided. These are agenda items, not approved requirements for pending workshops.

| Workshop | Required discussion / acceptance planning |
|---|---|
| 07 Token issuance | Portable typed claim inputs, outputs, collision policy, protected claims and failure semantics |
| 08 Authorization | Equivalent policy decisions, fail-closed behavior and capability enforcement across SDKs |
| 09 Extension contracts | Versioned language-neutral semantics, lifecycle, compatibility, deadlines, cancellation and authorization; no mandatory wire protocol yet |
| 17 CLI | Idiomatic project scaffolding/build/test for supported languages; Rust-only preview |
| 18 Local runtime | SDK lifecycle, debugging and compatible reload behavior |
| 19 Testing | Shared contract fixtures and equivalent negative/security tests across SDKs |
| 20 Inspector | Correlated redacted component events independent of language |
| 21 Replay | Safe synthetic fixtures, no real side-effect replay across language boundaries |
| 22 Packages & SDKs | Java second; Maven/Gradle distribution, native IDE/testing, version compatibility and documented support matrix |
| 23 DX benchmark | Comparable native Rust and Java workflows once implemented |
| 26 Extension security | Threat model, trust boundaries, authenticated invocation, least privilege, resource limits, isolation and failure behavior; no untrusted code claim without enforcement |
| 31 Deployment | SDK/runtime compatibility, packaging, version negotiation and upgrade/rollback |

Traceability: FOR-01-015, FOR-02-016, FOR-04-009, FOR-06-013. Evaluate cross-language prototype after preview; no requirement to ship RPC/JNI/FFM now. Record new approved requirements with stable IDs during each workshop. Do not mark future SDK capabilities implemented from semantic design alone.
