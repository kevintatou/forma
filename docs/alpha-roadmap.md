# Accelerated alpha roadmap

Approved direction: develop incrementally alongside remaining workshops. Specification approval is not implementation or production readiness.

## Priority specification set (12)
01 Constitution; 02 Application model; 03 Configuration; 04 Architecture boundaries; 05 Client registry; 06 Authentication flows; 07 Token issuance & enrichment; 08 Authorization & policies; 09 Extension contracts; 17 CLI; 19 Testing & simulation; 20 Inspector.

All twelve priority workshops approved after the 2026-12-23 decisions. Capability requirements are architecture targets; the bounded local preview remains the immediate milestone. Requirement count is not a release gate.

## Milestones (proposed)
- v0.0.1 walking skeleton: local synthetic identity, one registered client, authorization code with PKCE and verifiable token, repeatable test. Local-only; no real users or production secrets.
- v0.1.0 developer alpha: Rust SDK, custom auth and claims, reusable components, local tests and basic redacted inspector.
- v0.2.0 advanced alpha: bounded cross-language component prototype (proposed), durable external journeys, hot reload, safe replay, regression generation and comparative DX evidence.
- v0.5.0 beta: Java SDK candidate subject to security and compatibility gates, persistent storage, external signing, portable deployment, operations, security and conformance evidence; complete OSS login kit (ready-made UI, composable web components and headless interactions), subject to reviewed scope and verified security gates.
- v1.0.0 production: stable contracts, independent security review, migration and supported profiles.

## Gates
Select engine and SDK through a bounded integration spike; reuse mature protocol and crypto implementations. Before any alpha release, establish threat model, applicable protocol conformance tests, secure key/session handling and documented limits. Do not use prototype with real identities or production traffic. No public deployment implied.

## Backlog policy
Start foundation, research and isolated prototype issues now. Link issues to approved specs; gate token/policy/extension implementation on their workshops. Keep experiments separate from production code. Review cross-spec impact before changes. Prefer small vertical slices to implementing every requirement in isolation.

## Accelerated developer preview
The adopted [developer preview plan](developer-preview.md) is the immediate local-only demonstration target. It does not replace the longer-term alpha scope or relax release gates. See [EW02](engineering/ew02-dependencies.md) and [EW03–05](engineering/ew03-05-workshops.md).

## Multilingual commitment
Rust-only first preview; Java prioritized as second SDK for actual identity business components, not just management clients. Shared Rust runtime; portable component semantics now, transport and isolation later. Additional languages demand-driven. Advanced alpha cross-language prototype and beta Java target are planning milestones, not guaranteed availability. No Java work blocks initial preview. Requirements FOR-01-015, FOR-02-016, FOR-04-009, FOR-06-013.

## Engineering workshop status
EW01–05 agreed in principle; EW03–05 documented for PR review. Twelve of twelve alpha product workshops approved (specification only). Start isolated dependency experiments after engineering review. [Execution order](engineering/preview-execution-order.md).

## Post-alpha and beta: complete identity application kit

See [#80](https://github.com/kevintatou/forma/issues/80). After the first Rust SDK and verified alpha, define a backend-authoritative, versioned authentication interaction contract, then deliver three interchangeable experiences:

- **Forma UI:** ready-made, accessible, customizable login and account journeys that can run with self-hosted Forma.
- **Composable UI:** reusable web components and typed client SDK (TypeScript/React candidate; framework-neutral protocol). Cover registration, sign-in, MFA, passkeys, recovery, external e-ID, waiting/cancellation and approved alternative methods as the corresponding backend features become verified.
- **Forma Headless:** documented interaction API for developer-owned web or native interfaces; distinct from the Java business-component SDK and normal OAuth/OIDC relying-party integration.

Each path must use the same backend flow, state, security enforcement and assurance policy. No duplicated frontend authentication logic or cloud account requirement. Include independent security, accessibility, localization, UX and end-to-end testing with synthetic identities, runnable examples and measured DX. Sequence resilient identity (#78) and wallet interoperability (#79) independently; do not make those future capabilities or any UI work a first-alpha gate. Beta scope and technologies remain planning targets pending workshop/ADR and verification, not promises of current availability.
