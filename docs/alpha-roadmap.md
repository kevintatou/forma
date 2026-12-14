# Accelerated alpha roadmap

Approved direction: develop incrementally alongside remaining workshops. Specification approval is not implementation or production readiness.

## Priority specification set (12)
01 Constitution; 02 Application model; 03 Configuration; 04 Architecture boundaries; 05 Client registry; 06 Authentication flows; 07 Token issuance & enrichment; 08 Authorization & policies; 09 Extension contracts; 17 CLI; 19 Testing & simulation; 20 Inspector.

Six of twelve approved as of Workshop 06. Remaining workshops can continue after the prototype backlog starts. Requirement count is not a release gate.

## Milestones (proposed)
- v0.0.1 walking skeleton: local synthetic identity, one registered client, authorization code with PKCE and verifiable token, repeatable test. Local-only; no real users or production secrets.
- v0.1.0 developer alpha: Rust SDK, custom auth and claims, reusable components, local tests and basic redacted inspector.
- v0.2.0 advanced alpha: bounded cross-language component prototype (proposed), durable external journeys, hot reload, safe replay, regression generation and comparative DX evidence.
- v0.5.0 beta: Java SDK candidate subject to security and compatibility gates, persistent storage, external signing, portable deployment, operations, security and conformance evidence.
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
EW01–05 agreed in principle; EW03–05 documented for PR review. Six of twelve alpha product workshops approved; 07 in progress. Start isolated dependency experiments after engineering review. [Execution order](engineering/preview-execution-order.md).

## Cloud early-access track — adopted
See [Cloud alpha](cloud-alpha.md) and #18. Plan C01/C04 alongside core implementation; deploy invite-only low-cost development/test environments after local preview and independent hosted security gates. The prohibition on public deployment/real identities above applies to the local prototype, not a separately gated hosted dev/test release. No production identities or traffic in alpha. No cloud dependency blocks core preview, no provider or price committed. Commercial control plane separate from Apache-2.0 core.
