# Forma release roadmap

Approved direction: develop incrementally alongside remaining workshops. Specification approval, a tag or a merged PR is not proof of production readiness. Use [release tracker #141](https://github.com/kevintatou/forma/issues/141) for graduation evidence and [#7](https://github.com/kevintatou/forma/issues/7) for the original alpha and developer experience gates.

## Release maturity at a glance

| Stage | What it proves | Supported use |
|---|---|---|
| v0.0.1 walking skeleton | Local authorization code + PKCE, verified token and repeatable test | Historical synthetic experiment |
| [v0.1.0 developer alpha](https://github.com/kevintatou/forma/tree/v0.1.0) (tagged) | Rust SDK, code-first synthetic login, claims, reusable components, local tests and redacted Inspector | Local development only; no real users, credentials or production traffic |
| v0.2.0 advanced alpha (next target) | Durable mock journeys, independently reusable components, improved diagnosis and measured developer experience | Development/test only; APIs may change |
| v0.5.0 beta (gated target) | One complete identity application on an explicitly supported profile, deployed independently, with verified authentication and session/key lifecycle | Controlled evaluation/staging with authorized test identities; not production-approved |
| Release candidate / v1.0 production (gated target) | Stable supported interfaces, independent security review, verified interoperability and operational readiness | Production use only within documented, verified supported profiles |

No version or date is a feature guarantee. No automatic release on completion of a single issue. All mandatory gates must pass for the exact release candidate with owner approval.

## Priority specification set (12)

01 Constitution; 02 Application model; 03 Configuration; 04 Architecture boundaries; 05 Client registry; 06 Authentication flows; 07 Token issuance & enrichment; 08 Authorization & policies; 09 Extension contracts; 17 CLI; 19 Testing & simulation; 20 Inspector.

All twelve priority workshops approved after the 2026-12-23 decisions. Capability requirements are architecture targets; requirement count is not a release gate. Other workshops are listed in the [capability map](capability-map.md); obtain approval before implementing the affected security-sensitive areas.

## v0.1 — developer alpha baseline

See [alpha readiness](alpha-release-checklist.md) and #7. Retain the five-minute clean local OIDC onboarding gate, independent token verification, explicit developer-owned composition, security/CI gates and isolated synthetic development keys. A tagged developer alpha does not verify every approved requirement. Keep unresolved full-scope work in its existing issues.

## v0.2 — advanced alpha

Primary deliverables:
- Demonstrate durable synthetic authentication suspension/resumption across process restart, safe cancellation, expiry and atomic completion (#5/#14/#89).
- Demonstrate an independently packaged component composed into two applications, isolated state, contract compatibility and actionable mismatch diagnostics (#87). Composition remains the core design; no separate plugin engine.
- Progress provider-neutral evidence contracts, mock outages and explicitly authorized alternatives (#78).
- Improve deterministic tests, safe synthetic replay/regression generation and redacted Inspector explanations (#89/#90); capture comparable DX evidence and external developer feedback (#6/#15/#88).
- Hot reload and a bounded cross-language component prototype remain planned v0.2 targets, subject to approved workshops/design and safe version/resume semantics.

### Direction: turn a failed sign-in into a regression test

Today `forma inspect --regression` replays only mock provider failures (refusal, expiry, cancellation) from a local synthetic run. It does not run application rules.

1. **v0.2 (next):** a sign-in denied by the application's own rules on synthetic data produces a test that runs those rules with made-up stand-in values.
2. **Later, not scheduled:** notice likely problems in production (for example a sudden rise in refusals) and reproduce a real incident from redacted evidence of which steps ran and what they decided, with no identifiers or claim values. Requires approved specifications, a threat model and a security review of production recording. Forma does not do this today.

## v0.5 — beta release gates

The minimum release is a complete, self-hostable identity application, not feature parity with mature IAM products. The acceptance checklist in [#141](https://github.com/kevintatou/forma/issues/141) owns verification status. Each gate requires approved applicable OpenSpecs/ADRs, linked implementation and exact-candidate test evidence, including documented limits and negative cases.

| Gate | Required minimum and evidence | Existing tracking |
|---|---|---|
| B1 Authentication and account binding | At least one real provider in an authorized test environment and verified passkey journey; bound accounts, assurance, safe alternatives, rejection and revocation tests | #78; workshops 10/12/14/16 |
| B2 Durable journeys | Resume after restart, binding/version checks, expiry, cancellation and atomic completion | #5/#14/#53/#89; FOR-06-002/003/007/008/011/012 |
| B3 Sessions and token lifecycle | Verified OIDC code + PKCE, session expiry, logout, refresh rotation/reuse/revocation, supported claim behavior across grants | #13/#30/#85/#116; OpenSpec 07, workshops 13/24 |
| B4 Persistence and signing | One qualified persistent backend; schema upgrade/restart/concurrency tests; operator-owned persistent keys, rotation/verification overlap and approved external signing integration; no dev-key fallback | #53/#85; workshops 25/29/31 |
| B5 Composition and SDK | Packaged Rust components and reusable composite journeys, version compatibility tests, isolated invocation state and documented trust limits | #87/#86; workshops 22/26 |
| B6 Self-hosting and interaction | Reproducible HTTPS Linux/OCI deployment with secrets, health checks, restart and cleanup; ready-made, composable and headless login paths share a backend-authoritative contract | #40/#80; workshops 11/28/31 |
| B7 DX and operations | Five-minute local onboarding gate maintained on documented prerequisites; outside developer trial, measured comparative DX, redacted diagnostics, reproducible tests, supported profile/API matrix, upgrade/rollback guide | #7/#6/#15/#88/#89/#90 |
| B8 Security and release verification | Strict audits, qualified engine pin (ADR 0006/0007), reviewed threat model, independent protocol/client verification for supported profile, replay/assurance/isolation/redaction negatives, clean exact-tag install and owner approval | #3/#23/#28/#30/#56; workshops 24–27 as applicable |

Beta evaluations use synthetic/test identities and authorized environments; no production traffic or blanket security/certification claims. No known unresolved release-blocking security finding. Prefer a single proven backend/provider profile over premature vendor breadth. Additional providers and databases remain targets. Java is a proposed beta delivery target subject to its own approved design and compatibility evidence, not an unconditional core Rust beta blocker. The migration kit (#65) remains a staged beta prototype target, separate from native Forma upgrade/rollback readiness.

## Above beta — release candidate and v1.0 production gates

Before recommending production use:
- Stable versioned supported SDK/API/extension and protocol contracts; documented deprecation policy and tested supported upgrades/rollback.
- Independent security review and closure of release-blocking findings; applicable conformance evidence, formal certification only where obtained.
- Operational readiness: tested backup/restore, key lifecycle/revocation, failure/recovery, deployment hardening, observability and measured reliability limits; incident response and vulnerability handling.
- Rehearsed supported migration/cutover/rollback (#65), protecting keys, identifiers, credentials and session integrity; explicitly document unsupported migration paths.
- Exact-candidate evidence, owner approval, maintenance policy and residual limitations for supported deployments.

Wallet/verifiable credentials (#79), broad migration adapters, multiple storage/KMS/e-ID choices, multi-tenancy, administration and enterprise integrations are staged or demand-driven, not blanket beta or v1.0 blockers. No new transport, deployment platform or runtime plugin sandbox is selected here.

## Gates applying to every release

Reuse mature protocol and crypto implementations behind Forma-owned contracts. Maintain strict dependency audits, threat model and applicable conformance tests, secure key/session handling, explicit capability limits, traceability, regression tests and independent verification. Never weaken a previously established gate. Pending workshop/design decisions remain subject to review; this roadmap is release planning, not an amendment to approved OpenSpecs or ADRs.

## Backlog policy
Start foundation, research and isolated prototype issues now. Link issues to approved specs; gate token/policy/extension implementation on their workshops. Keep experiments separate from production code. Review cross-spec impact before changes. Prefer small vertical slices to implementing every requirement in isolation.

## Accelerated developer preview
The adopted [developer preview plan](developer-preview.md) defines the first local-only release scope. It remains the baseline for subsequent releases; it does not relax later gates. See [EW02](engineering/ew02-dependencies.md) and [EW03–05](engineering/ew03-05-workshops.md).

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
