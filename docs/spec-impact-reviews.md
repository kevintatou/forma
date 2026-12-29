# Cross-spec impact reviews

Each workshop reviews approved and pending capabilities for overlap, contradictions, security implications and dependencies. Record proposed amendments separately; material changes to approved requirements require owner approval. Do not silently rewrite approved specs. Link implementation issues to relevant requirements and update reviews when evidence changes.

## Workshop 06 — Authentication flows

| Capability | Impact | Disposition |
|---|---|---|
| 02 Application model | Typed scoped state, runtime persistence, versioned execution | Existing requirements align; verify durable checkpoints in prototype |
| 04 Architecture boundaries | State integrity, least privilege and secure fallback | Existing boundaries align; require negative tests |
| 05 Client registry | Bind journeys to client and respect emergency disable | Integration test required; review token lifecycle in 07 |
| 18 Local runtime | Reload with active journeys | Carry forward compatible version/restart semantics |
| 19 Testing & simulation | Mock providers, timeout, duplicate callbacks | Carry forward test scenarios |
| 20 Inspector | Display pause, resume, expiry and cancellation | Carry forward redacted events |
| 21 Replay | Never replay real authentication side effects | Carry forward isolation and synthetic fixture requirements |
| 31 Deployment & upgrades | Compatible flow versions and security updates | Carry forward migration and safe termination semantics |

No material amendment to an earlier approved spec is identified at this stage; integration details remain subject to later workshops and experiments.

## Multilingual product commitment — approved

Owner approved Rust-only preview, shared runtime, Java prioritized second SDK. Added FOR-01-015, FOR-02-016, FOR-04-009 and FOR-06-013; existing IDs and wording preserved. No new runtime verification evidence.

03 Configuration and 05 Client registry remain language-neutral in existing requirements; no amendment necessary. Future workshops 07, 08, 09, 17, 18, 19, 20, 21, 22, 23, 26 and 31 must review language compatibility, native tooling, failure semantics and isolation. See [agenda](engineering/multilingual-workshop-agenda.md). No transport chosen; no second SDK required for preview. Review schema evolution and trust model before remote execution.

## Workshops 07, 08, 09, 17, 19, 20 — priority alpha decisions

Owner decisions recorded on 2026-12-23 in issue #7. Prior approved requirements and stable IDs are unchanged.

| Workshop | Cross-spec impact | Disposition |
|---|---|---|
| 07 Token issuance & enrichment | 04 architecture boundaries; 05 client registry; 06 authentication flows; 08 policies; 09 extensions; 25 key lifecycle. | Record compatible requirements; implementation and verification tracked separately. |
| 08 Authorization & policies | 04 architecture boundaries; 05 clients and scopes; 07 claims; 09 extension permissions; 19 tests; 20 Inspector. | Record compatible requirements; implementation and verification tracked separately. |
| 09 Extension contracts | 02 application composition; 04 boundaries; 06 flow integrity; 07/08 claims and policy; 26 extension isolation. | Record compatible requirements; implementation and verification tracked separately. |
| 17 Developer CLI | 02 developer-owned entrypoint; 03 configuration; 07 signing; 18 runtime reload; 19 tests; 20 Inspector. | Record compatible requirements; implementation and verification tracked separately. |
| 19 Testing & simulation | 06 simulation and cancellation; 07 token tests; 08 authorization; 09 extensions; 17 CLI; 20 Inspector; 24 conformance. | Record compatible requirements; implementation and verification tracked separately. |
| 20 Identity Inspector | 06 visualization and checkpoints; 07 claims; 08 policy; 17 inspect; 19 simulation; 21 safe replay; 27 observability. | Record compatible requirements; implementation and verification tracked separately. |

No material amendment to earlier specifications is proposed. Rust-first, secure defaults, engine independence and bounded preview gates remain unchanged. No concrete external policy adapter, remote extension transport, or real e-ID integration is selected by this change.

## Workshops 10, 13, 14, 25 — first beta designs

Owner approved plain-language summaries on 2026-12-29. 10 and 14 build on 06 (flows) and 19 (simulation); 13 on 07 (tokens) and 08 (policy); 25 on 07. No earlier requirement is amended. BankID and library facts still need checking against current official documentation before implementation.
