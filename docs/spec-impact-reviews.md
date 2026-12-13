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
