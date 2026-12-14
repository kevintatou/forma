# Engineering workshops EW03–05
Prepared for review, not final architecture decisions.

## EW03 Workspace
Propose minimal Cargo workspace: crates/forma (public facade and internal modules), crates/forma-cli, examples/demo, tests or crate integration tests, isolated experiments. Split core/runtime/protocol into crates only when dependencies or reuse justify it. Public API owns typed models and error contracts; protocol adapter internal; no engine types in public API except explicit escape hatch. Runtime owns state; demo provider cannot be enabled in production. Decide minimal crates vs immediate split, adapter boundary and configuration model. Acceptance: cargo metadata shows expected graph; no cyclic dependencies; compile demo through public facade.

## EW04 Quality
Review developer-preview.md gates. Decide required checks, independent review, security test matrix, evidence schema and branch protection. Test layers: unit/domain, adapter contract, real loopback HTTP end-to-end, negative security and demo install smoke. No blanket coverage percentage as substitute for critical cases; all scoped acceptance scenarios mapped to tests. CI must detect failing fixture; no merge with broken demo. Add regression tests for defects. Confirm branch protection availability for private repo; if unavailable document manual gate, not enforcement.

## EW05 Release
Review local-only scope and milestone gates in developer-preview.md. Decide CLI inspection vs minimal browser view; Linux first vs extra platforms; source install vs release binaries; exact minimum OAuth/OIDC profile after spike. Demo must support synthetic identity, typed claims edit, verified token and redacted trace. Public release/name/availability subject to owner approval; do not publish employer content or claim production readiness. Preview scope maps to requirement subsets; do not mark whole spec complete. 

## Multilingual amendment (approved)
EW03: decide native API versus portable semantic boundary, not whether Java is a priority (already approved). EW04: plan reusable contract test fixtures; future SDKs must pass equivalent security and behavior tests. EW05: Rust-only preview; no Java transport or packaging gate. Java second SDK later.

## Voice decisions — December 14
EW03, EW04 and EW05 agreed in principle; recorded in ADRs [0003](../adr/0003-runtime-boundaries.md), [0004](../adr/0004-quality-gates.md), [0005](../adr/0005-preview-scope.md). Pending PR review. Unresolved workspace and transport specifics remain proposals.
