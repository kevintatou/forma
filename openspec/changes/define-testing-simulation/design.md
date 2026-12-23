# Design

## Context
Make identity behavior reproducible without dependence on real identities or external services.

## Scope and non-goals
First preview: native tests, synthetic mocked authentication and maintained protocol/security regression slices. BankID/Freja mocks represent simulated outcomes only, not actual integrations or certification.

## Cross-spec impact
06 simulation and cancellation; 07 token tests; 08 authorization; 09 extensions; 17 CLI; 20 Inspector; 24 conformance. Existing approved security and portability boundaries remain in force. No material amendment implied.

## Verification
Use the named scenarios as acceptance criteria. Each implementation slice must link stable requirement IDs, a reviewed PR and applicable passing tests. No current implementation credit implied.
