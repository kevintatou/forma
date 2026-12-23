# Design

## Context
Let developers express authorization as reusable code while preserving an authoritative enforcement boundary.

## Scope and non-goals
First preview: narrow native deny-by-default policy slice. Full RBAC/ABAC and a concrete external adapter are staged; no external deployment is mandatory. External engine choice is a separate engineering decision; OPA/Cedar are candidates only.

## Cross-spec impact
04 architecture boundaries; 05 clients and scopes; 07 claims; 09 extension permissions; 19 tests; 20 Inspector. Existing approved security and portability boundaries remain in force. No material amendment implied.

## Verification
Use the named scenarios as acceptance criteria. Each implementation slice must link stable requirement IDs, a reviewed PR and applicable passing tests. No current implementation credit implied.
