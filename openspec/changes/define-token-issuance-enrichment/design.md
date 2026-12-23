# Design

## Context
Provide code-first, safe, independently testable customization of issued tokens without replacing protocol enforcement.

## Scope and non-goals
First preview: independently verified authorization-code + S256 PKCE exchange and scoped synthetic pre-sign claims. Refresh-token lifecycle, production key providers and broader token profiles remain separately gated. Reuse qualified protocol and cryptographic implementations.

## Cross-spec impact
04 architecture boundaries; 05 client registry; 06 authentication flows; 08 policies; 09 extensions; 25 key lifecycle. Existing approved security and portability boundaries remain in force. No material amendment implied.

## Verification
Use the named scenarios as acceptance criteria. Each implementation slice must link stable requirement IDs, a reviewed PR and applicable passing tests. No current implementation credit implied.
