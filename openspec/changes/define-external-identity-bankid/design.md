# Design

## Context
Drafted for the v0.5 beta gates in issue #141.

## Decisions (proposed)
- BankID relying party API against the test environment only; no production use in beta.
- QR code and same-device start. Endpoints, secure-start rules and certificates must be verified against current official BankID documentation before implementation.
- Give the application the personal number once; persist only an application-scoped keyed identifier.
- Never link accounts by matching email or name.
