# Design

## Context
Drafted for the v0.5 beta gates in issue #141.

## Decisions (proposed)
- Operator-supplied keys from a permission-checked file first; an external signing interface with one tested integration.
- Publish old and new public keys during an overlap at least as long as the longest token lifetime.
- No custom cryptography; use the selected engine and reviewed libraries.
