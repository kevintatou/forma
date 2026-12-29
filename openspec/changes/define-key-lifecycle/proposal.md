# Cryptographic providers and key lifecycle

**Status: approved by the owner from a summary, 2026-12-29 (specification only). Not implemented.**

## Why
Beta tokens must keep verifying after restarts and key changes.

## Plain summary
You supply the signing key. Forma never invents one outside local development. Keys can be swapped without breaking signed-in users.

## What Changes
- Requirements for `key-lifecycle` in workshop 25.

## Capabilities

### New Capabilities
- `key-lifecycle`: Cryptographic providers and key lifecycle.

### Modified Capabilities
None.

## Impact
Specification only. Implementation and verification are tracked separately.
