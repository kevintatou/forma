# Sessions and logout

**Status: approved by the owner from a summary, 2026-12-29 (specification only). Not implemented.**

## Why
A complete identity application needs sessions that end when they should.

## Plain summary
You stay signed in up to 12 hours, or 30 minutes without activity. Logout really ends it. A stolen, reused refresh token shuts the whole chain down.

## What Changes
- Requirements for `sessions-logout` in workshop 13.

## Capabilities

### New Capabilities
- `sessions-logout`: Sessions and logout.

### Modified Capabilities
None.

## Impact
Specification only. Implementation and verification are tracked separately.
