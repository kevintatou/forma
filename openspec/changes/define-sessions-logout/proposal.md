# Sessions and logout

**Status: draft, awaiting owner approval. Not approved, not implemented.**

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
Specification only. No code may rely on it until approved.
