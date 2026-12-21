# State ownership and migration

Status: proposed with ADR 0006. Refs #30, #53, #65.

## Two kinds of state

**Application-owned (portable).** Defined and stored by Forma or the developer's application, and meaningful without any engine: client registrations, claim definitions and mappings, flow definitions, user profile data, checkpoints of application journeys. Storage contracts for these are tracked in #53. This state must survive an engine change unchanged.

**Engine-owned (not portable).** Security artifacts the protocol engine issues and validates in its own format: authorization codes, refresh tokens, opaque access tokens, engine sessions, internal revocation lists. Forma does not read or translate these.

## Rules

1. Forma never stores engine-owned artifacts inside application-owned records, and never exposes their internal format through the public API.
2. Migrating engines, or a major engine version with an incompatible store, **invalidates all engine-owned artifacts**. Users re-authenticate. This is the default and is documented, not hidden.
3. Authorization codes are short-lived and single-use. They are never migrated.
4. **Signing-key continuity is optional.** If the old and new engine can load the same keys and preserve key IDs, already issued JWT access and ID tokens keep verifying until they expire. If either condition cannot be proved, rotate keys and accept re-authentication. Never copy private keys by hand between systems outside a reviewed procedure.
5. Refresh tokens and sessions are never migrated, even when keys are. Invalidate them.
6. A migration is announced with a cutover plan: run side by side where possible, switch per client, keep a rollback. No big-bang requirement.
7. Do not promise transparent live engine switching. Claim only what a test demonstrates.

## Migration from another provider (see #65)

The same split applies when moving from another identity provider: import application-owned data (clients, claim mappings, user profiles) through a dry-run importer that reports anything unmappable. Treat the old provider's sessions, refresh tokens and unsupported credential hashes as engine-owned and force re-authentication.

## Verification

An engine change is accepted only after the shared conformance suite passes on the new adapter and the unchanged example application signs in through it. Application-owned data round-trips are covered by storage contract tests once #53 lands.
