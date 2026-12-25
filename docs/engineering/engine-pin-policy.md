# Engine pin and patch policy

Status: proposed with ADR 0006, amended by ADR 0007. Refs #30, #52, #56.

## Pinning

- Official engine releases are pinned by exact version with a committed lockfile. Git dependencies are pinned by full commit SHA.
- Every engine bump reruns the shared conformance suite (`forma-conformance`) plus the independent token verification for that engine before merge.
- Engine dependencies stay out of the root workspace except through an approved private adapter crate listed in `APPROVED_ADAPTERS`.

## Temporary patches and forks

The `kevintatou/authkestra` fork is allowed only in `experiments/` and, under [ADR 0007](../adr/0007-temporary-authkestra-fork.md), in the private `crates/forma-authkestra` adapter for the local preview. Any production dependency on it requires a separate approved ADR.

Each carried change must have an upstream PR or issue and a removal rule:

| Change on the fork | Upstream tracking | Removal rule |
|---|---|---|
| RSA 0.10 in the engine runtime | upstream #463 | Released in 0.16.2; no longer a fork change. |
| Pre-sign claims hook for authorization-code grants | upstream PR #473 | Remove the fork pin when an upstream release contains it. Maintainers may reshape the API; adapt Forma, do not fork it. |
| chrono to time migration | upstream PR #472 | Same. |

**Removal rule:** when upstream releases contain a change, repoint Forma's pin to the upstream release in the same PR that deletes the fork pin, and delete the matching entries from `deny.toml`. Re-check all rows at every dependency bump. A fork commit that is still pinned must stay reachable on a branch or tag on the fork.

Fork pins are a documented, temporary exception, not a standing arrangement. If a change is rejected upstream, record the decision and either drop the feature or open an ADR for an owned fork.

## Advisories

Ignored advisories in `deny.toml` carry an individual reason and a tracking issue (#56). They are removed in the same change that clears them. Nothing is waived by default.
