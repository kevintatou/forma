# Forma Radar — dependency and IAM ecosystem monitoring

Operational extension of [ADR 0002](../adr/0002-dependency-policy.md) (dependency
policy) and [ADR 0004](../adr/0004-quality-gates.md) (quality gates) for issue
#28. Related: #23, #10, #56. This does not replace or relax either ADR's
gates; it runs them on a schedule in addition to PR/push CI, and documents how
drafts and external research become reviewed, approved work.

## What this is, and isn't

Forma Radar is repository automation (Dependabot + a scheduled `cargo deny`
workflow) plus a documented intake process for ecosystem research. It is
**not** a custom monitoring service, a runtime dependency, or an AI research
pipeline — issue #28 explicitly rules those out. Weekly ecosystem research
(standards, advisories, upstream releases, competitor DX) is separate from
this repository automation and does not replace vulnerability alerts.

## Components

1. **`.github/dependabot.yml`** — native GitHub Dependabot, one entry per
   standalone Cargo workspace (root plus each `experiments/*/*` directory
   that declares its own `[workspace]` table and committed `Cargo.lock`) and
   one `github-actions` entry for `.github/workflows` pins. Daily schedule.
   Routine patch/minor updates are grouped per workspace; security updates
   are never grouped (Dependabot always raises those as their own PR).
   Authkestra-adjacent workspaces (`experiments/dependencies/authkestra`,
   `experiments/dependencies/authkestra-native`) are never grouped at all —
   every update there gets an isolated PR for review, and the pinned
   `authkestra-op`/`authkestra-engine` fork revisions are excluded from
   version-update proposals entirely (see their `Cargo.toml` comments, #52,
   #56 — those pins were independently reviewed and a Dependabot bump would
   bypass that review). **No auto-merge is configured anywhere.** Every
   dependency PR, Dependabot's or anyone else's, goes through the same
   required checks as any other PR (see ADR 0004 and `.github/workflows/rust.yml`
   and the per-experiment `dependency-policy` jobs).

2. **`.github/workflows/dependency-radar.yml`** — scheduled daily
   (05:00 UTC) run of `cargo deny --locked check` against each standalone
   workspace, using the exact same `deny.toml` the PR/push CI jobs use (no
   separate or weaker policy). Also runnable on demand via
   `workflow_dispatch`. A failing scheduled run shows up as a failing run in
   the repository's Actions tab and triggers GitHub's standard failed
   scheduled-workflow notification to watchers — this is the "visible
   failure notification" required by #28; no custom alerting was built.

3. **GitHub repository security settings** (see below) — dependency graph,
   Dependabot alerts, Dependabot security updates, secret scanning and push
   protection.

## Security settings: what's enabled and what needs Kevin

Checked and changed via `gh api` on `kevintatou/forma` while implementing
#28:

| Setting | Status | How |
|---|---|---|
| Dependency graph | Enabled | On by default for public repos; confirmed via a working `dependency-graph/sbom` response. No action needed. |
| Vulnerability alerts (Dependabot alerts) | **Enabled** (was disabled) | `PUT /repos/kevintatou/forma/vulnerability-alerts` — a plain API toggle, non-destructive, done as part of this change. |
| Dependabot security updates | **Enabled** (was disabled) | `PUT /repos/kevintatou/forma/automated-security-fixes` — also a plain toggle, done as part of this change. |
| Secret scanning | **Enabled** (was disabled) | `PATCH /repos/kevintatou/forma` with `security_and_analysis.secret_scanning.status=enabled` — free for public repos, done as part of this change. |
| Secret scanning push protection | **Enabled** (was disabled) | Same PATCH call, `secret_scanning_push_protection.status=enabled`. |
| Secret scanning non-provider patterns / validity checks | Still disabled | These are opt-in refinements beyond the base feature, not required by #28's scope; left for a deliberate later decision rather than enabled by default here. |
| Branch protection / required status checks | **Not changed here** | #23 already notes required status checks/branch protection must be "configured and validated separately before declaring enforced." This PR does not touch branch protection. If Forma Radar's new `dependency-radar` scheduled workflow should become a *required* check, that's a separate decision for Kevin to make in the repo's Settings → Branches UI (scheduled workflows are not typically made required/blocking for PRs, since they don't run per-PR). |
| Org/account-level Dependabot settings (e.g. org-wide alert routing, Advanced Security) | **Owner action required** | Nothing here is an org-level setting for a personal-account repo, but if `kevintatou/forma` is ever transferred into an org, org-level Dependabot/security defaults would need the owner's own UI confirmation — flagged for awareness, not acted on. |

None of the enabled settings disable or weaken anything; they were all
previously-off, additive security features.

## Research intake process

Forma Radar's weekly ecosystem research (standards, advisories, upstream
releases, competitor DX) is a separate activity from the automation above.
When research surfaces something potentially actionable:

1. **Record the source and evidence.** Link the advisory, release note,
   upstream issue or standard. No claim without a verifiable source — don't
   invent severity or applicability.
2. **Check relevance to current code and requirement IDs.** Does it touch a
   crate, workflow, or ecosystem Forma actually depends on today (see the
   workspace inventory above)? Which `FOR-xx-xxx` requirement ID(s), if any,
   does it bear on? Research about ecosystems Forma doesn't use yet is
   recorded as context, not urgency.
3. **Identify affected OpenSpecs/ADRs.** Does acting on this require a
   product-commitment or architecture change (new ADR, OpenSpec change), or
   is it a routine dependency/version/CI fix within existing policy?
4. **Assign a priority.** Security advisory against a resolved dependency >
   upstream breaking change affecting a protocol-engine candidate > routine
   maintenance > informational/competitor-DX note.
5. **Write acceptance checks.** What does "done" look like — a passing
   `cargo deny` run, an updated `deny.toml` ignore entry with a linked
   issue, a new ADR, a closed gap in a candidate comparison?
6. **Deduplicate before opening an issue.** Search existing open and closed
   issues (e.g. `gh issue list --search`) for the same advisory/crate/topic
   before filing. #56 is the existing model: one tracking issue per related
   batch of advisories, each with its own commented `deny.toml` ignore entry
   pointing back at the issue.
7. **Record the outcome.** Fixed, deferred-with-reason (like RUSTSEC-2023-0071
   in #56, blocked on an RNG trait bound), or not applicable. Update or close
   the issue accordingly; don't leave it silently stale.

**Drafts are drafts, not binding standards.** Research findings do not change
product commitments or architecture on their own. Anything that would (a new
ADR, a changed OpenSpec, a protocol-engine swap) requires explicit human
(Kevin's) approval before it's acted on, same as any other architecture
decision in this repo. No speculative work or automatic scope expansion from
a research finding — if something looks bigger than a routine dependency fix,
it becomes a proposed issue for review, not an in-flight change.

## Triage runbook: when `dependency-radar` fails

The scheduled workflow runs `cargo deny --locked check` per workspace. Each
`cargo-deny` check category fails for a different reason and needs a
different response:

### Advisory failure (RustSec ID, e.g. `RUSTSEC-2026-XXXX`)
A known vulnerability or yanked release was found in the resolved dependency
tree (including crates with no first-party usage, if transitively pulled in).

1. Identify the exact edge with `cargo tree -i <crate>@<version> -e normal
   --all-features` (and `-e dev` separately) in the affected workspace — do
   not infer normal vs. dev from `cargo deny`'s combined tree, which doesn't
   consistently label edges (this was the exact pitfall #56 called out).
2. If a non-vulnerable version is a simple, in-policy bump: fix it in a PR
   like any other dependency change, running the full local check list from
   `CONTRIBUTING.md`.
3. If it's not simply fixable (blocked by an upstream constraint, a pinned
   fork, or a protocol-engine dependency needing adapter/conformance
   verification): do **not** silently ignore it. Open or update a tracking
   issue (dedup-check first — see Research intake above) describing exactly
   why it's blocked, using #56 as the template for both the issue body and
   the `deny.toml` ignore entry's comment (which edge, normal or dev, why
   it's blocked, which issue tracks it). Every `ignore` entry in `deny.toml`
   must cite an issue number; never add an unexplained ignore.
4. For an advisory reachable through a protocol-engine crate (anything under
   the Authkestra-adjacent experiment workspaces, or `authkestra-*`/`oauth-as`
   dependencies): treat the same as any protocol-engine update — verify
   adapter contracts and run the relevant experiment's own test suite before
   considering the issue closed, not just `cargo deny`.

### License failure
A dependency resolved to a license outside `deny.toml`'s `licenses.allow`
list (`Apache-2.0`, `MIT`).

1. Confirm the actual license with `cargo metadata` or the crate's own
   `Cargo.toml`/`LICENSE` file — `cargo deny`'s detection is usually right,
   but don't skip the manual confirmation for anything license-related.
2. **Do not widen `licenses.allow` to make the failure go away.** That is
   explicitly the kind of policy-weakening #28 and this runbook rule out. If
   a needed dependency genuinely requires a new license to be accepted, that
   is an ADR-0002-level decision needing Kevin's explicit review and
   approval, not a mechanical fix.
3. If the license is acceptable and already on the allow list, the failure
   is probably a resolution fluke (e.g. a dual-licensed crate resolving to
   its non-preferred SPDX expression) — file an issue, don't patch around it
   silently.

### Bans / sources failure
A banned crate, a disallowed duplicate-version pattern escalation, or a
dependency source outside the allowed registry/git allowlist
(`deny.toml`'s `[sources]` only allows crates.io and
`https://github.com/kevintatou/authkestra`).

1. For an unexpected new git/registry source: this usually means a new
   transitive dependency pulled in an unreviewed source. Do not add it to
   `allow-git`/`allow-registry` without review — that allowlist exists
   specifically to keep the dependency origin surface small and reviewed
   (ADR 0002). Escalate as an issue describing which dependency introduced
   it.
2. For `multiple-versions`: currently `warn`, not `deny`, so this shows as a
   warning rather than failing the job; investigate but don't block on it
   alone.
3. For a genuinely banned crate (`wildcards = "deny"` under `[bans]`):
   identify the wildcard version requirement and pin it explicitly in a PR.

### Who triages
Until there's more than one maintainer, Kevin triages every failure
directly from the Actions tab notification. There is no on-call rotation or
auto-paging — intentionally, per #28's "no custom monitoring service."

## Worked example: the #56 batch

Issue #56 is the reference example of what a caught, triaged advisory batch
looks like in this repo: a set of RustSec advisories and yanked releases
found on the `kevintatou/authkestra` fork when checked against forma's
`deny.toml`, each verified for its exact dependency edge (normal vs. dev),
each either fixed (the `chrono`/`rsa` first-party migration in #52) or
explicitly deferred with a documented, individually-commented `deny.toml`
ignore entry citing the issue. That issue and its corresponding `deny.toml`
entries are the template for any future advisory `dependency-radar` catches:
same verification method (`cargo tree -i`), same one-ignore-entry-per-finding
pattern, same requirement that every ignore cites a tracking issue.

The #56 exceptions were removed once every experiment moved to the reviewed
Authkestra fork commit (now 0.17.0); `deny.toml` currently has no advisory ignores.
The git history of `deny.toml` keeps the original entries as examples.
