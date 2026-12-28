# Developer alpha readiness

Scope: the local, synthetic developer preview in
[developer-preview.md](developer-preview.md). This page records how each gate is
checked. It is not a release, a security review or a claim that any OpenSpec
requirement set is complete.

## Automated gates

| Gate | Checked by | Required branch check |
|---|---|---|
| Format, Clippy, build, tests, docs | `Rust quality` / `quality` | yes |
| Protocol engine stays behind the private adapter | `quality` (`check_engine_boundary.py`) | yes |
| Named preview slices pass | `quality` (`preview_evidence.py`, `preview-evidence.json`) | yes |
| Dependency advisories, licenses, sources | `dependencies` (`cargo deny`) | yes |
| Requirement IDs and evidence validators; no committed keys or tokens | `progress` | yes |
| OpenSpec strict validation | `openspec` | no |
| Cold install to verified browser sign-in within 300 s; claim edit; policy denial; mock resume; Inspector redaction | `native-bridge` (`smoke_experimental_oidc.py --clean-install`) | yes |
| HTTP host, PKCE, replay, expiry and enrichment negatives | `native-bridge` tests, workspace tests | partly |

`native-bridge` runs on every pull request. Before tagging, also run it manually
on the exact candidate revision (`workflow_dispatch`) and do not tag unless it
and every check above are green.

## Before any release (owner)

- [ ] Automated gates green on the exact candidate revision; record the run links
      and the printed cold-install timing. They are recorded in the annotated
      release tag message, since the run happens after this file is committed.
- [x] Manual first-use test below, by the owner.
- [x] Threat model reviewed by the owner from a summary, 2026-12-28
      ([threat-model.md](engineering/threat-model.md)).
- [x] Explicit owner approval to tag `v0.1.0`, 2026-12-28.

## Manual first-use test

On a machine or user account that has not built Forma before, follow only the
[README quickstart](../README.md#developer-alpha-quickstart). Note the elapsed
time and anything you had to guess.

- [x] `forma doctor` reports all prerequisites, or says how to fix what is missing.
- [x] First sign-in shows verified claims with tier `gold`.
- [x] After the tier edit and restart, sign-in shows `silver`.
- [x] With `ACCOUNT_ACTIVE = false`, sign-in is not completed.
- [x] `forma inspect --ui` shows the stopped step and its reason.
- [x] `forma test` passes with the original values restored.

Result, 2026-12-27: run by the owner on a second Linux laptop (Pop!_OS), from
photos of the terminal and browser. All six checks passed. `forma inspect --ui`
first opened in the Codex desktop app instead of a browser; a later attempt
showed the Inspector in the browser. The cause was not established. Setup time
and the exact revision tested were not recorded.

## Known limitations

- Loopback only, synthetic identities only, Linux x86_64 only.
- Source checkout only. The engine adapter depends on a pinned Git fork
  (ADR 0007), so nothing can be published to crates.io.
- No sessions, refresh tokens, userinfo, logout, confidential clients, rate
  limiting, persistence or production key management.
- Signing keys are generated per run; issued tokens stop verifying on restart.
- Policies and extensions are trusted in-process Rust. There is no sandbox. The
  Cedar policy adapter (`forma-cedar`) is optional. Packaged extensions are
  ordinary Rust crates with a contract version check, in the synthetic preview
  only.
- The mock external provider is not BankID or Freja and does not run the direct
  login flow's checks.
- No hot reload or Java SDK. Replay only generates a test from a failed mock
  journey; it does not run your application's sign-in code.
- No independent security review.

## Licenses

Forma is Apache-2.0. Dependency licenses are restricted by `deny.toml`. A source
tag redistributes no dependency code. Anyone distributing binaries must include
dependency notices, including the CDLA-Permissive-2.0 text for the root
certificate data named there.
