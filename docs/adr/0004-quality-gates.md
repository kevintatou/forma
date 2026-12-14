# ADR 0004 — Quality gates

Status: voice decisions agreed 2026-12-14; pending PR review.

Every implemented requirement must have linked automated acceptance tests. No merge without passing applicable formatting, lint, test, dependency security and OpenSpec checks. Every bug fix requires a regression test. A complete demo application must run in CI and remain green once implemented. Independent review and revision-specific evidence remain required for verification. Implement checks and verify branch protection separately; this ADR does not assert enforcement. Refs FOR-01-006, FOR-01-014; issues #8, #9, #11.
