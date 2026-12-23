# Engineering lifecycle

Stable IDs are FOR-<workshop number>-<sequence>, recorded as HTML comments immediately after requirement headings. Never reuse or renumber IDs; carry IDs into canonical specs when archiving. New requirements get new IDs. Material changes require approval and invalidate affected verification evidence.

Approved = workshop decision recorded. Planned = linked technical issue with acceptance criteria. Implemented = reviewed merged implementation PR. Verified = implementation plus passing requirement-specific acceptance tests on the applicable revision and required reviews. Released = verified capability included in a versioned release. Regressions invalidate verification; do not infer completion from closed issues, a green generic build, or checked tasks alone.

Each technical issue names requirement IDs, dependencies, deliverables, negative tests and scope. PRs reference issues and IDs, document test commands and results, and update evidence. Verification requires independent review of the test mapping and CI run. Archive an OpenSpec change only after its full scope is implemented and verified using official OpenSpec tooling; preserve traceability.

## Tracking
Run python3 scripts/progress.py from repository root. CI publishes a job summary for each push and pull request. Approval counts come from the capability map and IDs from active/canonical specs. Evidence records are explicit reviewed metadata, not automated proof of a passing remote check. Until evidence integration is built, the dashboard reports recorded evidence only and must not be used as a release gate. Release gate requires independently checking linked PR, CI, revision and release. Planning references link approved requirements to technical issues; implementation, verification and release references remain separate.

Python is chosen solely for dependency-free repository tooling, not as the Forma runtime language.

## Voice-approved gates
Every implemented requirement has linked automated tests; every bug fix has a regression test; required CI checks must pass before merge and the demo must remain green. Enforcement remains pending implementation. See ADR 0004.
