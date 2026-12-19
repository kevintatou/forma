# Native preview evidence

The requirement progress job reports specification approval and recorded references. These are not verified full product requirements. The Rust quality job separately runs the named native preview suites in `docs/preview-evidence.json` and publishes an eight-slice report in the Actions job summary for the checked-out revision. Each listed test must actually pass; a missing, ignored or failed test cannot earn credit. The report is recomputed for every revision and does not award full OpenSpec credit.

This first mapping covers local clients, explicit authentication composition, synthetic claims and in-memory external journeys. The limits column is intentional. SQLite, actual OIDC/token issuance, provider dependencies, a first successful sign-in and release readiness require separate integration/release evidence; none is inferred from this report.

To add a slice, link an approved requirement ID and a concrete named Rust integration test, document its limits, review the mapping and include the report in the PR. Do not equate the fraction of these native slices passing with alpha completion; release gates remain in #7 and docs/developer-preview.md.
