# Forma Cloud — early access
Owner-adopted direction 2026-12-14. Workshop details pending approval. Tracking: #18.

## Product and boundary
Launch a low-cost, useful hosted alpha for developers' real development and test integrations shortly after the local preview is validated. Not a production IdP, no production SLA; communicate limitations, migration and support clearly. Invite a small cohort, learn from actual use and iterate frequently. Core Forma remains Apache-2.0: runtime, protocols, native SDKs, auth/claims/policies, CLI, Inspector and portable deployment tooling. Hosting is optional; no commercial dependency, mandatory cloud account or license check in core. Separate commercial control plane for accounts, billing, quotas, provisioning, managed operations and hosted dashboard; proposed separate private forma-cloud repository, not created yet. No moving existing OSS functionality behind a paywall. Export developer-owned application/configuration and supported state, with documented migration and key constraints. Use Ivara-compatible vendor-neutral telemetry where practical; no mandatory Ivara dependency.

## Workshop tracker
C01. Product and licensing — Pending workshop (priority)
C04. Isolation and security — Pending workshop (priority)
C02. Onboarding — Pending workshop
C03. Deployment — Pending workshop
C05. Pricing and billing — Pending workshop
C06. Operations — Pending workshop
C07. Early-access launch — Pending workshop

## Decisions to explore
- C01: OSS/commercial ownership, licensing, portable interfaces, exit/export, support expectations.
- C04: per-project runtime as preferred hypothesis; separate project identities, data, signing keys, secrets and network permissions. Threat-model build workers and runtime, deny cross-tenant access, protect control plane, enforce quotas and egress, verify cleanup. Compare VM/microVM and other hardened sandbox options; ordinary containers alone are not sufficient evidence for hostile code. Start with constrained deployment if arbitrary code isolation is not yet demonstrated.
- C02: GitHub sign-in candidate, create project, integrate real dev client, first token, inspect. Measure time-to-first-success.
- C03: reproducible pinned artifacts, isolated builds, deploy/rollback, endpoint and certificate lifecycle, portable local/cloud workflow.
- C05: test free limited trial and EUR 3–5/month as hypotheses, not commitments. Measure per-project compute, storage, network and support costs. Stripe hosted checkout candidate; verify webhook signatures, idempotency, billing state, quotas, cancellation and tax/privacy duties. No automatic spend or surprise overage.
- C06: health checks, redacted OpenTelemetry, safe updates, backups and restoration, incident response, deletion and data retention.
- C07: cohort cap, opt-in feedback, activation, first token time, repeat usage, failed deploys, churn, willingness to pay. No raw tokens, secrets or identity payloads in product analytics. Landing page: self-hosted OSS plus early access signup; never claim availability before gates pass.

## Release sequence
1. Local preview unchanged: synthetic loopback, existing P0–P3 and #8–13 continue independently.
2. Parallel cloud planning C01/C04, then C02/C03/C05/C06/C07; isolated deployment and cost experiments once core artifact runs.
3. Invite-only hosted alpha for real dev/test integrations once supported protocol profiles, TLS, tenant isolation (negative tests), signing/secrets, abuse controls, backups/deletion, privacy terms, incident response, independent security review and billing gates pass. No production traffic or production credentials; minimize test personal data, define allowed data explicitly. Use limited cohort and hard cost caps. Security failures block cloud release, not local preview work.
4. Iterate toward broader beta based on usage and verified readiness. No promised date, provider, pricing or SLA.

Cloud requirements get separate reviewed OpenSpec changes after workshops; no draft counted as approved, no core verification credit.
