# Capability map

Workshop tracker: 17 of 32 approved. Approval is not implementation or verification.

## Foundations

1. Project constitution — Approved (specification only)
2. Application model & composition — Approved (specification only)
3. Configuration & conventions — Approved (specification only)
4. Architecture boundaries — Approved (specification only)

## Identity engineering

5. Client registry — Approved (specification only)
6. Authentication flows — Approved (specification only)
7. Token issuance & enrichment — Approved (specification only)
8. Authorization & policies — Approved (specification only)
9. Extension contracts — Approved (specification only)
10. Federation & external IdPs — Approved (specification only)
11. Login UI & frontend — Pending workshop

## Identity lifecycle

12. Identity & user management — Pending workshop
13. Sessions & logout — Approved (specification only)
14. Credentials & MFA — Approved (specification only)
15. Consent & privacy — Pending workshop
16. Account recovery & linking — Approved (specification only)

## Developer experience

17. Developer CLI — Approved (specification only)
18. Local runtime & hot reload — Pending workshop
19. Testing & simulation — Approved (specification only)
20. Identity Inspector — Approved (specification only)
21. Safe replay & regression tests — Pending workshop
22. Packages & SDKs — Pending workshop
23. Public DX benchmark — Pending workshop

## Security & standards

24. Protocol conformance — Pending workshop
25. Cryptographic providers & key lifecycle — Approved (specification only)
26. Extension security & isolation — Pending workshop
27. Audit & observability — Pending workshop

## Enterprise & operations

28. Infrastructure & cloud portability — Pending workshop
29. Migration & disaster recovery — Pending workshop
30. Multi-tenancy & administration — Pending workshop
31. Deployment & upgrades — Pending workshop
32. Community & governance — Pending workshop

## Beta tracking

Updated with every design or implementation change. Gates are defined in issue #141.

| Gate | Workshops | Design | Built |
|---|---|---|---|
| B1 Sign-in and accounts | 10, 12, 14, 16 | 10, 14 and 16 approved; 12 not started | Mock e-ID; passkey and recovery rules saved in SQLite, used in a local demo; BankID test sign-in, approval not yet tried |
| B2 Saved sign-ins | 06 | Approved | SQLite and local Postgres merged. Synthetic journeys only |
| B3 Sessions and tokens | 07, 13, 24 | 07 and 13 approved; 24 not started | Code flow; server-side sessions and logout in a local demo. Refresh tokens issued and rotated by the engine, also over HTTP in a test host; not in a new app |
| B4 Storage and keys | 25, 29, 31 | 25 approved; 29 and 31 not started | Not started |
| B5 Components and SDK | 09, 22, 26 | 09 approved; 22 and 26 not started | Sample component |
| B6 Self-hosting and screens | 11, 28, 31 | Not started | Not started |
| B7 Developer experience | 17, 18, 19, 20, 21, 23 | 17, 19, 20 approved; rest not started | CLI, tests, Inspector |
| B8 Security and release | 24–27 | 25 approved; rest not started | Synthetic threat model |

Alpha priority and implementation gates: [accelerated roadmap](alpha-roadmap.md).
Cross-spec reviews: [impact log](spec-impact-reviews.md).

Multilingual product commitment: Rust-only preview; Java prioritized second SDK. [Pending workshop agenda](engineering/multilingual-workshop-agenda.md). Four additional approved requirements in workshops 01, 02, 04 and 06; workshop count unchanged.
