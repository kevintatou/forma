# Preview execution order

1. #8: pinned OpenSpec validation and license; #9: traceability tests and evidence checks.
2. #10: run Authkestra OP and oauth-as isolated spikes; record exact versions, lockfiles, negative tests and independent validation. #11 security matrix in parallel. Select provider only after reviewed ADR.
3. #12: minimal Cargo workspace, facade/internal adapter, typed client registration and custom synthetic auth component; compile and contract tests. Depends on #10/#11.
4. #13: real loopback authorization-code/PKCE exchange and external token validation; negative cases; continuously tested demo. Depends on #12 and approved token scope in workshop 07.
5. #7: remaining alpha specs 07/08/09/17/19/20, then scoped claims, CLI and inspector implementation tasks with requirement IDs and tests. #14/#15 parallel experiments, not preview blockers.
6. Clean install, all release gates, reviewed evidence and owner approval. No production traffic.

No issue marked complete by this plan. Product workshop 07 remains in progress: custom claims, client/scope restrictions, asynchronous external lookups with bounded failure and required/optional enrichers agreed in conversation; full spec not approved.
