# Threat model and conformance baseline — local walking skeleton

Status: **reviewed by the owner from a summary (2026-12-28)**, not an independent security review. Issue #3; gates #13. Refs ADR 0005, ADR 0006.

## Scope

The v0.0.1 walking skeleton: a local, loopback-only authorization-code flow with S256 PKCE for one code-defined public client and synthetic users. It is **not** safe for real users, real credentials or any non-loopback listener. Nothing here is a release claim.

## Assets

- Authorization codes, access tokens and ID tokens (confidentiality, single use, integrity).
- Signing keys (development keys only in this scope).
- The client registration (client ID and exact redirect).
- Synthetic subject identity.

## Trust boundaries

1. Browser or user agent to the local listener: untrusted input.
2. Application code to Forma core: application is trusted for business logic, not for protocol decisions.
3. Forma core to the engine adapter: the adapter and engine own protocol and cryptography; Forma refuses unadvertised capabilities.
4. Dev signing keys to everything else: keys never leave the dev environment and are never reused outside it.

## Threats, mitigations and the test that proves them

Status values: **tested** means an automated test exercises it today; **planned** means no test exists yet and the item blocks any release claim.

| # | Threat | Mitigation | Status |
|---|---|---|---|
| T1 | Authorization code replay | Codes are single use; the engine consumes before issuing. All grant failures return `InvalidGrant`. | tested (conformance `replay`, both adapters) |
| T2 | Code interception without the verifier | S256 PKCE required; wrong verifier rejected. `plain` and missing PKCE rejected by the engine. | tested (`wrong_verifier`; `plain` and missing PKCE in `wire_requests` and bridge `engine_refuses_missing_and_plain_pkce`) |
| T3 | Open redirect or redirect substitution | Exact registered redirect; loopback only, no wildcards or queries (`LoopbackRedirect`). Mismatch rejected at exchange. | tested (`redirect_mismatch`; unit tests in `local_contract`) |
| T4 | Code used by a different client | Client binding checked at exchange. | tested (`wrong_client`) |
| T5 | Silent capability downgrade (for example no ID token) | `GuardedEngine` refuses requests for capabilities the engine does not advertise. | tested (`id_token` fail-closed; `engine_without_capabilities_is_refused_before_delegation`) |
| T6 | Error messages reveal which check failed | One `InvalidGrant` for all grant failures. | tested indirectly (suite expects the same error for each case) |
| T7 | Secrets in logs or `Debug` output | Codes, verifiers, tokens and challenges redact in `Debug`. No code or token logging. | tested for types; the starter smoke test fails if development server output contains a code, verifier, key or token |
| T8 | Forged or wrong token accepted by clients | Independent verifier checks issuer, audience, signature, expiry and, for ID tokens, nonce. | tested (independent JWT verification of signature, issuer, audience, nonce and expiry; wrong issuer, audience and signature rejected) |
| T9 | Protected claims overwritten by application claims | Protocol-owned claim names rejected (`ProtectedClaim`); collisions fail. | tested (`claims_contract`) |
| T10 | Failed extension or enrichment still issues tokens | Enrichment failure returns `EnrichmentDenied`; no tokens issued. | tested (`claims_contract`; bridge `enrichment_failures_never_return_tokens`) |
| T11 | Expired code accepted | Short TTL enforced by the engine. | tested on the shipped Authkestra adapter (`expired_authorization_code_is_an_invalid_grant`) and on oauth-as |
| T12 | Session or journey continuation replay | Continuation capability is consumed before the provider is called; not serializable. | tested (`journey_contract`) |
| T13 | Development keys used in production | Dev keys generated per run, labeled, never committed. | tested (`tests/test_no_committed_secrets.py` in the progress check; keys generated per run) |
| T14 | Dependency compromise or known-vulnerable engine | Pinned versions and fork commit (ADR 0007), engine boundary check, `cargo deny`, individually justified ignores (#56). | tested in CI; no advisory exceptions currently |
| T15 | DNS rebinding, cross-site or forged requests to the local host | Exact `Host`; `Sec-Fetch-Site: same-origin` to authorize; exact `Origin`, session cookie and one-use CSRF to continue; bounded bodies. | tested (bridge `http` tests; `exact_origin_host_and_unique_cookie_required`) |
| T16 | A mock or manipulated clock is taken for real identity proof | `MockEid` and `SyntheticClock` are synthetic only and contact no real service; a clock jump expires a waiting journey instead of extending it. | tested (`simulation_contract`) |
| T17 | Fallback sign-in bypasses a rejection | The application declares which method is equally strong; it is tried only after a provider failure or timeout, never after a rejection, and still requires the registered redirect. | tested (`simulation_contract`) |
| T18 | A generated replay test carries data from the run | Only event kinds and a wait count reach the file. | tested for matching the compiled fixtures and writing nothing for successful runs (`replay_contract`); absence of run data rests on the generator's inputs, not a dedicated test |
| T19 | An extension built for another contract version runs | A packaged extension declares its contract version and a mismatch is refused. | tested (`extension_contract`) |
| T20 | A malicious or buggy extension | **Accepted risk (owner, 2026-12-27).** Extensions are ordinary Rust crates the developer adds; they are trusted code and are not sandboxed. Only add extensions you trust. | not mitigated |
| T21 | A policy error turns into a permit | The Cedar adapter denies on any evaluation error. | tested (`cedar_contract`) |
| T22 | A saved waiting journey is replayed, hijacked or extended after a restart | Single-use tickets consumed before the provider call; binding, client, version and deadline rechecked; a clock seen going back discards waiting journeys (an unobserved step back can still lengthen a deadline); owner-only file with digested secrets. Not encrypted and not tamper-evident: write access to the file defeats it. Added after the owner's 2026-12-28 review. | tested (`durable_contract`) |
| T23 | The recording or a generated test leaks data, or injects code | Only the code-owned role or attribute name is recorded (owner choice, 2026-12-28), never its value; names are restricted to ASCII letters, digits, `-`, `_`, `.` when written and when read. | tested (`replay_contract`) |
| T24 | Saved journeys in Postgres are intercepted, replayed, completed twice or extended | Only a local database is accepted (no transport encryption); one lock per store, single-use tickets, database clock read after the lock, rollback discards waiting journeys; digested secrets. Anyone with database write access defeats it. | tested (`postgres_contract`, run in `quality`) |
| T25 | Someone adds their passkey to another account, or replays or redirects a passkey response | Enrollment needs a session-bound verification under five minutes old or a single-use invitation; one account per credential; single-use, session-bound, expiring challenges; origin, relying party and user verification checked by `webauthn-rs`. The application is trusted to tell the truth in `verified_by_application` and to protect invitation links. | tested with a software passkey (`forma-passkeys` `passkeys`) |
| T26 | Passkey endpoints are used to find accounts or to block sign-in | Separate bounded limits for sign-ins and registrations, one of each per session. **No rate limiting**: the application must add it. | partly mitigated |
| T27 | Stored passkeys are tampered with, brought back after removal, or a cloned answer is accepted | Owner-only file; every check reads the database, so removal reaches other processes; a counting authenticator whose counter did not advance is refused. Not encrypted or tamper-evident; restoring an old copy restores removed passkeys; synced passkeys do not count. | tested (`forma-passkeys` `passkeys`) |
| T28 | A session is guessed, fixed before sign-in, stolen from storage, kept too long, or ended by another site | 256-bit secret, digest stored; new secret at sign-in; idle and total limits on the database clock, rollback ends all; `Secure` `HttpOnly` `SameSite` cookie; logout needs a form token. A stolen cookie works until it ends; database write access defeats this. | tested (`sessions_contract`, run in `quality`) |
| T29 | A stolen or old refresh token is replayed, used by another client, or outlives access | Digest stored; single use, atomic; reuse ends the family; bound to client, scope and session; access re-checked by the application each time. A stolen token used before its owner's next refresh works until then. Not yet served by a token endpoint. | tested (`sessions_contract`) |
| T30 | Open sign-up in the demo adds a passkey to someone's account, or another site submits its forms | Sign-up is refused once the account has a passkey, checked again when saving; POSTs require the demo's own origin; logout requires the session token; loopback only. No rate limiting: names can be claimed or filled by anyone on the machine. | tested (`forma-passkeys` `passkeys`); browser run by hand |
| T31 | A replayed or outlived refresh token gets new tokens from the engine | Opt-in; engine rotation and client check, plus reuse ends the family, 12 hour family limit, access re-checked, explicit revocation. In memory; the application must call revocation on logout; access tokens already issued live up to 5 minutes. Reachable over HTTP only where the host turns refresh on. | tested (`forma-authkestra` `refresh_tests`; bridge `http`) |
| T32 | An invitation link is stolen from mail or logs and used to take an account | Single use, 24 hours (owner choice, 2026-12-31), digest stored, only the newest works, removal of a passkey cancels it. **Whoever holds the link first can add a passkey**; the application must verify who it sends it to and keep links out of logs. | tested (`forma-passkeys` `passkeys`) |
| T33 | Recovery is used to take an account: guessed or stolen codes, a stolen recovery invitation, or old access surviving | 80-bit single-use codes stored as digests, five wrong per hour, no email or text-message path, operator recovery removes old passkeys and codes, a handler must end sessions before the passkey is saved. **A stolen code or invitation adds a passkey at once (no waiting period, owner choice)**; verifying the person is the application's job; anyone can lock an account's codes for an hour. No independent review. | tested (`forma-passkeys` `passkeys`); browser run by hand |
| T34 | A BankID result signs in the wrong person: forwarded order, relayed QR code, result for another order, test identity reaching production, or a leaked personal number | Order bound to the browser session and used once; order reference and required person checked; same-device needs matching IP; test address and CA only, production profile refused; number handed over once, keyed identifier kept. **A live relay of the QR code is not prevented**; no `returnUrl`. No independent review. | tested (`forma-bankid`); start, collect and cancel run by hand against BankID test; approval not run |

## Explicit non-goals and limits

No real users or credentials, no public listener, no refresh tokens, no device grant, no confidential-client authentication, no rate limiting, no independent security review. Do not claim OIDC until discovery, JWKS, ID token and nonce are independently verified.

## Open verification gaps

- Re-run the whole table on every engine bump (ADR 0006, engine pin policy).
- The bridge and HTTP host tests run in the `native-bridge` workflow, which is a required check.
- The Cedar adapter (`forma-cedar`) adds third-party dependencies with three narrow licence exceptions in `deny.toml`; a new version needs re-review.
- No independent security review.

## Review

Owner decisions, 2026-12-27: an alpha limited to synthetic users is acceptable; unsandboxed extensions (T20) are accepted for the alpha; `native-bridge` should block merging. These are not a full security review.

The owner reviewed a summary of this file on 2026-12-28 and accepted it for the `v0.1.0` synthetic-only developer alpha. The status table above is the record of what is and is not tested.
