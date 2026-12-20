# Authkestra contribution review drafts

Two independent contributions proposed on top of upstream release commit
`d316f47fee15cdaacf08dcca6e87b559e32843bc` (0.16.0). Both are review drafts,
not published upstream or adopted into Forma. No workplace data or secrets.

## 01 — Migrate the engine's direct RSA dependency to 0.10

Proposed upstream PR title: **fix(engine): migrate direct RSA key parsing to 0.10**

The engine uses RSA directly to parse private keys and derive public JWK
components. The production fixture resolves both RSA 0.9.10 and 0.10.0.
Moving the engine's direct dependency to 0.10 removes the older runtime edge
and addresses [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html).
Use the upstream encoding feature and canonical public modulus/exponent
byte accessors; leave signing and crypto math to the existing libraries.
No token format or public interface change is intended.

Patch: [01-rsa-runtime-upgrade.patch](01-rsa-runtime-upgrade.patch).

Evidence: [Forma CI RSA experiment](https://github.com/kevintatou/forma/actions/runs/49885524474/job/153732300095)
resolved only RSA 0.10.0 and passed 11 baseline tests (including independent
browser verification), plus 13 tests on the separate temporary claim-hook
patch. Cargo-deny then reported Chrono as the sole advisory; licenses,
bans and sources passed. The tested probe pinned 0.10.0; this review draft
uses the upstream-compatible 0.10 range and modern PrivateKey name rather
than the deprecated alias. Those two packaging/alias refinements have not
been rerun individually in upstream's full workspace.

Upstream scope: this draft removes the engine runtime dependency only.
The resource crate still declares RSA 0.9 in dev-dependencies; upstream
workspace-level dependency resolution and resource tests need a separate
check/migration before claiming the entire upstream repository is clean.
Regenerate the upstream lockfile with Cargo; don't copy Forma's lock.
Run the upstream RSA/JWK tests, full affected-crate tests, formatting,
Clippy and cargo-deny. Keep Chrono remediation separate.

## 02 — Support asynchronous claims before the first signature

Proposed upstream issue/PR title: **feat(op): add a pre-sign claims hook for authorization-code grants**

Related precedent: [#237](https://github.com/Authkestra/authkestra/issues/237)
made grant overrides possible. The default grant still combines validation,
atomic consumption and issuance. Delegating to it then re-signing a JWT,
or copying its validation, is not a good generic extension model.

Propose a default-empty asynchronous hook with the validated subject, client
and granted scope, invoked after the original checks and before either
access or ID token is signed. Separate custom claim maps by token kind.
Reject collisions with protocol-owned claims and fail closed on provider
failure. Keep the existing default behavior unchanged for applications
without a hook. It is not a new grant, policy engine, DSL or authentication
framework.

Patch: [02-authorization-code-presign.patch](02-authorization-code-presign.patch).

Evidence: [Forma CI](https://github.com/kevintatou/forma/actions/runs/49885524474/job/153732300095)
ran the original 11 tests and two additional pre-sign regressions (13 total).
The hook ran after valid PKCE and was not called for invalid verifier/replay.
Access/ID claims were independently checked; protected-name collisions and
provider failure returned no tokens. The draft carries equivalent regression
test code as an upstream integration test, using ephemeral OpenSSL test keys.
The exact bundled upstream test file has not itself been built yet.

Review with maintainers before finalizing public API naming, context and
error types, ownership of the hook (store vs separate provider), formatting,
documentation, reserved-name policy, timeout/cancellation behavior,
concurrent redemption, invalid client/redirect/scope checks, and whether to
extend to refresh/device/token exchange in subsequent PRs. The patch only
covers the authorization-code grant. The review draft now uses a documented, typed provider error and a named
future type alias; the callback shape is not a finalized published API.
No runtime hook should expose secrets, arbitrary protocol state, signing
keys or unsigned tokens to the app.

## Apply and verify independently

In a clean clone of upstream, check out the release commit above and create
one branch for each patch. Apply only that patch using `git apply --check`
followed by `git apply`. The two patches were constructed from upstream
source and the existing verified experiment; source hunk reconstruction was
checked against the originals. The first upstream review run passed formatting and baseline/RSA Clippy;
the claim-hook Clippy and baseline/full workspace tests failed. Job logs
were not retrievable; the revised draft proactively removes lint-prone
unit errors/type complexity, documents public fields and adds sanitized
tracing. The rerun retains logs at each gate. No full-suite pass is claimed. Use the upstream toolchain, refresh the
lock only as needed and run upstream CI before opening ready-for-review PRs.

Forma evidence and decision:
- [Issue #10](https://github.com/kevintatou/forma/issues/10)
- [PR #26](https://github.com/kevintatou/forma/pull/26)
- No permanent Forma fork, no advisory waiver, no engine-selection ADR
  approval yet. An upstream acceptance or released version is not assumed.
