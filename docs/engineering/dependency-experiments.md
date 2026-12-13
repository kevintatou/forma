# Dependency experiments — execution runbook
Status: ready to execute, not run. Parent #10; ADR 0001/0002. Two focused engineering days is a budget, not an assurance of completion.

## 0. Preflight
Use an isolated branch and experiments/dependencies/ workspace (separate lockfile from future production). Record UTC date, OS/CPU/RAM, rustc -Vv and cargo -V. Resolve exact available candidate versions from registry and upstream tags, record SPDX, repository, maintenance/security policy, MSRV and enabled features. Pin toolchain and exact versions, commit lockfiles. Inspect cargo metadata --locked --format-version 1 and cargo tree --locked -e features; configure cargo-deny for advisories/licenses/sources and retain results. No credentials, real identities or externally accessible listeners.

## 1. Common harness
Two isolated binaries, same loopback-only browser/client fixture, synthetic user and public client; random ephemeral ports, separate issuer, registered redirect, PKCE S256, state validation in client, short-lived one-use code. Use official candidate examples/APIs; don't invent a shared production adapter prematurely. Fixture owns client verifier and independently validates results. Never log codes, tokens, secrets or real identity data.
- A: Authkestra OP — verify supported OIDC discovery, JWKS, signed ID token issuer/audience/expiry/nonce (when supplied), native claims hook, actual integration footprint.
- B: oauth-as — verify OAuth code flow, redirect/client binding, PKCE and access token validation according to its supported token format. Record OIDC as unsupported/not demonstrated; no hand-written ID token layer. Do not equate OAuth metadata with OIDC discovery.
- Both: invalid redirect, missing/wrong verifier, wrong client, expired/replayed code, unauthorized scope, protected claim mutation where applicable. Record unsupported cases explicitly; tests must exercise the actual candidate, not mocks of protocol behavior.

## 2. Component boundary
Implement one tiny Forma-owned typed claims input/output contract and synthetic authentication result. Test native callback integration and document any engine-specific types, lifetime constraints and host security responsibilities. Sketch serializable semantic types for future Java SDK, without implementing RPC or native bindings.

## 3. Commands and evidence
After manifests exist: cargo fetch --locked; cargo fmt --all -- --check; cargo clippy --workspace --all-targets --locked -- -D warnings; cargo test --workspace --locked; cargo build --release --locked; cargo deny check. Run candidate-specific documented startup and independent client tests; retain sanitized stdout, exit codes, exact revision and dependency inventory. Record cold and warm build, startup, binary size and memory on same hardware, at least three warm measurements with median. No fabricated numbers. Keep failure logs and missing coverage.

## 4. Decision matrix
For each candidate record pass/fail/not tested with evidence for license, advisories, maintenance, OAuth negatives, OIDC coverage, embeddability, typed extension, host responsibilities, and reproducibility. OIDC preview requires a demonstrated OIDC provider; OAuth-only baseline cannot pass that gate. Hard failures cannot be averaged away. If neither passes, report blockers and propose a bounded alternative; no silent custom protocol or language switch. Deliver source, lockfiles, tests, results.md and proposed protocol ADR for review before production implementation. No requirement verification credit for isolated spike.
