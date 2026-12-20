# Maintaining the protocol adapter

Status: proposed engineering decision; no engine selected. Scope: Rust developer preview.

## Ownership
- Forma public API: application composition, client profiles, validated claim providers, typed input/output and failure policies. Never expose Authkestra types in these contracts.
- Private adapter: map validated subject, client, granted scopes and token kind from the selected engine, call Forma enrichment with bounded timeouts, validate explicit per-client/scope/token-kind allowed claims, map errors without leaking data.
- Engine: OAuth grant validation, code consumption, PKCE, token construction/signing, protocol errors and safe token lifecycle. Only engine internals translate protocol-owned claims, keys and token state. Do not copy the default grant or re-sign tokens.
- Version-specific code lives in one internal adapter crate, not in application components. No need for a broad generic protocol-engine trait before a concrete use case; define narrow ports and host contracts first.

## Upgrades
Pin the exact engine release and commit the resolved Cargo.lock. Use a separate dependency-upgrade PR with unchanged cargo-deny gate, Rust quality checks, and adapter contract tests covering authorization code, redirect and client binding, PKCE, issuer/audience/nonce, protected fields, per-token claim isolation, replay and provider failure. Independent browser verification is required; extend coverage for each grant before enabling it. Track actual test and policy results separately. An upgrade failing either gate is not adopted.

## Upstream seam
Prefer a supported asynchronous claim provider hook after grant validation and before signing, with both token maps validated before signing either. The 0.15.3 experimental patch is evidence only, not a production dependency; no permanent fork or patch to cryptographic code. Prepare an upstream contribution for review; do not assume acceptance. If a reviewed bounded patch is required, pin exact upstream source and patch, run same tests on each upgrade, document removal conditions and obtain explicit approval. If there is no sustainable and secure route, reject the candidate.

## Security
Keep Forma's root policy unchanged. No blanket advisory ignores. Report known issues and distinguish dependency presence from exploitability or maintenance risk. Upgrade or remove affected dependencies where possible. Any exception requires explicit documented reachability evidence, owner, review/expiry and approval; no production adoption while unresolved. Never mask failures to make CI green.

The first version uses the existing authorization-code slice; refresh, token exchange and other grants remain separate verification milestones.
