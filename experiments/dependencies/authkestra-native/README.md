# Native Authkestra bridge (isolated experiment)

A developer-owned native Forma application registers a loopback client and composes a synthetic login and check using only Forma contracts. The private test adapter delegates authorization code, PKCE, signing and token issuance to Authkestra OP 0.16.1.

The [browser evidence run](https://github.com/kevintatou/forma/actions/runs/50346747485) passed Clippy and all four tests: verified native ID token and code replay denial, native rejection of bad authentication/client/callback, wrong PKCE, and actual Chrome browser navigation through discovery, JWKS, authorization, token and callback endpoints. The test RP generates independent random state, nonce and PKCE, verifies ID token signature using browser Web Crypto, validates issuer/audience/subject/nonce/expiry and rejects replay. The lockfile and formatting captured from this run are committed for a locked rerun. No user passwords, production sessions, public listener, or token display.

A runnable quickstart now shares the same private adapter and native application as the browser tests. From the repository checkout (Rust and OpenSSL required):

```sh
cargo run --locked --manifest-path experiments/dependencies/authkestra-native/Cargo.toml --example local
```

Open the printed loopback URL and select **Start sign-in**. No real credentials or external services. Stop with Ctrl-C. The new executable and manual entry page are pending CI; CI launches the actual executable and drives the same browser code automatically. For automated tests, Chrome/Chromium is also required: `cargo test --locked` from this directory. The Vercel `/demo/` page presents recorded prior test evidence only, not a deployed identity provider. This is a browser-only synthetic fixture, not a released SDK server or production-ready adapter. The strict dependency audit remains mandatory and unresolved advisories block promotion. No security exception, permanent fork or engine dependency in the root workspace.

## Pre-sign claims experiment (draft)

`SyntheticGrantEnrichment` receives an immutable native context containing the registered client, synthetic identity and validated granted scopes. The engine invokes it only after code and PKCE validation, before signing. It neither re-authenticates nor caches claims by user/client. The private adapter authorizes every proposed claim against one fixture client, profile scope, distinct access/ID destinations, a 64-byte text value limit and 500 ms async deadline. Errors reject issuance; no token remint. A timeout is cooperative, not isolation of blocking code.

The native demo proposes `membership=gold` in the access token and `display_tier=gold` in the ID token. Tests exercise signature verification and separation, omission without profile scope, no provider calls for wrong PKCE/replay, protected and wrong-target claims, missing scope, oversize values, errors and timeout. Browser verifies both signatures and claim separation. This is **not** a production claim policy. Refresh, other grant types, arbitrary real providers and the complete security policy remain out of scope.

## Developer-owned CLI integration (experimental)

The source CLI can explicitly scaffold the isolated local bridge:
```sh
cargo build --locked -p forma --bin forma
/path/to/forma/target/debug/forma new my-identity-app --experimental-oidc-runtime-path /path/to/forma/experiments/dependencies/authkestra-native
cd my-identity-app
/path/to/forma/target/debug/forma dev
```
The generated app owns the synthetic authentication component, client registration and
pre-sign claim callback. The runtime keeps engine types private and binds only a random
IPv4 loopback port. The fixed browser fixture independently checks discovery, PKCE,
issuer/audience/nonce, token signatures, claim targets and replay. The direct application
flow is distinct from the existing resumable mock demo; Inspector and general provider
composition are not yet integrated. Generated sample code is Apache-2.0; applications
may choose their own licensing as appropriate.

Run `python3 scripts/smoke_experimental_oidc.py` from the Forma checkout with the
pinned Rust toolchain, OpenSSL, Chrome/Chromium and cargo-deny installed. It creates a
fresh project, audits its actual resolved graph with no advisory exceptions, compiles,
runs component tests and Clippy, launches `forma dev` and verifies the browser outcome.
It reports cold-target compilation separately from warm startup and login; a cached
retest can use `--reuse-target PATH`. No default engine promotion, released CLI or
production readiness is implied. The current checked-in engine pin remains experimental
and may fail strict audit until a signed, qualified replacement is approved.

### Edit and verify a claim

In the generated application's `src/main.rs`, change `MEMBERSHIP_TIER` from
`"gold"` to `"silver"`. Stop and restart `forma dev`, open the printed loopback
URL, and start sign-in again. The local browser fixture displays the two
independently signature-verified synthetic tier values, not the raw tokens.
The sample accepts a short alphanumeric tier (with underscore or hyphen);
other claim keys and arbitrary identity data are outside this fixture.

The automated starter test edits only the generated application, rebuilds,
checks both independently signed values against the explicit new expectation,
and verifies that a stale expectation fails. This is a local synthetic
development demonstration, not production hot reload or a general claims viewer.

### Inspect observed operations (local experimental snapshot)

While the generated app is running, or after it stops, run `forma inspect`
in another terminal in the project directory. It reads the latest private
`.forma-preview/run-*.events` file and renders fixed step/outcome labels,
run-local operation numbers and elapsed times. Authentication and authorization
redirect belong to one operation; pre-sign enrichment and token exchange share
another. Replay rejection is recorded as a separate exchange attempt.

This is observed operation evidence, not a fully correlated journey graph or
static flow inference. Events never carry claims, tokens, subjects, client IDs,
URLs, cookies, state, nonce or free-form errors; malformed records are rejected.
Files are user-private on Unix and capped at 256 events per run. Delete old
`.forma-preview` files to clear local history. Storage failures do not change
authentication outcomes. No production exporter, interactive replay, external
provider tracing or cross-request correlation is claimed.
