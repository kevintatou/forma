# Native Authkestra bridge (isolated experiment)

A developer-owned native Forma application registers a loopback client and composes a synthetic login and check using only Forma contracts. The private test adapter delegates authorization code, PKCE, signing and token issuance to Authkestra OP 0.16.1.

The [browser evidence run](https://github.com/kevintatou/forma/actions/runs/50346747485) passed Clippy and all four tests: verified native ID token and code replay denial, native rejection of bad authentication/client/callback, wrong PKCE, and actual Chrome browser navigation through discovery, JWKS, authorization, token and callback endpoints. The test RP generates independent random state, nonce and PKCE, verifies ID token signature using browser Web Crypto, validates issuer/audience/subject/nonce/expiry and rejects replay. The lockfile and formatting captured from this run are committed for a locked rerun. No user passwords, production sessions, public listener, or token display.

A runnable quickstart now shares the same private adapter and native application as the browser tests. From the repository checkout (Rust and OpenSSL required):

```sh
cargo run --locked --manifest-path experiments/dependencies/authkestra-native/Cargo.toml --example local
```

Open the printed loopback URL and select **Start sign-in**. No real credentials or external services. Stop with Ctrl-C. The new executable and manual entry page are pending CI; CI launches the actual executable and drives the same browser code automatically. For automated tests, Chrome/Chromium is also required: `cargo test --locked` from this directory. The Vercel `/demo/` page presents recorded prior test evidence only, not a deployed identity provider. This is a browser-only synthetic fixture, not a released SDK server or production-ready adapter. No custom claim issuance or engine selection implied. The strict dependency audit remains mandatory and unresolved advisories block promotion. No security exception, permanent fork or engine dependency in the root workspace.
