# EW02 — Rust dependencies
Research snapshot 2026-12-13; dependency policy approved in EW02; exact versions and protocol selection pending experiments. No crate installed or audited in Forma yet. Pin exact resolved versions after compile, license and advisory checks, not from stale snippets.

## Low-risk defaults proposed
- Axum (MIT) HTTP, Tokio (MIT) async, Tower middleware: established interoperable stack. https://github.com/tokio-rs/axum ; https://github.com/tokio-rs/tokio ; https://github.com/tower-rs/tower
- Serde/serde_json, thiserror, clap (permissive MIT/Apache options; verify selected versions): serialization, typed errors, CLI. https://github.com/serde-rs/serde ; https://github.com/dtolnay/thiserror ; https://github.com/clap-rs/clap
- tracing (MIT) structured diagnostics; tracing-subscriber for local sink, redacted allowlisted events. https://github.com/tokio-rs/tracing
- cargo-deny license/advisory/source checks using RustSec; build tool only. https://github.com/embarkstudios/cargo-deny ; https://github.com/rustsec/rustsec
- SQLx SQLite when persistence is needed; PostgreSQL later. SQLx supports both; check exact license and bundled SQLite dependency. https://github.com/transact-rs/sqlx
- rustls when TLS needed; security support policy documented; exact crypto provider/license/advisories must be checked. https://github.com/rustls/rustls/security
- Keep initial storage in memory for loopback synthetic demo if supported by chosen engine. No custom JWT/crypto, use engine-supported signer and independent verifier; openidconnect is client-side, not server. No workflow engine, ORM, frontend framework, Redis, Kubernetes or OpenTelemetry dependency by default.

## Protocol candidates
oauth-as 1.2.0 docs observed; primary spike. Embeddable server library, PKCE, exact redirect and replay handling documented; host owns HTTP, TLS, persistence, authentication and limiter integration. Project reports FAPI certification for 1.0.0, not independently corroborated in directory lookup; no certification claim for Forma. Earlier 0.10.0 README MIT OR Apache-2.0; verify exact selected release manifest and transitive licenses. Young project and OIDC coverage are risks. https://docs.rs/crate/oauth-as/latest ; https://docs.rs/oauth-as/latest/oauth_as/ ; https://openid.net/certification/certified-openid-connect-implementations/
Authkestra/authkestra-op 0.15.3 observed; embedded typed engine and OP; active pre-1.0 API churn, overlap with Forma, broader surface. Repository permissive license files; verify crate manifest. Evaluate only required modules; avoid importing entire architecture. https://docs.authkestra.com/ ; https://docs.rs/crate/authkestra-op/latest ; https://github.com/Authkestra/authkestra
oxide-auth 0.6.1 June 2024, MIT OR Apache-2.0, pluggable server adapters, older published release and uncertain OIDC coverage; backup only. https://docs.rs/crate/oxide-auth/latest
NazoAuth AGPL-3.0, reference only due to different licensing model and server architecture; no linking/copying absent separate license review. https://github.com/nazozero/NazoAuth
No absence of advisories inferred from search results. Exact manifests for oauth-as/authkestra-op were not accessible during research; verify locally. No measured maturity or security score invented.

## Bounded selection (#10)
Prototype both Authkestra OP and oauth-as. Prioritize Authkestra for OIDC; oauth-as is an OAuth-only baseline, not a complete OpenID Provider. oxide-auth only if useful. Cap initial spike at two focused engineering days as planning budget, then report blockers; no forced choice. Record exact versions, release history, maintainer/security policy, SPDX and cargo tree, cargo deny output, compile/test results, host responsibilities, OIDC discovery/JWKS/nonce and token validation, redirect/PKCE/replay negatives, extension integration and measured build/startup. Hard gates: compatible license, embeddability, supported protocol behavior, no unresolved blocking security issues, maintainable public boundary. No custom crypto or silent language switch. If no candidate passes, bring alternatives for approval.

## Approved decisions
1. Adopt commodity stack provisionally, pin after tests.
2. Prioritize oauth-as and Authkestra as protocol spike candidates.
3. In-memory local demo, SQLite only when needed.
4. Use engine signer and independent verification; no extra crypto library without reason.
5. cargo-deny, minimal features, pinned toolchain and lockfile, no unreviewed new dependencies.

Rust-first, not Rust-only: preserve language-neutral component semantics; future Java SDK interoperability remains an architectural consideration, not a preview deliverable. No transport selected.
