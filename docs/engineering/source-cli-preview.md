# Source-checkout CLI experiment

Part of #7 and #12. This is a local synthetic application, not an OIDC
provider, an HTTP server, or a released CLI. No production identities or
credentials. The SDK and generated project use a local source dependency until
a reviewed release exists; do not copy this path into production manifests.

With the repository's pinned toolchain already installed, from the checkout:

```sh
cargo install --locked --offline --path crates/forma --root "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
forma new my-identity-app
cd my-identity-app
forma dev
forma test
forma inspect
```

If the source checkout moves, use `forma new NAME --sdk-path /path/to/forma/crates/forma`
and regenerate a new project (or update the existing Cargo manifest yourself).
Choose a trusted checkout. Generated projects own their Rust source and lockfile.
Commands only run Cargo on the selected local project; no automatic deployment.
The scaffold refuses an existing directory. If creation fails after creating the
directory, inspect it before removing or retrying under a different name.

The local starter executes actual native registration, a mock e-ID journey with
two polls, required confirmation, and membership claim enrichment. The inspector
replays that same mock application with fixed diagnostic messages, not a tracing
backend or historical log. Tests are ordinary editable Cargo tests.

CI smoke test starts in a fresh temporary directory, installs the CLI, scaffolds
from the current source, runs the app, tests it and inspects it. It reports elapsed
time and enforces a 300-second budget for **synthetic source preview only**, with
the toolchain already installed. No claim about time to first verified OIDC login.
A general project registry, released dependency, real OIDC adapter, HTTP server,
hot reload, persisted trace, and clean-machine OIDC timing remain gated.
