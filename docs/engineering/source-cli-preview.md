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

## Experimental OIDC visual Inspector

For the opt-in generated native OIDC project, start the app and complete a
synthetic login. From another terminal in that project:

```sh
forma inspect --ui
```

Forma exports the latest validated local run to a private, read-only HTML
snapshot under the ignored `.forma-preview/` directory and asks the OS to open
it in the default browser. Use `forma inspect --ui --no-open` to print the
snapshot path without opening a browser, including on CI. Every export is a new
file (Unix permissions 0600); remove old snapshots and run files when no longer
needed. The page has no script, external assets, HTTP server or credentials.
Expand individual events for their recorded order, outcome and elapsed time.
Operation groups are keyed by run-local operation ID, not a correlated identity
journey; order within a group is preserved, and recorded event order is shown in
the details. The view is a snapshot, not a live stream: re-run the command to
refresh. Malformed input fails closed without writing or exposing a snapshot.
The default synthetic starter and production engine selection are unchanged.
