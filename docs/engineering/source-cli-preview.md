# Source-checkout CLI experiment

Part of #7 and #12. The default starter is a synthetic application without an
HTTP server. The opt-in local OIDC starter below uses the guarded Forma adapter
to serve a synthetic loopback OIDC flow. Neither is a released CLI or approved
for real identities or production credentials. The SDK and generated project
use a local source dependency until a reviewed release exists; do not copy this
path into production manifests.

With the repository's pinned toolchain already installed, from the checkout:

```sh
cargo install --locked --path crates/forma --root "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
forma new my-identity-app
cd my-identity-app
forma dev
forma test
forma inspect
```

The first install downloads the workspace's locked dependencies.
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
The opt-in OIDC starter has its own integration checks. A released dependency,
general project registry, production runtime, hot reload and complete clean-machine
onboarding remain gated.

## Experimental local OIDC quickstart

With Linux x86_64, Git, the pinned Rust toolchain (rustup), Linux build-essential
tools, the OpenSSL command-line tool and a browser installed, install the CLI
from a trusted source checkout as above. This is the explicitly opted-in local
OIDC starter served through Forma's private adapter, not the default synthetic
CLI or an approved production engine. The CLI contains the
local checkout path and does not download a release.

```sh
forma doctor --experimental-oidc  # Optional read-only prerequisite check
forma new first-login --experimental-oidc
cd first-login
forma dev
```

Open the loopback URL printed by the runtime. No Docker, database, external
identity provider, cloud account or signing-key setup is needed in this local
synthetic experiment. Cargo may need network access for the initial dependency
resolution/build. The former explicit `--experimental-oidc-runtime-path PATH`
flag is still supported. `forma doctor` automatically recognizes an experimental
generated app and checks required generated files. Doctor checks executable
presence and installed Rust toolchain, not compiler/linker functionality,
registry access, dependency policy or release readiness. It never runs Cargo or
installs prerequisites; missing checks exit nonzero with actionable next steps.

### Measure the cold onboarding path

CI runs the same starter with a temporary install prefix, fresh Cargo home
(registry and Git caches), and separate empty CLI and app build targets:

```sh
# CI-only prerequisites: Python 3.11+, Chrome/Chromium, cargo-deny 0.20.2.
python3 scripts/smoke_experimental_oidc.py --clean-install
```

The measured path starts at the documented `cargo install --locked --path
crates/forma` command, then uses the installed executable for
`forma new ... --experimental-oidc` and `forma dev`. No app prebuild or cached
CLI can satisfy the cold gate. It times the CLI install, scaffold, generated
dependency preflight/audit, cold app startup (including compilation), and
independently verified first browser login. The 300-second budget is
conservative: it includes CI-only preflight and wire probes as well as network
fetches, and excludes the checkout, prerequisite installation and later
regression tests. The audit still runs before the app. A failed or timed-out
login fails CI; a successful CI timing is not a human first-use test or a
complete fresh-machine installation. Record platform and revision with the
measurement. Final tagged-build evidence and owner approval remain release gates.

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
Flow is the default view. It shows connected, observed nodes and alternative
branches from the known direct-login and mock-provider fixtures, explicitly
marked Not observed. Expand an observed node for its event order, operation ID,
outcome and elapsed time. Switch to Trace for the detailed event list. The developer-composed direct flow derives its stage graph from
SyntheticFlow::new, then and then_if, not from an independently maintained
diagram. The bridge records stage kind, ordinal, decision/outcome and duration
and optional developer-authored static labels, never runtime identity values. Use
`.named("Verify synthetic subject")?` immediately after a component to label it.
Labels must have 1–40 ASCII letters, digits, spaces, hyphens or underscores,
include a letter and have no surrounding whitespace. Never put secrets or personal
data in labels. Older unlabeled traces retain generic names. Each run is capped
at 256 records and 32 KiB. Stage metadata is bounded to 32
stages per observed operation; larger or opaque custom flows retain only the
aggregate authentication event. Nested opaque components are not introspected.
The mock-provider fixture still uses its fixed graph. Unlinked operations stay
separate without invented predecessors.
For direct or mock-provider synthetic logins, a successful engine-validated
authorization-code exchange is linked to its issuing authorization operation. A bounded in-memory
map holds short-lived code fingerprints (not raw codes); fingerprints are never
written to the trace or UI. The map is capped at 128, expires with the code and
removes links on success. Failed exchanges, replays, expired/unknown or
unobserved codes remain unlinked. Links record only run-local numeric operation
IDs; older traces still render as unlinked.

For a newly generated experimental app, opt in to the mock external provider
with:

~~~sh
forma dev --mock-external
~~~

This runs the existing loopback mock instead of the developer's direct login
component; it is not BankID, Freja, or a production integration. The default
`forma dev` is unchanged. The Inspector records start, poll/wait, approval,
cancellation and observed expiry on the server-owned pending operation ID.
Only valid continuation requests are attributed. Successful code exchange is
linked to that operation. Cancelled or waiting journeys are shown separately
from verified token exchanges. Abandoned checkpoints are marked expired only
when the host observes expiry; no background expiry timer is added.
Older generated apps must regenerate or explicitly adopt the new template.
Recorded event order and operation ID are shown in the details. The default view is a snapshot: re-run the command to refresh. For a live local view, run in a second terminal after starting the development app:

~~~sh
forma inspect --ui --watch
~~~

Watch updates the private HTML file atomically once per second and the browser
automatically reloads it. The newest observed operation appears first and the
latest recorded event is outlined. Fast transitions may occur between refreshes;
the full bounded trace remains available. The watch file has no HTTP listener,
scripts or external assets. Because the page reloads, expanded details and tab
selection may reset; use a separate static snapshot to inspect them. Ctrl-C stops
the watcher; the displayed last-check time then stops advancing. Remove the
watch file when no longer needed. Invalid traces stop the watcher and withdraw
its view; no malformed content is rendered. `--no-open` also works with watch.
The default synthetic starter and production engine selection are unchanged.

Stages that run the built-in policy or extension checks also show a fixed,
redacted explanation such as `policy permit`, `policy deny: missing role` or
`extension failed: deadline exceeded`. Input names and values are never
recorded. A composite check shows the last built-in explanation that agrees
with its enforced result. The generated app has a `Sign-in policy` stage:
set `ACCOUNT_ACTIVE` to false, restart and sign in to see
`policy deny: attribute mismatch` with no token issued.

`forma test` in the generated app runs serverless regressions for the sign-in
policy (allow and deny), unknown clients, unregistered redirects, protected
protocol claims and claim separation. Protocol checks such as PKCE, replay and
token signatures belong to Forma's own CI, not to the generated project.

The generated app includes a required synthetic subject check and a conditional
additional synthetic check. Edit REQUIRE_ADDITIONAL_CHECK from false to true
and restart to see the not-required branch change to executed. This is a
synthetic demonstration, not a real extra authentication factor.

## Test from a failed mock journey

After a cancelled, expired or rejected sign-in under `forma dev --mock-external`,
`forma inspect --regression` writes `tests/replay_operation_N.rs` in the
project; `forma test` runs it. It never overwrites. The file holds only the
failure kind and poll count, and replays them against `MockEid`. It does not run
your sign-in code, so it guards journey behavior rather than your rules.
