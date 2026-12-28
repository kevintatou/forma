# Forma

**Identity, composed.**

A developer-first, code-first framework for building enterprise identity applications.
The [v0.1.0 developer alpha](https://github.com/kevintatou/forma/tree/v0.1.0) is a
local, synthetic developer preview; it is not approved for production identity
or OIDC use. See the [release roadmap](docs/alpha-roadmap.md) for the distinction
between advanced alpha, beta and production readiness.

## Developer alpha quickstart

A local, synthetic OIDC sign-in from a source checkout. **Not for production, real
users or real credentials.** Nothing is published to crates.io.

You need Linux x86_64, Git, [rustup](https://rustup.rs), the build-essential
tools, the OpenSSL command-line tool and a browser. The repository pins the Rust
version, and rustup installs it on first use.

```sh
git clone https://github.com/kevintatou/forma.git
cd forma
cargo install --locked --path crates/forma --root "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"

cd ..
forma new first-login --experimental-oidc
cd first-login
forma doctor
forma dev
```

Open the printed `http://127.0.0.1:…` address and select **Start sign-in**. The
page verifies the signed tokens in your browser and shows the `gold` tier.

Then, in your own `src/main.rs`:

1. Change `MEMBERSHIP_TIER` to `"silver"`, stop `forma dev` with Ctrl-C, start it
   again and sign in to see the new signed claim.
2. Set `ACCOUNT_ACTIVE` to `false`, restart and sign in. Sign-in stops and no
   token is issued.
3. In a second terminal in the project, run `forma inspect --ui` to see which
   step stopped it (`policy deny: attribute mismatch`).
4. Run `forma test` for the serverless regressions.

Keep the `forma` checkout where it is: the generated project depends on it by
path. See [the CLI guide](docs/engineering/source-cli-preview.md) for the live
Inspector and mock external provider, and
[alpha readiness](docs/alpha-release-checklist.md) for gates and limitations.

## Documentation

- [Source-checkout CLI preview](docs/engineering/source-cli-preview.md)
- [Alpha readiness and known limitations](docs/alpha-release-checklist.md)
- [Release roadmap and maturity gates](docs/alpha-roadmap.md)
- [Saved synthetic journeys](docs/engineering/durable-journeys.md)
- [Sharing a component between applications](docs/engineering/shared-components.md)
- [Constitution](docs/constitution.md)
- [Capability map](docs/capability-map.md)
- [Approved founding proposal](openspec/changes/establish-constitution/proposal.md)

License: Apache-2.0.
