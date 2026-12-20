# Contributing to Forma

The Rust workspace is a scaffold, not an identity runtime. Protocol candidates remain isolated until approved. Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) and standard Cargo conventions.

## Local checks

With rustup installed, the repository toolchain supplies the pinned compiler, rustfmt and Clippy. Run the same checks as CI:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --all-targets --all-features --locked
cargo test --workspace --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo install cargo-deny --version 0.20.2 --locked
cargo deny --locked check
npx --yes @fission-ai/openspec@2.4.1 validate --all --strict
```

Use standard Rust naming, ownership and borrowing; prefer Result and Option to panics or sentinels. Prefer small concrete types and traits at actual boundaries; avoid Java-style inheritance abstractions, unnecessary allocations, and custom cryptography. Document public APIs with runnable examples, errors, and security assumptions. Add focused unit tests, integration tests under each crate's tests directory, and doctests as APIs arrive. Unsafe code is forbidden at the workspace lint level.

Keep the dependency graph small and reviewed; allow new licenses only after review. Keep Cargo.lock committed and update toolchain and pinned Actions through reviewed PRs. Local CI is deliberately ordinary Cargo commands rather than custom wrappers.

Every runtime PR must eventually run the demo and mapped security regression cases as described in docs/developer-preview.md. Branch protection and failing-fixture tests must be separately verified before claiming mandatory enforcement. The present empty library cannot validate runtime behavior or public API design.
