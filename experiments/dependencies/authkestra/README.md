# Authkestra protocol feasibility probe

Part of #10. Current experimental candidate: Authkestra OP/engine 0.16.0, jsonwebtoken 12.0.0, url 2.5.9. Not a selected production dependency. Run with the pinned Rust toolchain, OpenSSL, curl, Chrome, and Python 3.11+.

```sh
cargo test --locked
CARGO_TARGET_DIR="$PWD/target" python3 presign_probe.py
```

The first command exercises the actual unmodified candidate (11 tests, including synthetic HTTP and browser verification). The second copies the exact published OP source into a temporary directory, applies a guarded experimental pre-sign hook, checks unchanged registry package identities/checksums, and reruns the baseline plus two claims regressions. It is not a permanent fork or production feature.

[Results and CI evidence](results.md) | [Proposed adapter maintenance policy](adapter-maintenance.md)

Security approval remains blocked by upstream RSA 0.9.10 and unmaintained Chrono. No policy exemptions. Full protocol conformance and real authentication application verification remain pending.
