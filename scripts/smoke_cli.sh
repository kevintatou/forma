#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="$(mktemp -d)"
trap 'rm -rf "$workspace"' EXIT
cd "$root"
start=$SECONDS
cargo install --locked --offline --path crates/forma --root "$workspace/install"
cli="$workspace/install/bin/forma"
cd "$workspace"
"$cli" doctor
if PATH="" "$cli" doctor >"$workspace/missing.log" 2>&1; then
  echo "doctor accepted missing prerequisites" >&2
  exit 1
fi
grep -F "Install Rust using rustup" "$workspace/missing.log"
"$cli" new first-login --sdk-path "$root/crates/forma"
if "$cli" new first-login 2>/dev/null; then
  echo "existing project unexpectedly overwritten" >&2
  exit 1
fi
if "$cli" new "../escape" 2>/dev/null; then
  echo "invalid project path accepted" >&2
  exit 1
fi
cd first-login
"$cli" dev | tee "$workspace/dev.log"
grep -F 'Synthetic flow completed.' "$workspace/dev.log"
elapsed=$((SECONDS - start))
echo "Clean synthetic source-preview install + scaffold + execution: ${elapsed}s"
if (( elapsed > 300 )); then
  echo "Synthetic source-preview budget exceeded" >&2
  exit 1
fi
"$cli" test
"$cli" inspect | tee "$workspace/inspect.log"
grep -F 'external mock: checkpoint resumed' "$workspace/inspect.log"
grep -F 'claims enrichment: completed' "$workspace/inspect.log"
cargo clippy --locked --offline --all-targets -- -D warnings

# FOR-17-003: distinguish a real failing application test from a build error.
mkdir -p tests
cat >tests/negative.rs <<'RUST'
#[test]
fn rejected_login() {
    panic!("forma-negative-login-probe");
}
RUST
if "$cli" test >"$workspace/negative.log" 2>&1; then
  echo "forma test reported success for a failing application test" >&2
  exit 1
fi
grep -F 'forma-negative-login-probe' "$workspace/negative.log"
