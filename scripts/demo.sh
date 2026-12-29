#!/usr/bin/env bash
# Local passkey demo. Needs Docker and Rust. Ctrl+C stops the app and database.
set -euo pipefail
cd "$(dirname "$0")/.."
docker run -d --rm --name forma-demo-pg -e POSTGRES_PASSWORD=local-demo-only \
  -p 127.0.0.1:55433:5432 postgres:17 >/dev/null
trap 'docker rm -f forma-demo-pg >/dev/null' EXIT
until docker exec forma-demo-pg pg_isready -q -h 127.0.0.1; do sleep 1; done
export FORMA_POSTGRES_URL=postgres://postgres:local-demo-only@127.0.0.1:55433/postgres
export FORMA_PASSKEY_FILE="$PWD/target/forma-demo.db"
cargo run -q -p forma-demo
