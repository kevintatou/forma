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

# BankID's public certificate for its test environment, from
# developers.bankid.com. Without it the demo runs without the BankID button.
bankid="$PWD/target/bankid-test"
zip_sha=62f3b661edce5095a692c083456dc20d72b1422e7b6682e55704fd61619ad4c2
# Chained with &&: `set -e` does not apply inside an `if`.
fetch_bankid() (
  umask 077
  mkdir -p "$bankid" &&
    curl -sfo "$bankid/cert.zip" https://cdn.bankid.com/tools/FPTestcert5_20240703.zip &&
    echo "$zip_sha  $bankid/cert.zip" | sha256sum -c --quiet &&
    unzip -p "$bankid/cert.zip" FPTestcert5_20240610.pem >"$bankid/both.pem" &&
    openssl x509 -in "$bankid/both.pem" -out "$bankid/cert.pem" &&
    # The passphrase BankID publishes for this test certificate.
    openssl pkey -in "$bankid/both.pem" -passin pass:qwerty123 -out "$bankid/key.pem" &&
    { [ -s "$bankid/subject.key" ] || head -c 32 /dev/urandom >"$bankid/subject.key"; }
)
if fetch_bankid; then
  export FORMA_BANKID_CERT="$bankid/cert.pem" FORMA_BANKID_KEY="$bankid/key.pem"
  export FORMA_BANKID_SUBJECT_KEY="$bankid/subject.key"
else
  echo "Could not fetch BankID's test certificate; running without BankID." >&2
fi
cargo run -q -p forma-demo
