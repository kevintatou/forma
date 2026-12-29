# Saved synthetic journeys (`forma-sqlite`, `forma-postgres`)

Optional crate. A mock external sign-in that is waiting survives an application
restart. Development and test use only; it is not part of the `v0.1.0` tag.

Try it from a source checkout:

```sh
cargo run -p forma-sqlite --example durable_journey -- start /tmp/demo.sqlite
# then run the printed `resume` command with the same prefix
```

## What holds

- A ticket works once. Concurrent or repeated attempts complete at most once.
- Binding, client (ID, redirect, scopes), flow version and deadline are checked
  after every restart. A clock seen more than two seconds behind an earlier
  reading discards all waiting journeys.
- Tickets and bindings are stored as digests; the file is owner-readable only.
- An attempt cut off during a provider call is not retried. Start again.

## Limits

Deadlines use the system clock: a step back that no operation observes, or
deliberate repeated small steps, can lengthen them. No encryption at rest, no tamper detection against someone who can write the
file, no schema migration, no provider cancellation, no OIDC request
persistence and no real provider. Database calls block the calling thread. One
local file; not a distributed store. SQLite is compiled from source, so a C
compiler is required.

## Postgres

`forma-postgres` behaves the same way for instances sharing one database, using
the database clock for deadlines. Connections are not encrypted, so only a
database on this machine is accepted. No schema migration or connection pool.

```sh
docker run --rm -d -p 127.0.0.1:5432:5432 -e POSTGRES_PASSWORD=local postgres:17
FORMA_POSTGRES_URL=postgres://postgres:local@127.0.0.1:5432/postgres \
  cargo test -p forma-postgres -- --ignored
```
