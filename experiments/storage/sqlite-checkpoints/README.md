# Synthetic SQLite checkpoint storage experiment

Follow-up to the process-local journey checkpoint implementation (#37).
This isolated Cargo workspace checks the storage seam; it is not plugged into
the SDK, protocol engine, HTTP transport, or a real authentication provider.
It uses fixed synthetic fixtures, including an artificial clock and ticket ID.

The initial locked CI passed, demonstrating that a committed checkpoint survives a process
exit, single-consumption across processes, binding and version checks, expiry
predicate, cancellation, and non-reuse of ticket IDs. A consumed attempt is not
recoverable; provider work belongs outside the transaction. An interruption
after consumption must fail closed until an explicit recovery design exists.

Candidate: rusqlite 0.43.0 (MIT), system SQLite via pkg-config; see
https://github.com/rusqlite/rusqlite and https://www.sqlite.org/lang_returning.html.
No dependency is added to the Forma workspace. First CI resolves dependencies
and captures the lockfile; the lockfile is now committed. A strict license and
advisory gate is required before selection.

The follow-up fixture adds atomic bounded admission and expiry cleanup under an
immediate transaction, with a concurrent process regression. These use an
artificial clock and a cap of eight records; they do not establish production
expiry or capacity policy. CI verification of this follow-up is pending.

Not implemented: durable SDK binding/ticket codec, secure entropy, actual clock
and rollback policy, store namespaces, typed provider serialization, reissuing a pending checkpoint with the same expiry,
async integration, crash recovery during provider work, database permissions
and at-rest protection. No alpha requirement is complete based on this spike.

## Native provider experiment

`native_journey` uses the actual Forma `SyntheticExternalProvider` and
`LocalClient` contracts with a typed u8 mock provider checkpoint. Each command
is a separate process. A successful poll atomically consumes the old
checkpoint and reserves a new row with the original expiry before provider
work; a crash between those stages leaves a non-resumable reservation until
expiry. No database lock surrounds provider calls. Completion removes the
reservation before returning the synthetic identity. Tests cover a complete
two-poll journey across process exits, cancellation, binding/client/callback/
scope/version/expiry rejection, concurrent replay and capacity conservation.

```sh
cargo run --locked --bin native_journey -- start /tmp/forma-demo.sqlite
cargo run --locked --bin native_journey -- poll /tmp/forma-demo.sqlite 1
cargo run --locked --bin native_journey -- poll /tmp/forma-demo.sqlite 2
```

Use a new empty database path; this fixture uses numeric row IDs, artificial
time and fixed trusted bindings, never network credentials. It does not replace
the SDK's in-memory `SyntheticJourney` or persist the OIDC request. No
production provider, clock, async executor, encryption, or public deployment
is supported. CI must verify the new path dependency and all regressions.

Completion also requires an atomic deletion of a still-live reservation at the
fixture's completion time. Regression cases model expiry and lost reservation
between poll admission and completion. The clock is still artificial; this
is not proof of real-time provider deadlines or distributed clock safety.
