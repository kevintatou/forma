# Synthetic SQLite checkpoint storage experiment

Follow-up to the process-local journey checkpoint implementation (#37).
This isolated Cargo workspace checks the storage seam; it is not plugged into
the SDK, protocol engine, HTTP transport, or a real authentication provider.
It uses fixed synthetic fixtures, including an artificial clock and ticket ID.

The experiment proves (if CI passes) a committed checkpoint survives a process
exit, single-consumption across processes, binding and version checks, expiry
predicate, cancellation, and non-reuse of ticket IDs. A consumed attempt is not
recoverable; provider work belongs outside the transaction. An interruption
after consumption must fail closed until an explicit recovery design exists.

Candidate: rusqlite 0.43.0 (MIT), system SQLite via pkg-config; see
https://github.com/rusqlite/rusqlite and https://www.sqlite.org/lang_returning.html.
No dependency is added to the Forma workspace. First CI resolves dependencies
and captures the lockfile; subsequent evaluation must pin the lockfile, audit
licenses/advisories and rerun locked before selection.

Not implemented: durable SDK binding/ticket codec, secure entropy, actual clock
and rollback policy, store namespaces, typed provider serialization, bounded
storage cleanup/capacity, reissuing a pending checkpoint with the same expiry,
async integration, crash recovery during provider work, database permissions
and at-rest protection. No alpha requirement is complete based on this spike.
