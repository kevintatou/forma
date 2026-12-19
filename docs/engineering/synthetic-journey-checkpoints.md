# Synthetic journey checkpoint slice

Issue #14; partial evidence toward FOR-06-002, FOR-06-003, FOR-06-007, FOR-06-011 and FOR-06-012. No requirement completion credit.

A mock external provider owns the typed checkpoint and returns Waiting or a synthetic identity. Forma owns the checkpoint lifecycle. Start returns an opaque process-local ticket; resume atomically removes the checkpoint before invoking provider code; Waiting produces a fresh ticket with the original expiry. Completion, provider error and dropped in-flight attempts do not restore the old ticket. The runtime binds the checkpoint to a server-owned process-local transaction object, exact local registration snapshot (including callback), flow version, and store instance. Cancellation removes a pending checkpoint. No engine dependency.

This deliberately uses an in-memory store with 128 pending records and a TTL of up to ten minutes. A compatible runtime can be reconstructed using the original store, but process restart loses all state. The opaque ticket/binding are not serializable or network credentials. Expired entries are removed lazily. Provider calls are not forcibly interrupted, and local cancellation does not cancel remote orders or an in-flight call. A provider might be invoked before capacity is exhausted; no real providers may use this slice.

Next: define a persistence/transaction port with serialized, versioned and bounded checkpoint state; use SQLite for the durable spike and test actual process restart. Add transport-bound opaque handles using established randomness, trusted session binding, provider-side cancellation/timeouts, per-client capacity and expiration cleanup. Integrate with the OIDC journey only after the security boundaries are tested. Do not resume arbitrary Rust stacks or introduce a new DSL/workflow engine.

Verify with `cargo test --locked -p forma --test journey_contract`. Eight test cases cover repeated waiting and runtime reconstruction, mismatch of binding/client/redirect/version/store, cancellation, expiry, concurrent duplicate resumption, provider failure, dropped in-flight future and store bounds.
