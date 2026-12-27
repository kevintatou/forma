# Bounded synthetic extension preview (#87)

Refs: FOR-09-001, FOR-09-003, FOR-09-004. Reuses `SyntheticCheck` and the existing synthetic application contract. This is an opt-in typed required check, not a second workflow engine or a production plugin sandbox.

## Compose a required extension

```rust
use forma::{
    ExtensionBudget, ExtensionCapabilities, ExtensionError, ExtensionStop,
    SyntheticExtension, SyntheticExtensionCheck, SyntheticExtensionContext,
};
use std::time::Duration;

struct Membership;

impl SyntheticExtension for Membership {
    async fn execute(
        &self,
        context: SyntheticExtensionContext<'_>,
    ) -> Result<(), ExtensionError> {
        if context.client_id()?.as_str() == "web"
            && context.identity()?.subject() == "synthetic-demo"
        {
            Ok(())
        } else {
            Err(ExtensionError::Rejected)
        }
    }
}

// Example for a trusted host already running Tokio; timer created per invocation.
let check = SyntheticExtensionCheck::new(
    Membership,
    ExtensionCapabilities::none().with_client_id().with_identity(),
    ExtensionBudget::new(Duration::from_secs(2))?,
    |deadline| async move {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
        ExtensionStop::Deadline
    },
);
// Append check to SyntheticFlow::new(your_login).then(check).
```

The example requires a Tokio timer-enabled runtime. The SDK itself has no executor dependency. Use the same host stop-future factory to race a monotonic timer against request cancellation (e.g. Tokio select with a request-scoped cancellation signal). The signal must register a wake-up and be fresh for each invocation; an intentionally pending-only future is useful in deterministic immediate-completion tests, not in an actual host. The generated default demo is unchanged.

## Semantics

- The typed extension output is only success or a redacted error; there is no replacement identity, token or raw claim output.
- Access to the current registered client ID and current synthetic identity must be granted explicitly; default is neither. The context has no keys, credentials, other client registry or engine capabilities. A denied capability latches invocation failure even if native code ignores the returned error.
- Budget must be nonzero and at most 30 seconds; each invocation has its own absolute monotonic deadline. The host supplies a wake-up future. The SDK checks deadline/stop before invoking and after polling the extension, including on successful completion. A stop observed by the runner takes precedence over extension success. Requests stopped after that decision are the host's responsibility.
- Stop/denial drops the pending future; a required extension maps all failure to synthetic authentication denial and later flow components cannot run. `execute_synthetic_extension` exposes typed outcomes to the trusted caller for tests; it does not authenticate anyone. In an observed `SyntheticFlow`, the Inspector labels the stage with the fixed outcome (completed, rejected, capability denied, deadline exceeded or cancelled), never extension-supplied text or inputs.
- Trusted in-process components must cooperate with cancellation. They can otherwise block, spawn detached tasks, perform I/O, or panic, and Rust's module boundaries do not sandbox code with ambient process permissions. No preemption, no rollback of external side effects, no deadline guarantee for non-cooperative code, no production or mock-resume enforcement. Packaged isolation, version compatibility and cross-language equivalence (FOR-09-002/005) remain open.

## Verification

The SDK integration suite uses controlled futures to check denial, cancellation, late response precedence, drop and required flow failure. A private unit test advances a controlled monotonic clock to the exact deadline during an otherwise successful poll. A separate workspace integration test exercises an actual Tokio deadline waking a pending extension, rather than relying solely on mock futures. CI must pass before these are evidence; no new dependencies or engine pin changes.

## Packaging

Ship a reusable extension as an ordinary Rust crate that implements
`PackagedExtension` and sets `CONTRACT_VERSION` to a literal number, not to
`EXTENSION_CONTRACT_VERSION` (that would always claim to match). Compose it
with `SyntheticExtensionCheck::packaged`, which refuses another version. Each
application builds its own instance. The code is trusted, not sandboxed.
