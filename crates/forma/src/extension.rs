//! Trusted in-process extension execution for the local synthetic preview.
//!
//! The host owns the deadline/cancellation wake-up. The SDK rejects late
//! results even if a cooperatively polled extension returns success.
//! This is not a native-code sandbox or a production execution boundary.
use crate::preview_inspector::FlowReason;
use crate::{ClientId, LocalError, SyntheticCheck, SyntheticContext, SyntheticIdentity};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
    time::{Duration, Instant},
};

/// Explicitly opt in to access to the current synthetic client or identity.
/// The default grants neither. No token, key, credential or registry access
/// exists in this context.
#[derive(Clone, Copy, Default)]
pub struct ExtensionCapabilities {
    client_id: bool,
    identity: bool,
}

impl ExtensionCapabilities {
    pub fn none() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_client_id(mut self) -> Self {
        self.client_id = true;
        self
    }

    #[must_use]
    pub fn with_identity(mut self) -> Self {
        self.identity = true;
        self
    }
}

/// A bounded local execution budget. No zero or unbounded deadlines.
#[derive(Clone, Copy)]
pub struct ExtensionBudget(Duration);

impl ExtensionBudget {
    pub fn new(duration: Duration) -> Result<Self, ExtensionError> {
        if duration.is_zero() || duration > Duration::from_secs(30) {
            return Err(ExtensionError::InvalidBudget);
        }
        Ok(Self(duration))
    }
}

/// Redacted failures: no extension-supplied error text or input values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionError {
    InvalidBudget,
    CapabilityDenied,
    Rejected,
    DeadlineExceeded,
    Cancelled,
}

impl std::fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidBudget => "invalid extension execution budget",
            Self::CapabilityDenied => "extension capability denied",
            Self::Rejected => "extension rejected",
            Self::DeadlineExceeded => "extension deadline exceeded",
            Self::Cancelled => "extension cancelled",
        })
    }
}

impl std::error::Error for ExtensionError {}

/// Host-owned stop signal, not an extension output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionStop {
    Deadline,
    Cancelled,
}

impl ExtensionStop {
    fn error(self) -> ExtensionError {
        match self {
            Self::Deadline => ExtensionError::DeadlineExceeded,
            Self::Cancelled => ExtensionError::Cancelled,
        }
    }
}

/// Invocation-local, read-only view. A denied capability latches failure
/// for this invocation even if the extension ignores the returned error.
pub struct SyntheticExtensionContext<'a> {
    client: &'a ClientId,
    identity: &'a SyntheticIdentity,
    capabilities: ExtensionCapabilities,
    denied: &'a AtomicBool,
}

impl SyntheticExtensionContext<'_> {
    pub fn client_id(&self) -> Result<&ClientId, ExtensionError> {
        if self.capabilities.client_id {
            Ok(self.client)
        } else {
            self.denied.store(true, Ordering::SeqCst);
            Err(ExtensionError::CapabilityDenied)
        }
    }

    pub fn identity(&self) -> Result<&SyntheticIdentity, ExtensionError> {
        if self.capabilities.identity {
            Ok(self.identity)
        } else {
            self.denied.store(true, Ordering::SeqCst);
            Err(ExtensionError::CapabilityDenied)
        }
    }
}

/// A required check: success cannot replace identity or return raw claims.
/// Components are trusted native Rust and must cooperate with cancellation.
pub trait SyntheticExtension: Send + Sync {
    fn execute(
        &self,
        context: SyntheticExtensionContext<'_>,
    ) -> impl Future<Output = Result<(), ExtensionError>> + Send;
}

async fn run_before<O, S, N>(
    operation: O,
    signal: S,
    deadline: Instant,
    now: N,
    denied: &AtomicBool,
) -> Result<(), ExtensionError>
where
    O: Future<Output = Result<(), ExtensionError>> + Send,
    S: Future<Output = ExtensionStop> + Send,
    N: Fn() -> Instant + Send,
{
    let mut operation = pin!(operation);
    let mut signal = pin!(signal);
    poll_fn(|cx| {
        if now() >= deadline {
            return Poll::Ready(Err(ExtensionError::DeadlineExceeded));
        }
        if let Poll::Ready(stop) = signal.as_mut().poll(cx) {
            return Poll::Ready(Err(stop.error()));
        }
        if now() >= deadline {
            return Poll::Ready(Err(ExtensionError::DeadlineExceeded));
        }
        let result = operation.as_mut().poll(cx);
        // Recheck after the poll: a late success must never advance the flow.
        if now() >= deadline {
            return Poll::Ready(Err(ExtensionError::DeadlineExceeded));
        }
        if let Poll::Ready(stop) = signal.as_mut().poll(cx) {
            return Poll::Ready(Err(stop.error()));
        }
        if now() >= deadline {
            return Poll::Ready(Err(ExtensionError::DeadlineExceeded));
        }
        if denied.load(Ordering::SeqCst) {
            return Poll::Ready(Err(ExtensionError::CapabilityDenied));
        }
        result
    })
    .await
}

/// Run a trusted, cooperative extension with an invocation-local capability
/// view and an absolute monotonic deadline. The trusted runtime must supply a
/// fresh stop future that registers a wake-up for the deadline and resolves
/// when cancellation is observed. No executor dependency is added to Forma.
///
/// The future is dropped on denial/deadline/cancellation. This prevents a
/// returned late result from advancing this request; it cannot undo external
/// side effects, stop detached work, preempt blocking code, or sandbox Rust.
pub async fn execute_synthetic_extension<E, F, S>(
    extension: &E,
    client: &ClientId,
    identity: &SyntheticIdentity,
    capabilities: ExtensionCapabilities,
    budget: ExtensionBudget,
    signal: F,
) -> Result<(), ExtensionError>
where
    E: SyntheticExtension,
    F: FnOnce(Instant) -> S + Send,
    S: Future<Output = ExtensionStop> + Send,
{
    let deadline = Instant::now()
        .checked_add(budget.0)
        .ok_or(ExtensionError::InvalidBudget)?;
    let denied = AtomicBool::new(false);
    let context = SyntheticExtensionContext {
        client,
        identity,
        capabilities,
        denied: &denied,
    };
    // Defer even future construction until after checking the stop signal.
    let operation = async { extension.execute(context).await };
    run_before(operation, signal(deadline), deadline, Instant::now, &denied).await
}

/// The extension contract this SDK provides. It changes when the meaning of
/// capabilities, deadlines or failures changes incompatibly.
pub const EXTENSION_CONTRACT_VERSION: u32 = 1;

/// A reusable extension shipped as its own crate. Versioning of the crate is
/// Cargo's job; this states which extension contract it was written for.
pub trait PackagedExtension: SyntheticExtension {
    const CONTRACT_VERSION: u32;
}

/// A packaged component was written for a different contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IncompatibleContract {
    pub declared: u32,
}

impl std::fmt::Display for IncompatibleContract {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "extension targets contract {}, this SDK provides {EXTENSION_CONTRACT_VERSION}; use a release of the extension built for contract {EXTENSION_CONTRACT_VERSION}",
            self.declared
        )
    }
}

impl std::error::Error for IncompatibleContract {}

/// Compose a bounded extension as a required synthetic flow check.
/// The runtime supplies the same stop-future factory on each invocation,
/// creating a fresh signal from that invocation's absolute deadline.
pub struct SyntheticExtensionCheck<E, F> {
    extension: E,
    capabilities: ExtensionCapabilities,
    budget: ExtensionBudget,
    signal: F,
}

impl<E, F> SyntheticExtensionCheck<E, F> {
    pub fn new(
        extension: E,
        capabilities: ExtensionCapabilities,
        budget: ExtensionBudget,
        signal: F,
    ) -> Self {
        Self {
            extension,
            capabilities,
            budget,
            signal,
        }
    }
}

impl<E: PackagedExtension, F> SyntheticExtensionCheck<E, F> {
    /// Like [`Self::new`], but refuses a component written for another
    /// contract version before it can run.
    pub fn packaged(
        extension: E,
        capabilities: ExtensionCapabilities,
        budget: ExtensionBudget,
        signal: F,
    ) -> Result<Self, IncompatibleContract> {
        if E::CONTRACT_VERSION != EXTENSION_CONTRACT_VERSION {
            return Err(IncompatibleContract {
                declared: E::CONTRACT_VERSION,
            });
        }
        Ok(Self::new(extension, capabilities, budget, signal))
    }
}

impl<E, F, S> SyntheticCheck for SyntheticExtensionCheck<E, F>
where
    E: SyntheticExtension,
    F: Fn(Instant) -> S + Send + Sync,
    S: Future<Output = ExtensionStop> + Send,
{
    async fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<(), LocalError> {
        let outcome = execute_synthetic_extension(
            &self.extension,
            context.client().id(),
            identity,
            self.capabilities,
            self.budget,
            &self.signal,
        )
        .await;
        context.explain(match outcome {
            Ok(()) => FlowReason::ExtensionCompleted,
            Err(ExtensionError::CapabilityDenied) => FlowReason::ExtensionCapabilityDenied,
            Err(ExtensionError::Rejected) => FlowReason::ExtensionRejected,
            Err(ExtensionError::DeadlineExceeded) => FlowReason::ExtensionDeadlineExceeded,
            Err(ExtensionError::Cancelled) => FlowReason::ExtensionCancelled,
            Err(ExtensionError::InvalidBudget) => FlowReason::ExtensionInvalidBudget,
        });
        outcome.map_err(|_| LocalError::AuthenticationDenied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::pending,
        sync::Mutex,
        task::{Context, Waker},
    };

    #[test]
    fn monotonic_deadline_rejects_success_at_boundary() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        let clock = Mutex::new(start);
        let denied = AtomicBool::new(false);
        let operation = async {
            *clock.lock().unwrap() = deadline;
            Ok(())
        };
        let future = run_before(
            operation,
            pending(),
            deadline,
            || *clock.lock().unwrap(),
            &denied,
        );
        let mut future = pin!(future);
        assert_eq!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(ExtensionError::DeadlineExceeded))
        );
    }
}
