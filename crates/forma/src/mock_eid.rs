//! A scripted stand-in for an external e-ID, for local tests only. It performs
//! no identity verification and is not BankID, Freja or any real service.

use crate::{
    JourneyError, LocalClient, ProviderProgress, SyntheticExternalProvider, SyntheticIdentity,
};

/// What the mock reports once its pending polls are used up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MockEidOutcome {
    Approve,
    Reject,
    Fail,
    Unavailable,
}

/// Deterministic mock provider. Each journey counts its own pending polls.
#[derive(Clone, Copy)]
pub struct MockEid {
    outcome: MockEidOutcome,
    pending_polls: u8,
}

impl MockEid {
    /// Report `outcome` on the first poll. `Unavailable` fails at start.
    pub fn new(outcome: MockEidOutcome) -> Self {
        Self {
            outcome,
            pending_polls: 0,
        }
    }

    /// Report "still waiting" this many times before the outcome.
    #[must_use]
    pub fn after_pending_polls(mut self, polls: u8) -> Self {
        self.pending_polls = polls;
        self
    }

    /// The fixed, obviously synthetic subject an approval returns.
    pub const SUBJECT: &'static str = "synthetic-mock-eid";
}

impl SyntheticExternalProvider for MockEid {
    type Checkpoint = u8;

    async fn begin(&self, _client: &LocalClient) -> Result<u8, JourneyError> {
        match self.outcome {
            MockEidOutcome::Unavailable => Err(JourneyError::ProviderFailure),
            _ => Ok(self.pending_polls),
        }
    }

    async fn poll(
        &self,
        _client: &LocalClient,
        remaining: &mut u8,
    ) -> Result<ProviderProgress, JourneyError> {
        if *remaining > 0 {
            *remaining -= 1;
            return Ok(ProviderProgress::Waiting);
        }
        match self.outcome {
            MockEidOutcome::Approve => SyntheticIdentity::new(Self::SUBJECT)
                .map(ProviderProgress::Completed)
                .map_err(|_| JourneyError::ProviderFailure),
            MockEidOutcome::Reject => Err(JourneyError::ProviderDenied),
            MockEidOutcome::Fail | MockEidOutcome::Unavailable => {
                Err(JourneyError::ProviderFailure)
            }
        }
    }
}
