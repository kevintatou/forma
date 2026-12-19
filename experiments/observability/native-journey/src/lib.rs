//! Experiment: fixed, low-cardinality spans around the native journey.
//! No request, identity, checkpoint, client, token or error message is recorded.
use forma::{
    JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, LocalClient, ProviderProgress,
    SyntheticExternalProvider, SyntheticJourney,
};
use tracing::{Instrument, info_span};

fn failure(error: JourneyError) -> &'static str {
    match error {
        JourneyError::InvalidTimeout => "invalid_timeout",
        JourneyError::UnknownCheckpoint => "checkpoint_unavailable",
        JourneyError::BindingMismatch => "binding_mismatch",
        JourneyError::IncompatibleVersion => "version_mismatch",
        JourneyError::Expired => "expired",
        JourneyError::Capacity => "capacity",
        JourneyError::StateUnavailable => "state_unavailable",
        JourneyError::ProviderDenied => "denied",
        JourneyError::ProviderFailure => "provider_failure",
    }
}

/// Wrap a developer-owned mock provider; no protocol-engine or SDK changes.
/// A span is scoped to the future, never entered across an await.
pub struct ObservedProvider<P>(pub P);

impl<P: SyntheticExternalProvider> SyntheticExternalProvider for ObservedProvider<P> {
    type Checkpoint = P::Checkpoint;

    async fn begin(&self, client: &LocalClient) -> Result<Self::Checkpoint, JourneyError> {
        let span = info_span!(target: "forma::auth", "forma.provider.begin", outcome = tracing::field::Empty);
        let result = self.0.begin(client).instrument(span.clone()).await;
        span.record(
            "outcome",
            result.as_ref().map_or_else(|e| failure(*e), |_| "waiting"),
        );
        result
    }

    async fn poll(
        &self,
        client: &LocalClient,
        checkpoint: &mut Self::Checkpoint,
    ) -> Result<ProviderProgress, JourneyError> {
        let span = info_span!(target: "forma::auth", "forma.provider.poll", outcome = tracing::field::Empty);
        let result = self
            .0
            .poll(client, checkpoint)
            .instrument(span.clone())
            .await;
        span.record(
            "outcome",
            match &result {
                Ok(ProviderProgress::Waiting) => "waiting",
                Ok(ProviderProgress::Completed(_)) => "completed",
                Err(e) => failure(*e),
            },
        );
        result
    }
}

pub async fn start<P: SyntheticExternalProvider>(
    journey: &SyntheticJourney<P>,
    binding: &JourneyBinding,
) -> Result<JourneyTicket, JourneyError> {
    let span =
        info_span!(target: "forma::auth", "forma.journey.start", outcome = tracing::field::Empty);
    let result = journey.start(binding).instrument(span.clone()).await;
    span.record(
        "outcome",
        result.as_ref().map_or_else(|e| failure(*e), |_| "waiting"),
    );
    result
}

pub async fn resume<P: SyntheticExternalProvider>(
    journey: &SyntheticJourney<P>,
    ticket: &JourneyTicket,
    binding: &JourneyBinding,
) -> Result<JourneyProgress, JourneyError> {
    let span =
        info_span!(target: "forma::auth", "forma.journey.resume", outcome = tracing::field::Empty);
    let result = journey
        .resume(ticket, binding)
        .instrument(span.clone())
        .await;
    span.record(
        "outcome",
        match &result {
            Ok(JourneyProgress::Waiting(_)) => "waiting",
            Ok(JourneyProgress::Completed(_)) => "completed",
            Err(e) => failure(*e),
        },
    );
    result
}

pub fn cancel<P: SyntheticExternalProvider>(
    journey: &SyntheticJourney<P>,
    ticket: &JourneyTicket,
    binding: &JourneyBinding,
) -> Result<(), JourneyError> {
    let span =
        info_span!(target: "forma::auth", "forma.journey.cancel", outcome = tracing::field::Empty);
    let result = span.in_scope(|| journey.cancel(ticket, binding));
    span.record(
        "outcome",
        result
            .as_ref()
            .map_or_else(|e| failure(*e), |_| "cancelled"),
    );
    result
}
