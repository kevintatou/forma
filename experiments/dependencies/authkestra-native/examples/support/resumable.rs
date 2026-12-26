//! Handler-level experiment: suspend an OIDC request before engine issuance.
//! No HTTP continuation tokens, cookies, durable storage, or real identity.
use super::{
    AuthorizationQuery, LocalApplication, LocalClient, LocalEngine, PreviewOutcome, PreviewStep,
    SyntheticAuthentication, SyntheticIdentity, record,
};
use forma::{
    JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, ProviderProgress,
    SyntheticExternalProvider, SyntheticJourney, SyntheticJourneyStore,
};
use std::{
    future::{Future, ready},
    num::NonZeroU32,
    time::{Duration, Instant},
};

pub(crate) struct MockExternal {
    pub(crate) deny: bool,
}

impl SyntheticExternalProvider for MockExternal {
    type Checkpoint = bool;

    fn begin(
        &self,
        _client: &LocalClient,
    ) -> impl Future<Output = Result<bool, JourneyError>> + Send {
        ready(Ok(false))
    }

    async fn poll(
        &self,
        _client: &LocalClient,
        checkpoint: &mut bool,
    ) -> Result<ProviderProgress, JourneyError> {
        if self.deny {
            return Err(JourneyError::ProviderDenied);
        }
        if !*checkpoint {
            *checkpoint = true;
            return Ok(ProviderProgress::Waiting);
        }
        Ok(ProviderProgress::Completed(
            SyntheticIdentity::new("mock-external-user")
                .map_err(|_| JourneyError::ProviderFailure)?,
        ))
    }
}

// Private, server-owned request envelope. A resume never accepts a new
// client ID, redirect, scope, nonce, state, PKCE challenge or subject.
pub(crate) struct PendingGrant {
    request: Option<AuthorizationQuery>,
    journey: SyntheticJourney<MockExternal>,
    binding: JourneyBinding,
    ticket: JourneyTicket,
}

pub(crate) enum Progress {
    Waiting,
    Redirect(String),
}

impl PendingGrant {
    pub(crate) fn ticket(&self) -> JourneyTicket {
        self.ticket.clone()
    }

    pub(crate) async fn begin<A: SyntheticAuthentication>(
        app: &LocalApplication<A>,
        request: AuthorizationQuery,
        provider: MockExternal,
        store: SyntheticJourneyStore<bool>,
    ) -> Result<Self, JourneyError> {
        let client = app
            .client(request.client())
            .ok_or(JourneyError::BindingMismatch)?;
        request
            .validate_client(client)
            .map_err(|_| JourneyError::BindingMismatch)?;
        // The strictly parsed envelope is retained unchanged until dispatch.
        let journey = SyntheticJourney::new(
            provider,
            client.clone(),
            NonZeroU32::new(1).unwrap(),
            Duration::from_secs(60),
            store,
        )?;
        let binding = JourneyBinding::new();
        let ticket = journey.start(&binding).await?;
        Ok(Self {
            request: Some(request),
            journey,
            binding,
            ticket,
        })
    }

    pub(crate) async fn resume(
        &mut self,
        candidate: &JourneyTicket,
        engine: &LocalEngine,
    ) -> Result<Progress, JourneyError> {
        if self.request.is_none() {
            return Err(JourneyError::UnknownCheckpoint);
        }
        let started = Instant::now();
        let progress = self.journey.resume(candidate, &self.binding).await;
        record(
            PreviewStep::ExternalProviderPoll,
            match &progress {
                Ok(JourneyProgress::Waiting(_)) => PreviewOutcome::Waiting,
                Ok(JourneyProgress::Completed(_)) => PreviewOutcome::Accepted,
                Err(_) => PreviewOutcome::Rejected,
            },
            started,
        );
        match progress? {
            JourneyProgress::Waiting(ticket) => {
                self.ticket = ticket;
                Ok(Progress::Waiting)
            }
            JourneyProgress::Completed(user) => {
                // Consume the original envelope before handing identity
                // to the engine. A failed dispatch is not retryable.
                let request = self.request.take().ok_or(JourneyError::UnknownCheckpoint)?;
                let started = Instant::now();
                let outcome = request.authorize(engine, user).await;
                record(
                    PreviewStep::AuthorizationRedirect,
                    if outcome.is_ok() {
                        PreviewOutcome::Returned
                    } else {
                        PreviewOutcome::Rejected
                    },
                    started,
                );
                outcome
                    .map(Progress::Redirect)
                    .map_err(|_| JourneyError::ProviderFailure)
            }
        }
    }

    pub(crate) fn cancel(&mut self) -> Result<(), JourneyError> {
        self.journey.cancel(&self.ticket, &self.binding)?;
        let _ = self.request.take();
        Ok(())
    }
}
