//! A local synthetic application. Never accepts real credentials or issues tokens.
use forma::{
    ClaimTarget, ClaimValue, ClientId, JourneyBinding, JourneyError, JourneyProgress,
    LocalApplication, LocalClient, LocalError, LoopbackRedirect, ProviderProgress,
    SyntheticAuthentication, SyntheticCheck, SyntheticClaimEnrichment, SyntheticClaimPipeline,
    SyntheticClaims, SyntheticContext, SyntheticEnrichedIdentity, SyntheticExternalProvider,
    SyntheticFlow, SyntheticIdentity, SyntheticJourney, SyntheticJourneyStore,
};
use std::{
    future::{Future, ready},
    num::NonZeroU32,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct MockEid;

impl SyntheticExternalProvider for MockEid {
    type Checkpoint = bool;

    async fn begin(&self, _: &LocalClient) -> std::result::Result<bool, JourneyError> {
        Ok(false)
    }

    async fn poll(
        &self,
        _: &LocalClient,
        checkpoint: &mut bool,
    ) -> std::result::Result<ProviderProgress, JourneyError> {
        if *checkpoint {
            Ok(ProviderProgress::Completed(
                SyntheticIdentity::new("synthetic-demo").map_err(|_| JourneyError::ProviderFailure)?,
            ))
        } else {
            *checkpoint = true;
            Ok(ProviderProgress::Waiting)
        }
    }
}

struct Login {
    inspect: bool,
}

impl SyntheticAuthentication for Login {
    async fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> std::result::Result<SyntheticIdentity, LocalError> {
        let map_error = |_| LocalError::AuthenticationDenied;
        let journey = SyntheticJourney::new(
            MockEid,
            context.client().clone(),
            NonZeroU32::MIN,
            Duration::from_secs(30),
            SyntheticJourneyStore::new(),
        )
        .map_err(map_error)?;
        let binding = JourneyBinding::new();
        let ticket = journey.start(&binding).await.map_err(map_error)?;
        if self.inspect {
            println!("external mock: waiting");
        }
        let JourneyProgress::Waiting(ticket) =
            journey.resume(&ticket, &binding).await.map_err(map_error)?
        else {
            return Err(LocalError::AuthenticationDenied);
        };
        if self.inspect {
            println!("external mock: checkpoint resumed, still waiting");
        }
        let JourneyProgress::Completed(identity) =
            journey.resume(&ticket, &binding).await.map_err(map_error)?
        else {
            return Err(LocalError::AuthenticationDenied);
        };
        if self.inspect {
            println!("external mock: completed");
        }
        Ok(identity)
    }
}

struct Confirmation;

impl SyntheticCheck for Confirmation {
    fn check(
        &self,
        _: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = std::result::Result<(), LocalError>> + Send {
        ready(if identity.subject() == "synthetic-demo" {
            Ok(())
        } else {
            Err(LocalError::AuthenticationDenied)
        })
    }
}

struct Membership;

impl SyntheticClaimEnrichment for Membership {
    async fn enrich(
        &self,
        _: SyntheticContext<'_>,
        _: &SyntheticIdentity,
    ) -> std::result::Result<SyntheticClaims, LocalError> {
        let mut claims = SyntheticClaims::new();
        claims.insert(ClaimTarget::IdToken, "membership", ClaimValue::Text("demo".into()))?;
        Ok(claims)
    }
}

// These mock futures are immediately ready; this is deliberately not an async
// executor. Real external integrations must run on a reviewed async runtime.
fn immediate<F: Future>(future: F) -> Result<F::Output> {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("synthetic fixture unexpectedly suspended".into()),
    }
}

fn app(inspect: bool) -> Result<(LocalApplication<impl SyntheticAuthentication>, ClientId, LoopbackRedirect)> {
    let id = ClientId::new("demo")?;
    let callback = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback")?;
    let flow = SyntheticFlow::new(Login { inspect }).then(Confirmation);
    let mut app = LocalApplication::new(flow);
    app.register(LocalClient::new(id.clone(), callback.clone()).with_profile())?;
    Ok((app, id, callback))
}

fn complete(inspect: bool) -> Result<SyntheticEnrichedIdentity> {
    let (app, id, callback) = app(inspect)?;
    let claims = SyntheticClaimPipeline::new(Membership);
    Ok(immediate(app.authenticate_and_enrich_synthetic(&id, callback.as_str(), &claims))??)
}

fn main() -> Result<()> {
    let inspect = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--inspect" => true,
        _ => return Err("unsupported argument".into()),
    };
    let result = complete(inspect)?;
    if result.claims().get(ClaimTarget::IdToken, "membership").is_none() {
        return Err("membership enrichment missing".into());
    }
    if inspect {
        println!("required check: passed");
        println!("claims enrichment: completed (proposed claims, not signed)");
    }
    println!("Synthetic flow completed. No server, real identity or token issued.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_mock_journey_and_propose_membership() {
        let result = complete(false).unwrap();
        assert_eq!(result.identity().subject(), "synthetic-demo");
        assert_eq!(
            result.claims().get(ClaimTarget::IdToken, "membership"),
            Some(&ClaimValue::Text("demo".into()))
        );
    }

    #[test]
    fn reject_unregistered_callback() {
        let (app, id, _) = app(false).unwrap();
        assert!(matches!(
            immediate(app.authenticate_synthetic(&id, "http://127.0.0.1:8081/callback")).unwrap(),
            Err(LocalError::RedirectMismatch)
        ));
    }
}
