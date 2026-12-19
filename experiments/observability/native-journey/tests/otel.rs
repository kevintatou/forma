use forma::{
    ClientId, JourneyBinding, JourneyError, JourneyProgress, LocalClient, LoopbackRedirect,
    ProviderProgress, SyntheticExternalProvider, SyntheticIdentity, SyntheticJourney,
    SyntheticJourneyStore,
};
use forma_otel_journey_experiment::{ObservedProvider, cancel, resume, start};
use opentelemetry::trace::{TraceId, TracerProvider};
use opentelemetry_sdk::{
    error::{OTelSdkError, OTelSdkResult},
    trace::{SdkTracerProvider, SpanData, SpanExporter},
};
use std::{
    future::Future,
    num::NonZeroU32,
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tracing_subscriber::{Layer, filter::filter_fn, layer::SubscriberExt};

// Subscriber dispatch changes can invalidate shared tracing callsite caches.
// Keep the enabled/disabled fixture cases isolated from each other.
static DISPATCH_TEST: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
struct Capture {
    spans: Arc<Mutex<Vec<SpanData>>>,
    fail: bool,
}
impl SpanExporter for Capture {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if self.fail {
            return Err(OTelSdkError::InternalFailure(
                "fixture exporter unavailable".into(),
            ));
        }
        self.spans.lock().unwrap().extend(batch);
        Ok(())
    }
}

fn immediate<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("mock unexpectedly suspended"),
    }
}

struct Mock;
impl SyntheticExternalProvider for Mock {
    type Checkpoint = String;
    async fn begin(&self, _: &LocalClient) -> Result<String, JourneyError> {
        // Deliberately sensitive sentinel from a different target, excluded.
        tracing::info!(target: "app::mock", credential = "SENTINEL_PASSWORD");
        tracing::info!(target: "forma::auth", credential = "SENTINEL_UNEXPECTED_EVENT");
        Ok("SENTINEL_CHECKPOINT".into())
    }
    async fn poll(
        &self,
        _: &LocalClient,
        checkpoint: &mut String,
    ) -> Result<ProviderProgress, JourneyError> {
        if checkpoint == "SENTINEL_CHECKPOINT" {
            *checkpoint = "SENTINEL_NEXT_CHECKPOINT".into();
            Ok(ProviderProgress::Waiting)
        } else {
            Ok(ProviderProgress::Completed(
                SyntheticIdentity::new("SENTINEL_SUBJECT").unwrap(),
            ))
        }
    }
}

fn run_journey() {
    let client = LocalClient::new(
        ClientId::new("SENTINEL_CLIENT").unwrap(),
        LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/SENTINEL_CALLBACK").unwrap(),
    );
    let journey = SyntheticJourney::new(
        ObservedProvider(Mock),
        client,
        NonZeroU32::new(1).unwrap(),
        Duration::from_secs(30),
        SyntheticJourneyStore::new(),
    )
    .unwrap();
    let binding = JourneyBinding::new();
    let first = immediate(start(&journey, &binding)).unwrap();
    let next = match immediate(resume(&journey, &first, &binding)).unwrap() {
        JourneyProgress::Waiting(ticket) => ticket,
        _ => panic!("expected wait"),
    };
    assert!(matches!(
        immediate(resume(&journey, &first, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
    match immediate(resume(&journey, &next, &binding)).unwrap() {
        JourneyProgress::Completed(identity) => assert_eq!(identity.subject(), "SENTINEL_SUBJECT"),
        _ => panic!("expected completion"),
    }
    let cancelled = immediate(start(&journey, &binding)).unwrap();
    cancel(&journey, &cancelled, &binding).unwrap();
    assert!(matches!(
        immediate(resume(&journey, &cancelled, &binding)),
        Err(JourneyError::UnknownCheckpoint)
    ));
}

fn capture_journey(capture: Capture) {
    // Synchronous exporter is a deterministic TEST fixture only. Production
    // must use a bounded, asynchronous pipeline with timeout/drop policy.
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(capture)
        .build();
    let layer = tracing_opentelemetry::layer()
        .with_tracer(provider.tracer("forma-journey-experiment"))
        .with_location(false)
        .with_threads(false)
        .with_target(false)
        .with_level(false)
        .with_tracked_inactivity(false)
        .with_filter(filter_fn(|metadata| {
            metadata.is_span()
                && metadata.target() == "forma::auth"
                && matches!(
                    metadata.name(),
                    "forma.journey.start"
                        | "forma.journey.resume"
                        | "forma.journey.cancel"
                        | "forma.provider.begin"
                        | "forma.provider.poll"
                )
                && metadata
                    .fields()
                    .iter()
                    .all(|field| field.name() == "outcome")
        }));
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, run_journey);
    provider.shutdown().unwrap();
}

#[test]
fn actual_open_telemetry_spans_have_safe_fields_and_provider_parentage() {
    let _guard = DISPATCH_TEST.lock().unwrap();
    let capture = Capture::default();
    capture_journey(capture.clone());
    let spans = capture.spans.lock().unwrap();
    assert_eq!(spans.len(), 11);
    for span in spans.iter() {
        assert_ne!(span.span_context.trace_id(), TraceId::INVALID);
        assert!(matches!(
            span.name.as_ref(),
            "forma.journey.start"
                | "forma.journey.resume"
                | "forma.journey.cancel"
                | "forma.provider.begin"
                | "forma.provider.poll"
        ));
        let outcome = span
            .attributes
            .iter()
            .find(|kv| kv.key.as_str() == "outcome")
            .unwrap();
        assert!(matches!(
            outcome.value.as_str().as_ref(),
            "waiting" | "completed" | "checkpoint_unavailable" | "cancelled"
        ));
        assert!(span.events.is_empty());
        assert!(
            span.attributes
                .iter()
                .all(|kv| kv.key.as_str() == "outcome")
        );
        assert!(!format!("{span:?}").contains("SENTINEL_"));
        if span.name.starts_with("forma.provider.") {
            assert!(spans.iter().any(|parent| {
                parent.name.starts_with("forma.journey.")
                    && parent.span_context.span_id() == span.parent_span_id
                    && parent.span_context.trace_id() == span.span_context.trace_id()
            }));
        }
    }
    let denied = spans
        .iter()
        .filter(|span| {
            span.attributes.iter().any(|kv| {
                kv.key.as_str() == "outcome" && kv.value.as_str() == "checkpoint_unavailable"
            })
        })
        .count();
    assert_eq!(denied, 2);
}

#[test]
fn disabled_telemetry_and_exporter_failure_do_not_change_journey_result() {
    let _guard = DISPATCH_TEST.lock().unwrap();
    run_journey();
    capture_journey(Capture {
        fail: true,
        ..Capture::default()
    });
}
