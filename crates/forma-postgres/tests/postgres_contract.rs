//! Needs a local database: set `FORMA_POSTGRES_URL` and run with `--ignored`.

use forma::{ClientId, JourneyError, LocalClient, LoopbackRedirect, MockEid, MockEidOutcome};
use forma_postgres::{
    DurableBinding, DurableProgress, DurableTicket, PostgresJourney, PostgresStore,
};
use postgres::{Client, NoTls};
use std::{
    future::Future,
    num::NonZeroU32,
    pin::pin,
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("mock unexpectedly suspended"),
    }
}

/// A fresh schema per test. Returns the connection string that selects it.
fn schema(name: &str) -> String {
    let url = std::env::var("FORMA_POSTGRES_URL").expect("set FORMA_POSTGRES_URL");
    let schema = format!("forma_test_{name}_{}", std::process::id());
    Client::connect(&url, NoTls)
        .unwrap()
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}"
        ))
        .unwrap();
    let join = if url.contains('?') { '&' } else { '?' };
    format!("{url}{join}options=-csearch_path%3D{schema}")
}

fn journey(url: &str, version: u32, ttl: Duration, polls: u8) -> PostgresJourney<MockEid> {
    let client = LocalClient::new(
        ClientId::new("demo").unwrap(),
        LoopbackRedirect::new(([127, 0, 0, 1], 4000).into(), "/callback").unwrap(),
    );
    PostgresJourney::new(
        MockEid::new(MockEidOutcome::Approve).after_pending_polls(polls),
        client,
        NonZeroU32::new(version).unwrap(),
        ttl,
        PostgresStore::open(url).unwrap(),
    )
    .unwrap()
}

const MINUTE: Duration = Duration::from_secs(60);

fn start(journey: &PostgresJourney<MockEid>, binding: &DurableBinding) -> DurableTicket {
    finish(journey.start(binding)).unwrap()
}

#[test]
fn remote_databases_are_refused_without_connecting() {
    for url in [
        "postgres://user@db.example.com/forma",
        "postgres://user@10.0.0.5/forma",
        "host=localhost hostaddr=10.0.0.5 user=u",
    ] {
        assert!(PostgresStore::open(url).is_err(), "{url}");
    }
}

#[test]
#[ignore = "needs Postgres"]
fn a_waiting_journey_completes_once_from_another_instance() {
    let url = schema("reopen");
    let binding = DurableBinding::generate().unwrap();
    let ticket = start(&journey(&url, 1, MINUTE, 1), &binding);
    let other = journey(&url, 1, MINUTE, 1);
    let next = match finish(other.resume(&ticket, &binding)) {
        Ok(DurableProgress::Waiting(next)) => next,
        _ => panic!("expected a waiting journey"),
    };
    assert!(matches!(
        finish(other.resume(&next, &binding)),
        Ok(DurableProgress::Completed(_))
    ));
    for used in [ticket, next] {
        assert_eq!(
            finish(other.resume(&used, &binding)).err(),
            Some(JourneyError::UnknownCheckpoint)
        );
    }
}

#[test]
#[ignore = "needs Postgres"]
fn wrong_binding_or_version_leaves_the_journey_usable() {
    let url = schema("binding");
    let binding = DurableBinding::generate().unwrap();
    let owner = journey(&url, 1, MINUTE, 0);
    let ticket = start(&owner, &binding);
    let stranger = DurableBinding::generate().unwrap();
    assert_eq!(
        owner.cancel(&ticket, &stranger).err(),
        Some(JourneyError::BindingMismatch)
    );
    assert_eq!(
        finish(journey(&url, 2, MINUTE, 0).resume(&ticket, &binding)).err(),
        Some(JourneyError::IncompatibleVersion)
    );
    assert!(finish(owner.resume(&ticket, &binding)).is_ok());
}

#[test]
#[ignore = "needs Postgres"]
fn an_expired_journey_is_refused() {
    let url = schema("expiry");
    let binding = DurableBinding::generate().unwrap();
    let short = journey(&url, 1, Duration::from_millis(500), 0);
    let ticket = start(&short, &binding);
    thread::sleep(Duration::from_millis(700));
    assert_eq!(
        finish(short.resume(&ticket, &binding)).err(),
        Some(JourneyError::Expired)
    );
}

#[test]
#[ignore = "needs Postgres"]
fn concurrent_resumes_complete_only_once() {
    let url = schema("concurrent");
    let binding = DurableBinding::generate().unwrap();
    let ticket = start(&journey(&url, 1, MINUTE, 0), &binding);
    let completed = thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                scope
                    .spawn(|| finish(journey(&url, 1, MINUTE, 0).resume(&ticket, &binding)).is_ok())
            })
            .collect();
        attempts
            .into_iter()
            .filter_map(|attempt| attempt.join().unwrap().then_some(()))
            .count()
    });
    assert_eq!(completed, 1);
}

#[test]
#[ignore = "needs Postgres"]
fn pending_journeys_are_bounded() {
    let url = schema("capacity");
    let binding = DurableBinding::generate().unwrap();
    let journey = journey(&url, 1, MINUTE, 0);
    for _ in 0..128 {
        start(&journey, &binding);
    }
    assert_eq!(
        finish(journey.start(&binding)).err(),
        Some(JourneyError::Capacity)
    );
}

#[test]
#[ignore = "needs Postgres"]
fn a_clock_seen_going_back_discards_waiting_journeys() {
    let url = schema("rollback");
    let binding = DurableBinding::generate().unwrap();
    let journey = journey(&url, 1, MINUTE, 0);
    let ticket = start(&journey, &binding);
    // An earlier reading an hour ahead looks the same as a clock set back.
    Client::connect(&url, NoTls)
        .unwrap()
        .batch_execute("UPDATE forma_journey_clock SET high_water = high_water + 3600000")
        .unwrap();
    assert_eq!(
        finish(journey.resume(&ticket, &binding)).err(),
        Some(JourneyError::UnknownCheckpoint)
    );
    let fresh = start(&journey, &binding);
    assert!(finish(journey.resume(&fresh, &binding)).is_ok());
}
