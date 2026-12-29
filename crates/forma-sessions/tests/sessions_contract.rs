//! Needs a local database: set `FORMA_POSTGRES_URL` and run with `--ignored`.

use forma_sessions::{Lifetimes, SessionError, Sessions};
use postgres::{Client, NoTls};
use std::time::Duration;

/// A fresh schema per test: the connection string that selects it, and a
/// client for moving stored times into the past.
fn schema(name: &str) -> (String, Client) {
    let url = std::env::var("FORMA_POSTGRES_URL").expect("set FORMA_POSTGRES_URL");
    let schema = format!("forma_sessions_{name}_{}", std::process::id());
    let mut db = Client::connect(&url, NoTls).unwrap();
    db.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};
         SET search_path TO {schema}"
    ))
    .unwrap();
    let join = if url.contains('?') { '&' } else { '?' };
    (format!("{url}{join}options=-csearch_path%3D{schema}"), db)
}

fn open(url: &str) -> Sessions {
    Sessions::open(url, Lifetimes::default()).unwrap()
}

fn age(db: &mut Client, column: &str, minutes: i64) {
    db.execute(
        &format!("UPDATE forma_sessions SET {column} = {column} - $1"),
        &[&(minutes * 60_000)],
    )
    .unwrap();
}

#[test]
#[ignore = "needs Postgres"]
fn signing_in_replaces_the_old_secret_and_survives_a_restart() {
    let (url, _) = schema("replace");
    let before = open(&url).create("visitor", None).unwrap();
    let after = open(&url).create("ada", Some(&before)).unwrap();
    assert_eq!(open(&url).subject(&before), Err(SessionError::Rejected));
    assert_eq!(open(&url).subject(&after).unwrap(), "ada");
}

#[test]
#[ignore = "needs Postgres"]
fn idle_and_total_lifetimes_end_the_session() {
    let (url, mut db) = schema("expiry");
    let sessions = open(&url);
    let idle = sessions.create("ada", None).unwrap();
    age(&mut db, "last_seen", 31);
    assert_eq!(sessions.subject(&idle), Err(SessionError::Rejected));
    let old = sessions.create("ada", None).unwrap();
    age(&mut db, "created", 12 * 60 + 1);
    // Recent use does not extend the total lifetime.
    assert_eq!(sessions.subject(&old), Err(SessionError::Rejected));
}

#[test]
#[ignore = "needs Postgres"]
fn logout_needs_the_token_and_ends_only_that_session() {
    let (url, _) = schema("logout");
    let sessions = open(&url);
    let first = sessions.create("ada", None).unwrap();
    let second = sessions.create("ada", None).unwrap();
    assert_eq!(
        sessions.logout(&first, &second.csrf_token()),
        Err(SessionError::Rejected)
    );
    assert!(sessions.subject(&first).is_ok());
    sessions.logout(&first, &first.csrf_token()).unwrap();
    assert!(sessions.subject(&first).is_err());
    assert!(sessions.subject(&second).is_ok());
}

#[test]
#[ignore = "needs Postgres"]
fn revocation_ends_every_session_of_one_subject() {
    let (url, _) = schema("revoke");
    let sessions = open(&url);
    let ada = sessions.create("ada", None).unwrap();
    let eve = sessions.create("eve", None).unwrap();
    assert_eq!(sessions.revoke_all("ada").unwrap(), 1);
    assert!(sessions.subject(&ada).is_err());
    assert_eq!(sessions.subject(&eve).unwrap(), "eve");
}

#[test]
#[ignore = "needs Postgres"]
fn an_account_keeps_a_bounded_number_of_sessions() {
    let (url, _) = schema("bounded");
    let sessions = open(&url);
    let first = sessions.create("ada", None).unwrap();
    std::thread::sleep(Duration::from_millis(5));
    let rest: Vec<_> = (0..20)
        .map(|_| sessions.create("ada", None).unwrap())
        .collect();
    assert!(sessions.subject(&first).is_err());
    assert!(rest.iter().all(|s| sessions.subject(s).is_ok()));
}

#[test]
#[ignore = "needs Postgres"]
fn a_clock_gone_backwards_ends_every_session() {
    let (url, mut db) = schema("clock");
    let sessions = open(&url);
    let ada = sessions.create("ada", None).unwrap();
    db.execute(
        "UPDATE forma_session_clock SET high_water = high_water + 3600000",
        &[],
    )
    .unwrap();
    assert!(sessions.subject(&ada).is_err());
}

fn allow(_: &str, _: &[String]) -> bool {
    true
}

#[test]
#[ignore = "needs Postgres"]
fn a_refresh_token_rotates_and_reuse_ends_the_family() {
    let (url, _) = schema("rotate");
    let sessions = open(&url);
    let session = sessions.create("ada", None).unwrap();
    let first = sessions
        .issue_refresh(&session, "web", &["openid", "profile"])
        .unwrap();
    let second = sessions.refresh(&first, "web", allow).unwrap();
    assert_eq!(second.subject, "ada");
    assert_eq!(second.scopes, ["openid", "profile"]);
    assert!(sessions.refresh(&first, "web", allow).is_err());
    assert!(sessions.refresh(&second.token, "web", allow).is_err());
    // The browser session itself is untouched.
    assert!(sessions.subject(&session).is_ok());
}

#[test]
#[ignore = "needs Postgres"]
fn logout_revocation_and_expiry_end_refresh_tokens() {
    let (url, mut db) = schema("ended");
    let sessions = open(&url);
    let token = |s: &forma_sessions::SessionSecret| sessions.issue_refresh(s, "web", &["openid"]);
    let session = sessions.create("ada", None).unwrap();
    let after_logout = token(&session).unwrap();
    sessions.logout(&session, &session.csrf_token()).unwrap();
    assert!(sessions.refresh(&after_logout, "web", allow).is_err());
    assert!(token(&session).is_err());
    let session = sessions.create("ada", None).unwrap();
    let revoked = token(&session).unwrap();
    sessions.revoke_all("ada").unwrap();
    assert!(sessions.refresh(&revoked, "web", allow).is_err());
    let session = sessions.create("ada", None).unwrap();
    let expired = token(&session).unwrap();
    age(&mut db, "created", 12 * 60 + 1);
    assert!(sessions.refresh(&expired, "web", allow).is_err());
}

#[test]
#[ignore = "needs Postgres"]
fn another_client_cannot_use_or_spoil_a_token() {
    let (url, _) = schema("client");
    let sessions = open(&url);
    let session = sessions.create("ada", None).unwrap();
    let token = sessions
        .issue_refresh(&session, "web", &["openid"])
        .unwrap();
    assert!(sessions.refresh(&token, "other", allow).is_err());
    assert!(sessions.refresh(&token, "web", allow).is_ok());
}

#[test]
#[ignore = "needs Postgres"]
fn lost_access_ends_the_family() {
    let (url, _) = schema("access");
    let sessions = open(&url);
    let session = sessions.create("ada", None).unwrap();
    let token = sessions
        .issue_refresh(&session, "web", &["openid"])
        .unwrap();
    assert!(sessions.refresh(&token, "web", |_, _| false).is_err());
    assert!(sessions.refresh(&token, "web", allow).is_err());
}

#[test]
#[ignore = "needs Postgres"]
fn concurrent_use_gives_at_most_one_successor_and_revokes() {
    let (url, _) = schema("race");
    let sessions = open(&url);
    let session = sessions.create("ada", None).unwrap();
    let token = sessions
        .issue_refresh(&session, "web", &["openid"])
        .unwrap();
    // Both requests pass the first check before either consumes the token.
    let gate = std::sync::Barrier::new(2);
    let results: Vec<_> = std::thread::scope(|scope| {
        let run = || {
            sessions.refresh(&token, "web", |_, _| {
                gate.wait();
                true
            })
        };
        let handles = [scope.spawn(run), scope.spawn(run)];
        handles.map(|h| h.join().unwrap()).into()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    let winner = results.into_iter().find_map(Result::ok).unwrap();
    assert!(sessions.refresh(&winner.token, "web", allow).is_err());
}
