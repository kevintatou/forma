//! Server-side sessions and logout, stored in Postgres.
//!
//! The browser holds only a random secret; the database holds its digest.
//! A session ends after a time without use, after a fixed total lifetime, on
//! logout or on revocation. Deadlines use the database clock, and a clock seen
//! more than two seconds behind an earlier reading ends every session.
//!
//! **Experimental.** Connections are not encrypted, so only a database on this
//! machine is accepted. Refresh tokens are not yet connected to the OAuth
//! engine: see [`Sessions::refresh`].

use postgres::{Client, Config, NoTls, Transaction, config::Host};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr, thread, time::Duration};

const LOCK: i64 = 0x464f_524d_4153;
const CLOCK_TOLERANCE_MS: i64 = 2_000;
/// Signing in beyond this many sessions ends the account's oldest one.
const MAX_PER_SUBJECT: i64 = 20;
/// How many separate refresh token families one session may hold.
const MAX_FAMILIES: i64 = 10;
const COOKIE: &str = "__Host-forma_session";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The lifetimes or the database address cannot be used.
    Configuration,
    /// No live session, or the request did not prove it came from this site.
    Rejected,
    Unavailable,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "session configuration is invalid",
            Self::Rejected => "no valid session",
            Self::Unavailable => "sessions are unavailable",
        })
    }
}

impl std::error::Error for SessionError {}

fn unavailable<E>(_: E) -> SessionError {
    SessionError::Unavailable
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

/// How long sessions live. Defaults: 30 minutes without use, 12 hours in total.
#[derive(Clone, Copy, Debug)]
pub struct Lifetimes {
    idle: Duration,
    absolute: Duration,
}

impl Lifetimes {
    /// `idle` is 1 minute to 24 hours, `absolute` is at least `idle` and at
    /// most 7 days.
    pub fn new(idle: Duration, absolute: Duration) -> Result<Self, SessionError> {
        let minute = Duration::from_secs(60);
        let day = 24 * 60 * minute;
        if idle < minute || idle > day || absolute < idle || absolute > 7 * day {
            return Err(SessionError::Configuration);
        }
        Ok(Self { idle, absolute })
    }
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30 * 60),
            absolute: Duration::from_secs(12 * 60 * 60),
        }
    }
}

/// The secret a browser holds. Never log it.
#[derive(Clone)]
pub struct SessionSecret([u8; 32]);

impl SessionSecret {
    fn id(&self) -> Vec<u8> {
        digest(&[b"id", &self.0]).to_vec()
    }

    /// The `Set-Cookie` value: HTTPS only, hidden from scripts, not sent on
    /// cross-site posts.
    pub fn cookie(&self) -> String {
        format!(
            "{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax",
            hex(&self.0)
        )
    }

    /// The `Set-Cookie` value that removes the cookie after logout.
    pub fn clear_cookie() -> String {
        format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
    }

    /// Read the session from a `Cookie` request header. Two cookies of this
    /// name are refused.
    pub fn from_cookie_header(header: &str) -> Option<Self> {
        let mut values = header
            .split(';')
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| *name == COOKIE);
        let (_, value) = values.next()?;
        if values.next().is_some() {
            return None;
        }
        unhex(value).map(Self)
    }

    /// Put this in a hidden field of every form that changes something.
    pub fn csrf_token(&self) -> String {
        hex(&digest(&[b"csrf", &self.0]))
    }

    /// Whether a submitted form came from a page that was given this session's
    /// token.
    pub fn check_csrf(&self, submitted: &str) -> Result<(), SessionError> {
        // Comparing digests keeps the comparison independent of the secret.
        (digest(&[submitted.as_bytes()]) == digest(&[self.csrf_token().as_bytes()]))
            .then_some(())
            .ok_or(SessionError::Rejected)
    }
}

impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecret([redacted])")
    }
}

/// A refresh token. Never log it.
#[derive(Clone)]
pub struct RefreshSecret([u8; 32]);

impl RefreshSecret {
    fn new() -> Result<Self, SessionError> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(unavailable)?;
        Ok(Self(bytes))
    }

    fn id(&self) -> Vec<u8> {
        digest(&[b"refresh", &self.0]).to_vec()
    }

    pub fn value(&self) -> String {
        hex(&self.0)
    }

    pub fn parse(text: &str) -> Option<Self> {
        unhex(text).map(Self)
    }
}

impl fmt::Debug for RefreshSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshSecret([redacted])")
    }
}

/// The result of a successful refresh.
#[derive(Debug)]
pub struct Refreshed {
    pub subject: String,
    /// The scopes originally granted.
    pub scopes: Vec<String>,
    /// Replaces the token that was presented, which no longer works.
    pub token: RefreshSecret,
}

/// Sessions in one database schema. The connection string is never printed.
#[derive(Clone)]
pub struct Sessions {
    config: Config,
    lifetimes: Lifetimes,
}

impl Sessions {
    pub fn open(url: &str, lifetimes: Lifetimes) -> Result<Self, SessionError> {
        let mut config = Config::from_str(url).map_err(|_| SessionError::Configuration)?;
        let local = !config.get_hosts().is_empty()
            && config.get_hosts().iter().all(|host| match host {
                Host::Tcp(name) => matches!(name.as_str(), "127.0.0.1" | "::1" | "localhost"),
                #[cfg(unix)]
                Host::Unix(_) => true,
            })
            && config
                .get_hostaddrs()
                .iter()
                .all(std::net::IpAddr::is_loopback);
        if !local {
            return Err(SessionError::Configuration);
        }
        config.connect_timeout(Duration::from_secs(5));
        let sessions = Self { config, lifetimes };
        sessions.write(|tx, _| {
            tx.batch_execute(
                "CREATE TABLE IF NOT EXISTS forma_sessions (
                    id BYTEA PRIMARY KEY,
                    subject TEXT NOT NULL,
                    created BIGINT NOT NULL,
                    last_seen BIGINT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS forma_refresh_tokens (
                    id BYTEA PRIMARY KEY,
                    family BYTEA NOT NULL,
                    session BYTEA NOT NULL
                        REFERENCES forma_sessions(id) ON DELETE CASCADE,
                    client TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    used BOOLEAN NOT NULL DEFAULT FALSE
                 );",
            )
        })?;
        Ok(sessions)
    }

    /// One transaction holding the store lock, on its own thread so that it is
    /// safe to call from an async runtime. `work` gets the database time in
    /// milliseconds.
    fn write<T: Send>(
        &self,
        work: impl FnOnce(&mut Transaction<'_>, i64) -> Result<T, postgres::Error> + Send,
    ) -> Result<T, SessionError> {
        let run = |db: &mut Client| {
            let mut tx = db.transaction()?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&LOCK])?;
            tx.batch_execute(
                "CREATE TABLE IF NOT EXISTS forma_session_clock (high_water BIGINT NOT NULL);
                 INSERT INTO forma_session_clock
                    SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM forma_session_clock);",
            )?;
            let row = tx.query_one(
                "SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint, high_water
                 FROM forma_session_clock",
                &[],
            )?;
            let (clock, seen): (i64, i64) = (row.get(0), row.get(1));
            // After a larger step back, elapsed time is unknown: end them all.
            let now = if clock < seen.saturating_sub(CLOCK_TOLERANCE_MS) {
                // Refresh tokens go with their sessions.
                tx.execute("DELETE FROM forma_sessions", &[])?;
                clock
            } else {
                clock.max(seen)
            };
            tx.execute("UPDATE forma_session_clock SET high_water = $1", &[&now])?;
            let value = work(&mut tx, now)?;
            tx.commit()?;
            Ok::<_, postgres::Error>(value)
        };
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, || run(&mut self.config.connect(NoTls)?))
                .map_err(unavailable)?
                .join()
                .map_err(unavailable)?
                .map_err(unavailable)
        })
    }

    fn millis(duration: Duration) -> i64 {
        i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
    }

    /// Call after a successful sign-in. Always makes a new secret; `previous`,
    /// whatever the browser presented before signing in, stops working.
    pub fn create(
        &self,
        subject: &str,
        previous: Option<&SessionSecret>,
    ) -> Result<SessionSecret, SessionError> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(unavailable)?;
        let secret = SessionSecret(bytes);
        let (id, previous) = (secret.id(), previous.map(SessionSecret::id));
        let (idle, absolute) = (
            Self::millis(self.lifetimes.idle),
            Self::millis(self.lifetimes.absolute),
        );
        self.write(|tx, now| {
            tx.execute(
                "DELETE FROM forma_sessions WHERE created <= $1 OR last_seen <= $2",
                &[&(now - absolute), &(now - idle)],
            )?;
            if let Some(previous) = &previous {
                tx.execute("DELETE FROM forma_sessions WHERE id = $1", &[previous])?;
            }
            tx.execute(
                "DELETE FROM forma_sessions WHERE id IN (
                    SELECT id FROM forma_sessions WHERE subject = $1
                    ORDER BY created DESC, id OFFSET $2)",
                &[&subject, &(MAX_PER_SUBJECT - 1)],
            )?;
            tx.execute(
                "INSERT INTO forma_sessions (id, subject, created, last_seen)
                 VALUES ($1, $2, $3, $3)",
                &[&id, &subject, &now],
            )
        })?;
        Ok(secret)
    }

    /// The signed-in subject. Counts as use, so it restarts the idle time but
    /// never the total lifetime.
    pub fn subject(&self, secret: &SessionSecret) -> Result<String, SessionError> {
        let id = secret.id();
        let (idle, absolute) = (
            Self::millis(self.lifetimes.idle),
            Self::millis(self.lifetimes.absolute),
        );
        self.write(|tx, now| {
            let row = tx.query_opt(
                "UPDATE forma_sessions SET last_seen = $2
                 WHERE id = $1 AND created > $3 AND last_seen > $4
                 RETURNING subject",
                &[&id, &now, &(now - absolute), &(now - idle)],
            )?;
            Ok(row.map(|row| row.get::<_, String>(0)))
        })?
        .ok_or(SessionError::Rejected)
    }

    /// End this session. Requires the form's CSRF token, so another site
    /// cannot sign the user out.
    pub fn logout(&self, secret: &SessionSecret, csrf: &str) -> Result<(), SessionError> {
        secret.check_csrf(csrf)?;
        let id = secret.id();
        self.write(|tx, _| tx.execute("DELETE FROM forma_sessions WHERE id = $1", &[&id]))?;
        Ok(())
    }

    /// End every session of a subject, for administrators and account
    /// recovery. The application decides who may call this.
    pub fn revoke_all(&self, subject: &str) -> Result<u64, SessionError> {
        self.write(|tx, _| tx.execute("DELETE FROM forma_sessions WHERE subject = $1", &[&subject]))
    }

    /// Give a client a refresh token tied to this session. It dies with the
    /// session: logout, revocation and expiry.
    pub fn issue_refresh(
        &self,
        session: &SessionSecret,
        client: &str,
        scopes: &[&str],
    ) -> Result<RefreshSecret, SessionError> {
        if scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
            return Err(SessionError::Rejected);
        }
        let token = RefreshSecret::new()?;
        let (id, session, scope) = (token.id(), session.id(), scopes.join(" "));
        let (idle, absolute) = (
            Self::millis(self.lifetimes.idle),
            Self::millis(self.lifetimes.absolute),
        );
        self.write(|tx, now| {
            let live = tx.query_opt(
                "SELECT 1 FROM forma_sessions
                 WHERE id = $1 AND created > $2 AND last_seen > $3",
                &[&session, &(now - absolute), &(now - idle)],
            )?;
            let families: i64 = tx
                .query_one(
                    "SELECT COUNT(DISTINCT family) FROM forma_refresh_tokens
                     WHERE session = $1",
                    &[&session],
                )?
                .get(0);
            if live.is_none() || families >= MAX_FAMILIES {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO forma_refresh_tokens (id, family, session, client, scope)
                 VALUES ($1, $1, $2, $3, $4)",
                &[&id, &session, &client, &scope],
            )?;
            Ok(true)
        })?
        .then_some(token)
        .ok_or(SessionError::Rejected)
    }

    /// Exchange a refresh token for its successor. Presenting a used token
    /// ends its whole family. `still_allowed` must look up the subject's
    /// access *now*; if it says no, the family ends. A refresh does not count
    /// as using the session, so it cannot keep an idle one alive.
    ///
    /// The caller must have authenticated `client`.
    pub fn refresh(
        &self,
        presented: &RefreshSecret,
        client: &str,
        still_allowed: impl FnOnce(&str, &[String]) -> bool,
    ) -> Result<Refreshed, SessionError> {
        let id = presented.id();
        let (subject, scopes) = self
            .check_refresh(&id, client, None)?
            .ok_or(SessionError::Rejected)?;
        // Application code runs outside the database lock.
        if !still_allowed(&subject, &scopes) {
            self.write(|tx, _| end_family(tx, &id))?;
            return Err(SessionError::Rejected);
        }
        let token = RefreshSecret::new()?;
        // Checks everything again: another request may have used it meanwhile.
        self.check_refresh(&id, client, Some(token.id()))?
            .ok_or(SessionError::Rejected)?;
        Ok(Refreshed {
            subject,
            scopes,
            token,
        })
    }

    /// Validate a token and, given a successor, consume it in the same
    /// transaction.
    fn check_refresh(
        &self,
        id: &[u8],
        client: &str,
        successor: Option<Vec<u8>>,
    ) -> Result<Option<(String, Vec<String>)>, SessionError> {
        let (idle, absolute) = (
            Self::millis(self.lifetimes.idle),
            Self::millis(self.lifetimes.absolute),
        );
        self.write(|tx, now| {
            let Some(row) = tx.query_opt(
                "SELECT t.client, t.scope, t.used, s.subject, s.created, s.last_seen
                 FROM forma_refresh_tokens t JOIN forma_sessions s ON s.id = t.session
                 WHERE t.id = $1",
                &[&id],
            )?
            else {
                return Ok(None);
            };
            // Another client learns nothing and changes nothing.
            if row.get::<_, String>(0) != client {
                return Ok(None);
            }
            let expired =
                row.get::<_, i64>(4) <= now - absolute || row.get::<_, i64>(5) <= now - idle;
            if row.get::<_, bool>(2) || expired {
                end_family(tx, id)?;
                return Ok(None);
            }
            if let Some(successor) = &successor {
                tx.execute(
                    "INSERT INTO forma_refresh_tokens (id, family, session, client, scope)
                     SELECT $2, family, session, client, scope
                     FROM forma_refresh_tokens WHERE id = $1",
                    &[&id, successor],
                )?;
                tx.execute(
                    "UPDATE forma_refresh_tokens SET used = TRUE WHERE id = $1",
                    &[&id],
                )?;
            }
            let scope: String = row.get(1);
            let scopes = scope.split_whitespace().map(str::to_owned).collect();
            Ok(Some((row.get(3), scopes)))
        })
    }
}

fn end_family(tx: &mut Transaction<'_>, id: &[u8]) -> Result<u64, postgres::Error> {
    tx.execute(
        "DELETE FROM forma_refresh_tokens WHERE family =
            (SELECT family FROM forma_refresh_tokens WHERE id = $1)",
        &[&id],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_and_forgery_token() {
        let secret = SessionSecret([7; 32]);
        let cookie = secret.cookie();
        for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
            assert!(cookie.contains(flag), "{flag}");
        }
        let sent = cookie.split(';').next().unwrap();
        let read = SessionSecret::from_cookie_header(&format!("a=b; {sent}")).unwrap();
        assert_eq!(read.id(), secret.id());
        assert!(SessionSecret::from_cookie_header(&format!("{sent}; {sent}")).is_none());
        assert!(SessionSecret::from_cookie_header("__Host-forma_session=zz").is_none());
        assert!(read.check_csrf(&secret.csrf_token()).is_ok());
        assert!(
            read.check_csrf(&SessionSecret([8; 32]).csrf_token())
                .is_err()
        );
        assert!(!format!("{secret:?}").contains("07"));
    }

    #[test]
    fn limits() {
        let minutes = |n: u64| Duration::from_secs(n * 60);
        assert!(Lifetimes::new(minutes(30), minutes(720)).is_ok());
        assert!(Lifetimes::new(Duration::ZERO, minutes(720)).is_err());
        assert!(Lifetimes::new(minutes(30), minutes(10)).is_err());
        assert!(Lifetimes::new(minutes(30), minutes(8 * 24 * 60)).is_err());
        let remote = "postgres://u:p@db.example.com/x";
        assert!(Sessions::open(remote, Lifetimes::default()).is_err());
    }
}
