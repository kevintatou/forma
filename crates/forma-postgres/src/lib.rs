//! Waiting synthetic journeys stored in Postgres, so they survive restarts and
//! can be resumed by any application instance sharing the database.
//!
//! Development preview with mock providers only. Connections are not encrypted,
//! so only a database on this machine is accepted. Deadlines use the database
//! clock. Tickets and bindings are stored as SHA-256 digests; checkpoints and
//! client details are not encrypted. A database clock seen more than two seconds
//! behind an earlier reading discards all waiting journeys.
//!
//! Completion is at most once. An attempt interrupted during a provider call
//! cannot be resumed and is removed when it expires.

use forma::{JourneyError, LocalClient, ProviderProgress, SyntheticExternalProvider};
pub use forma_durable::{DurableBinding, DurableCheckpoint, DurableProgress, DurableTicket};
use postgres::{Client, Config, NoTls, Transaction, config::Host};
use std::{num::NonZeroU32, str::FromStr, thread, time::Duration};

const MAX_PENDING: i64 = 128;
const MAX_TTL: Duration = Duration::from_secs(600);
const FORMAT: i32 = 1;
/// Serializes schema creation and every journey operation across instances.
const LOCK: i64 = 0x464f_524d_4100;
/// Small clock corrections tolerated before waiting journeys are discarded.
const CLOCK_TOLERANCE_MS: i64 = 2_000;

fn unavailable<E>(_: E) -> JourneyError {
    JourneyError::StateUnavailable
}

fn loopback(config: &Config) -> bool {
    !config.get_hosts().is_empty()
        && config.get_hosts().iter().all(|host| match host {
            Host::Tcp(name) => matches!(name.as_str(), "127.0.0.1" | "::1" | "localhost"),
            #[cfg(unix)]
            Host::Unix(_) => true,
        })
        && config
            .get_hostaddrs()
            .iter()
            .all(std::net::IpAddr::is_loopback)
}

/// Handle to one database schema. The connection string is never printed.
#[derive(Clone)]
pub struct PostgresStore {
    config: Config,
}

impl PostgresStore {
    /// Connect and create the table if needed. Use `options=-csearch_path=NAME`
    /// in the connection string to choose an existing schema.
    pub fn open(url: &str) -> Result<Self, JourneyError> {
        let mut config = Config::from_str(url).map_err(unavailable)?;
        if !loopback(&config) {
            return Err(JourneyError::StateUnavailable);
        }
        config.connect_timeout(Duration::from_secs(5));
        let store = Self { config };
        let format = store.run(|db| {
            let mut tx = db.transaction()?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&LOCK])?;
            tx.batch_execute(
                "CREATE TABLE IF NOT EXISTS forma_journey_format (version INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS forma_journeys (
                    id BIGSERIAL PRIMARY KEY,
                    ticket BYTEA UNIQUE,
                    binding BYTEA NOT NULL,
                    client TEXT NOT NULL,
                    version BIGINT NOT NULL,
                    expires BIGINT NOT NULL,
                    checkpoint BYTEA
                 );
                 CREATE TABLE IF NOT EXISTS forma_journey_clock (high_water BIGINT NOT NULL);
                 INSERT INTO forma_journey_clock
                    SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM forma_journey_clock);",
            )?;
            tx.execute(
                "INSERT INTO forma_journey_format
                 SELECT $1 WHERE NOT EXISTS (SELECT 1 FROM forma_journey_format)",
                &[&FORMAT],
            )?;
            let format: i32 = tx
                .query_one("SELECT version FROM forma_journey_format", &[])?
                .get(0);
            tx.commit()?;
            Ok(format)
        })?;
        if format != FORMAT {
            return Err(JourneyError::IncompatibleVersion);
        }
        Ok(store)
    }

    /// Database calls run on their own thread, so this is safe to call from an
    /// async runtime. The calling thread still waits.
    fn run<T: Send>(
        &self,
        work: impl FnOnce(&mut Client) -> Result<T, postgres::Error> + Send,
    ) -> Result<T, JourneyError> {
        thread::scope(|scope| {
            thread::Builder::new()
                .spawn_scoped(scope, || {
                    let mut db = self.config.connect(NoTls)?;
                    work(&mut db)
                })
                .map_err(unavailable)?
                .join()
                .map_err(unavailable)?
                .map_err(unavailable)
        })
    }

    /// Run `work` in one transaction holding the store lock. The database
    /// clock is read after the lock, and a clock gone backwards fails closed.
    fn write<T: Send>(
        &self,
        work: impl FnOnce(&mut Transaction<'_>, i64) -> Result<Result<T, JourneyError>, postgres::Error>
        + Send,
    ) -> Result<T, JourneyError> {
        self.run(|db| {
            let mut tx = db.transaction()?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&LOCK])?;
            let row = tx.query_one(
                "SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint, high_water
                 FROM forma_journey_clock",
                &[],
            )?;
            let (clock, seen): (i64, i64) = (row.get(0), row.get(1));
            // After a larger step back, elapsed time is unknown: discard all.
            let now = if clock < seen.saturating_sub(CLOCK_TOLERANCE_MS) {
                tx.execute("DELETE FROM forma_journeys", &[])?;
                clock
            } else {
                clock.max(seen)
            };
            tx.execute("UPDATE forma_journey_clock SET high_water = $1", &[&now])?;
            let outcome = work(&mut tx, now)?;
            // Commit rejections too, so cleanup and the clock are kept.
            tx.commit()?;
            Ok(outcome)
        })?
    }
}

struct Claimed {
    id: i64,
    expires: i64,
    checkpoint: Vec<u8>,
}

/// Start, resume and cancel a synthetic external sign-in whose waiting state
/// lives in a [`PostgresStore`].
pub struct PostgresJourney<P> {
    provider: P,
    client: LocalClient,
    version: NonZeroU32,
    ttl: Duration,
    store: PostgresStore,
}

impl<P> PostgresJourney<P>
where
    P: SyntheticExternalProvider,
    P::Checkpoint: DurableCheckpoint,
{
    pub fn new(
        provider: P,
        client: LocalClient,
        version: NonZeroU32,
        ttl: Duration,
        store: PostgresStore,
    ) -> Result<Self, JourneyError> {
        if ttl < Duration::from_millis(1) || ttl > MAX_TTL {
            return Err(JourneyError::InvalidTimeout);
        }
        Ok(Self {
            provider,
            client,
            version,
            ttl,
            store,
        })
    }

    fn client_key(&self) -> String {
        let scopes: Vec<_> = self.client.scopes().iter().map(|s| s.as_str()).collect();
        format!(
            "{}\n{}\n{}",
            self.client.id().as_str(),
            self.client.redirect().as_str(),
            scopes.join(" ")
        )
    }

    pub async fn start(&self, binding: &DurableBinding) -> Result<DurableTicket, JourneyError> {
        let ttl = i64::try_from(self.ttl.as_millis()).map_err(|_| JourneyError::InvalidTimeout)?;
        let (binding, client) = (binding.digest(), self.client_key());
        let version = i64::from(self.version.get());
        // Reserve capacity before calling the provider.
        let slot = self.store.write(|tx, now| {
            tx.execute("DELETE FROM forma_journeys WHERE expires <= $1", &[&now])?;
            let pending: i64 = tx
                .query_one("SELECT COUNT(*) FROM forma_journeys", &[])?
                .get(0);
            if pending >= MAX_PENDING {
                return Ok(Err(JourneyError::Capacity));
            }
            let expires = now.saturating_add(ttl);
            let id: i64 = tx
                .query_one(
                    "INSERT INTO forma_journeys (binding, client, version, expires)
                     VALUES ($1, $2, $3, $4) RETURNING id",
                    &[&binding, &client, &version, &expires],
                )?
                .get(0);
            Ok(Ok(Claimed {
                id,
                expires,
                checkpoint: Vec::new(),
            }))
        })?;
        match self.provider.begin(&self.client).await {
            Ok(checkpoint) => self.park(&slot, &checkpoint),
            Err(error) => {
                self.remove(slot.id)?;
                Err(error)
            }
        }
    }

    /// Consumes the ticket before calling the provider. A pending result gets a
    /// new ticket with the original expiry.
    pub async fn resume(
        &self,
        ticket: &DurableTicket,
        binding: &DurableBinding,
    ) -> Result<DurableProgress, JourneyError> {
        let claimed = self.claim(ticket, binding)?;
        let Some(mut checkpoint) = P::Checkpoint::decode(&claimed.checkpoint) else {
            self.remove(claimed.id)?;
            return Err(JourneyError::IncompatibleVersion);
        };
        match self.provider.poll(&self.client, &mut checkpoint).await {
            Ok(ProviderProgress::Waiting) => {
                Ok(DurableProgress::Waiting(self.park(&claimed, &checkpoint)?))
            }
            Ok(ProviderProgress::Completed(identity)) => {
                // Succeeds only if the record is still there and unexpired.
                self.store.write(|tx, now| {
                    let removed = tx.execute(
                        "DELETE FROM forma_journeys WHERE id = $1 AND expires > $2",
                        &[&claimed.id, &now],
                    )?;
                    Ok((removed == 1).then_some(()).ok_or(JourneyError::Expired))
                })?;
                Ok(DurableProgress::Completed(identity))
            }
            Err(error) => {
                self.remove(claimed.id)?;
                Err(error)
            }
        }
    }

    /// Remove a waiting journey. It cannot stop an attempt already in progress.
    pub fn cancel(
        &self,
        ticket: &DurableTicket,
        binding: &DurableBinding,
    ) -> Result<(), JourneyError> {
        let claimed = self.claim(ticket, binding)?;
        self.remove(claimed.id)
    }

    /// Check every binding and take the ticket in one transaction. A rejected
    /// caller leaves the journey usable by its rightful owner.
    fn claim(
        &self,
        ticket: &DurableTicket,
        binding: &DurableBinding,
    ) -> Result<Claimed, JourneyError> {
        let (ticket, binding) = (ticket.digest(), binding.digest());
        let (client, version) = (self.client_key(), i64::from(self.version.get()));
        self.store.write(|tx, now| {
            let Some(row) = tx.query_opt(
                "SELECT id, binding, client, version, expires, checkpoint
                 FROM forma_journeys WHERE ticket = $1",
                &[&ticket],
            )?
            else {
                return Ok(Err(JourneyError::UnknownCheckpoint));
            };
            let (id, expires): (i64, i64) = (row.get(0), row.get(4));
            if row.get::<_, Vec<u8>>(1) != binding || row.get::<_, String>(2) != client {
                return Ok(Err(JourneyError::BindingMismatch));
            }
            if expires <= now {
                tx.execute("DELETE FROM forma_journeys WHERE id = $1", &[&id])?;
                return Ok(Err(JourneyError::Expired));
            }
            if row.get::<_, i64>(3) != version {
                return Ok(Err(JourneyError::IncompatibleVersion));
            }
            tx.execute(
                "UPDATE forma_journeys SET ticket = NULL WHERE id = $1",
                &[&id],
            )?;
            Ok(Ok(Claimed {
                id,
                expires,
                checkpoint: row.get(5),
            }))
        })
    }

    fn park(
        &self,
        claimed: &Claimed,
        checkpoint: &P::Checkpoint,
    ) -> Result<DurableTicket, JourneyError> {
        let ticket = DurableTicket::random()?;
        let (digest, bytes) = (ticket.digest(), checkpoint.encode());
        self.store.write(|tx, now| {
            if claimed.expires <= now {
                tx.execute("DELETE FROM forma_journeys WHERE id = $1", &[&claimed.id])?;
                return Ok(Err(JourneyError::Expired));
            }
            let updated = tx.execute(
                "UPDATE forma_journeys SET ticket = $1, checkpoint = $2 WHERE id = $3",
                &[&digest, &bytes, &claimed.id],
            )?;
            Ok((updated == 1)
                .then_some(())
                .ok_or(JourneyError::UnknownCheckpoint))
        })?;
        Ok(ticket)
    }

    fn remove(&self, id: i64) -> Result<(), JourneyError> {
        self.store.write(|tx, _| {
            tx.execute("DELETE FROM forma_journeys WHERE id = $1", &[&id])?;
            Ok(Ok(()))
        })
    }
}
