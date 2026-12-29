//! Waiting synthetic journeys stored in Postgres, so they survive restarts and
//! can be resumed by any application instance sharing the database.
//!
//! Development preview with mock providers only. Connections are not encrypted,
//! so only a database on this machine is accepted. Deadlines use the database
//! clock. Tickets and bindings are stored as SHA-256 digests; checkpoints and
//! client details are not encrypted.
//!
//! Completion is at most once. An attempt interrupted during a provider call
//! cannot be resumed and is removed when it expires.

use forma::{JourneyError, LocalClient, ProviderProgress, SyntheticExternalProvider};
pub use forma_durable::{DurableBinding, DurableCheckpoint, DurableProgress, DurableTicket};
use postgres::{Client, Config, NoTls, config::Host};
use std::{num::NonZeroU32, str::FromStr, thread, time::Duration};

const MAX_PENDING: i64 = 128;
const MAX_TTL: Duration = Duration::from_secs(600);
const FORMAT: i32 = 1;
/// Serializes schema creation and admission across instances.
const LOCK: i64 = 0x464f_524d_4100;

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
                    expires TIMESTAMPTZ NOT NULL,
                    checkpoint BYTEA
                 );",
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
            scope
                .spawn(|| {
                    let mut db = self.config.connect(NoTls)?;
                    work(&mut db)
                })
                .join()
        })
        .map_err(unavailable)?
        .map_err(unavailable)
    }
}

struct Claimed {
    id: i64,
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
        let millis = self.ttl.as_millis() as f64;
        let (binding, client) = (binding.digest(), self.client_key());
        let version = i64::from(self.version.get());
        // Reserve capacity before calling the provider.
        let slot = self.store.run(|db| {
            let mut tx = db.transaction()?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&LOCK])?;
            tx.execute(
                "DELETE FROM forma_journeys WHERE expires <= clock_timestamp()",
                &[],
            )?;
            let pending: i64 = tx
                .query_one("SELECT COUNT(*) FROM forma_journeys", &[])?
                .get(0);
            if pending >= MAX_PENDING {
                return Ok(None);
            }
            let id: i64 = tx
                .query_one(
                    "INSERT INTO forma_journeys (binding, client, version, expires)
                     VALUES ($1, $2, $3,
                             clock_timestamp() + $4::double precision * interval '1 millisecond')
                     RETURNING id",
                    &[&binding, &client, &version, &millis],
                )?
                .get(0);
            tx.commit()?;
            Ok(Some(id))
        })?;
        let id = slot.ok_or(JourneyError::Capacity)?;
        match self.provider.begin(&self.client).await {
            Ok(checkpoint) => self.park(id, &checkpoint),
            Err(error) => {
                self.remove(id)?;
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
            Ok(ProviderProgress::Waiting) => Ok(DurableProgress::Waiting(
                self.park(claimed.id, &checkpoint)?,
            )),
            Ok(ProviderProgress::Completed(identity)) => {
                // Succeeds only if the record is still there and unexpired.
                let removed = self.store.run(|db| {
                    db.execute(
                        "DELETE FROM forma_journeys WHERE id = $1 AND expires > clock_timestamp()",
                        &[&claimed.id],
                    )
                })?;
                if removed != 1 {
                    return Err(JourneyError::Expired);
                }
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

    /// Check every binding and take the ticket while holding the row lock. A
    /// rejected caller leaves the journey usable by its rightful owner.
    fn claim(
        &self,
        ticket: &DurableTicket,
        binding: &DurableBinding,
    ) -> Result<Claimed, JourneyError> {
        let (ticket, binding) = (ticket.digest(), binding.digest());
        let (client, version) = (self.client_key(), i64::from(self.version.get()));
        self.store.run(|db| {
            let mut tx = db.transaction()?;
            let Some(row) = tx.query_opt(
                "SELECT id, binding, client, version, checkpoint
                 FROM forma_journeys WHERE ticket = $1 FOR UPDATE",
                &[&ticket],
            )?
            else {
                return Ok(Err(JourneyError::UnknownCheckpoint));
            };
            let id: i64 = row.get(0);
            if row.get::<_, Vec<u8>>(1) != binding || row.get::<_, String>(2) != client {
                return Ok(Err(JourneyError::BindingMismatch));
            }
            // Read after the lock, so waiting cannot carry a deadline past.
            let live: bool = tx
                .query_one(
                    "SELECT expires > clock_timestamp() FROM forma_journeys WHERE id = $1",
                    &[&id],
                )?
                .get(0);
            if !live {
                tx.execute("DELETE FROM forma_journeys WHERE id = $1", &[&id])?;
                tx.commit()?;
                return Ok(Err(JourneyError::Expired));
            }
            if row.get::<_, i64>(3) != version {
                return Ok(Err(JourneyError::IncompatibleVersion));
            }
            tx.execute(
                "UPDATE forma_journeys SET ticket = NULL WHERE id = $1",
                &[&id],
            )?;
            let checkpoint: Vec<u8> = row.get(4);
            tx.commit()?;
            Ok(Ok(Claimed { id, checkpoint }))
        })?
    }

    fn park(&self, id: i64, checkpoint: &P::Checkpoint) -> Result<DurableTicket, JourneyError> {
        let ticket = DurableTicket::random()?;
        let (digest, bytes) = (ticket.digest(), checkpoint.encode());
        let updated = self.store.run(|db| {
            db.execute(
                "UPDATE forma_journeys SET ticket = $1, checkpoint = $2
                 WHERE id = $3 AND expires > clock_timestamp()",
                &[&digest, &bytes, &id],
            )
        })?;
        if updated != 1 {
            self.remove(id)?;
            return Err(JourneyError::Expired);
        }
        Ok(ticket)
    }

    fn remove(&self, id: i64) -> Result<(), JourneyError> {
        self.store
            .run(|db| db.execute("DELETE FROM forma_journeys WHERE id = $1", &[&id]))
            .map(|_| ())
    }
}
