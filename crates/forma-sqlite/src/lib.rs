//! Synthetic journeys that survive an application restart, stored in a local
//! SQLite file. For development with mock providers only.
//!
//! The file is created readable by its owner only. Tickets and bindings are
//! stored as SHA-256 digests. Checkpoints and client details are not
//! encrypted, and nothing detects edits by someone who can write the file.
//!
//! Completion is at most once: the record is deleted before the identity is
//! returned. An attempt interrupted during a provider call cannot be resumed
//! and is removed when it expires.

use forma::{
    JourneyError, LocalClient, ProviderProgress, SyntheticExternalProvider, SyntheticIdentity,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    num::NonZeroU32,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_PENDING: i64 = 128;
const MAX_TTL: Duration = Duration::from_secs(600);
const FORMAT: i64 = 1;
/// Small wall-clock corrections tolerated before waiting journeys are discarded.
const CLOCK_TOLERANCE_MS: i64 = 2_000;

/// Provider state that can be written down and read back after a restart.
pub trait DurableCheckpoint: Sized {
    fn encode(&self) -> Vec<u8>;
    /// Return `None` for bytes this version does not understand.
    fn decode(bytes: &[u8]) -> Option<Self>;
}

/// The pending-poll count used by [`forma::MockEid`].
impl DurableCheckpoint for u8 {
    fn encode(&self) -> Vec<u8> {
        vec![*self]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [value] => Some(*value),
            _ => None,
        }
    }
}

fn unavailable<E>(_: E) -> JourneyError {
    JourneyError::StateUnavailable
}

macro_rules! secret {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Eq, PartialEq)]
        pub struct $name([u8; 32]);

        impl $name {
            /// The value to keep server side. Treat it as a credential.
            pub fn to_secret(&self) -> String {
                self.0.iter().map(|byte| format!("{byte:02x}")).collect()
            }

            pub fn from_secret(value: &str) -> Option<Self> {
                if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let mut bytes = [0; 32];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
                }
                Some(Self(bytes))
            }

            fn random() -> Result<Self, JourneyError> {
                let mut bytes = [0; 32];
                File::open("/dev/urandom")
                    .and_then(|mut file| file.read_exact(&mut bytes))
                    .map_err(unavailable)?;
                Ok(Self(bytes))
            }

            fn digest(&self) -> Vec<u8> {
                Sha256::digest(self.0).to_vec()
            }
        }
    };
}

secret!(
    /// Ties a journey to the caller that started it, for example a server-side
    /// session. It is not a cookie or a network credential.
    DurableBinding
);
secret!(
    /// Continuation for one waiting journey. Each use replaces it.
    DurableTicket
);

impl DurableBinding {
    pub fn generate() -> Result<Self, JourneyError> {
        Self::random()
    }
}

pub enum DurableProgress {
    Waiting(DurableTicket),
    Completed(SyntheticIdentity),
}

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Handle to one SQLite file. Separate processes may open the same file.
#[derive(Clone)]
pub struct DurableStore {
    path: PathBuf,
    clock: Clock,
}

impl DurableStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JourneyError> {
        Self::open_with_clock(path, SystemTime::now)
    }

    /// Use a caller-controlled wall clock, for deterministic expiry tests. If
    /// the clock is seen more than two seconds behind an earlier reading, every
    /// waiting journey is discarded.
    pub fn open_with_clock(
        path: impl AsRef<Path>,
        clock: impl Fn() -> SystemTime + Send + Sync + 'static,
    ) -> Result<Self, JourneyError> {
        let path = path.as_ref().to_path_buf();
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let mode = fs::metadata(&path)
                    .map_err(unavailable)?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(JourneyError::StateUnavailable);
                }
            }
            Err(error) => return Err(unavailable(error)),
        }
        // An absolute path is never read as `:memory:` or a `file:` URI, so
        // SQLite opens the same file whose permissions were just checked.
        let path = fs::canonicalize(path).map_err(unavailable)?;
        let store = Self {
            path,
            clock: Arc::new(clock),
        };
        let mut db = store.connect()?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let format: i64 = tx
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(unavailable)?;
        match format {
            0 => tx
                .execute_batch(
                    "CREATE TABLE journeys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ticket BLOB UNIQUE,
                        binding BLOB NOT NULL,
                        client TEXT NOT NULL,
                        version INTEGER NOT NULL,
                        expires INTEGER NOT NULL,
                        checkpoint BLOB
                    );
                    CREATE TABLE clock (high_water INTEGER NOT NULL);
                    INSERT INTO clock VALUES (0);
                    PRAGMA user_version = 1;",
                )
                .map_err(unavailable)?,
            FORMAT => {}
            _ => return Err(JourneyError::IncompatibleVersion),
        }
        tx.commit().map_err(unavailable)?;
        Ok(store)
    }

    fn connect(&self) -> Result<Connection, JourneyError> {
        let db = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(unavailable)?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(unavailable)?;
        Ok(db)
    }

    /// Run `work` in one write transaction. The clock is read while holding the
    /// write lock, and a clock that has gone backwards fails closed.
    fn write<T>(
        &self,
        work: impl FnOnce(&Connection, i64) -> Result<Result<T, JourneyError>, rusqlite::Error>,
    ) -> Result<T, JourneyError> {
        let mut db = self.connect()?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        // Read after waiting for the lock, so a deadline cannot pass unnoticed.
        let wall = (self.clock)()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
            .ok_or(JourneyError::StateUnavailable)?;
        let seen: i64 = tx
            .query_row("SELECT high_water FROM clock", [], |row| row.get(0))
            .map_err(unavailable)?;
        // After a larger step back, elapsed time is unknown: discard everything.
        let now = if wall < seen.saturating_sub(CLOCK_TOLERANCE_MS) {
            tx.execute("DELETE FROM journeys", [])
                .map_err(unavailable)?;
            wall
        } else {
            wall.max(seen)
        };
        tx.execute("UPDATE clock SET high_water = ?1", [now])
            .map_err(unavailable)?;
        let outcome = work(&tx, now).map_err(unavailable)?;
        // Commit rejections too, so expiry cleanup and the clock are kept.
        tx.commit().map_err(unavailable)?;
        outcome
    }
}

struct Claimed {
    id: i64,
    expires: i64,
    checkpoint: Vec<u8>,
}

/// Start, resume and cancel a synthetic external sign-in whose waiting state
/// lives in a [`DurableStore`].
pub struct DurableJourney<P> {
    provider: P,
    client: LocalClient,
    version: NonZeroU32,
    ttl: Duration,
    store: DurableStore,
}

impl<P> DurableJourney<P>
where
    P: SyntheticExternalProvider,
    P::Checkpoint: DurableCheckpoint,
{
    pub fn new(
        provider: P,
        client: LocalClient,
        version: NonZeroU32,
        ttl: Duration,
        store: DurableStore,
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

    /// Everything a resumed journey must still match about its client.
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
        // Reserve capacity before calling the provider.
        let slot = self.store.write(|db, now| {
            db.execute("DELETE FROM journeys WHERE expires <= ?1", [now])?;
            let pending: i64 =
                db.query_row("SELECT COUNT(*) FROM journeys", [], |row| row.get(0))?;
            if pending >= MAX_PENDING {
                return Ok(Err(JourneyError::Capacity));
            }
            let expires = now.saturating_add(ttl);
            db.execute(
                "INSERT INTO journeys (binding, client, version, expires) VALUES (?1, ?2, ?3, ?4)",
                params![
                    binding.digest(),
                    self.client_key(),
                    self.version.get(),
                    expires
                ],
            )?;
            Ok(Ok(Claimed {
                id: db.last_insert_rowid(),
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
                self.store.write(|db, now| {
                    let removed = db.execute(
                        "DELETE FROM journeys WHERE id = ?1 AND expires > ?2",
                        params![claimed.id, now],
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
        self.store.write(|db, now| {
            let row = db
                .query_row(
                    "SELECT id, binding, client, version, expires, checkpoint
                     FROM journeys WHERE ticket = ?1",
                    [ticket.digest()],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, u32>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, Vec<u8>>(5)?,
                        ))
                    },
                )
                .optional()?;
            let Some((id, bound, client, version, expires, checkpoint)) = row else {
                return Ok(Err(JourneyError::UnknownCheckpoint));
            };
            if bound != binding.digest() || client != self.client_key() {
                return Ok(Err(JourneyError::BindingMismatch));
            }
            if expires <= now {
                db.execute("DELETE FROM journeys WHERE id = ?1", [id])?;
                return Ok(Err(JourneyError::Expired));
            }
            if version != self.version.get() {
                return Ok(Err(JourneyError::IncompatibleVersion));
            }
            db.execute("UPDATE journeys SET ticket = NULL WHERE id = ?1", [id])?;
            Ok(Ok(Claimed {
                id,
                expires,
                checkpoint,
            }))
        })
    }

    fn park(
        &self,
        claimed: &Claimed,
        checkpoint: &P::Checkpoint,
    ) -> Result<DurableTicket, JourneyError> {
        let ticket = DurableTicket::random()?;
        let bytes = checkpoint.encode();
        self.store.write(|db, now| {
            if claimed.expires <= now {
                db.execute("DELETE FROM journeys WHERE id = ?1", [claimed.id])?;
                return Ok(Err(JourneyError::Expired));
            }
            let updated = db.execute(
                "UPDATE journeys SET ticket = ?1, checkpoint = ?2 WHERE id = ?3",
                params![ticket.digest(), bytes, claimed.id],
            )?;
            Ok((updated == 1)
                .then_some(())
                .ok_or(JourneyError::UnknownCheckpoint))
        })?;
        Ok(ticket)
    }

    fn remove(&self, id: i64) -> Result<(), JourneyError> {
        self.store.write(|db, _| {
            db.execute("DELETE FROM journeys WHERE id = ?1", [id])?;
            Ok(Ok(()))
        })
    }
}
