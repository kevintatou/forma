//! In-process, synthetic authentication checkpoints. No HTTP session, real
//! identity, cryptography, or durable persistence is implemented here.

use crate::{LocalClient, SyntheticIdentity};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    future::Future,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_PENDING: usize = 128;
const MAX_TTL: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JourneyError {
    InvalidTimeout,
    UnknownCheckpoint,
    BindingMismatch,
    IncompatibleVersion,
    Expired,
    Capacity,
    StateUnavailable,
    ProviderDenied,
    ProviderFailure,
}

impl fmt::Display for JourneyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidTimeout => "invalid synthetic journey timeout",
            Self::UnknownCheckpoint => "checkpoint unavailable",
            Self::BindingMismatch => "checkpoint binding mismatch",
            Self::IncompatibleVersion => "checkpoint flow version mismatch",
            Self::Expired => "checkpoint expired",
            Self::Capacity => "checkpoint store capacity exhausted",
            Self::StateUnavailable => "checkpoint state unavailable",
            Self::ProviderDenied => "synthetic provider denied authentication",
            Self::ProviderFailure => "synthetic provider failed",
        })
    }
}

impl Error for JourneyError {}

/// An opaque, process-local stand-in for a server-owned transaction binding.
/// It is not a cookie, session identifier or network authentication credential.
#[derive(Clone, Default)]
pub struct JourneyBinding(Arc<()>);

impl JourneyBinding {
    pub fn new() -> Self {
        Self::default()
    }
}

/// A process-local continuation capability. It cannot be serialized or
/// constructed by an external caller. Clones do not permit duplicate resume.
#[derive(Clone)]
pub struct JourneyTicket {
    store: Arc<()>,
    id: u64,
}

pub enum JourneyProgress {
    Waiting(JourneyTicket),
    Completed(SyntheticIdentity),
}

/// Trusted synthetic provider's result. The caller cannot supply a subject
/// to the runtime's resume operation.
pub enum ProviderProgress {
    Waiting,
    Completed(SyntheticIdentity),
}

/// Application-owned mock external authentication, without engine types.
/// Checkpoint data is server-side and never returned to the calling client.
pub trait SyntheticExternalProvider: Send + Sync {
    type Checkpoint: Send;

    fn begin(
        &self,
        client: &LocalClient,
    ) -> impl Future<Output = Result<Self::Checkpoint, JourneyError>> + Send;

    fn poll(
        &self,
        client: &LocalClient,
        checkpoint: &mut Self::Checkpoint,
    ) -> impl Future<Output = Result<ProviderProgress, JourneyError>> + Send;
}

struct Record<C> {
    binding: JourneyBinding,
    client: LocalClient,
    version: NonZeroU32,
    expires: Instant,
    checkpoint: C,
}

struct Entries<C> {
    next: u64,
    records: BTreeMap<u64, Record<C>>,
}

/// In-memory state store shared by compatible runtime instances. No
/// process restart, transport credential, or distributed storage guarantee.
pub struct SyntheticJourneyStore<C> {
    owner: Arc<()>,
    entries: Arc<Mutex<Entries<C>>>,
}

impl<C> Clone for SyntheticJourneyStore<C> {
    fn clone(&self) -> Self {
        Self {
            owner: self.owner.clone(),
            entries: self.entries.clone(),
        }
    }
}

impl<C> Default for SyntheticJourneyStore<C> {
    fn default() -> Self {
        Self {
            owner: Arc::new(()),
            entries: Arc::new(Mutex::new(Entries {
                next: 0,
                records: BTreeMap::new(),
            })),
        }
    }
}

impl<C> SyntheticJourneyStore<C> {
    pub fn new() -> Self {
        Self::default()
    }

    fn put(&self, record: Record<C>) -> Result<JourneyTicket, JourneyError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| JourneyError::StateUnavailable)?;
        let now = Instant::now();
        if record.expires <= now {
            return Err(JourneyError::Expired);
        }
        entries.records.retain(|_, record| record.expires > now);
        if entries.records.len() >= MAX_PENDING {
            return Err(JourneyError::Capacity);
        }
        let id = entries.next;
        entries.next = id.checked_add(1).ok_or(JourneyError::StateUnavailable)?;
        entries.records.insert(id, record);
        Ok(JourneyTicket {
            store: self.owner.clone(),
            id,
        })
    }

    // Validate and atomically take the checkpoint under one lock. No lock is
    // held across provider code or await. A failed/incomplete attempt cannot
    // restore the same ticket; only a new ticket can represent pending state.
    fn take(
        &self,
        ticket: &JourneyTicket,
        binding: &JourneyBinding,
        client: &LocalClient,
        version: NonZeroU32,
    ) -> Result<Record<C>, JourneyError> {
        if !Arc::ptr_eq(&self.owner, &ticket.store) {
            return Err(JourneyError::UnknownCheckpoint);
        }
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| JourneyError::StateUnavailable)?;
        let record = entries
            .records
            .get(&ticket.id)
            .ok_or(JourneyError::UnknownCheckpoint)?;
        if !Arc::ptr_eq(&record.binding.0, &binding.0) || &record.client != client {
            return Err(JourneyError::BindingMismatch);
        }
        if record.expires <= Instant::now() {
            entries.records.remove(&ticket.id);
            return Err(JourneyError::Expired);
        }
        if record.version != version {
            return Err(JourneyError::IncompatibleVersion);
        }
        entries
            .records
            .remove(&ticket.id)
            .ok_or(JourneyError::UnknownCheckpoint)
    }
}

/// Explicit start/pause/resume of a synthetic external provider. The
/// developer supplies a code-owned, registered client and flow version.
/// Not an OAuth grant, production authenticator or HTTP session manager.
pub struct SyntheticJourney<P: SyntheticExternalProvider> {
    provider: P,
    client: LocalClient,
    version: NonZeroU32,
    ttl: Duration,
    store: SyntheticJourneyStore<P::Checkpoint>,
}

impl<P: SyntheticExternalProvider> SyntheticJourney<P> {
    pub fn new(
        provider: P,
        client: LocalClient,
        version: NonZeroU32,
        ttl: Duration,
        store: SyntheticJourneyStore<P::Checkpoint>,
    ) -> Result<Self, JourneyError> {
        if ttl.is_zero() || ttl > MAX_TTL {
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

    /// The initial wait is represented by one typed, server-side checkpoint.
    pub async fn start(&self, binding: &JourneyBinding) -> Result<JourneyTicket, JourneyError> {
        let expires = Instant::now()
            .checked_add(self.ttl)
            .ok_or(JourneyError::InvalidTimeout)?;
        let checkpoint = self.provider.begin(&self.client).await?;
        self.store.put(Record {
            binding: binding.clone(),
            client: self.client.clone(),
            version: self.version,
            expires,
            checkpoint,
        })
    }

    /// One attempt consumes the old capability before calling the provider.
    /// Pending results receive a new capability with the original expiry.
    /// Dropped or failed attempts require starting over; never issue identity.
    pub async fn resume(
        &self,
        ticket: &JourneyTicket,
        binding: &JourneyBinding,
    ) -> Result<JourneyProgress, JourneyError> {
        let mut record = self
            .store
            .take(ticket, binding, &self.client, self.version)?;
        let result = self
            .provider
            .poll(&self.client, &mut record.checkpoint)
            .await?;
        if record.expires <= Instant::now() {
            return Err(JourneyError::Expired);
        }
        match result {
            ProviderProgress::Waiting => Ok(JourneyProgress::Waiting(self.store.put(record)?)),
            ProviderProgress::Completed(identity) => Ok(JourneyProgress::Completed(identity)),
        }
    }

    /// Cancel an outstanding local checkpoint. This is not a remote provider
    /// cancellation protocol and cannot cancel an already in-flight attempt.
    pub fn cancel(
        &self,
        ticket: &JourneyTicket,
        binding: &JourneyBinding,
    ) -> Result<(), JourneyError> {
        self.store
            .take(ticket, binding, &self.client, self.version)?;
        Ok(())
    }
}
