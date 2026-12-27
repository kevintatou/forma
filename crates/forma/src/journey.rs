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

/// Controllable time for deterministic journey tests. Starts at real
/// monotonic time and can only be moved forward, so it can expire a checkpoint
/// early but never extend its lifetime. Clones share the same offset.
#[derive(Clone, Default)]
pub struct SyntheticClock(Arc<Mutex<Duration>>);

impl SyntheticClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// Move time forward for every store using this clock.
    pub fn advance(&self, by: Duration) {
        let mut offset = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *offset = offset.saturating_add(by);
    }

    fn now(&self) -> Instant {
        let offset = *self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // An unrepresentable offset saturates far in the future, never back.
        now.checked_add(offset)
            .or_else(|| now.checked_add(Duration::from_secs(u32::MAX.into())))
            .unwrap_or(now)
    }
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
    in_flight: usize,
    records: BTreeMap<u64, Record<C>>,
}

/// In-memory state store shared by compatible runtime instances. No
/// process restart, transport credential, or distributed storage guarantee.
pub struct SyntheticJourneyStore<C> {
    owner: Arc<()>,
    entries: Arc<Mutex<Entries<C>>>,
    clock: SyntheticClock,
}

impl<C> Clone for SyntheticJourneyStore<C> {
    fn clone(&self) -> Self {
        Self {
            owner: self.owner.clone(),
            entries: self.entries.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<C> Default for SyntheticJourneyStore<C> {
    fn default() -> Self {
        Self {
            owner: Arc::new(()),
            entries: Arc::new(Mutex::new(Entries {
                next: 0,
                in_flight: 0,
                records: BTreeMap::new(),
            })),
            clock: SyntheticClock::new(),
        }
    }
}

impl<C> SyntheticJourneyStore<C> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a caller-controlled clock, for deterministic expiry tests.
    pub fn with_clock(clock: SyntheticClock) -> Self {
        Self {
            clock,
            ..Self::default()
        }
    }

    // Reserve capacity before invoking application code. The guard releases
    // the slot on all exits, including cancellation of an async future.
    fn reserve(&self) -> Result<Reservation<C>, JourneyError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| JourneyError::StateUnavailable)?;
        let now = self.clock.now();
        entries.records.retain(|_, record| record.expires > now);
        if entries.records.len() + entries.in_flight >= MAX_PENDING {
            return Err(JourneyError::Capacity);
        }
        entries.in_flight += 1;
        Ok(Reservation {
            store: self.clone(),
            active: true,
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
    ) -> Result<(Record<C>, Reservation<C>), JourneyError> {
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
        if record.expires <= self.clock.now() {
            entries.records.remove(&ticket.id);
            return Err(JourneyError::Expired);
        }
        if record.version != version {
            return Err(JourneyError::IncompatibleVersion);
        }
        let record = entries
            .records
            .remove(&ticket.id)
            .ok_or(JourneyError::UnknownCheckpoint)?;
        // Transfer the pending slot to the in-flight provider invocation
        // atomically; another start cannot steal capacity during a poll.
        entries.in_flight += 1;
        Ok((
            record,
            Reservation {
                store: self.clone(),
                active: true,
            },
        ))
    }
}

struct Reservation<C> {
    store: SyntheticJourneyStore<C>,
    active: bool,
}

impl<C> Reservation<C> {
    fn put(mut self, record: Record<C>) -> Result<JourneyTicket, JourneyError> {
        let mut entries = self
            .store
            .entries
            .lock()
            .map_err(|_| JourneyError::StateUnavailable)?;
        if record.expires <= self.store.clock.now() {
            return Err(JourneyError::Expired);
        }
        let id = entries.next;
        entries.next = id.checked_add(1).ok_or(JourneyError::StateUnavailable)?;
        entries.records.insert(id, record);
        entries.in_flight -= 1;
        self.active = false;
        Ok(JourneyTicket {
            store: self.store.owner.clone(),
            id,
        })
    }
}

impl<C> Drop for Reservation<C> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut entries) = self.store.entries.lock() {
            entries.in_flight -= 1;
        }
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
        let expires = self
            .store
            .clock
            .now()
            .checked_add(self.ttl)
            .ok_or(JourneyError::InvalidTimeout)?;
        let slot = self.store.reserve()?;
        let checkpoint = self.provider.begin(&self.client).await?;
        slot.put(Record {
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
        let (mut record, slot) = self
            .store
            .take(ticket, binding, &self.client, self.version)?;
        let result = self
            .provider
            .poll(&self.client, &mut record.checkpoint)
            .await?;
        if record.expires <= self.store.clock.now() {
            return Err(JourneyError::Expired);
        }
        match result {
            ProviderProgress::Waiting => Ok(JourneyProgress::Waiting(slot.put(record)?)),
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
        drop(
            self.store
                .take(ticket, binding, &self.client, self.version)?,
        );
        Ok(())
    }
}
