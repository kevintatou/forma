//! Refresh token families for the engine's refresh grant. The engine rotates
//! tokens; this store adds what it lacks: a reused token ends its family, a
//! family has a fixed deadline, and access is checked again on every refresh.
//! In memory.

use async_trait::async_trait;
use authkestra_engine::store::StoreError;
use authkestra_op::refresh::{RefreshToken, RefreshTokenStore};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// A family ends this long after sign-in, however often it was refreshed.
pub(crate) const FAMILY_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_TOKENS: usize = 10_000;

/// Asked on every refresh whether the subject still has access.
pub type AccessCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

struct Entry {
    record: RefreshToken,
    family: u64,
    deadline: Instant,
    used: bool,
}

#[derive(Default)]
struct State {
    tokens: HashMap<String, Entry>,
    families: u64,
    /// The family just consumed: the next stored token is its successor.
    rotating: Option<(u64, Instant)>,
}

impl State {
    fn end(&mut self, family: u64) {
        self.tokens.retain(|_, entry| entry.family != family);
    }
}

#[derive(Clone)]
pub(crate) struct Families {
    state: Arc<Mutex<State>>,
    still_allowed: AccessCheck,
}

impl Families {
    pub(crate) fn new(still_allowed: AccessCheck) -> Self {
        Self {
            state: Arc::default(),
            still_allowed,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.state
            .lock()
            .map_err(|_| StoreError::Internal("refresh state unavailable".into()))
    }

    /// Call before each token request, so that a request which failed half way
    /// cannot hand its family to the next sign-in.
    pub(crate) fn begin_request(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.rotating = None;
        }
    }

    pub(crate) fn revoke_subject(&self, subject: &str) {
        if let Ok(mut state) = self.state.lock() {
            state
                .tokens
                .retain(|_, entry| entry.record.identity.external_id != subject);
        }
    }

    #[cfg(test)]
    pub(crate) fn expire_all(&self) {
        let now = Instant::now();
        for entry in self.state.lock().unwrap().tokens.values_mut() {
            entry.deadline = now;
        }
    }
}

#[async_trait]
impl RefreshTokenStore for Families {
    async fn store_token(&mut self, token: RefreshToken) -> Result<(), StoreError> {
        let mut state = self.lock()?;
        let now = Instant::now();
        state.tokens.retain(|_, entry| now < entry.deadline);
        if state.tokens.len() >= MAX_TOKENS {
            return Err(StoreError::Internal("refresh token limit reached".into()));
        }
        let (family, deadline) = match state.rotating.take() {
            Some(successor) => successor,
            None => {
                state.families += 1;
                (state.families, now + FAMILY_LIFETIME)
            }
        };
        state.tokens.insert(
            token.token.clone(),
            Entry {
                record: token,
                family,
                deadline,
                used: false,
            },
        );
        Ok(())
    }

    /// Used tokens are returned too, so that the engine goes on to consume
    /// them and reuse is noticed. A wrong client is refused before that.
    async fn get_token(&mut self, token: &str) -> Result<Option<RefreshToken>, StoreError> {
        Ok(self
            .lock()?
            .tokens
            .get(token)
            .map(|entry| entry.record.clone()))
    }

    async fn revoke_token(&mut self, token: &str) -> Result<(), StoreError> {
        let mut state = self.lock()?;
        if let Some(family) = state.tokens.get(token).map(|entry| entry.family) {
            state.end(family);
        }
        Ok(())
    }

    async fn consume_token(&mut self, token: &str) -> Result<Option<RefreshToken>, StoreError> {
        let Some((record, family, deadline, used)) = self
            .lock()?
            .tokens
            .get(token)
            .map(|e| (e.record.clone(), e.family, e.deadline, e.used))
        else {
            return Ok(None);
        };
        // The application's check runs without this lock held.
        let refused = used
            || Instant::now() >= deadline
            || !(self.still_allowed)(&record.identity.external_id);
        let mut state = self.lock()?;
        if refused {
            state.end(family);
            return Ok(None);
        }
        // It may have been revoked while the check ran.
        let Some(entry) = state.tokens.get_mut(token).filter(|entry| !entry.used) else {
            state.end(family);
            return Ok(None);
        };
        entry.used = true;
        state.rotating = Some((family, deadline));
        Ok(Some(record))
    }
}
