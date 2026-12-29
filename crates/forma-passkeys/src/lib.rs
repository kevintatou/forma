//! Passkey registration and sign-in on top of `webauthn-rs`. Forma writes no
//! cryptography here; this crate adds the account rules:
//!
//! - A passkey is added only for an account verified in the last five minutes,
//!   or with a single-use invitation.
//! - A passkey belongs to exactly one account.
//! - Challenges are single use, expire, and are tied to the browser session
//!   that started them.
//! - User verification (PIN or biometrics) is required. Attestation is not.
//!
//! **Experimental.** Passkeys and challenges are held in memory, so a restart
//! forgets them. Starting a sign-in for a named account reveals whether that
//! account has a passkey: rate limit the endpoint that calls it.

use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, Url, Uuid, Webauthn, WebauthnBuilder,
};

pub use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

/// How long a challenge or invitation can be used.
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// How old a verification may be when adding or removing a passkey.
const RECENT: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 1024;
const MAX_INVITATIONS: usize = 128;
const MAX_ACCOUNTS: usize = 10_000;
const MAX_PER_ACCOUNT: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyError {
    /// The relying party ID or origin cannot be used.
    Configuration,
    /// The request was refused. Deliberately says no more.
    Rejected,
    /// The account must be verified again first.
    ReauthenticationRequired,
    /// Too many challenges, invitations, accounts or passkeys.
    Full,
    Unavailable,
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "passkey configuration is invalid",
            Self::Rejected => "passkey request refused",
            Self::ReauthenticationRequired => "verify the account again first",
            Self::Full => "passkey limit reached",
            Self::Unavailable => "passkeys are unavailable",
        })
    }
}

impl std::error::Error for PasskeyError {}

fn rejected<E>(_: E) -> PasskeyError {
    PasskeyError::Rejected
}

fn random() -> Result<[u8; 32], PasskeyError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| PasskeyError::Unavailable)?;
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The browser session a ceremony belongs to. Pass the same secret session
/// value (for example an HTTP-only cookie) when starting and finishing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Session([u8; 32]);

impl Session {
    pub fn new(secret: &[u8]) -> Self {
        Self(digest(secret))
    }
}

/// Secret handle to one started ceremony. Keep it server side or in the same
/// browser session.
pub struct Ticket([u8; 32]);

/// Single-use permission to add one passkey to one account.
pub struct Invitation([u8; 32]);

impl Invitation {
    /// The secret to put in the invitation link. Do not log it.
    pub fn secret(&self) -> [u8; 32] {
        self.0
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self(secret)
    }
}

/// Proof that an account was verified, in one browser session, at a moment in
/// time.
pub struct Verification {
    account: String,
    session: Session,
    at: Instant,
    /// The passkey used, so that removing it also ends this proof.
    credential: Option<Vec<u8>>,
}

impl Verification {
    pub fn account(&self) -> &str {
        &self.account
    }
}

/// Opaque reference to one stored passkey, for listing and removal.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyRef([u8; 32]);

macro_rules! redacted {
    ($($type:ident),+) => {$(
        impl fmt::Debug for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($type), "([redacted])"))
            }
        }
    )+};
}
redacted!(Session, Ticket, Invitation, Verification, PasskeyRef);

enum Ceremony {
    Register {
        account: String,
        state: Box<PasskeyRegistration>,
    },
    SignIn {
        account: String,
        state: Box<PasskeyAuthentication>,
    },
}

struct Pending {
    session: Session,
    expires: Instant,
    ceremony: Ceremony,
}

struct Account {
    handle: Uuid,
    passkeys: Vec<Passkey>,
}

#[derive(Default)]
struct State {
    accounts: HashMap<String, Account>,
    pending: HashMap<[u8; 32], Pending>,
    invitations: HashMap<[u8; 32], (String, Instant)>,
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

pub struct Passkeys {
    webauthn: Webauthn,
    state: Mutex<State>,
    clock: Clock,
}

impl Passkeys {
    /// `rp_id` is the site's domain and `origin` the exact page origin, for
    /// example `localhost` and `http://localhost:3000`. Plain HTTP is accepted
    /// for `localhost` only.
    pub fn new(rp_id: &str, origin: &str) -> Result<Self, PasskeyError> {
        Self::with_clock(rp_id, origin, Instant::now)
    }

    /// Use a caller-controlled clock, for expiry tests.
    pub fn with_clock(
        rp_id: &str,
        origin: &str,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Self, PasskeyError> {
        let origin = Url::parse(origin).map_err(|_| PasskeyError::Configuration)?;
        let local = origin.host_str() == Some("localhost");
        if origin.scheme() != "https" && !(local && origin.scheme() == "http") {
            return Err(PasskeyError::Configuration);
        }
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .and_then(WebauthnBuilder::build)
            .map_err(|_| PasskeyError::Configuration)?;
        Ok(Self {
            webauthn,
            state: Mutex::new(State::default()),
            clock: Arc::new(clock),
        })
    }

    fn lock(&self) -> Result<(MutexGuard<'_, State>, Instant), PasskeyError> {
        let mut state = self.state.lock().map_err(|_| PasskeyError::Unavailable)?;
        let now = (self.clock)();
        state.pending.retain(|_, pending| now < pending.expires);
        state.invitations.retain(|_, (_, expires)| now < *expires);
        Ok((state, now))
    }

    /// Record that the application itself has just verified this account, for
    /// example through its login provider. Never call this with an account
    /// name taken from a request.
    pub fn verified_by_application(&self, session: Session, account: &str) -> Verification {
        Verification {
            account: account.into(),
            session,
            at: (self.clock)(),
            credential: None,
        }
    }

    /// Create an invitation for an account that cannot verify itself yet. The
    /// application decides who may call this.
    pub fn invite(&self, account: &str) -> Result<Invitation, PasskeyError> {
        let secret = random()?;
        let (mut state, now) = self.lock()?;
        if state.invitations.len() >= MAX_INVITATIONS {
            return Err(PasskeyError::Full);
        }
        state
            .invitations
            .insert(digest(&secret), (account.into(), now + CEREMONY_TTL));
        Ok(Invitation(secret))
    }

    fn check_recent(
        state: &State,
        now: Instant,
        session: Session,
        verification: &Verification,
    ) -> Result<(), PasskeyError> {
        let removed = verification.credential.as_ref().is_some_and(|used| {
            !state.accounts.get(&verification.account).is_some_and(|a| {
                a.passkeys
                    .iter()
                    .any(|p| p.cred_id().as_slice() == used.as_slice())
            })
        });
        if removed
            || verification.session != session
            || now.saturating_duration_since(verification.at) >= RECENT
        {
            return Err(PasskeyError::ReauthenticationRequired);
        }
        Ok(())
    }

    /// Start adding a passkey to the verified account.
    pub fn start_registration(
        &self,
        session: Session,
        verification: &Verification,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        let (mut state, now) = self.lock()?;
        Self::check_recent(&state, now, session, verification)?;
        self.begin_registration(&mut state, now, session, &verification.account)
    }

    /// Start adding a passkey with an invitation. The invitation is used up
    /// even if the registration is never finished.
    pub fn start_invited_registration(
        &self,
        session: Session,
        invitation: Invitation,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        let (mut state, now) = self.lock()?;
        // Checked first, so that a busy moment does not use up the invitation.
        make_room(&mut state, session, false)?;
        let (account, _) = state
            .invitations
            .remove(&digest(&invitation.0))
            .ok_or(PasskeyError::Rejected)?;
        self.begin_registration(&mut state, now, session, &account)
    }

    fn begin_registration(
        &self,
        state: &mut State,
        now: Instant,
        session: Session,
        account: &str,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        if !state.accounts.contains_key(account) && state.accounts.len() >= MAX_ACCOUNTS {
            return Err(PasskeyError::Full);
        }
        let handle = match state.accounts.get(account) {
            Some(a) => a.handle,
            None => {
                let mut bytes = [0; 16];
                bytes.copy_from_slice(&random()?[..16]);
                Uuid::from_bytes(bytes)
            }
        };
        let existing = state.accounts.get(account);
        let exclude = existing.map(|a| a.passkeys.iter().map(|p| p.cred_id().clone()).collect());
        let (challenge, registration) = self
            .webauthn
            .start_passkey_registration(handle, account, account, exclude)
            .map_err(rejected)?;
        let ticket = insert(
            state,
            Pending {
                session,
                expires: now + CEREMONY_TTL,
                ceremony: Ceremony::Register {
                    account: account.into(),
                    state: Box::new(registration),
                },
            },
        )?;
        state.accounts.entry(account.into()).or_insert(Account {
            handle,
            passkeys: Vec::new(),
        });
        Ok((ticket, challenge))
    }

    pub fn finish_registration(
        &self,
        session: Session,
        ticket: Ticket,
        response: &RegisterPublicKeyCredential,
    ) -> Result<(), PasskeyError> {
        let (mut state, _) = self.lock()?;
        let Ceremony::Register {
            account,
            state: registration,
        } = take(&mut state, session, ticket)?
        else {
            return Err(PasskeyError::Rejected);
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &registration)
            .map_err(rejected)?;
        if state
            .accounts
            .values()
            .any(|a| a.passkeys.iter().any(|p| p.cred_id() == passkey.cred_id()))
        {
            return Err(PasskeyError::Rejected);
        }
        let account = state
            .accounts
            .get_mut(&account)
            .ok_or(PasskeyError::Rejected)?;
        if account.passkeys.len() >= MAX_PER_ACCOUNT {
            return Err(PasskeyError::Full);
        }
        account.passkeys.push(passkey);
        Ok(())
    }

    pub fn start_sign_in(
        &self,
        session: Session,
        account: &str,
    ) -> Result<(Ticket, RequestChallengeResponse), PasskeyError> {
        let (mut state, now) = self.lock()?;
        let passkeys = state
            .accounts
            .get(account)
            .map(|a| a.passkeys.as_slice())
            .filter(|p| !p.is_empty())
            .ok_or(PasskeyError::Rejected)?;
        let (challenge, authentication) = self
            .webauthn
            .start_passkey_authentication(passkeys)
            .map_err(rejected)?;
        let ticket = insert(
            &mut state,
            Pending {
                session,
                expires: now + CEREMONY_TTL,
                ceremony: Ceremony::SignIn {
                    account: account.into(),
                    state: Box::new(authentication),
                },
            },
        )?;
        Ok((ticket, challenge))
    }

    pub fn finish_sign_in(
        &self,
        session: Session,
        ticket: Ticket,
        response: &PublicKeyCredential,
    ) -> Result<Verification, PasskeyError> {
        let (mut state, now) = self.lock()?;
        let Ceremony::SignIn {
            account: name,
            state: authentication,
        } = take(&mut state, session, ticket)?
        else {
            return Err(PasskeyError::Rejected);
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(response, &authentication)
            .map_err(rejected)?;
        let account = state
            .accounts
            .get_mut(&name)
            .ok_or(PasskeyError::Rejected)?;
        if let Some(handle) = response.get_user_unique_id()
            && handle != account.handle.as_bytes()
        {
            return Err(PasskeyError::Rejected);
        }
        // The passkey may have been removed since this ceremony started.
        let passkey = account
            .passkeys
            .iter_mut()
            .find(|p| p.cred_id() == result.cred_id())
            .ok_or(PasskeyError::Rejected)?;
        passkey.update_credential(&result);
        Ok(Verification {
            account: name,
            session,
            at: now,
            credential: Some(result.cred_id().to_vec()),
        })
    }

    pub fn passkeys(
        &self,
        session: Session,
        verification: &Verification,
    ) -> Result<Vec<PasskeyRef>, PasskeyError> {
        let (state, now) = self.lock()?;
        Self::check_recent(&state, now, session, verification)?;
        Ok(state
            .accounts
            .get(&verification.account)
            .map(|a| {
                a.passkeys
                    .iter()
                    .map(|p| PasskeyRef(digest(p.cred_id())))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Remove one of the verified account's passkeys. Removing the last one
    /// leaves the account with no passkey sign-in; this crate offers no weaker
    /// method in its place.
    pub fn remove(
        &self,
        session: Session,
        verification: &Verification,
        passkey: &PasskeyRef,
    ) -> Result<(), PasskeyError> {
        let (mut state, now) = self.lock()?;
        Self::check_recent(&state, now, session, verification)?;
        let account = state
            .accounts
            .get_mut(&verification.account)
            .ok_or(PasskeyError::Rejected)?;
        let before = account.passkeys.len();
        account
            .passkeys
            .retain(|p| digest(p.cred_id()) != passkey.0);
        if account.passkeys.len() == before {
            return Err(PasskeyError::Rejected);
        }
        // Registrations started before the removal must be started again.
        state.pending.retain(|_, p| {
            !matches!(&p.ceremony, Ceremony::Register { account, .. } if *account == verification.account)
        });
        state
            .invitations
            .retain(|_, (account, _)| *account != verification.account);
        Ok(())
    }
}

/// A session has one ceremony of each kind: starting again replaces it.
/// Sign-ins, which anyone can start, have their own limit so that they cannot
/// crowd out registrations.
fn make_room(state: &mut State, session: Session, sign_in: bool) -> Result<(), PasskeyError> {
    let same_kind = |p: &Pending| matches!(p.ceremony, Ceremony::SignIn { .. }) == sign_in;
    state
        .pending
        .retain(|_, p| p.session != session || !same_kind(p));
    if state.pending.values().filter(|p| same_kind(p)).count() >= MAX_PENDING {
        return Err(PasskeyError::Full);
    }
    Ok(())
}

fn insert(state: &mut State, pending: Pending) -> Result<Ticket, PasskeyError> {
    let sign_in = matches!(pending.ceremony, Ceremony::SignIn { .. });
    make_room(state, pending.session, sign_in)?;
    let secret = random()?;
    state.pending.insert(digest(&secret), pending);
    Ok(Ticket(secret))
}

/// Challenges are single use: whatever happens next, this one is gone. A wrong
/// session does not use it up.
fn take(state: &mut State, session: Session, ticket: Ticket) -> Result<Ceremony, PasskeyError> {
    let key = digest(&ticket.0);
    if state.pending.get(&key).is_none_or(|p| p.session != session) {
        return Err(PasskeyError::Rejected);
    }
    state
        .pending
        .remove(&key)
        .map(|p| p.ceremony)
        .ok_or(PasskeyError::Rejected)
}
