//! Passkey registration and sign-in on top of `webauthn-rs`. Forma writes no
//! cryptography here; this crate adds the account rules:
//!
//! - A passkey is added only for an account verified in the last five minutes,
//!   for a new account, or through recovery.
//! - Recovery is a saved single-use code or an invitation the application
//!   issues after verifying the person. It needs [`Passkeys::on_recovery`].
//! - A passkey belongs to exactly one account.
//! - Challenges are single use, expire, and are tied to the browser session
//!   that started them.
//! - User verification (PIN or biometrics) is required. Attestation is not.
//!
//! **Experimental.** With [`Passkeys::persistent`], passkeys are kept in a local
//! SQLite file, as are invitations; challenges are always in memory. Starting
//! a sign-in for a named account reveals whether that
//! account has a passkey: rate limit the endpoint that calls it.

mod recovery;
mod store;

pub use recovery::{NotHandled, RecoveryCodes, RecoveryEvent, RecoveryMethod, RecoveryStage};

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};
use webauthn_rs::prelude::{
    PasskeyAuthentication, PasskeyRegistration, Url, Uuid, Webauthn, WebauthnBuilder,
};

pub use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

/// How long a challenge can be used.
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// How old a verification may be when adding or removing a passkey.
const RECENT: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 1024;
/// How long an invitation can be used: long enough to arrive by email.
const INVITATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_INVITATIONS: i64 = 1_000;
const MAX_ACCOUNTS: i64 = 10_000;
const MAX_PER_ACCOUNT: i64 = 10;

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
    /// To end this proof if the account is recovered afterwards.
    wall: SystemTime,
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
        purpose: Purpose,
        /// The account's removal count when this started.
        epoch: i64,
        state: Box<PasskeyRegistration>,
    },
    SignIn {
        account: String,
        state: Box<PasskeyAuthentication>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Add one to an account the caller has verified.
    Add,
    /// Only valid while the account has no passkey.
    First,
    Recover(RecoveryMethod),
}

struct Pending {
    session: Session,
    expires: Instant,
    ceremony: Ceremony,
}

struct State {
    db: Connection,
    pending: HashMap<[u8; 32], Pending>,
}

type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

pub struct Passkeys {
    webauthn: Webauthn,
    state: Mutex<State>,
    clock: Clock,
    /// For invitations, which outlive the process.
    wall: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    handler: Option<recovery::Handler>,
}

impl Passkeys {
    /// `rp_id` is the site's domain and `origin` the exact page origin, for
    /// example `localhost` and `http://localhost:3000`. Plain HTTP is accepted
    /// for `localhost` only.
    pub fn new(rp_id: &str, origin: &str) -> Result<Self, PasskeyError> {
        Self::with_clock(rp_id, origin, Instant::now)
    }

    /// Keep passkeys in a local SQLite file, created readable by its owner
    /// only. The file is not encrypted or tamper evident: whoever can write it
    /// can add their own passkey to any account.
    pub fn persistent(
        rp_id: &str,
        origin: &str,
        path: impl AsRef<Path>,
    ) -> Result<Self, PasskeyError> {
        let db = store::open(path.as_ref())?;
        Self::build(rp_id, origin, db, Instant::now, SystemTime::now)
    }

    /// Use a caller-controlled clock, for expiry tests.
    pub fn with_clock(
        rp_id: &str,
        origin: &str,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Self, PasskeyError> {
        let (start, wall) = (clock(), SystemTime::now());
        let clock = Arc::new(clock);
        let moved = clock.clone();
        Self::build(
            rp_id,
            origin,
            store::memory()?,
            move || clock(),
            move || wall + moved().saturating_duration_since(start),
        )
    }

    fn build(
        rp_id: &str,
        origin: &str,
        db: Connection,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
        wall: impl Fn() -> SystemTime + Send + Sync + 'static,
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
            state: Mutex::new(State {
                db,
                pending: HashMap::new(),
            }),
            clock: Arc::new(clock),
            wall: Arc::new(wall),
            handler: None,
        })
    }

    fn lock(&self) -> Result<(MutexGuard<'_, State>, Instant), PasskeyError> {
        let mut state = self.state.lock().map_err(|_| PasskeyError::Unavailable)?;
        let now = (self.clock)();
        state.pending.retain(|_, pending| now < pending.expires);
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
            wall: (self.wall)(),
            credential: None,
        }
    }

    /// Create an invitation for the first passkey of an account. It works
    /// once, for 24 hours, and replaces any earlier one for the account.
    /// Refused if the account has a passkey: use [`Passkeys::invite_recovery`].
    /// Anyone holding it can add a passkey, so the application decides who may
    /// call this and must first be sure whom it is sending it to.
    pub fn invite(&self, account: &str) -> Result<Invitation, PasskeyError> {
        let (mut state, _) = self.lock()?;
        if !store::passkeys(&state.db, account)?.is_empty() {
            return Err(PasskeyError::Rejected);
        }
        self.create_invitation(&mut state, account, false)
    }

    fn create_invitation(
        &self,
        state: &mut State,
        account: &str,
        recovery: bool,
    ) -> Result<Invitation, PasskeyError> {
        let secret = random()?;
        store::invite(
            &mut state.db,
            account,
            &digest(&secret),
            recovery,
            (self.wall)(),
            INVITATION_TTL,
        )?;
        Ok(Invitation(secret))
    }

    fn check_recent(
        state: &State,
        now: Instant,
        session: Session,
        verification: &Verification,
    ) -> Result<(), PasskeyError> {
        let removed = match &verification.credential {
            Some(used) => !store::owns(&state.db, &verification.account, used)?,
            None => false,
        };
        if removed
            || store::recovered_since(&state.db, &verification.account, verification.wall)?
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
        self.begin_registration(
            &mut state,
            now,
            session,
            &verification.account,
            Purpose::Add,
        )
    }

    /// Start the first passkey of a new account, for open sign-up. Refused if
    /// the account already has a passkey, also when finishing, so it can never
    /// add to someone's account. The application decides whether sign-up is
    /// open and which names are allowed.
    pub fn start_signup(
        &self,
        session: Session,
        account: &str,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        let (mut state, now) = self.lock()?;
        // Recovery codes also mean the name is someone's.
        if !store::passkeys(&state.db, account)?.is_empty() || store::has_codes(&state.db, account)?
        {
            return Err(PasskeyError::Rejected);
        }
        self.begin_registration(&mut state, now, session, account, Purpose::First)
    }

    /// Start adding a passkey with an invitation. The invitation is used up
    /// even if the registration is never finished.
    pub fn start_invited_registration(
        &self,
        session: Session,
        invitation: Invitation,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        let (account, recovery) = {
            let (mut state, _) = self.lock()?;
            // Checked first, so that a busy moment does not use up the invitation.
            make_room(&mut state, session, false)?;
            let secret = digest(&invitation.0);
            // A recovery without a handler must not use the invitation up.
            if self.handler.is_none() && store::is_recovery(&state.db, &secret)? {
                return Err(PasskeyError::Configuration);
            }
            store::redeem(&mut state.db, &secret, (self.wall)())?
        };
        let purpose = if recovery {
            self.report(&account, RecoveryMethod::Operator, RecoveryStage::Started)?;
            Purpose::Recover(RecoveryMethod::Operator)
        } else {
            Purpose::First
        };
        let (mut state, now) = self.lock()?;
        self.begin_registration(&mut state, now, session, &account, purpose)
    }

    fn begin_registration(
        &self,
        state: &mut State,
        now: Instant,
        session: Session,
        account: &str,
        purpose: Purpose,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&random()?[..16]);
        let (handle, epoch) = store::account(&mut state.db, account, Uuid::from_bytes(bytes))?;
        let existing = store::passkeys(&state.db, account)?;
        let exclude =
            (!existing.is_empty()).then(|| existing.iter().map(|p| p.cred_id().clone()).collect());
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
                    purpose,
                    epoch,
                    state: Box::new(registration),
                },
            },
        )?;
        Ok((ticket, challenge))
    }

    pub fn finish_registration(
        &self,
        session: Session,
        ticket: Ticket,
        response: &RegisterPublicKeyCredential,
    ) -> Result<(), PasskeyError> {
        let ceremony = {
            let (mut state, _) = self.lock()?;
            take(&mut state, session, ticket)?
        };
        let Ceremony::Register {
            account,
            purpose,
            epoch,
            state: registration,
        } = ceremony
        else {
            return Err(PasskeyError::Rejected);
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &registration)
            .map_err(rejected)?;
        // Called without the lock, and before saving: if the application cannot
        // end its sessions, the account is not recovered.
        if let Purpose::Recover(method) = purpose {
            self.report(&account, method, RecoveryStage::Completing)?;
        }
        let (mut state, _) = self.lock()?;
        store::add(
            &mut state.db,
            &account,
            epoch,
            purpose,
            &passkey,
            (self.wall)(),
        )
    }

    pub fn start_sign_in(
        &self,
        session: Session,
        account: &str,
    ) -> Result<(Ticket, RequestChallengeResponse), PasskeyError> {
        let (mut state, now) = self.lock()?;
        let passkeys = store::passkeys(&state.db, account)?;
        if passkeys.is_empty() {
            return Err(PasskeyError::Rejected);
        }
        let (challenge, authentication) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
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
        let wall = (self.wall)();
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
        store::record_use(&mut state.db, &name, response.get_user_unique_id(), &result)?;
        Ok(Verification {
            account: name,
            session,
            at: now,
            wall,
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
        Ok(store::passkeys(&state.db, &verification.account)?
            .iter()
            .map(|p| PasskeyRef(digest(p.cred_id())))
            .collect())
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
        let wanted = store::passkeys(&state.db, &verification.account)?
            .into_iter()
            .find(|p| digest(p.cred_id()) == passkey.0)
            .ok_or(PasskeyError::Rejected)?;
        // Also raises the account's removal count, which ends registrations and
        // invitations started earlier, here or in another process.
        store::remove(&mut state.db, &verification.account, wanted.cred_id())
    }
}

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
