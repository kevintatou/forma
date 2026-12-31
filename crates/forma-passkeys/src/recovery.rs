//! Getting back into an account without a passkey. See workshop 16.

use crate::{
    CreationChallengeResponse, PasskeyError, Passkeys, Purpose, Session, Ticket, Verification,
    digest, make_room, random, store,
};
use std::{fmt, sync::Arc};

const CODES: usize = 10;
/// 80 random bits, written as sixteen characters without look-alikes.
const ALPHABET: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz023456789";
const CODE_LENGTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryMethod {
    /// A saved recovery code.
    Code,
    /// An invitation the application issued after verifying the person.
    Operator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStage {
    /// A code or recovery invitation was accepted. Tell the account owner.
    Started,
    /// A new passkey is about to be saved. End every session and refresh token
    /// of the account now, and tell the owner.
    Completing,
}

/// What the application must act on. Carries no secrets.
#[derive(Clone, Copy, Debug)]
pub struct RecoveryEvent<'a> {
    pub account: &'a str,
    pub method: RecoveryMethod,
    pub stage: RecoveryStage,
}

/// The application could not act on a recovery, which stops it.
#[derive(Clone, Copy, Debug)]
pub struct NotHandled;

pub(crate) type Handler = Arc<dyn Fn(RecoveryEvent<'_>) -> Result<(), NotHandled> + Send + Sync>;

/// New recovery codes, to be shown once. Only their digests are kept.
pub struct RecoveryCodes(Vec<String>);

impl RecoveryCodes {
    pub fn codes(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCodes([redacted])")
    }
}

fn code() -> Result<String, PasskeyError> {
    let bytes = random()?;
    let mut code = String::with_capacity(CODE_LENGTH + 3);
    // 256 is a multiple of 32, so every character is equally likely.
    for (i, byte) in bytes.iter().take(CODE_LENGTH).enumerate() {
        if i > 0 && i % 4 == 0 {
            code.push('-');
        }
        code.push(char::from(ALPHABET[usize::from(byte % 32)]));
    }
    Ok(code)
}

/// Typed codes may differ in case, dashes and spaces.
fn code_digest(code: &str) -> [u8; 32] {
    let plain: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    digest(plain.as_bytes())
}

impl Passkeys {
    /// Allow recovery. The handler ends the account's sessions and refresh
    /// tokens and notifies its owner; returning an error stops the recovery. It
    /// is called without internal locks held.
    #[must_use]
    pub fn on_recovery(
        mut self,
        handler: impl Fn(RecoveryEvent<'_>) -> Result<(), NotHandled> + Send + Sync + 'static,
    ) -> Self {
        self.handler = Some(Arc::new(handler));
        self
    }

    pub(crate) fn report(
        &self,
        account: &str,
        method: RecoveryMethod,
        stage: RecoveryStage,
    ) -> Result<(), PasskeyError> {
        let handler = self.handler.as_ref().ok_or(PasskeyError::Configuration)?;
        handler(RecoveryEvent {
            account,
            method,
            stage,
        })
        .map_err(|NotHandled| PasskeyError::Unavailable)
    }

    /// Ten single-use codes for the verified account, replacing any earlier
    /// set. Show them once and never store or log them.
    pub fn new_recovery_codes(
        &self,
        session: Session,
        verification: &Verification,
    ) -> Result<RecoveryCodes, PasskeyError> {
        if self.handler.is_none() {
            return Err(PasskeyError::Configuration);
        }
        let codes = (0..CODES).map(|_| code()).collect::<Result<Vec<_>, _>>()?;
        let digests: Vec<_> = codes.iter().map(|c| code_digest(c)).collect();
        let (mut state, now) = self.lock()?;
        Self::check_recent(&state, now, session, verification)?;
        store::replace_codes(&mut state.db, &verification.account, &digests)?;
        Ok(RecoveryCodes(codes))
    }

    /// Start adding a passkey with a recovery code. The code is used up even if
    /// the registration is never finished, and signs nobody in. After five
    /// wrong codes in an hour the account accepts none until the hour passes.
    pub fn start_code_recovery(
        &self,
        session: Session,
        account: &str,
        code: &str,
    ) -> Result<(Ticket, CreationChallengeResponse), PasskeyError> {
        if self.handler.is_none() {
            return Err(PasskeyError::Configuration);
        }
        {
            let (mut state, _) = self.lock()?;
            make_room(&mut state, session, false)?;
            store::use_code(&mut state.db, account, &code_digest(code), (self.wall)())?;
        }
        self.report(account, RecoveryMethod::Code, RecoveryStage::Started)?;
        let (mut state, now) = self.lock()?;
        self.begin_registration(
            &mut state,
            now,
            session,
            account,
            Purpose::Recover(RecoveryMethod::Code),
        )
    }

    /// An invitation for someone who lost their passkeys and codes. Finishing
    /// it removes the account's old passkeys and codes. Call this only after
    /// verifying the person by something stronger than their email or phone.
    pub fn invite_recovery(&self, account: &str) -> Result<crate::Invitation, PasskeyError> {
        if self.handler.is_none() {
            return Err(PasskeyError::Configuration);
        }
        let (mut state, _) = self.lock()?;
        if store::passkeys(&state.db, account)?.is_empty() {
            return Err(PasskeyError::Rejected);
        }
        self.create_invitation(&mut state, account, true)
    }
}
