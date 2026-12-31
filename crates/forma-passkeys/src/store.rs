//! Accounts and passkeys, in SQLite: a file, or memory. Only public
//! credential data is stored. Every answer is read from the database, so
//! processes sharing a file see each other's removals.

use crate::{MAX_ACCOUNTS, MAX_INVITATIONS, MAX_PER_ACCOUNT, PasskeyError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use webauthn_rs::prelude::{AuthenticationResult, Passkey, Uuid};

fn unavailable<E>(_: E) -> PasskeyError {
    PasskeyError::Unavailable
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    name TEXT PRIMARY KEY, handle BLOB NOT NULL, epoch INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS passkeys (
    id BLOB PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(name), data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invitations (
    secret BLOB PRIMARY KEY, account TEXT NOT NULL, epoch INTEGER NOT NULL,
    created INTEGER NOT NULL, expires INTEGER NOT NULL
);
PRAGMA user_version = 1;
";

pub(crate) fn memory() -> Result<Connection, PasskeyError> {
    prepare(Connection::open_in_memory().map_err(unavailable)?)
}

pub(crate) fn open(path: &Path) -> Result<Connection, PasskeyError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path)
                    .map_err(unavailable)?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(PasskeyError::Configuration);
                }
            }
        }
        Err(error) => return Err(unavailable(error)),
    }
    // An absolute path is never read as `:memory:` or a `file:` URI.
    let path = std::fs::canonicalize(path).map_err(unavailable)?;
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(unavailable)?;
    prepare(db)
}

fn prepare(db: Connection) -> Result<Connection, PasskeyError> {
    db.busy_timeout(Duration::from_secs(5))
        .map_err(unavailable)?;
    let format: i64 = db
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(unavailable)?;
    if format > 1 {
        return Err(PasskeyError::Configuration);
    }
    db.execute_batch(SCHEMA).map_err(unavailable)?;
    Ok(db)
}

/// The account's user handle and removal count, creating the account if new.
pub(crate) fn account(
    db: &mut Connection,
    name: &str,
    new_handle: Uuid,
) -> Result<(Uuid, i64), PasskeyError> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    let found: Option<([u8; 16], i64)> = tx
        .query_row(
            "SELECT handle, epoch FROM accounts WHERE name = ?1",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(unavailable)?;
    if let Some((handle, epoch)) = found {
        return Ok((Uuid::from_bytes(handle), epoch));
    }
    let count: i64 = tx
        .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
        .map_err(unavailable)?;
    if count >= MAX_ACCOUNTS {
        return Err(PasskeyError::Full);
    }
    tx.execute(
        "INSERT INTO accounts (name, handle) VALUES (?1, ?2)",
        params![name, new_handle.as_bytes()],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)?;
    Ok((new_handle, 0))
}

pub(crate) fn epoch(db: &Connection, name: &str) -> Result<i64, PasskeyError> {
    db.query_row(
        "SELECT epoch FROM accounts WHERE name = ?1",
        [name],
        |row| row.get(0),
    )
    .optional()
    .map(Option::unwrap_or_default)
    .map_err(unavailable)
}

pub(crate) fn passkeys(db: &Connection, account: &str) -> Result<Vec<Passkey>, PasskeyError> {
    let mut query = db
        .prepare("SELECT data FROM passkeys WHERE account = ?1 ORDER BY rowid")
        .map_err(unavailable)?;
    let rows = query
        .query_map([account], |row| row.get::<_, String>(0))
        .map_err(unavailable)?;
    rows.map(|data| serde_json::from_str(&data.map_err(unavailable)?).map_err(unavailable))
        .collect()
}

pub(crate) fn owns(db: &Connection, account: &str, id: &[u8]) -> Result<bool, PasskeyError> {
    db.query_row(
        "SELECT EXISTS (SELECT 1 FROM passkeys WHERE id = ?1 AND account = ?2)",
        params![id, account],
        |row| row.get(0),
    )
    .map_err(unavailable)
}

/// Store a new passkey, unless the account had a removal since the
/// registration started or the credential is already known.
pub(crate) fn add(
    db: &mut Connection,
    account: &str,
    started_at: i64,
    signup: bool,
    passkey: &Passkey,
) -> Result<(), PasskeyError> {
    let data = serde_json::to_string(passkey).map_err(unavailable)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    if epoch(&tx, account)? != started_at {
        return Err(PasskeyError::Rejected);
    }
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM passkeys WHERE account = ?1",
            [account],
            |row| row.get(0),
        )
        .map_err(unavailable)?;
    if signup && count > 0 {
        return Err(PasskeyError::Rejected);
    }
    if count >= MAX_PER_ACCOUNT {
        return Err(PasskeyError::Full);
    }
    let added = tx
        .execute(
            "INSERT OR IGNORE INTO passkeys (id, account, data) VALUES (?1, ?2, ?3)",
            params![passkey.cred_id().as_slice(), account, data],
        )
        .map_err(unavailable)?;
    if added != 1 {
        return Err(PasskeyError::Rejected);
    }
    tx.commit().map_err(unavailable)
}

/// Check a verified sign-in against what is stored now, and save the new
/// signature counter.
pub(crate) fn record_use(
    db: &mut Connection,
    account: &str,
    returned_handle: Option<&[u8]>,
    result: &AuthenticationResult,
) -> Result<(), PasskeyError> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    let row: Option<(String, [u8; 16])> = tx
        .query_row(
            "SELECT p.data, a.handle FROM passkeys p JOIN accounts a ON a.name = p.account
             WHERE p.id = ?1 AND p.account = ?2",
            params![result.cred_id().as_slice(), account],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(unavailable)?;
    // The passkey may have been removed since the sign-in started.
    let (data, handle) = row.ok_or(PasskeyError::Rejected)?;
    if returned_handle.is_some_and(|returned| returned != handle) {
        return Err(PasskeyError::Rejected);
    }
    let mut passkey: Passkey = serde_json::from_str(&data).map_err(unavailable)?;
    // A counting authenticator whose answer changes nothing did not move its
    // counter past the stored one: a late or cloned answer.
    if passkey.update_credential(result) != Some(true) && result.counter() > 0 {
        return Err(PasskeyError::Rejected);
    }
    let data = serde_json::to_string(&passkey).map_err(unavailable)?;
    tx.execute(
        "UPDATE passkeys SET data = ?1 WHERE id = ?2",
        params![data, result.cred_id().as_slice()],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)
}

pub(crate) fn remove(db: &mut Connection, account: &str, id: &[u8]) -> Result<(), PasskeyError> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    let removed = tx
        .execute(
            "DELETE FROM passkeys WHERE id = ?1 AND account = ?2",
            params![id, account],
        )
        .map_err(unavailable)?;
    if removed != 1 {
        return Err(PasskeyError::Rejected);
    }
    tx.execute(
        "UPDATE accounts SET epoch = epoch + 1 WHERE name = ?1",
        [account],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)
}

/// A clock this far behind an invitation's creation cannot be trusted.
const CLOCK_TOLERANCE_MS: i64 = 2_000;

fn millis(time: SystemTime) -> Result<i64, PasskeyError> {
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .map_err(unavailable)?
            .as_millis(),
    )
    .map_err(unavailable)
}

pub(crate) fn invite(
    db: &mut Connection,
    account: &str,
    secret: &[u8],
    now: SystemTime,
    ttl: Duration,
) -> Result<(), PasskeyError> {
    let now = millis(now)?;
    let expires = now.saturating_add(i64::try_from(ttl.as_millis()).map_err(unavailable)?);
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    tx.execute(
        "DELETE FROM invitations WHERE account = ?1 OR expires <= ?2",
        params![account, now],
    )
    .map_err(unavailable)?;
    let count: i64 = tx
        .query_row("SELECT COUNT(*) FROM invitations", [], |row| row.get(0))
        .map_err(unavailable)?;
    if count >= MAX_INVITATIONS {
        return Err(PasskeyError::Full);
    }
    let epoch = epoch(&tx, account)?;
    tx.execute(
        "INSERT INTO invitations (secret, account, epoch, created, expires)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![secret, account, epoch, now, expires],
    )
    .map_err(unavailable)?;
    tx.commit().map_err(unavailable)
}

/// Use up an invitation and return its account.
pub(crate) fn redeem(
    db: &mut Connection,
    secret: &[u8],
    now: SystemTime,
) -> Result<String, PasskeyError> {
    let now = millis(now)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(unavailable)?;
    let (account, started_at, created, expires): (String, i64, i64, i64) = tx
        .query_row(
            "DELETE FROM invitations WHERE secret = ?1
             RETURNING account, epoch, created, expires",
            [secret],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(unavailable)?
        .ok_or(PasskeyError::Rejected)?;
    let current = epoch(&tx, &account)?;
    tx.commit().map_err(unavailable)?;
    if now >= expires || now < created - CLOCK_TOLERANCE_MS || current != started_at {
        return Err(PasskeyError::Rejected);
    }
    Ok(account)
}
