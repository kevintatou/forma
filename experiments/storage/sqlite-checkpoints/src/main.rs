//! Storage experiment only. Fixed synthetic fixtures; no network, credentials,
//! token generation, or production authentication. Not a public SDK contract.
use rusqlite::{Connection, Result, TransactionBehavior, params};
use std::{env, path::Path, process::ExitCode, time::Duration};

fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            binding TEXT NOT NULL,
            client TEXT NOT NULL,
            callback TEXT NOT NULL,
            version INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            checkpoint INTEGER NOT NULL
        );",
    )?;
    Ok(db)
}

// A deliberately small fixture cap. Cleanup, admission and insert run in a
// single write transaction so independent processes cannot overbook storage.
const CAPACITY: i64 = 8;

fn seed(db: &mut Connection, now: i64) -> Result<Option<i64>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("DELETE FROM checkpoints WHERE expires <= ?1", [now])?;
    let inserted = tx.execute(
        "INSERT INTO checkpoints(binding,client,callback,version,expires,checkpoint)
         SELECT ?1,?2,?3,?4,?5,?6
         WHERE (SELECT COUNT(*) FROM checkpoints) < ?7",
        params!["fixture-binding", "demo", "fixture-callback", 1, now + 100, 42, CAPACITY],
    )?;
    let id = (inserted == 1).then(|| tx.last_insert_rowid());
    tx.commit()?;
    Ok(id)
}

// DELETE ... RETURNING is one atomic write, including the complete binding
// and expiry predicate. No read/then-delete race or lock across provider code.
// The returned integer is a synthetic checkpoint, not an identity.
fn consume(db: &Connection, action: &str) -> Result<Option<i64>> {
    let (binding, client, callback, version, now) = match action {
        "wrong-binding" => ("other", "demo", "fixture-callback", 1, 100),
        "wrong-client" => ("fixture-binding", "other", "fixture-callback", 1, 100),
        "wrong-callback" => ("fixture-binding", "demo", "other", 1, 100),
        "wrong-version" => ("fixture-binding", "demo", "fixture-callback", 2, 100),
        "expired" => ("fixture-binding", "demo", "fixture-callback", 1, 200),
        _ => ("fixture-binding", "demo", "fixture-callback", 1, 100),
    };
    let mut statement = db.prepare(
        "DELETE FROM checkpoints
         WHERE id = ?1 AND binding = ?2 AND client = ?3 AND callback = ?4
           AND version = ?5 AND expires > ?6
         RETURNING checkpoint",
    )?;
    let mut rows = statement.query(params![1, binding, client, callback, version, now])?;
    let checkpoint = rows.next()?.map(|row| row.get::<_, i64>(0)).transpose()?;
    // Step to completion before reporting success, propagating commit errors.
    assert!(rows.next()?.is_none());
    Ok(checkpoint)
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 3 {
        return ExitCode::FAILURE;
    }
    let Some(action) = args[1].to_str() else {
        return ExitCode::FAILURE;
    };
    let result: Result<String> = (|| {
        let mut db = open(Path::new(&args[2]))?;
        match action {
            "seed" | "seed-later" => {
                let now = if action == "seed" { 100 } else { 200 };
                Ok(seed(&mut db, now)?.map_or_else(|| "capacity".to_owned(), |id| id.to_string()))
            }
            "take" | "cancel" | "wrong-binding" | "wrong-client" | "wrong-callback"
            | "wrong-version" | "expired" => {
                let record = consume(&db, action)?;
                Ok(if record.is_some() {
                    if action == "cancel" { "cancelled" } else { "consumed" }
                } else {
                    "rejected"
                }.to_owned())
            }
            _ => Ok("unsupported".to_owned()),
        }
    })();
    match result {
        Ok(value) => { println!("{value}"); ExitCode::SUCCESS }
        Err(_error) => { eprintln!("synthetic checkpoint storage unavailable"); ExitCode::FAILURE }
    }
}
