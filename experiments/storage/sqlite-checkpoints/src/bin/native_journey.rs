//! Local-only durable fixture using Forma's native external provider contract.
//! Numeric tickets, fixed binding and artificial clock are NOT credentials.
use forma::{
    ClientId, JourneyError, LocalClient, LoopbackRedirect, ProviderProgress,
    SyntheticExternalProvider, SyntheticIdentity,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    env,
    future::Future,
    path::Path,
    pin::pin,
    process::ExitCode,
    task::{Context, Poll, Waker},
    time::Duration,
};

const CAPACITY: i64 = 8;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct MockEid;

impl SyntheticExternalProvider for MockEid {
    type Checkpoint = u8;

    async fn begin(&self, _: &LocalClient) -> std::result::Result<u8, JourneyError> {
        Ok(0)
    }

    async fn poll(
        &self,
        _: &LocalClient,
        checkpoint: &mut u8,
    ) -> std::result::Result<ProviderProgress, JourneyError> {
        match *checkpoint {
            0 => {
                *checkpoint = 1;
                Ok(ProviderProgress::Waiting)
            }
            1 => Ok(ProviderProgress::Completed(
                SyntheticIdentity::new("mock-external-user")
                    .map_err(|_| JourneyError::ProviderFailure)?,
            )),
            _ => Err(JourneyError::ProviderFailure),
        }
    }
}

// This fixture has only immediate mock provider futures; never block or spin
// on a real asynchronous provider. Production needs a proper async runtime.
fn immediate<F: Future>(future: F) -> Result<F::Output> {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("fixture provider unexpectedly suspended".into()),
    }
}

fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS native_journeys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            binding TEXT NOT NULL,
            client TEXT NOT NULL,
            callback TEXT NOT NULL,
            scopes TEXT NOT NULL,
            version INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            checkpoint INTEGER CHECK (checkpoint IN (0,1))
        );",
    )?;
    Ok(db)
}

struct Binding {
    client: LocalClient,
    scope_key: String,
    transaction: &'static str,
    version: i64,
    now: i64,
}

impl Binding {
    fn fixture(action: &str) -> Result<Self> {
        let client = LocalClient::new(
            ClientId::new(if action == "wrong-client" { "other" } else { "demo" })?,
            LoopbackRedirect::new(
                ([127, 0, 0, 1], if action == "wrong-callback" { 9000 } else { 8080 }).into(),
                "/callback",
            )?,
        );
        let client = if action == "wrong-scope" { client.with_profile() } else { client };
        let scope_key = client.scopes().iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ");
        Ok(Self {
            client,
            scope_key,
            transaction: if action == "wrong-binding" { "other" } else { "fixture" },
            version: if action == "wrong-version" { 2 } else { 1 },
            now: match action {
                "expired" | "start-later" => 200,
                "poll-later" => 150,
                _ => 100,
            },
        })
    }

    fn reserve(&self, db: &Connection, expires: i64) -> Result<i64> {
        db.execute(
            "INSERT INTO native_journeys(binding,client,callback,scopes,version,expires,checkpoint)
             VALUES (?1,?2,?3,?4,?5,?6,NULL)",
            params![
                self.transaction, self.client.id().as_str(), self.client.redirect().as_str(),
                self.scope_key, self.version, expires
            ],
        )?;
        Ok(db.last_insert_rowid())
    }

    // Consume a validated checkpoint and reserve its replacement in the same
    // transaction. Provider work happens only after commit; a crashed attempt
    // leaves a non-resumable reservation that expires, not a replayable ticket.
    fn consume(&self, db: &mut Connection, id: i64, cancel: bool) -> Result<Option<(u8, i64)>> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let record = tx.query_row(
            "SELECT checkpoint,expires FROM native_journeys
             WHERE id=?1 AND binding=?2 AND client=?3 AND callback=?4 AND scopes=?5
               AND version=?6 AND expires>?7 AND checkpoint IS NOT NULL",
            params![id, self.transaction, self.client.id().as_str(), self.client.redirect().as_str(),
                    self.scope_key, self.version, self.now],
            |row| Ok((row.get::<_, u8>(0)?, row.get::<_, i64>(1)?)),
        ).optional()?;
        let Some((checkpoint, expires)) = record else {
            return Ok(None);
        };
        tx.execute("DELETE FROM native_journeys WHERE id=?1", [id])?;
        let next = if cancel { 0 } else { self.reserve(&tx, expires)? };
        tx.commit()?;
        Ok(Some((checkpoint, next)))
    }
}

fn activate(db: &Connection, id: i64, checkpoint: u8, now: i64) -> Result<()> {
    let count = db.execute(
        "UPDATE native_journeys SET checkpoint=?1 WHERE id=?2 AND checkpoint IS NULL AND expires>?3",
        params![checkpoint, id, now],
    )?;
    if count != 1 {
        return Err("fixture reservation unavailable".into());
    }
    Ok(())
}

fn release(db: &Connection, id: i64) -> Result<()> {
    db.execute("DELETE FROM native_journeys WHERE id=?1 AND checkpoint IS NULL", [id])?;
    Ok(())
}

// Completion must atomically consume a still-live reservation. A cleanup
// racing with provider completion must not return an authenticated subject.
fn finalize(db: &Connection, id: i64, now: i64) -> Result<()> {
    let count = db.execute(
        "DELETE FROM native_journeys WHERE id=?1 AND checkpoint IS NULL AND expires>?2",
        params![id, now],
    )?;
    if count != 1 {
        return Err("fixture completion reservation unavailable".into());
    }
    Ok(())
}

fn run(db: &mut Connection, action: &str, ticket: Option<i64>) -> Result<String> {
    let binding = Binding::fixture(action)?;
    let provider = MockEid;
    if matches!(action, "start" | "start-later") {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM native_journeys WHERE expires<=?1", [binding.now])?;
        let count = tx.query_row("SELECT COUNT(*) FROM native_journeys", [], |row| row.get::<_, i64>(0))?;
        if count >= CAPACITY {
            return Ok("capacity".into());
        }
        let id = binding.reserve(&tx, binding.now + 100)?;
        tx.commit()?;
        match immediate(provider.begin(&binding.client)).and_then(|r| r.map_err(Into::into)) {
            Ok(checkpoint) => activate(db, id, checkpoint, binding.now)?,
            Err(error) => {
                release(db, id)?;
                return Err(error);
            }
        }
        return Ok(format!("waiting:{id}"));
    }
    if !matches!(action, "poll" | "poll-later" | "interrupt" | "poll-expired-during-work" | "poll-lost-reservation" | "cancel" | "wrong-binding" | "wrong-client" | "wrong-callback" | "wrong-scope" | "wrong-version" | "expired") {
        return Err("unsupported fixture action".into());
    }
    let id = ticket.ok_or("fixture ticket required")?;
    let Some((mut checkpoint, next)) = binding.consume(db, id, action == "cancel")? else {
        return Ok("rejected".into());
    };
    if action == "cancel" {
        return Ok("cancelled".into());
    }
    // Test-only abrupt process termination after commit and before invoking
    // provider code. No destructor or cleanup runs in this branch.
    if action == "interrupt" {
        std::process::exit(75);
    }
    // Deterministic test-only controls model a deadline crossing or external
    // cleanup between provider invocation and finalization.
    let finish_time = if action == "poll-expired-during-work" {
        binding.now + 100
    } else {
        binding.now
    };
    if action == "poll-lost-reservation" {
        release(db, next)?;
    }
    match immediate(provider.poll(&binding.client, &mut checkpoint)).and_then(|r| r.map_err(Into::into)) {
        Ok(ProviderProgress::Waiting) => {
            activate(db, next, checkpoint, finish_time)?;
            Ok(format!("waiting:{next}"))
        }
        Ok(ProviderProgress::Completed(identity)) => {
            finalize(db, next, finish_time)?;
            Ok(format!("completed:{}", identity.subject()))
        }
        Err(error) => {
            release(db, next)?;
            Err(error)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().collect();
    if !(3..=4).contains(&args.len()) {
        return ExitCode::FAILURE;
    }
    let result: Result<String> = (|| {
        let ticket = args.get(3).map(|id| id.parse::<i64>()).transpose()?;
        run(&mut open(Path::new(&args[2]))?, &args[1], ticket)
    })();
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("synthetic durable journey failed");
            ExitCode::FAILURE
        }
    }
}
