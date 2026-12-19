use std::{fs, path::{Path, PathBuf}, process::{Command, Output, Stdio}, sync::atomic::{AtomicU64, Ordering}};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "forma-native-durable-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("unique test directory");
        Self(root)
    }
    fn db(&self) -> PathBuf { self.0.join("journey.sqlite") }
}
impl Drop for Fixture {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn command(path: &Path, action: &str, ticket: Option<i64>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_native_journey"));
    cmd.arg(action).arg(path);
    if let Some(ticket) = ticket { cmd.arg(ticket.to_string()); }
    cmd
}
fn result(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
fn run(path: &Path, action: &str, ticket: Option<i64>) -> String {
    result(command(path, action, ticket).output().unwrap())
}
#[test]
fn actual_native_provider_resumes_across_three_processes() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "start", None), "waiting:1");
    assert_eq!(run(&db, "poll", Some(1)), "waiting:2");
    assert_eq!(run(&db, "poll", Some(1)), "rejected");
    assert_eq!(run(&db, "poll", Some(2)), "completed:mock-external-user");
    assert_eq!(run(&db, "poll", Some(2)), "rejected");
}
#[test]
fn wrong_context_expiry_and_cancel_do_not_complete_authentication() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "start", None), "waiting:1");
    for action in ["wrong-binding", "wrong-client", "wrong-callback", "wrong-scope", "wrong-version", "expired"] {
        assert_eq!(run(&db, action, Some(1)), "rejected");
    }
    assert_eq!(run(&db, "poll-later", Some(1)), "waiting:2");
    assert_eq!(run(&db, "expired", Some(2)), "rejected");
    assert_eq!(run(&db, "cancel", Some(2)), "cancelled");
    assert_eq!(run(&db, "poll", Some(2)), "rejected");
}
#[test]
fn concurrent_resume_only_one_process_can_complete() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "start", None), "waiting:1");
    assert_eq!(run(&db, "poll", Some(1)), "waiting:2");
    let left = command(&db, "poll", Some(2)).stdout(Stdio::piped()).spawn().unwrap();
    let right = command(&db, "poll", Some(2)).stdout(Stdio::piped()).spawn().unwrap();
    let mut outcomes = [result(left.wait_with_output().unwrap()), result(right.wait_with_output().unwrap())];
    outcomes.sort();
    assert_eq!(outcomes, ["completed:mock-external-user", "rejected"]);
}
#[test]
fn polling_retains_capacity_without_admitting_extra_journeys() {
    let fixture = Fixture::new();
    let db = fixture.db();
    for id in 1..=8 { assert_eq!(run(&db, "start", None), format!("waiting:{id}")); }
    assert_eq!(run(&db, "start", None), "capacity");
    assert_eq!(run(&db, "poll", Some(1)), "waiting:9");
    assert_eq!(run(&db, "start", None), "capacity");
    assert_eq!(run(&db, "poll", Some(9)), "completed:mock-external-user");
    assert_eq!(run(&db, "start", None), "waiting:11");
}

#[test]
fn interrupted_process_cannot_replay_or_resume_uncommitted_provider_progress() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "start", None), "waiting:1");
    assert_eq!(command(&db, "interrupt", Some(1)).output().unwrap().status.code(), Some(75));
    assert_eq!(run(&db, "poll", Some(1)), "rejected");
    assert_eq!(run(&db, "poll", Some(2)), "rejected");
    for id in 3..=9 {
        assert_eq!(run(&db, "start", None), format!("waiting:{id}"));
    }
    assert_eq!(run(&db, "start", None), "capacity");
    assert_eq!(run(&db, "start-later", None), "waiting:10");
}

#[test]
fn completion_requires_a_live_reservation_at_finalization() {
    for action in ["poll-expired-during-work", "poll-lost-reservation"] {
        let fixture = Fixture::new();
        let db = fixture.db();
        assert_eq!(run(&db, "start", None), "waiting:1");
        assert_eq!(run(&db, "poll", Some(1)), "waiting:2");
        let attempt = command(&db, action, Some(2)).output().unwrap();
        assert!(!attempt.status.success());
        assert!(attempt.stdout.is_empty());
        assert_eq!(run(&db, "poll", Some(2)), "rejected");
        assert_eq!(run(&db, "poll", Some(3)), "rejected");
    }
}
