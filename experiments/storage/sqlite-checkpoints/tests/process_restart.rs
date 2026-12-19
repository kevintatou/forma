use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "forma-sqlite-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("unique test directory");
        Self(root)
    }
    fn db(&self) -> PathBuf {
        self.0.join("checkpoints.sqlite")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command(path: &Path, action: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_forma-sqlite-checkpoint-experiment"));
    cmd.arg(action).arg(path);
    cmd
}
fn result(output: Output) -> String {
    assert!(output.status.success(), "{:?}", output);
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
fn run(path: &Path, action: &str) -> String {
    result(command(path, action).output().unwrap())
}
#[test]
fn separate_process_can_consume_once_after_initial_process_exits() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "seed"), "1");
    assert_eq!(run(&db, "take"), "consumed");
    assert_eq!(run(&db, "take"), "rejected");
    assert_eq!(run(&db, "seed"), "2"); // never reuse a deleted row ID
    assert_eq!(run(&db, "take"), "rejected");
}
#[test]
fn wrong_context_and_version_do_not_consume_valid_ticket() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "seed"), "1");
    for action in ["wrong-binding", "wrong-client", "wrong-callback", "wrong-version"] {
        assert_eq!(run(&db, action), "rejected");
    }
    assert_eq!(run(&db, "take"), "consumed");
}
#[test]
fn expired_checkpoint_and_cancel_are_rejected_on_resume() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "seed"), "1");
    assert_eq!(run(&db, "expired"), "rejected");
    assert_eq!(run(&db, "cancel"), "cancelled");
    assert_eq!(run(&db, "take"), "rejected");
}
#[test]
fn concurrent_processes_cannot_both_consume() {
    let fixture = Fixture::new();
    let db = fixture.db();
    assert_eq!(run(&db, "seed"), "1");
    let left = command(&db, "take").stdout(Stdio::piped()).spawn().unwrap();
    let right = command(&db, "take").stdout(Stdio::piped()).spawn().unwrap();
    let mut outcomes = [result(left.wait_with_output().unwrap()), result(right.wait_with_output().unwrap())];
    outcomes.sort();
    assert_eq!(outcomes, ["consumed", "rejected"]);
}

#[test]
fn concurrent_admission_respects_capacity_and_expired_rows_are_reclaimed() {
    let fixture = Fixture::new();
    let db = fixture.db();
    for id in 1..=7 {
        assert_eq!(run(&db, "seed"), id.to_string());
    }
    let left = command(&db, "seed").stdout(Stdio::piped()).spawn().unwrap();
    let right = command(&db, "seed").stdout(Stdio::piped()).spawn().unwrap();
    let mut outcomes = [
        result(left.wait_with_output().unwrap()),
        result(right.wait_with_output().unwrap()),
    ];
    outcomes.sort();
    assert_eq!(outcomes, ["8", "capacity"]);
    assert_eq!(run(&db, "seed"), "capacity");
    assert_eq!(run(&db, "seed-later"), "9");
    assert_eq!(run(&db, "seed-later"), "10");
}
