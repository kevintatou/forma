//! Bounded, local-only observation of synthetic preview operations.
//! The schema deliberately cannot represent raw claims, identifiers or errors.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_EVENTS: usize = 256;
const MAX_FILE_BYTES: u64 = 32_768;

#[derive(Clone, Copy, Debug)]
pub enum PreviewStep {
    Authentication,
    AuthorizationRedirect,
    PreSignEnrichment,
    TokenExchange,
}
impl PreviewStep {
    fn label(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::AuthorizationRedirect => "authorization_redirect",
            Self::PreSignEnrichment => "pre_sign_enrichment",
            Self::TokenExchange => "token_exchange",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PreviewOutcome {
    Accepted,
    Rejected,
    Returned,
}
impl PreviewOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Returned => "returned",
        }
    }
}

struct State {
    file: File,
    next_operation: u64,
    events: usize,
}

#[derive(Clone)]
pub struct PreviewTrace(Arc<Mutex<State>>);

fn directory(project: &Path) -> PathBuf {
    project.join(".forma-preview")
}

#[cfg(unix)]
fn private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "preview trace directory must be private and not a symlink",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_directory(_: &Path) -> io::Result<()> {
    Err(io::Error::other(
        "local Inspector storage is supported on Unix only",
    ))
}

impl PreviewTrace {
    /// Create a new, private run file. Existing traces are never overwritten.
    pub fn create(project: &Path) -> io::Result<Self> {
        let directory = directory(project);
        private_directory(&directory)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = directory.join(format!("run-{nanos:032}-{}.events", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        Ok(Self(Arc::new(Mutex::new(State {
            file,
            next_operation: 1,
            events: 0,
        }))))
    }

    /// An opaque run-local sequence, never a request, client, token or subject ID.
    pub fn operation(&self) -> u64 {
        let Ok(mut state) = self.0.lock() else {
            return 0;
        };
        let id = state.next_operation;
        state.next_operation = id.saturating_add(1);
        id
    }

    /// Only closed-schema metadata can enter the file. Bounded and fail-soft.
    /// This synchronous sink is a local preview fixture, not production telemetry.
    pub fn record(
        &self,
        operation: u64,
        step: PreviewStep,
        outcome: PreviewOutcome,
        elapsed: Duration,
    ) {
        let Ok(mut state) = self.0.lock() else { return };
        if state.events >= MAX_EVENTS || operation == 0 {
            return;
        }
        let line = format!(
            "{} {} {} {}\n",
            operation,
            step.label(),
            outcome.label(),
            elapsed.as_millis().min(u128::from(u64::MAX))
        );
        if state.file.write_all(line.as_bytes()).is_err() {
            state.events = MAX_EVENTS;
        } else {
            state.events += 1;
        }
    }
}

fn valid_name(name: &str) -> bool {
    let Some(value) = name
        .strip_prefix("run-")
        .and_then(|s| s.strip_suffix(".events"))
    else {
        return false;
    };
    let Some((time, pid)) = value.split_once('-') else {
        return false;
    };
    time.len() == 32
        && time.bytes().all(|b| b.is_ascii_digit())
        && !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
}

fn render(data: &str) -> io::Result<String> {
    let mut output = String::from("Observed local operations (not a complete journey graph)\n");
    let mut count = 0;
    for line in data.split_inclusive('\n') {
        // A live writer may not have finished its final record yet.
        if !line.ends_with('\n') {
            break;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 4 {
            return Err(io::Error::other("invalid preview trace record"));
        }
        let id = fields[0].parse::<u64>().map_err(io::Error::other)?;
        let millis = fields[3].parse::<u64>().map_err(io::Error::other)?;
        let step = match fields[1] {
            "authentication" => "authentication",
            "authorization_redirect" => "authorization redirect",
            "pre_sign_enrichment" => "pre-sign enrichment",
            "token_exchange" => "token exchange",
            _ => return Err(io::Error::other("invalid preview trace step")),
        };
        let outcome = match fields[2] {
            "accepted" => "accepted",
            "rejected" => "rejected",
            "returned" => "returned",
            _ => return Err(io::Error::other("invalid preview trace outcome")),
        };
        count += 1;
        if count > MAX_EVENTS || id == 0 {
            return Err(io::Error::other("invalid preview trace bounds"));
        }
        output.push_str(&format!(
            "operation {id}: {step} — {outcome} ({millis} ms)\n"
        ));
    }
    if count == 0 {
        output.push_str("No completed events recorded yet.\n")
    }
    Ok(output)
}

/// Read the latest local run's bounded, validated event snapshot.
pub fn inspect(project: &Path) -> io::Result<String> {
    let directory = directory(project);
    if !directory.exists() {
        return Err(io::Error::other("start forma dev first"));
    }
    private_directory(&directory)?;
    let mut latest = None;
    for entry in fs::read_dir(&directory)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry.file_name().to_str().is_some_and(valid_name)
            && latest.as_ref().is_none_or(|p: &PathBuf| entry.path() > *p)
        {
            latest = Some(entry.path());
        }
    }
    let path = latest.ok_or_else(|| io::Error::other("no preview trace; start forma dev first"))?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(io::Error::other("invalid preview trace file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other("preview trace file is not private"));
        }
    }
    let mut data = String::new();
    File::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut data)?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::other("preview trace exceeds bounds"));
    }
    render(&data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_fixed_safe_schema_is_rendered() {
        let result = render("1 authentication accepted 3\n2 token_exchange rejected 5\n").unwrap();
        assert!(result.contains("operation 1: authentication — accepted (3 ms)"));
        assert!(result.contains("operation 2: token exchange — rejected (5 ms)"));
        for malformed in [
            "1 authentication SECRET 3\n",
            "1 PII accepted 3\n",
            "1 authentication accepted raw-token\n",
            "0 token_exchange accepted 0\n",
        ] {
            assert!(render(malformed).is_err());
        }
        assert!(
            !render("1 authentication accepted 3\n2 incomplete")
                .unwrap()
                .contains("incomplete")
        );
    }
    #[cfg(unix)]
    #[test]
    fn trace_files_are_private_bounded_and_do_not_overwrite_runs() {
        use std::os::unix::fs::PermissionsExt;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let project =
            std::env::temp_dir().join(format!("forma-trace-test-{}-{stamp}", std::process::id()));
        fs::create_dir(&project).unwrap();
        let trace = PreviewTrace::create(&project).unwrap();
        for _ in 0..(MAX_EVENTS + 2) {
            trace.record(
                trace.operation(),
                PreviewStep::Authentication,
                PreviewOutcome::Accepted,
                Duration::ZERO,
            );
        }
        let dir = directory(&project);
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
        let first = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o077,
            0
        );
        assert_eq!(
            fs::read_to_string(&first).unwrap().lines().count(),
            MAX_EVENTS
        );
        let later = PreviewTrace::create(&project).unwrap();
        later.record(
            later.operation(),
            PreviewStep::TokenExchange,
            PreviewOutcome::Rejected,
            Duration::ZERO,
        );
        assert!(
            inspect(&project)
                .unwrap()
                .contains("token exchange — rejected")
        );
        assert_eq!(
            fs::read_to_string(first).unwrap().lines().count(),
            MAX_EVENTS
        );
        drop(trace);
        drop(later);
        fs::remove_dir_all(project).unwrap();
    }
    #[test]
    fn file_name_never_accepts_arbitrary_paths() {
        assert!(valid_name(
            "run-00000000000000000000000000000001-123.events"
        ));
        assert!(!valid_name("../run-1-2.events"));
        assert!(!valid_name(
            "run-00000000000000000000000000000001-secret.events"
        ));
    }
}
