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
    ExternalProviderStart,
    ExternalProviderPoll,
    JourneyCancel,
    JourneyExpire,
    AuthorizationRedirect,
    PreSignEnrichment,
    TokenExchange,
}
impl PreviewStep {
    fn label(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::ExternalProviderStart => "external_provider_start",
            Self::ExternalProviderPoll => "external_provider_poll",
            Self::JourneyCancel => "journey_cancel",
            Self::JourneyExpire => "journey_expire",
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
    Waiting,
    Cancelled,
    Expired,
}
impl PreviewOutcome {
    fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Returned => "returned",
            Self::Waiting => "waiting",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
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

    /// Record a proven association between completed authorization and exchange operations.
    /// The caller must have verified the successful code exchange; no code enters this sink.
    pub fn link_successful_exchange(&self, authorization: u64, exchange: u64) {
        let Ok(mut state) = self.0.lock() else { return };
        if state.events >= MAX_EVENTS || authorization == 0 || authorization >= exchange {
            return;
        }
        let line = format!("link {authorization} {exchange}\n");
        if state.file.write_all(line.as_bytes()).is_err() {
            state.events = MAX_EVENTS;
        } else {
            state.events += 1;
        }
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

#[derive(Debug)]
struct Event {
    operation: u64,
    journey: Option<u64>,
    step: &'static str,
    outcome: &'static str,
    millis: u64,
}

fn parse(data: &str) -> io::Result<Vec<Event>> {
    let mut events: Vec<Event> = Vec::new();
    let mut count = 0;
    for line in data.split_inclusive('\n') {
        // A live writer may not have finished its final record yet.
        if !line.ends_with('\n') {
            break;
        }
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        count += 1;
        if count > MAX_EVENTS {
            return Err(io::Error::other("invalid preview trace bounds"));
        }
        if let ["link", authorization, exchange] = fields.as_slice() {
            let authorization = authorization.parse::<u64>().map_err(io::Error::other)?;
            let exchange = exchange.parse::<u64>().map_err(io::Error::other)?;
            // A link is only valid after both operations were observed, with one
            // successful token exchange and no prior link for either operation.
            let has = |id, step, outcome| {
                events
                    .iter()
                    .any(|e| e.operation == id && e.step == step && e.outcome == outcome)
            };
            if authorization == 0
                || authorization >= exchange
                || !(has(authorization, "authentication", "accepted")
                    || (has(authorization, "external provider start", "waiting")
                        && has(authorization, "external provider poll", "accepted")))
                || !has(authorization, "authorization redirect", "returned")
                || !has(exchange, "pre-sign enrichment", "accepted")
                || !has(exchange, "token exchange", "accepted")
                || events.iter().any(|e| {
                    (e.operation == authorization || e.operation == exchange)
                        && (e.journey.is_some()
                            || matches!(e.outcome, "rejected" | "cancelled" | "expired"))
                })
            {
                return Err(io::Error::other("invalid preview journey link"));
            }
            for event in &mut events {
                if event.operation == authorization || event.operation == exchange {
                    event.journey = Some(authorization);
                }
            }
            continue;
        }
        if fields.len() != 4 {
            return Err(io::Error::other("invalid preview trace record"));
        }
        let id = fields[0].parse::<u64>().map_err(io::Error::other)?;
        let millis = fields[3].parse::<u64>().map_err(io::Error::other)?;
        let step = match fields[1] {
            "authentication" => "authentication",
            "external_provider_start" => "external provider start",
            "external_provider_poll" => "external provider poll",
            "journey_cancel" => "journey cancel",
            "journey_expire" => "journey expire",
            "authorization_redirect" => "authorization redirect",
            "pre_sign_enrichment" => "pre-sign enrichment",
            "token_exchange" => "token exchange",
            _ => return Err(io::Error::other("invalid preview trace step")),
        };
        let outcome = match fields[2] {
            "accepted" => "accepted",
            "rejected" => "rejected",
            "returned" => "returned",
            "waiting" => "waiting",
            "cancelled" => "cancelled",
            "expired" => "expired",
            _ => return Err(io::Error::other("invalid preview trace outcome")),
        };
        if id == 0
            || events
                .iter()
                .any(|e| e.operation == id && e.journey.is_some())
        {
            return Err(io::Error::other("invalid preview trace bounds"));
        }
        events.push(Event {
            operation: id,
            journey: None,
            step,
            outcome,
            millis,
        });
    }
    Ok(events)
}

fn render(events: &[Event]) -> String {
    let mut output = String::from(
        "Observed local operations and verified login links (not a complete journey graph)\n",
    );
    for event in events {
        output.push_str(&format!(
            "operation {}: {} — {} ({} ms)\n",
            event.operation, event.step, event.outcome, event.millis
        ));
    }
    let links: std::collections::BTreeSet<_> = events
        .iter()
        .filter_map(|e| {
            e.journey
                .filter(|id| *id != e.operation)
                .map(|id| (id, e.operation))
        })
        .collect();
    for (authorization, exchange) in links {
        output.push_str(&format!("journey {authorization}: operation {authorization} + operation {exchange} (verified exchange)\n"));
    }
    if events.is_empty() {
        output.push_str("No completed events recorded yet.\n")
    }
    output
}

fn read_events(project: &Path) -> io::Result<Vec<Event>> {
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
    parse(&data)
}

/// Read the latest local run's bounded, validated event snapshot.
pub fn inspect(project: &Path) -> io::Result<String> {
    Ok(render(&read_events(project)?))
}

fn render_ui(events: &[Event]) -> String {
    use std::{collections::BTreeMap, fmt::Write as _};
    let mut html = String::from(include_str!("preview_inspector_header.html"));
    let mut operations = BTreeMap::<(u64, bool), Vec<(usize, &Event)>>::new();
    for (index, event) in events.iter().enumerate() {
        operations
            .entry((
                event.journey.unwrap_or(event.operation),
                event.journey.is_some(),
            ))
            .or_default()
            .push((index + 1, event));
    }
    let rejected = events.iter().filter(|e| e.outcome == "rejected").count();
    let journeys = operations.keys().filter(|(_, linked)| *linked).count();
    write!(html, "<section class=\"metrics\" aria-label=\"Snapshot summary\"><div><span>Verified journeys</span><strong>{journeys}</strong></div><div><span>Events</span><strong>{}</strong></div><div><span>Rejected events</span><strong>{rejected}</strong></div></section><h2>Observed journeys and operations</h2>", events.len()).expect("write to string");
    if operations.is_empty() {
        html.push_str("<p class=\"empty\">No completed events recorded yet. Run a login, then create a new snapshot.</p>");
    }
    for ((id, linked), entries) in operations {
        let external = entries
            .iter()
            .any(|(_, event)| event.step == "external provider start");
        let label = if linked || external {
            format!("Journey {id}")
        } else {
            format!("Operation {id} · unlinked")
        };
        let status = if linked {
            " · verified exchange"
        } else if external {
            match entries.last().map(|(_, event)| event.outcome) {
                Some("waiting") => " · waiting",
                Some("cancelled") => " · cancelled",
                Some("expired") => " · expired",
                Some("rejected") => " · rejected",
                _ => " · exchange not verified",
            }
        } else {
            ""
        };
        let count = entries.len();
        let noun = if count == 1 { "event" } else { "events" };
        write!(html, "<section class=\"operation\" aria-label=\"{label}\"><header><h3>{label}</h3><span>{count} {noun}{status}</span></header><ol>").expect("write to string");
        for (index, event) in entries {
            // All interpolated values are numbers or closed-schema static labels.
            write!(html, "<li><details><summary><span class=\"dot {}\" aria-hidden=\"true\"></span><span class=\"step\">{}</span><span class=\"outcome {}\">{}</span><span class=\"duration\">{} ms</span></summary><dl><div><dt>Recorded event</dt><dd>{index}</dd></div><div><dt>Operation</dt><dd>{}</dd></div><div><dt>Outcome</dt><dd>{}</dd></div><div><dt>Elapsed</dt><dd>{} ms</dd></div></dl></details></li>",
                event.outcome, event.step, event.outcome, event.outcome, event.millis, event.operation, event.outcome, event.millis).expect("write to string");
        }
        html.push_str("</ol></section>");
    }
    html.push_str("</main></body></html>");
    html
}

/// Export a private, self-contained, read-only snapshot. No HTTP listener or scripts.
/// A fresh file is created for each export; existing snapshots are not overwritten.
pub fn inspect_ui(project: &Path) -> io::Result<PathBuf> {
    let events = read_events(project)?;
    let dir = directory(project);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let path = dir.join(format!("inspector-{stamp:032}-{}.html", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&path)?
        .write_all(render_ui(&events).as_bytes())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_fixed_safe_schema_is_rendered() {
        let result =
            render(&parse("1 authentication accepted 3\n2 token_exchange rejected 5\n").unwrap());
        assert!(result.contains("operation 1: authentication — accepted (3 ms)"));
        assert!(result.contains("operation 2: token exchange — rejected (5 ms)"));
        for malformed in [
            "1 authentication SECRET 3\n",
            "1 PII accepted 3\n",
            "1 authentication accepted raw-token\n",
            "0 token_exchange accepted 0\n",
        ] {
            assert!(parse(malformed).is_err());
        }
        assert!(
            !render(&parse("1 authentication accepted 3\n2 incomplete").unwrap())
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
        let snapshot = inspect_ui(&project).unwrap();
        assert_eq!(
            fs::metadata(&snapshot).unwrap().permissions().mode() & 0o077,
            0
        );
        let html = fs::read_to_string(&snapshot).unwrap();
        assert!(html.contains("token exchange"));
        assert!(html.contains("rejected"));
        assert!(html.contains("<details>"));
        assert_ne!(snapshot, inspect_ui(&project).unwrap());
        drop(trace);
        drop(later);
        fs::remove_dir_all(project).unwrap();
    }
    #[test]
    fn visual_snapshot_groups_interleaved_operations_without_inventing_links() {
        let html = render_ui(&parse("1 authentication accepted 0\n2 authentication accepted 1\n1 authorization_redirect returned 0\n3 token_exchange rejected 4\n").unwrap());
        assert_eq!(html.matches("<details>").count(), 4);
        assert!(html.contains("Operation 1"));
        assert!(html.contains("Operation 3"));
        assert!(html.contains("<dd>3</dd>"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<script"));
        assert!(render_ui(&[]).contains("No completed events"));
    }

    #[test]
    fn successful_links_group_only_verified_exchanges_and_validate_bounds() {
        let raw = "1 authentication accepted 0\n1 authorization_redirect returned 0\n2 authentication accepted 0\n2 authorization_redirect returned 0\n3 pre_sign_enrichment accepted 1\n3 token_exchange accepted 4\nlink 2 3\n4 token_exchange rejected 0\n5 pre_sign_enrichment accepted 1\n5 token_exchange accepted 3\nlink 1 5\n";
        let events = parse(raw).unwrap();
        assert_eq!(
            events.iter().find(|e| e.operation == 3).unwrap().journey,
            Some(2)
        );
        assert_eq!(
            events.iter().find(|e| e.operation == 5).unwrap().journey,
            Some(1)
        );
        assert_eq!(
            events.iter().find(|e| e.operation == 4).unwrap().journey,
            None
        );
        let html = render_ui(&events);
        assert!(html.contains("Journey 1"));
        assert!(html.contains("Journey 2"));
        assert!(html.contains("Operation 4 · unlinked"));
        assert!(render(&events).contains("journey 2: operation 2 + operation 3"));
        for bad in [
            "link 1 3\n",
            "link 1 4\n",
            "link 2 3\n",
            "link 1 SECRET\n",
            "link 6 7\n",
        ] {
            assert!(parse(&format!("{raw}{bad}")).is_err());
        }
    }

    #[test]
    fn resumed_waiting_cancelled_and_expired_are_distinct() {
        let raw = "1 external_provider_start waiting 0\n1 external_provider_poll waiting 2\n2 external_provider_start waiting 0\n2 journey_cancel cancelled 1\n3 external_provider_start waiting 0\n3 journey_expire expired 0\n1 external_provider_poll accepted 3\n1 authorization_redirect returned 0\n4 pre_sign_enrichment accepted 1\n4 token_exchange accepted 4\nlink 1 4\n";
        let events = parse(raw).unwrap();
        let html = render_ui(&events);
        assert!(html.contains("Journey 1"));
        assert!(html.contains("verified exchange"));
        assert!(html.contains(" · cancelled"));
        assert!(html.contains(" · expired"));
        assert!(
            render_ui(&parse("1 external_provider_start waiting 0\n").unwrap())
                .contains(" · waiting")
        );
        assert!(parse(&format!("{raw}link 2 4\n")).is_err());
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
