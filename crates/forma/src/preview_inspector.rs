//! Bounded, local-only observation of synthetic preview operations.
//! The schema deliberately cannot represent raw claims, identifiers or errors.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod replay;
pub use replay::{regression_source, regression_test};

const MAX_EVENTS: usize = 256;
const MAX_FILE_BYTES: u64 = 32_768;

const MAX_FLOW_STAGES: usize = 32;

const MAX_LABEL_BYTES: usize = 40;

/// Explicit developer-authored display text. No runtime labels are accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowLabel(&'static str);

impl FlowLabel {
    pub(crate) fn new(value: &'static str) -> Option<Self> {
        valid_label(value).then_some(Self(value))
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_BYTES
        && value.trim() == value
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
}

fn decode_stage(value: &str) -> Option<(FlowKind, Option<String>)> {
    if let Some((kind, encoded)) = value.split_once(':') {
        let label = encoded.replace('~', " ");
        if !valid_label(&label) {
            return None;
        }
        Some((FlowKind::parse(kind)?, Some(label)))
    } else {
        Some((FlowKind::parse(value)?, None))
    }
}

/// Structural metadata only: no user or runtime identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowKind {
    Login,
    Required,
    Conditional,
}

impl FlowKind {
    fn label(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Required => "required",
            Self::Conditional => "conditional",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        match value {
            "login" => Some(Self::Login),
            "required" => Some(Self::Required),
            "conditional" => Some(Self::Conditional),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FlowPhase {
    Decision,
    Run,
}
impl FlowPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Run => "run",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FlowResult {
    Accepted,
    Rejected,
    Skipped,
}
impl FlowResult {
    fn label(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Skipped => "skipped",
        }
    }
}

/// Closed set of redacted explanations reported by the built-in policy and
/// extension checks. No variant can carry runtime text or input values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FlowReason {
    PolicyPermit,
    PolicyMissingContext,
    PolicyContextMismatch,
    PolicyNoApplicablePolicy,
    PolicyMissingRole,
    PolicyMissingAttribute,
    PolicyAttributeMismatch,
    PolicyEvaluationFailed,
    ExtensionCompleted,
    ExtensionCapabilityDenied,
    ExtensionRejected,
    ExtensionDeadlineExceeded,
    ExtensionCancelled,
    ExtensionInvalidBudget,
}

impl FlowReason {
    const ALL: [Self; 14] = [
        Self::PolicyPermit,
        Self::PolicyMissingContext,
        Self::PolicyContextMismatch,
        Self::PolicyNoApplicablePolicy,
        Self::PolicyMissingRole,
        Self::PolicyMissingAttribute,
        Self::PolicyAttributeMismatch,
        Self::PolicyEvaluationFailed,
        Self::ExtensionCompleted,
        Self::ExtensionCapabilityDenied,
        Self::ExtensionRejected,
        Self::ExtensionDeadlineExceeded,
        Self::ExtensionCancelled,
        Self::ExtensionInvalidBudget,
    ];

    /// Stable wire code and the fixed text shown to the developer.
    fn text(self) -> (&'static str, &'static str) {
        match self {
            Self::PolicyPermit => ("policy_permit", "policy permit"),
            Self::PolicyMissingContext => {
                ("policy_missing_context", "policy deny: missing context")
            }
            Self::PolicyContextMismatch => {
                ("policy_context_mismatch", "policy deny: context mismatch")
            }
            Self::PolicyNoApplicablePolicy => (
                "policy_no_applicable_policy",
                "policy deny: no applicable policy",
            ),
            Self::PolicyMissingRole => ("policy_missing_role", "policy deny: missing role"),
            Self::PolicyMissingAttribute => {
                ("policy_missing_attribute", "policy deny: missing attribute")
            }
            Self::PolicyAttributeMismatch => (
                "policy_attribute_mismatch",
                "policy deny: attribute mismatch",
            ),
            Self::PolicyEvaluationFailed => {
                ("policy_evaluation_failed", "policy deny: evaluation failed")
            }
            Self::ExtensionCompleted => ("extension_completed", "extension completed"),
            Self::ExtensionCapabilityDenied => (
                "extension_capability_denied",
                "extension failed: capability denied",
            ),
            Self::ExtensionRejected => ("extension_rejected", "extension failed: rejected"),
            Self::ExtensionDeadlineExceeded => (
                "extension_deadline_exceeded",
                "extension failed: deadline exceeded",
            ),
            Self::ExtensionCancelled => ("extension_cancelled", "extension failed: cancelled"),
            Self::ExtensionInvalidBudget => (
                "extension_invalid_budget",
                "extension failed: invalid budget",
            ),
        }
    }

    fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.text().0 == code)
    }

    /// A success explanation may only accompany an accepted stage, and a
    /// failure explanation only a rejected one.
    fn matches(self, result: FlowResult) -> bool {
        match result {
            FlowResult::Accepted => {
                matches!(self, Self::PolicyPermit | Self::ExtensionCompleted)
            }
            FlowResult::Rejected => !matches!(self, Self::PolicyPermit | Self::ExtensionCompleted),
            FlowResult::Skipped => false,
        }
    }
}

/// Invocation-local holder for the reason of one composed check.
#[derive(Default)]
pub(crate) struct ReasonSlot(AtomicU8, Mutex<Option<String>>);

impl ReasonSlot {
    pub(crate) fn set(&self, reason: FlowReason) {
        // Zero means "no explanation"; codes are one-based positions in ALL.
        let code = FlowReason::ALL
            .iter()
            .position(|candidate| *candidate == reason)
            .map_or(0, |index| index as u8 + 1);
        self.0.store(code, Ordering::SeqCst);
    }

    pub(crate) fn set_condition(&self, name: String) {
        if let Ok(mut condition) = self.1.lock() {
            *condition = Some(name);
        }
    }

    pub(crate) fn condition(&self) -> Option<String> {
        self.1.lock().ok().and_then(|condition| condition.clone())
    }

    pub(crate) fn get(&self) -> Option<FlowReason> {
        let code = usize::from(self.0.load(Ordering::SeqCst));
        code.checked_sub(1)
            .and_then(|index| FlowReason::ALL.get(index).copied())
    }
}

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
    bytes: u64,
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
            bytes: 0,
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

    fn append_record(&self, line: &str) -> bool {
        let Ok(mut state) = self.0.lock() else {
            return false;
        };
        if state.events >= MAX_EVENTS
            || state.bytes.saturating_add(line.len() as u64) > MAX_FILE_BYTES
        {
            state.events = MAX_EVENTS;
            return false;
        }
        if state.file.write_all(line.as_bytes()).is_err() {
            state.events = MAX_EVENTS;
            false
        } else {
            state.events += 1;
            state.bytes += line.len() as u64;
            true
        }
    }

    pub(crate) fn record_plan(
        &self,
        operation: u64,
        plan: &[FlowKind],
        labels: Option<&[Option<FlowLabel>]>,
    ) -> bool {
        if operation == 0
            || !valid_plan(plan)
            || labels.is_some_and(|labels| labels.len() != plan.len())
        {
            return false;
        }
        let kinds = plan
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                if let Some(label) = labels.and_then(|labels| labels[index]) {
                    format!("{}:{}", kind.label(), label.0.replace(' ', "~"))
                } else {
                    kind.label().to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        self.append_record(&format!("flow {operation} {kinds}\n"))
    }

    pub(crate) fn record_component(
        &self,
        operation: u64,
        stage: usize,
        phase: FlowPhase,
        result: FlowResult,
        elapsed: Duration,
        reason: Option<FlowReason>,
    ) {
        if operation == 0 || !(1..=MAX_FLOW_STAGES).contains(&stage) {
            return;
        }
        // A composite check may run a built-in check and then decide otherwise;
        // never record an explanation that contradicts the enforced result.
        let reason = reason
            .filter(|reason| reason.matches(result))
            .map(|reason| format!(" {}", reason.text().0))
            .unwrap_or_default();
        self.append_record(&format!(
            "component {operation} {stage} {} {} {}{reason}\n",
            phase.label(),
            result.label(),
            elapsed.as_millis().min(u128::from(u64::MAX))
        ));
    }

    /// The code-owned name of the unmet policy condition. Never its value.
    pub(crate) fn record_condition(&self, operation: u64, stage: usize, name: &str) {
        if operation == 0 || !(1..=MAX_FLOW_STAGES).contains(&stage) || !valid_condition(name) {
            return;
        }
        self.append_record(&format!("condition {operation} {stage} {name}\n"));
    }

    /// Record a proven association between completed authorization and exchange operations.
    /// The caller must have verified the successful code exchange; no code enters this sink.
    pub fn link_successful_exchange(&self, authorization: u64, exchange: u64) {
        if authorization == 0 || authorization >= exchange {
            return;
        }
        self.append_record(&format!("link {authorization} {exchange}\n"));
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
        if operation == 0 {
            return;
        }
        self.append_record(&format!(
            "{} {} {} {}\n",
            operation,
            step.label(),
            outcome.label(),
            elapsed.as_millis().min(u128::from(u64::MAX))
        ));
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

fn valid_condition(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug)]
struct Event {
    condition: Option<String>,
    operation: u64,
    journey: Option<u64>,
    component: Option<(usize, FlowPhase)>,
    step: &'static str,
    outcome: &'static str,
    millis: u64,
    reason: Option<FlowReason>,
}

impl Event {
    fn reason_text(&self) -> Option<&'static str> {
        self.reason.map(|reason| reason.text().1)
    }
}

#[derive(Default)]
struct Snapshot {
    events: Vec<Event>,
    plans: std::collections::BTreeMap<u64, Vec<FlowKind>>,
    labels: std::collections::BTreeMap<u64, Vec<Option<String>>>,
}
impl std::ops::Deref for Snapshot {
    type Target = [Event];
    fn deref(&self) -> &Self::Target {
        &self.events
    }
}

fn valid_plan(plan: &[FlowKind]) -> bool {
    !plan.is_empty()
        && plan.len() <= MAX_FLOW_STAGES
        && plan[0] == FlowKind::Login
        && !plan[1..].contains(&FlowKind::Login)
}

fn parse(data: &str) -> io::Result<Snapshot> {
    let mut events: Vec<Event> = Vec::new();
    let mut plans = std::collections::BTreeMap::<u64, Vec<FlowKind>>::new();
    let mut labels = std::collections::BTreeMap::<u64, Vec<Option<String>>>::new();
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
        if let ["flow", id, kinds @ ..] = fields.as_slice() {
            let id = id.parse::<u64>().map_err(io::Error::other)?;
            let (plan, stage_labels): (Vec<_>, Vec<_>) = kinds
                .iter()
                .map(|kind| decode_stage(kind))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| io::Error::other("invalid preview flow plan"))?
                .into_iter()
                .unzip();
            if id == 0
                || !valid_plan(&plan)
                || plans.contains_key(&id)
                || events.iter().any(|e| e.operation == id)
            {
                return Err(io::Error::other("invalid preview flow plan"));
            }
            plans.insert(id, plan);
            labels.insert(id, stage_labels);
            continue;
        }
        if let ["component", id, stage, phase, outcome, millis, rest @ ..] = fields.as_slice() {
            let id = id.parse::<u64>().map_err(io::Error::other)?;
            let stage = stage.parse::<usize>().map_err(io::Error::other)?;
            let millis = millis.parse::<u64>().map_err(io::Error::other)?;
            let phase = match *phase {
                "decision" => FlowPhase::Decision,
                "run" => FlowPhase::Run,
                _ => return Err(io::Error::other("invalid preview component phase")),
            };
            let outcome = match *outcome {
                "accepted" => "accepted",
                "rejected" => "rejected",
                "skipped" if phase == FlowPhase::Decision => "skipped",
                _ => return Err(io::Error::other("invalid preview component result")),
            };
            let result = match outcome {
                "accepted" => FlowResult::Accepted,
                "rejected" => FlowResult::Rejected,
                _ => FlowResult::Skipped,
            };
            let reason = match rest {
                [] => None,
                [code] => Some(
                    FlowReason::parse(code)
                        .filter(|reason| phase == FlowPhase::Run && reason.matches(result))
                        .ok_or_else(|| io::Error::other("invalid preview component reason"))?,
                ),
                _ => return Err(io::Error::other("invalid preview component reason")),
            };
            let plan = plans
                .get(&id)
                .ok_or_else(|| io::Error::other("missing preview flow plan"))?;
            let previous = events.iter().rev().find(|e| e.operation == id);
            let (expected, expected_phase) = match previous {
                None => (1, FlowPhase::Run),
                Some(e) if e.outcome != "rejected" && e.journey.is_none() => {
                    let (prior, phase) = e
                        .component
                        .ok_or_else(|| io::Error::other("invalid preview component order"))?;
                    if phase == FlowPhase::Decision && e.outcome == "accepted" {
                        (prior, FlowPhase::Run)
                    } else {
                        let next = prior + 1;
                        let phase = if plan.get(prior) == Some(&FlowKind::Conditional) {
                            FlowPhase::Decision
                        } else {
                            FlowPhase::Run
                        };
                        (next, phase)
                    }
                }
                _ => return Err(io::Error::other("invalid preview component order")),
            };
            if stage != expected || phase != expected_phase || stage > plan.len() {
                return Err(io::Error::other("invalid preview component order"));
            }
            let step = match (plan[stage - 1], phase) {
                (FlowKind::Login, _) => "flow login",
                (FlowKind::Required, _) => "required check",
                (FlowKind::Conditional, FlowPhase::Decision) => "conditional decision",
                (FlowKind::Conditional, FlowPhase::Run) => "conditional check",
            };
            // The login component is not a policy or extension check.
            if reason.is_some() && plan[stage - 1] == FlowKind::Login {
                return Err(io::Error::other("invalid preview component reason"));
            }
            events.push(Event {
                operation: id,
                journey: None,
                component: Some((stage, phase)),
                step,
                outcome,
                millis,
                reason,
                condition: None,
            });
            continue;
        }
        if let ["condition", id, stage, name] = fields.as_slice() {
            let id = id.parse::<u64>().map_err(io::Error::other)?;
            let stage = stage.parse::<usize>().map_err(io::Error::other)?;
            // Only directly after the policy denial it explains, and only once.
            let event = events
                .iter_mut()
                .rev()
                .find(|e| e.operation == id)
                .filter(|e| {
                    e.component == Some((stage, FlowPhase::Run))
                        && e.condition.is_none()
                        && matches!(
                            e.reason,
                            Some(
                                FlowReason::PolicyMissingRole
                                    | FlowReason::PolicyMissingAttribute
                                    | FlowReason::PolicyAttributeMismatch
                            )
                        )
                })
                .filter(|_| valid_condition(name))
                .ok_or_else(|| io::Error::other("invalid preview policy condition"))?;
            event.condition = Some((*name).to_string());
            continue;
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
        if step == "authentication"
            && let Some(plan) = plans.get(&id)
        {
            let previous = events.iter().rev().find(|e| e.operation == id);
            let valid = match (outcome, previous) {
                ("accepted", Some(e)) => e.component.is_some_and(|(stage, phase)| {
                    stage == plan.len()
                        && ((phase == FlowPhase::Run && e.outcome == "accepted")
                            || (phase == FlowPhase::Decision && e.outcome == "skipped"))
                }),
                ("rejected", Some(e)) => e.component.is_some() && e.outcome == "rejected",
                _ => false,
            };
            if !valid {
                return Err(io::Error::other("invalid preview aggregate flow result"));
            }
        }
        events.push(Event {
            operation: id,
            journey: None,
            component: None,
            step,
            outcome,
            millis,
            reason: None,
            condition: None,
        });
    }
    Ok(Snapshot {
        events,
        plans,
        labels,
    })
}

fn render(events: &[Event]) -> String {
    let mut output = String::from(
        "Observed local operations and verified login links (not a complete journey graph)\n",
    );
    for event in events {
        let label = if let Some((stage, _)) = event.component {
            format!("component {stage}: {}", event.step)
        } else {
            event.step.to_string()
        };
        output.push_str(&format!(
            "operation {}: {label} — {} ({} ms)",
            event.operation, event.outcome, event.millis
        ));
        if let Some(reason) = event.reason_text() {
            output.push_str(&format!(" — {reason}"));
        }
        output.push('\n');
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

fn read_events(project: &Path) -> io::Result<Snapshot> {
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

type ObservedEvents<'a> = [(usize, &'a Event)];

fn flow_node(
    html: &mut String,
    entries: &ObservedEvents<'_>,
    key: &str,
    name: &str,
    step: &str,
    outcome: Option<&str>,
) {
    use std::fmt::Write as _;
    let matches: Vec<_> = entries
        .iter()
        .filter(|(_, event)| {
            event.step == step && outcome.is_none_or(|value| event.outcome == value)
        })
        .collect();
    if let Some((index, last)) = matches.last() {
        // Only static labels and validated enum-like events are interpolated.
        write!(html, "<details class=\"flow-node {}\" data-node=\"{key}\" data-observed=\"true\" data-event=\"{index}\"><summary><span class=\"node-indicator\" aria-hidden=\"true\"></span><span class=\"node-title\">{name}</span><span class=\"node-state\">{}</span>", last.outcome, last.outcome).expect("write to string");
        if let Some(reason) = last.reason_text() {
            write!(html, "<span class=\"node-reason\">{reason}</span>").expect("write to string");
        }
        html.push_str("</summary><ul class=\"node-evidence\">");
        for (index, event) in matches {
            write!(
                html,
                "<li>Event {index} · operation {} · {} · {} ms",
                event.operation, event.outcome, event.millis
            )
            .expect("write to string");
            if let Some(reason) = event.reason_text() {
                write!(html, " · {reason}").expect("write to string");
            }
            html.push_str("</li>");
        }
        html.push_str("</ul></details>");
    } else {
        write!(html, "<div class=\"flow-node ghost\" data-node=\"{key}\" data-observed=\"false\"><span class=\"node-indicator\" aria-hidden=\"true\"></span><span class=\"node-title\">{name}</span><span class=\"node-state\">Not observed</span></div>").expect("write to string");
    }
}

/// A graph of the known synthetic fixture, decorated only with observed
/// events. It is not a reconstruction of arbitrary developer flow code.
fn flow_diagram(
    html: &mut String,
    entries: &ObservedEvents<'_>,
    external: bool,
    plan: Option<&[FlowKind]>,
    labels: Option<&[Option<String>]>,
) {
    const ARROW: &str = "<div class=\"flow-arrow\" aria-hidden=\"true\"></div>";
    let direct = entries
        .iter()
        .any(|(_, event)| event.step == "authentication");
    html.push_str("<div class=\"flow-map\">");
    if !external && !direct && plan.is_none() {
        // Unlinked requests have no trustworthy graph predecessor.
        for (position, (_, event)) in entries.iter().enumerate() {
            if position != 0 {
                html.push_str(ARROW);
            }
            flow_node(
                html,
                &entries[position..position + 1],
                "unlinked-event",
                event.step,
                event.step,
                Some(event.outcome),
            );
        }
        html.push_str("<p class=\"graph-note\">No verified connection to an authentication journey.</p></div>");
        return;
    }
    if external {
        flow_node(
            html,
            entries,
            "provider-start",
            "Start mock provider",
            "external provider start",
            None,
        );
        html.push_str(ARROW);
        flow_node(
            html,
            entries,
            "provider-wait",
            "Wait / poll for approval",
            "external provider poll",
            Some("waiting"),
        );
        html.push_str(ARROW);
    }
    if !external && let Some(plan) = plan {
        html.push_str("<div class=\"component-heading\">Developer-composed authentication</div>");
        for (index, kind) in plan.iter().enumerate() {
            let stage = index + 1;
            let evidence: Vec<_> = entries
                .iter()
                .copied()
                .filter(|(_, event)| event.component.is_some_and(|(id, _)| id == stage))
                .collect();
            let key = format!("component-{stage}");
            let label = labels
                .and_then(|labels| labels.get(index))
                .and_then(Option::as_deref);
            let name = |fallback: &str| format!("{stage} · {}", label.unwrap_or(fallback));
            match kind {
                FlowKind::Login => flow_node(
                    html,
                    &evidence,
                    &key,
                    &name("Login component"),
                    "flow login",
                    None,
                ),
                FlowKind::Required => flow_node(
                    html,
                    &evidence,
                    &key,
                    &name("Required check"),
                    "required check",
                    None,
                ),
                FlowKind::Conditional => {
                    flow_node(
                        html,
                        &evidence,
                        &key,
                        &name("Conditional decision"),
                        "conditional decision",
                        None,
                    );
                    let taken = evidence
                        .iter()
                        .any(|(_, e)| e.step == "conditional decision" && e.outcome == "accepted");
                    let skipped = evidence
                        .iter()
                        .any(|(_, e)| e.step == "conditional decision" && e.outcome == "skipped");
                    html.push_str(if taken {
                        "<div class=\"flow-split conditional-split continued\"><i></i><i></i></div>"
                    } else if skipped {
                        "<div class=\"flow-split conditional-split skipped\"><i></i><i></i></div>"
                    } else {
                        "<div class=\"flow-split conditional-split\"><i></i><i></i></div>"
                    });
                    html.push_str("<div class=\"lanes conditional-lanes\"><section class=\"lane\"><h4>Required</h4>");
                    flow_node(
                        html,
                        &evidence,
                        &format!("{key}-run"),
                        label.unwrap_or("Execute check"),
                        "conditional check",
                        None,
                    );
                    html.push_str("</section><section class=\"lane\"><h4>Not required</h4>");
                    flow_node(
                        html,
                        &evidence,
                        &format!("{key}-skip"),
                        "Skip check",
                        "conditional decision",
                        Some("skipped"),
                    );
                    html.push_str("</section></div>");
                    let passed = evidence
                        .iter()
                        .any(|(_, e)| e.step == "conditional check" && e.outcome == "accepted");
                    html.push_str(if passed {
                        "<div class=\"flow-split rejoin continued\"><i></i><i></i></div>"
                    } else if skipped {
                        "<div class=\"flow-split rejoin skipped\"><i></i><i></i></div>"
                    } else {
                        "<div class=\"flow-split rejoin\"><i></i><i></i></div>"
                    });
                }
            }
            html.push_str(ARROW);
        }
    }
    html.push_str(if external {
        "<div class=\"decision\"><span>Provider decision</span><small>Modeled fixture branch</small></div>"
    } else {
        "<div class=\"decision\"><span>Direct authentication</span><small>Modeled fixture branch</small></div>"
    });
    let continued = entries.iter().any(|(_, event)| {
        (event.step == "external provider poll" || event.step == "authentication")
            && event.outcome == "accepted"
    });
    let stopped = entries.iter().any(|(_, event)| {
        matches!(event.outcome, "rejected" | "cancelled" | "expired")
            && matches!(
                event.step,
                "external provider poll" | "journey cancel" | "journey expire" | "authentication"
            )
    });
    use std::fmt::Write as _;
    write!(
        html,
        "<div class=\"flow-split {} {}\" aria-hidden=\"true\"><i></i><i></i></div>",
        if continued { "continued" } else { "" },
        if stopped { "stopped" } else { "" }
    )
    .expect("write to string");
    html.push_str(if continued {
        "<div class=\"lanes\"><section class=\"lane active\">"
    } else {
        "<div class=\"lanes\"><section class=\"lane inactive\">"
    });
    html.push_str("<h4>Continue</h4>");
    if external {
        flow_node(
            html,
            entries,
            "provider-approved",
            "Approval received",
            "external provider poll",
            Some("accepted"),
        );
    } else {
        flow_node(
            html,
            entries,
            "direct-accepted",
            "Authentication accepted",
            "authentication",
            Some("accepted"),
        );
    }
    html.push_str(ARROW);
    flow_node(
        html,
        entries,
        "redirect",
        "Authorization redirect",
        "authorization redirect",
        None,
    );
    html.push_str(ARROW);
    flow_node(
        html,
        entries,
        "claims",
        "Pre-sign claim enrichment",
        "pre-sign enrichment",
        None,
    );
    html.push_str(ARROW);
    flow_node(
        html,
        entries,
        "exchange",
        "Token exchange",
        "token exchange",
        None,
    );
    html.push_str("</section>");
    html.push_str(if stopped {
        "<section class=\"lane active stop\">"
    } else {
        "<section class=\"lane inactive stop\">"
    });
    html.push_str("<h4>Stop <span>alternative outcomes</span></h4><div class=\"alternatives\">");
    if external {
        flow_node(
            html,
            entries,
            "provider-denied",
            "Provider denied / failed",
            "external provider poll",
            Some("rejected"),
        );
        flow_node(
            html,
            entries,
            "provider-cancelled",
            "Cancellation",
            "journey cancel",
            None,
        );
        flow_node(
            html,
            entries,
            "provider-expired",
            "Expired",
            "journey expire",
            Some("expired"),
        );
        // A start failure is already shown at its observed node above.
    } else {
        flow_node(
            html,
            entries,
            "direct-denied",
            "Authentication denied",
            "authentication",
            Some("rejected"),
        );
    }
    html.push_str(
        "</div><div class=\"stop-note\">Stop paths do not issue tokens</div></section></div></div>",
    );
}

fn render_ui(events: &Snapshot) -> String {
    render_ui_mode(events, None)
}

fn render_ui_mode(events: &Snapshot, checked: Option<Duration>) -> String {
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
    if let Some(checked) = checked {
        let seconds = checked.as_secs() % 86_400;
        let (hour, minute, second) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
        let style = format!(
            "<meta http-equiv=\"refresh\" content=\"1\"><style>.flow-node[data-event=\"{}\"]{{outline:2px solid currentColor;outline-offset:3px}}.flow-node[data-event=\"{}\"] .node-title:before{{content:'Latest · ';font-weight:400}}</style>",
            events.len(),
            events.len()
        );
        html = html.replacen("</head>", &format!("{style}</head>"), 1);
        html = html.replacen(
            "Re-run <code>forma inspect --ui</code> to refresh.",
            &format!("Auto-refreshes each second while the watch command runs. Last checked {hour:02}:{minute:02}:{second:02} UTC. Latest marks a recorded event, not an in-flight call. Open a separate snapshot to inspect details without refresh."),
            1,
        );
        html = html.replacen("<h1>Inspector</h1>", "<h1>Live Inspector</h1>", 1);
        html = html.replacen(
            "<title>Forma Inspector</title>",
            &format!(
                "<title>Forma Live Inspector · {} events</title>",
                events.len()
            ),
            1,
        );
    }
    let rejected = events.iter().filter(|e| e.outcome == "rejected").count();
    let journeys = operations.keys().filter(|(_, linked)| *linked).count();
    write!(html, "<section class=\"metrics\" aria-label=\"Snapshot summary\"><div><span>Verified journeys</span><strong>{journeys}</strong></div><div><span>Events</span><strong>{}</strong></div><div><span>Rejected events</span><strong>{rejected}</strong></div></section>", events.len()).expect("write to string");
    html.push_str("<input class=\"view-switch\" type=\"radio\" name=\"view\" id=\"view-flow\" checked><input class=\"view-switch\" type=\"radio\" name=\"view\" id=\"view-trace\"><nav class=\"view-tabs\" aria-label=\"Inspector view\"><label for=\"view-flow\">Flow</label><label for=\"view-trace\">Trace</label></nav><section class=\"flow-view\" aria-label=\"Flow view\"><div class=\"view-heading\"><h2>Authentication flow</h2><span class=\"legend\"><i></i> Observed <i class=\"ghost-marker\"></i> Not observed</span></div>");
    if operations.is_empty() {
        html.push_str(if checked.is_some() { "<p class=\"empty\">No completed events recorded yet. Start a login.</p>" } else { "<p class=\"empty\">No completed events recorded yet. Run a login, then create a new snapshot.</p>" });
    }
    for id in events.plans.keys() {
        if !operations.keys().any(|(op, _)| op == id) {
            operations.entry((*id, false)).or_default();
        }
    }
    // Render graphs from the same validated operation grouping as the trace.
    let mut graphs: Vec<_> = operations.iter().collect();
    if checked.is_some() {
        graphs.sort_by_key(|(key, entries)| {
            std::cmp::Reverse((entries.last().map(|(index, _)| *index).unwrap_or(0), key.0))
        });
    }
    for (&(id, linked), entries) in graphs {
        let external = entries
            .iter()
            .any(|(_, event)| event.step == "external provider start");
        let label = if linked || external {
            format!("Journey {id}")
        } else {
            format!("Operation {id} · unlinked")
        };
        let status = if linked {
            "Verified exchange"
        } else if external {
            match entries.last().map(|(_, event)| event.outcome) {
                Some("waiting") => "Waiting",
                Some("cancelled") => "Cancelled",
                Some("expired") => "Expired",
                Some("rejected") => "Rejected",
                _ => "Exchange not verified",
            }
        } else {
            "Unlinked"
        };
        write!(html, "<section class=\"graph-card\" aria-label=\"Flow {label}\"><header><h3>{label}</h3><span>{status}</span></header>").expect("write to string");
        flow_diagram(
            &mut html,
            entries,
            external,
            events.plans.get(&id).map(Vec::as_slice),
            events.labels.get(&id).map(Vec::as_slice),
        );
        html.push_str("</section>");
    }
    html.push_str("</section><section class=\"trace-view\" aria-label=\"Trace view\"><h2>Observed journeys and operations</h2>");
    if operations.is_empty() {
        html.push_str("<p class=\"empty\">No completed events recorded yet.</p>");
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
            write!(html, "<li><details><summary><span class=\"dot {}\" aria-hidden=\"true\"></span><span class=\"step\">{}</span><span class=\"outcome {}\">{}</span><span class=\"duration\">{} ms</span></summary><dl><div><dt>Recorded event</dt><dd>{index}</dd></div><div><dt>Operation</dt><dd>{}</dd></div><div><dt>Outcome</dt><dd>{}</dd></div><div><dt>Elapsed</dt><dd>{} ms</dd></div>{}</dl></details></li>",
                event.outcome, if let Some((stage, _)) = event.component { format!("Component {stage}: {}", events.labels.get(&event.operation).and_then(|labels| labels.get(stage - 1)).and_then(Option::as_deref).unwrap_or(event.step)) } else { event.step.to_string() }, event.outcome, event.outcome, event.millis, event.operation, event.outcome, event.millis, event.reason_text().map(|reason| format!("<div><dt>Reason</dt><dd>{reason}</dd></div>")).unwrap_or_default()).expect("write to string");
        }
        html.push_str("</ol></section>");
    }
    html.push_str("</section></main></body></html>");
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

/// A unique, private watch file for the current CLI session. No listener or script.
pub struct LiveInspector {
    project: PathBuf,
    path: PathBuf,
}

impl LiveInspector {
    /// Start after the runtime has created a trace. Existing files are never reused.
    pub fn start(project: &Path) -> io::Result<Self> {
        let events = read_events(project)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let path = directory(project).join(format!(
            "inspector-live-{:032}-{}.html",
            now.as_nanos(),
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        if let Err(error) = file.write_all(render_ui_mode(&events, Some(now)).as_bytes()) {
            let _ = fs::remove_file(&path);
            return Err(error);
        }
        Ok(Self {
            project: project.to_path_buf(),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validate again before publishing, replacing atomically instead of truncating
    /// the browser's page. On a read or write failure, withdraw the stale view.
    pub fn refresh(&self) -> io::Result<()> {
        let result = (|| {
            let events = read_events(&self.project)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?;
            let temporary = self.path.with_extension("tmp");
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            let result = file
                .write_all(render_ui_mode(&events, Some(now)).as_bytes())
                .and_then(|()| {
                    drop(file);
                    fs::rename(&temporary, &self.path)
                });
            if result.is_err() {
                let _ = fs::remove_file(&temporary);
            }
            result
        })();
        if result.is_err() {
            // Do not continue presenting a previously valid run as current.
            let _ = fs::remove_file(&self.path);
        }
        result
    }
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
        assert!(render_ui(&Snapshot::default()).contains("No completed events"));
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
    fn graph_shows_observed_branch_only_and_unlinked_operations_separately() {
        let raw = "1 external_provider_start waiting 0\n1 external_provider_poll waiting 2\n1 external_provider_poll accepted 3\n1 authorization_redirect returned 0\n2 pre_sign_enrichment accepted 1\n2 token_exchange accepted 4\nlink 1 2\n3 token_exchange rejected 0\n";
        let html = render_ui(&parse(raw).unwrap());
        assert!(html.contains("id=\"view-flow\" checked"));
        assert!(html.contains("aria-label=\"Flow Journey 1\""));
        assert!(html.contains("data-node=\"provider-approved\" data-observed=\"true\""));
        assert!(html.contains("data-node=\"provider-denied\" data-observed=\"false\""));
        assert!(html.contains("data-node=\"exchange\" data-observed=\"true\""));
        assert!(html.contains("aria-label=\"Flow Operation 3 · unlinked\""));
        assert!(html.contains("No verified connection to an authentication journey"));
        assert!(html.contains("aria-label=\"Trace view\""));
        let cancelled = render_ui(
            &parse("1 external_provider_start waiting 0\n1 journey_cancel cancelled 0\n").unwrap(),
        );
        assert!(cancelled.contains("data-node=\"provider-cancelled\" data-observed=\"true\""));
        assert!(cancelled.contains("data-node=\"exchange\" data-observed=\"false\""));
        let direct = render_ui(&parse("1 authentication rejected 0\n").unwrap());
        assert!(direct.contains("data-node=\"direct-denied\" data-observed=\"true\""));
        assert!(direct.contains("data-node=\"direct-accepted\" data-observed=\"false\""));
    }

    #[test]
    fn composed_flow_graph_validates_stage_order_and_skipped_branch() {
        let raw = "flow 1 login required conditional required\ncomponent 1 1 run accepted 0\ncomponent 1 2 run accepted 1\ncomponent 1 3 decision skipped 0\ncomponent 1 4 run rejected 0\n1 authentication rejected 0\n";
        let snapshot = parse(raw).unwrap();
        let html = render_ui(&snapshot);
        assert!(html.contains("data-node=\"component-2\" data-observed=\"true\""));
        assert!(html.contains("data-node=\"component-3-skip\" data-observed=\"true\""));
        assert!(html.contains("data-node=\"component-3-run\" data-observed=\"false\""));
        assert!(html.contains("4 · Required check"));
        assert!(html.contains("data-node=\"exchange\" data-observed=\"false\""));
        for malformed in [
            "flow 1 required login\n",
            "flow 1 login UNKNOWN\n",
            "component 1 1 run accepted 0\n",
            "flow 1 login required\ncomponent 1 2 run accepted 0\n",
            "flow 1 login conditional\ncomponent 1 1 run accepted 0\ncomponent 1 2 run accepted 1\n",
            "flow 1 login conditional\ncomponent 1 1 run accepted 0\n1 authentication accepted 0\n",
        ] {
            assert!(parse(malformed).is_err());
        }
    }

    #[test]
    fn component_reasons_are_closed_codes_consistent_with_results() {
        let plan = "flow 1 login required conditional\ncomponent 1 1 run accepted 0\n";
        assert!(
            parse(&format!(
                "{plan}component 1 2 run accepted 1 policy_permit\n"
            ))
            .is_ok()
        );
        assert!(
            parse(&format!(
                "{plan}component 1 2 run rejected 1 extension_cancelled\n"
            ))
            .is_ok()
        );
        for malformed in [
            "component 1 2 run accepted 1 SECRET\n",
            "component 1 2 run accepted 1 policy_missing_role\n",
            "component 1 2 run rejected 1 policy_permit\n",
            "component 1 2 run accepted 1 policy_permit extra\n",
            "component 1 2 run accepted 1\ncomponent 1 3 decision accepted 0 policy_permit\n",
        ] {
            assert!(parse(&format!("{plan}{malformed}")).is_err(), "{malformed}");
        }
        assert!(parse("flow 1 login\ncomponent 1 1 run accepted 0 policy_permit\n").is_err());
        for reason in FlowReason::ALL {
            let slot = ReasonSlot::default();
            assert_eq!(slot.get(), None);
            slot.set(reason);
            assert_eq!(slot.get(), Some(reason));
            assert_eq!(FlowReason::parse(reason.text().0), Some(reason));
        }
    }

    #[test]
    fn named_stages_are_safe_and_backward_compatible() {
        let snapshot = parse("flow 1 login:Synthetic~login required:Verify~subject conditional\ncomponent 1 1 run accepted 0\ncomponent 1 2 run accepted 1\ncomponent 1 3 decision skipped 0\n1 authentication accepted 0\n").unwrap();
        let html = render_ui(&snapshot);
        assert!(html.contains("1 · Synthetic login"));
        assert!(html.contains("2 · Verify subject"));
        assert!(html.contains("3 · Conditional decision"));
        for invalid in [
            "",
            " ",
            "123",
            " trailing ",
            "<script>",
            "a&b",
            "a\nb",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(!valid_label(invalid));
        }
        assert!(FlowLabel::new("Verify subject-2").is_some());
        for malformed in [
            "login:<script>",
            "login:~leading",
            "login:trailing~",
            "login:a&b",
            "login:",
        ] {
            assert!(parse(&format!("flow 1 {malformed}\n")).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn long_named_plans_respect_the_byte_cap() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let project = std::env::temp_dir().join(format!("forma-label-bound-{stamp}"));
        fs::create_dir(&project).unwrap();
        let trace = PreviewTrace::create(&project).unwrap();
        let mut plan = vec![FlowKind::Required; MAX_FLOW_STAGES];
        plan[0] = FlowKind::Login;
        let labels =
            vec![FlowLabel::new("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn"); MAX_FLOW_STAGES];
        assert!(labels[0].is_some());
        let mut accepted = 0;
        for operation in 1..=MAX_EVENTS as u64 {
            if trace.record_plan(operation, &plan, Some(&labels)) {
                accepted += 1;
            }
        }
        assert!(accepted > 0 && accepted < MAX_EVENTS);
        drop(trace);
        let path = fs::read_dir(directory(&project))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(fs::metadata(&path).unwrap().len() <= MAX_FILE_BYTES);
        assert!(parse(&fs::read_to_string(path).unwrap()).is_ok());
        fs::remove_dir_all(project).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn live_view_is_private_updates_and_withdraws_on_corrupt_trace() {
        use std::os::unix::fs::PermissionsExt;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let project = std::env::temp_dir().join(format!("forma-live-view-{stamp}"));
        fs::create_dir(&project).unwrap();
        let trace = PreviewTrace::create(&project).unwrap();
        let op = trace.operation();
        let live = LiveInspector::start(&project).unwrap();
        let snapshot = inspect_ui(&project).unwrap();
        assert_ne!(live.path(), snapshot);
        assert!(
            fs::read_to_string(&snapshot)
                .unwrap()
                .contains("No completed events")
        );
        assert!(
            fs::read_to_string(live.path())
                .unwrap()
                .contains("http-equiv=\"refresh\" content=\"1\"")
        );
        trace.record(
            op,
            PreviewStep::ExternalProviderStart,
            PreviewOutcome::Waiting,
            Duration::ZERO,
        );
        live.refresh().unwrap();
        let html = fs::read_to_string(live.path()).unwrap();
        assert!(
            html.contains("data-node=\"provider-start\" data-observed=\"true\" data-event=\"1\"")
        );
        assert!(html.contains("Forma Live Inspector · 1 events"));
        assert!(html.contains("data-event=\"1\"]{outline"));
        assert_eq!(
            fs::metadata(live.path()).unwrap().permissions().mode() & 0o077,
            0
        );
        trace.record(
            op,
            PreviewStep::JourneyCancel,
            PreviewOutcome::Cancelled,
            Duration::ZERO,
        );
        live.refresh().unwrap();
        let html = fs::read_to_string(live.path()).unwrap();
        assert!(
            html.contains(
                "data-node=\"provider-cancelled\" data-observed=\"true\" data-event=\"2\""
            )
        );
        assert!(html.contains("data-event=\"2\"]{outline"));
        assert!(
            fs::read_to_string(snapshot)
                .unwrap()
                .contains("No completed events")
        );
        let newest = PreviewTrace::create(&project).unwrap();
        newest.record(
            newest.operation(),
            PreviewStep::TokenExchange,
            PreviewOutcome::Rejected,
            Duration::ZERO,
        );
        live.refresh().unwrap();
        assert!(
            !fs::read_to_string(live.path())
                .unwrap()
                .contains("provider-cancelled")
        );
        let path = fs::read_dir(directory(&project))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_str().is_some_and(valid_name))
            .map(|entry| entry.path())
            .max()
            .unwrap();
        OpenOptions::new()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"1 SECRET accepted 0\n")
            .unwrap();
        assert!(live.refresh().is_err());
        assert!(!live.path().exists());
        drop(newest);
        drop(trace);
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
