use crate::preview_inspector::{FlowKind, FlowLabel, FlowPhase, FlowResult, ReasonSlot};
use crate::{LocalError, SyntheticAuthentication, SyntheticContext, SyntheticIdentity};
use std::{future::Future, time::Instant};

/// An application-owned, synthetic post-authentication check.
/// Checks cannot replace the identity. No credentials, grants or tokens are involved.
pub trait SyntheticCheck: Send + Sync {
    fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send;
}

/// A reusable, explicitly ordered local synthetic authentication composition.
/// The first component establishes identity; subsequent checks must succeed.
/// This is not a production or durable workflow engine.
pub struct SyntheticFlow<A> {
    authentication: A,
    plan: Vec<FlowKind>,
    labels: Vec<Option<FlowLabel>>,
}

impl<A: SyntheticAuthentication> SyntheticFlow<A> {
    pub fn new(authentication: A) -> Self {
        Self {
            authentication,
            plan: vec![FlowKind::Login],
            labels: vec![None],
        }
    }

    /// Optional display label for the immediately preceding component.
    /// Use a static code-level name, never personal data or secrets.
    pub fn named(mut self, name: &'static str) -> Result<Self, LocalError> {
        let name = FlowLabel::new(name).ok_or(LocalError::InvalidFlowLabel)?;
        *self.labels.last_mut().expect("flow always has login stage") = Some(name);
        Ok(self)
    }

    /// Append a required check. It cannot run until all preceding steps succeed.
    #[must_use]
    pub fn then<C: SyntheticCheck>(self, check: C) -> SyntheticFlow<impl SyntheticAuthentication> {
        let mut plan = self.plan.clone();
        let mut labels = self.labels.clone();
        labels.push(None);
        plan.push(FlowKind::Required);
        let stage = plan.len();
        SyntheticFlow {
            authentication: Checked {
                authentication: self,
                check,
                stage,
            },
            plan,
            labels,
        }
    }

    /// Append a conditional check. Only explicit Ok(false) skips the check.
    #[must_use]
    pub fn then_if<P, C>(self, required: P, check: C) -> SyntheticFlow<impl SyntheticAuthentication>
    where
        P: Fn(SyntheticContext<'_>, &SyntheticIdentity) -> Result<bool, LocalError> + Send + Sync,
        C: SyntheticCheck,
    {
        let mut plan = self.plan.clone();
        let mut labels = self.labels.clone();
        labels.push(None);
        plan.push(FlowKind::Conditional);
        let stage = plan.len();
        SyntheticFlow {
            authentication: ConditionalChecked {
                authentication: self,
                required,
                check,
                stage,
            },
            plan,
            labels,
        }
    }
}

fn result<T>(value: &Result<T, LocalError>) -> FlowResult {
    if value.is_ok() {
        FlowResult::Accepted
    } else {
        FlowResult::Rejected
    }
}

impl<A: SyntheticAuthentication> SyntheticAuthentication for SyntheticFlow<A> {
    fn preview_flow(&self) -> Option<&[FlowKind]> {
        Some(&self.plan)
    }
    fn preview_labels(&self) -> Option<&[Option<FlowLabel>]> {
        Some(&self.labels)
    }
    async fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> Result<SyntheticIdentity, LocalError> {
        let started = Instant::now();
        let value = self
            .authentication
            .authenticate(if self.plan.len() == 1 {
                context.without_observation()
            } else {
                context
            })
            .await;
        if self.plan.len() == 1 {
            context.record_flow(1, FlowPhase::Run, result(&value), started.elapsed(), None);
        }
        value
    }
}

struct Checked<A, C> {
    authentication: A,
    check: C,
    stage: usize,
}

impl<A: SyntheticAuthentication, C: SyntheticCheck> SyntheticAuthentication for Checked<A, C> {
    async fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> Result<SyntheticIdentity, LocalError> {
        let identity = self.authentication.authenticate(context).await?;
        run_check(&self.check, self.stage, context, &identity).await?;
        Ok(identity)
    }
}

async fn run_check<C: SyntheticCheck>(
    check: &C,
    stage: usize,
    context: SyntheticContext<'_>,
    identity: &SyntheticIdentity,
) -> Result<(), LocalError> {
    let started = Instant::now();
    let reason = ReasonSlot::default();
    let checked = check
        .check(context.without_observation().explaining(&reason), identity)
        .await;
    context.record_flow(
        stage,
        FlowPhase::Run,
        result(&checked),
        started.elapsed(),
        reason.get(),
    );
    if checked.is_err()
        && let Some(name) = reason.condition()
    {
        context.record_condition(stage, &name);
    }
    checked
}

struct ConditionalChecked<A, P, C> {
    authentication: A,
    required: P,
    check: C,
    stage: usize,
}

impl<A, P, C> SyntheticAuthentication for ConditionalChecked<A, P, C>
where
    A: SyntheticAuthentication,
    P: Fn(SyntheticContext<'_>, &SyntheticIdentity) -> Result<bool, LocalError> + Send + Sync,
    C: SyntheticCheck,
{
    async fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> Result<SyntheticIdentity, LocalError> {
        let identity = self.authentication.authenticate(context).await?;
        let started = Instant::now();
        let required = (self.required)(context.without_observation(), &identity);
        let decision = match &required {
            Ok(true) => FlowResult::Accepted,
            Ok(false) => FlowResult::Skipped,
            Err(_) => FlowResult::Rejected,
        };
        context.record_flow(
            self.stage,
            FlowPhase::Decision,
            decision,
            started.elapsed(),
            None,
        );
        if required? {
            run_check(&self.check, self.stage, context, &identity).await?;
        }
        Ok(identity)
    }
}
