use crate::{LocalError, SyntheticAuthentication, SyntheticContext, SyntheticIdentity};
use std::future::Future;

/// An application-owned, synthetic post-authentication check.
///
/// Checks see the registered client and the identity returned by the initial
/// authentication component. They may accept or deny it, but cannot replace
/// the identity. No credentials, grants or tokens are involved.
pub trait SyntheticCheck: Send + Sync {
    fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> impl Future<Output = Result<(), LocalError>> + Send;
}

/// A reusable, explicitly ordered local synthetic authentication composition.
///
/// The first component establishes a synthetic identity; subsequent checks
/// must succeed before that identity is returned. Errors stop the flow.
/// This is not a production authentication or durable workflow engine.
pub struct SyntheticFlow<A> {
    authentication: A,
}

impl<A: SyntheticAuthentication> SyntheticFlow<A> {
    pub fn new(authentication: A) -> Self {
        Self { authentication }
    }

    /// Append a required check. It cannot run until all preceding steps succeed.
    #[must_use]
    pub fn then<C: SyntheticCheck>(self, check: C) -> SyntheticFlow<impl SyntheticAuthentication> {
        SyntheticFlow::new(Checked {
            authentication: self.authentication,
            check,
        })
    }

    /// Append a check that runs only when the application explicitly requires it.
    ///
    /// The decision runs once, after preceding steps succeed. An error in the
    /// decision stops the flow; only an explicit `Ok(false)` skips the check.
    #[must_use]
    pub fn then_if<P, C>(
        self,
        required: P,
        check: C,
    ) -> SyntheticFlow<impl SyntheticAuthentication>
    where
        P: Fn(SyntheticContext<'_>, &SyntheticIdentity) -> Result<bool, LocalError> + Send + Sync,
        C: SyntheticCheck,
    {
        self.then(Conditional { required, check })
    }
}

impl<A: SyntheticAuthentication> SyntheticAuthentication for SyntheticFlow<A> {
    fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        self.authentication.authenticate(context)
    }
}

struct Checked<A, C> {
    authentication: A,
    check: C,
}

impl<A: SyntheticAuthentication, C: SyntheticCheck> SyntheticAuthentication for Checked<A, C> {
    async fn authenticate(
        &self,
        context: SyntheticContext<'_>,
    ) -> Result<SyntheticIdentity, LocalError> {
        let identity = self.authentication.authenticate(context).await?;
        self.check.check(context, &identity).await?;
        Ok(identity)
    }
}

struct Conditional<P, C> {
    required: P,
    check: C,
}

impl<P, C> SyntheticCheck for Conditional<P, C>
where
    P: Fn(SyntheticContext<'_>, &SyntheticIdentity) -> Result<bool, LocalError> + Send + Sync,
    C: SyntheticCheck,
{
    async fn check(
        &self,
        context: SyntheticContext<'_>,
        identity: &SyntheticIdentity,
    ) -> Result<(), LocalError> {
        if (self.required)(context, identity)? {
            self.check.check(context, identity).await?;
        }
        Ok(())
    }
}
