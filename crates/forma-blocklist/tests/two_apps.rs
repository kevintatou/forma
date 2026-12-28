//! Two applications compose the same packaged component with their own lists.

use forma::{
    ClientId, ExtensionBudget, ExtensionCapabilities, ExtensionStop, LocalApplication, LocalClient,
    LocalError, LoopbackRedirect, SyntheticAuthentication, SyntheticContext,
    SyntheticExtensionCheck, SyntheticFlow, SyntheticIdentity,
};
use forma_blocklist::Blocklist;
use std::{
    future::{Future, Pending, pending},
    pin::pin,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("test unexpectedly suspended"),
    }
}

struct SignIn(&'static str);

impl SyntheticAuthentication for SignIn {
    async fn authenticate(&self, _: SyntheticContext<'_>) -> Result<SyntheticIdentity, LocalError> {
        SyntheticIdentity::new(self.0)
    }
}

// The mock component finishes at once, so no timer is needed here.
fn never(_: Instant) -> Pending<ExtensionStop> {
    pending()
}

/// One application: its own client, user and block list. Returns the subject.
fn sign_in(
    app_name: &str,
    user: &'static str,
    blocked: &[&str],
    capabilities: ExtensionCapabilities,
) -> Result<String, LocalError> {
    let check = SyntheticExtensionCheck::packaged(
        Blocklist::new(blocked.iter().copied()),
        capabilities,
        ExtensionBudget::new(Duration::from_secs(1)).unwrap(),
        never,
    )
    .expect("component matches this SDK");
    let id = ClientId::new(app_name).unwrap();
    let redirect = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback").unwrap();
    let mut app = LocalApplication::new(SyntheticFlow::new(SignIn(user)).then(check));
    app.register(LocalClient::new(id.clone(), redirect.clone()))?;
    finish(app.authenticate_synthetic(&id, redirect.as_str()))
        .map(|identity| identity.subject().to_string())
}

#[test]
fn each_application_applies_only_its_own_list() {
    let allow = Blocklist::capabilities;
    assert_eq!(
        sign_in("shop", "alice", &["mallory"], allow()).as_deref(),
        Ok("alice")
    );
    assert_eq!(
        sign_in("admin", "alice", &["alice"], allow()),
        Err(LocalError::AuthenticationDenied)
    );
    assert_eq!(
        sign_in("admin", "mallory", &["alice"], allow()).as_deref(),
        Ok("mallory")
    );
}

#[test]
fn an_application_that_withholds_access_gets_a_denial() {
    assert_eq!(
        sign_in("shop", "alice", &[], ExtensionCapabilities::none()),
        Err(LocalError::AuthenticationDenied)
    );
}
