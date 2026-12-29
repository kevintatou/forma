//! Regression tests added by `forma inspect --regression`.
use super::*;
use std::{
    future::Future,
    task::{Context, Poll, Waker},
};

const ALL_RULES_MET: Facts = Facts { member: true, account_active: true };

// Made-up facts where exactly one rule is not met. Add a line here for every
// rule you add to `sign_in_policy`.
#[allow(dead_code)]
fn sign_in_breaking(rule: &str) -> Result<(), LocalError> {
    sign_in_with(match rule {
        "member" => Facts { member: false, ..ALL_RULES_MET },
        "account_active" => Facts { account_active: false, ..ALL_RULES_MET },
        _ => panic!("add made-up facts for rule `{rule}` to sign_in_breaking"),
    })
}

#[allow(dead_code)]
fn sign_in_with(facts: Facts) -> Result<(), LocalError> {
    let app = application_with("127.0.0.1:4100".parse().unwrap(), facts).unwrap();
    let client = ClientId::new("native-demo")?;
    let attempt = app.authenticate_synthetic(&client, "http://127.0.0.1:4100/callback");
    // The synthetic components complete immediately, so no runtime is needed.
    match std::pin::pin!(attempt).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result.map(|_| ()),
        Poll::Pending => panic!("synthetic component unexpectedly waited"),
    }
}
