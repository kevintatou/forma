//! Experimental localhost-only OIDC app with synthetic identities.
use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LocalScope,
    LoopbackRedirect, SyntheticAuthentication, SyntheticClaims, SyntheticContext,
    SyntheticGrantContext, SyntheticGrantEnrichment, SyntheticIdentity, SyntheticCheck, SyntheticFlow,
    NativePolicy, PolicyAction, PolicyError, PolicyValue, SyntheticPolicyCheck, SyntheticPolicyFacts,
};
use forma_native_authkestra_bridge::{run_local, run_local_with_mock_external};

struct Login;
impl SyntheticAuthentication for Login {
    async fn authenticate(&self, _: SyntheticContext<'_>) -> Result<SyntheticIdentity, LocalError> {
        SyntheticIdentity::new("native-synthetic-user")
    }
}

// Preview-only check: accepts the exact synthetic subject from Login.
struct SyntheticSubjectCheck;
impl SyntheticCheck for SyntheticSubjectCheck {
    async fn check(&self, _: SyntheticContext<'_>, identity: &SyntheticIdentity) -> Result<(), LocalError> {
        if identity.subject() == "native-synthetic-user" { Ok(()) } else { Err(LocalError::AuthenticationDenied) }
    }
}

// Change this to true to exercise the additional (synthetic) conditional check.
const REQUIRE_ADDITIONAL_CHECK: bool = false;

// Change this to false to see the sign-in policy deny in the Inspector.
const ACCOUNT_ACTIVE: bool = true;

// The synthetic facts the policy looks at.
#[derive(Clone, Copy)]
struct Facts {
    member: bool,
    account_active: bool,
}

// A code-owned role + attribute policy over fixed synthetic facts.
fn sign_in_policy(facts: Facts) -> Result<impl SyntheticCheck, PolicyError> {
    let sign_in = PolicyAction::new("sign-in")?;
    let policy = NativePolicy::new(sign_in.clone())
        .require_role("member")?
        .require_attribute("account_active", PolicyValue::Bool(true))?;
    Ok(SyntheticPolicyCheck::new(
        sign_in,
        policy,
        move |client: &ClientId, subject: &SyntheticIdentity, action: &PolicyAction| {
            let mut known = SyntheticPolicyFacts::new(client, subject, action);
            if facts.member {
                known = known.with_role("member")?;
            }
            known.with_attribute("account_active", PolicyValue::Bool(facts.account_active))
        },
    ))
}

// Change this synthetic tier, restart forma dev, and sign in again.
const MEMBERSHIP_TIER: &str = "gold";

struct Membership;
impl SyntheticGrantEnrichment for Membership {
    async fn enrich_grant(
        &self,
        context: SyntheticGrantContext<'_>,
    ) -> Result<SyntheticClaims, LocalError> {
        membership(context.scopes().contains(&LocalScope::Profile))
    }
}

fn membership(profile: bool) -> Result<SyntheticClaims, LocalError> {
    let mut claims = SyntheticClaims::new();
    if profile {
        claims.insert(
            ClaimTarget::AccessToken,
            "membership",
            ClaimValue::Text(MEMBERSHIP_TIER.into()),
        )?;
        claims.insert(
            ClaimTarget::IdToken,
            "display_tier",
            ClaimValue::Text(MEMBERSHIP_TIER.into()),
        )?;
    }
    Ok(claims)
}

fn application(address: std::net::SocketAddr) -> Result<LocalApplication<impl SyntheticAuthentication>, Box<dyn std::error::Error>> {
    let facts = Facts { member: true, account_active: ACCOUNT_ACTIVE };
    application_with(address, facts)
}

fn application_with(address: std::net::SocketAddr, facts: Facts) -> Result<LocalApplication<impl SyntheticAuthentication>, Box<dyn std::error::Error>> {
    let flow = SyntheticFlow::new(Login).named("Synthetic login")?
        .then(SyntheticSubjectCheck).named("Verify synthetic subject")?
        .then_if(|_, _| Ok(REQUIRE_ADDITIONAL_CHECK), SyntheticSubjectCheck)
        .named("Additional synthetic check")?
        .then(sign_in_policy(facts)?).named("Sign-in policy")?;
    let mut app = LocalApplication::new(flow);
    app.register(
        LocalClient::new(
            ClientId::new("native-demo")?,
            LoopbackRedirect::new(address, "/callback")?,
        )
        .with_profile(),
    )?;
    Ok(app)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => run_local(application, Membership),
        [flag] if flag == "--mock-external" => run_local_with_mock_external(application, Membership),
        _ => Err("expected no arguments or --mock-external".into()),
    }
}

// Tests written by `forma inspect --regression`.
#[cfg(test)]
mod regressions;

// `forma test` runs these without a server, browser or external service.
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    // The synthetic components above complete immediately, so no runtime is needed.
    fn ready<F: Future>(future: F) -> F::Output {
        match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("synthetic component unexpectedly waited"),
        }
    }

    fn sign_in(account_active: bool, client: &str, redirect: &str) -> Result<(), LocalError> {
        let address = "127.0.0.1:4100".parse().unwrap();
        let facts = Facts { member: true, account_active };
        let app = application_with(address, facts).unwrap();
        let client = ClientId::new(client)?;
        ready(app.authenticate_synthetic(&client, redirect)).map(|_| ())
    }

    const CALLBACK: &str = "http://127.0.0.1:4100/callback";

    #[test]
    fn active_account_signs_in_and_inactive_account_is_denied() {
        assert_eq!(sign_in(true, "native-demo", CALLBACK), Ok(()));
        assert_eq!(
            sign_in(false, "native-demo", CALLBACK),
            Err(LocalError::AuthenticationDenied)
        );
    }

    #[test]
    fn unknown_client_and_unregistered_redirect_are_refused() {
        assert_eq!(
            sign_in(true, "someone-else", CALLBACK),
            Err(LocalError::UnknownClient)
        );
        for redirect in [
            "http://127.0.0.1:4101/callback",
            "http://127.0.0.1:4100/callback/extra",
            "http://127.0.0.1:4100/callback?next=elsewhere",
        ] {
            assert_eq!(
                sign_in(true, "native-demo", redirect),
                Err(LocalError::RedirectMismatch)
            );
        }
    }

    #[test]
    fn protocol_claims_cannot_be_overwritten() {
        for name in ["iss", "sub", "aud", "exp", "nonce"] {
            for target in [ClaimTarget::AccessToken, ClaimTarget::IdToken] {
                assert_eq!(
                    SyntheticClaims::new().insert(target, name, ClaimValue::Text("x".into())),
                    Err(LocalError::ProtectedClaim)
                );
            }
        }
    }

    #[test]
    fn separates_claims_and_requires_profile() {
        let claims = membership(true).unwrap();
        assert_eq!(
            claims.get(ClaimTarget::AccessToken, "membership"),
            Some(&ClaimValue::Text(MEMBERSHIP_TIER.into()))
        );
        assert_eq!(
            claims.get(ClaimTarget::IdToken, "display_tier"),
            Some(&ClaimValue::Text(MEMBERSHIP_TIER.into()))
        );
        assert!(claims.get(ClaimTarget::IdToken, "membership").is_none());
        assert!(
            membership(false)
                .unwrap()
                .get(ClaimTarget::AccessToken, "membership")
                .is_none()
        );
    }
}
