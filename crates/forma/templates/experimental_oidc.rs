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

// A code-owned role + attribute policy over fixed synthetic facts.
fn sign_in_policy() -> Result<impl SyntheticCheck, PolicyError> {
    let sign_in = PolicyAction::new("sign-in")?;
    let policy = NativePolicy::new(sign_in.clone())
        .require_role("member")?
        .require_attribute("account_active", PolicyValue::Bool(true))?;
    Ok(SyntheticPolicyCheck::new(
        sign_in,
        policy,
        |client: &ClientId, subject: &SyntheticIdentity, action: &PolicyAction| {
            SyntheticPolicyFacts::new(client, subject, action)
                .with_role("member")?
                .with_attribute("account_active", PolicyValue::Bool(ACCOUNT_ACTIVE))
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

fn application(address: std::net::SocketAddr) -> Result<LocalApplication<impl SyntheticAuthentication>, Box<dyn std::error::Error>> {
    let flow = SyntheticFlow::new(Login).named("Synthetic login")?
        .then(SyntheticSubjectCheck).named("Verify synthetic subject")?
        .then_if(|_, _| Ok(REQUIRE_ADDITIONAL_CHECK), SyntheticSubjectCheck)
        .named("Additional synthetic check")?
        .then(sign_in_policy()?).named("Sign-in policy")?;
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
