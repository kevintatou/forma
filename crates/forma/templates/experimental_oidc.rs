//! Experimental localhost-only OIDC app with synthetic identities.
use forma::{
    ClaimTarget, ClaimValue, ClientId, LocalApplication, LocalClient, LocalError, LocalScope,
    LoopbackRedirect, SyntheticAuthentication, SyntheticClaims, SyntheticContext,
    SyntheticGrantContext, SyntheticGrantEnrichment, SyntheticIdentity,
};
use forma_native_authkestra_bridge::run_local;

struct Login;
impl SyntheticAuthentication for Login {
    async fn authenticate(&self, _: SyntheticContext<'_>) -> Result<SyntheticIdentity, LocalError> {
        SyntheticIdentity::new("native-synthetic-user")
    }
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    run_local(
        |address| {
            let mut app = LocalApplication::new(Login);
            app.register(
                LocalClient::new(
                    ClientId::new("native-demo")?,
                    LoopbackRedirect::new(address, "/callback")?,
                )
                .with_profile(),
            )?;
            Ok(app)
        },
        Membership,
    )
}
