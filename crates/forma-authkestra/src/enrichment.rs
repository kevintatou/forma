//! Required local-preview enrichment. Engine types never cross the SDK boundary.

use authkestra_op::store::{PreSignClaims, PreSignClaimsError, PreSignHook};
use forma::{
    ClaimTarget, ClaimValue, LocalClient, LocalScope, SyntheticClaims, SyntheticGrantContext,
    SyntheticGrantEnrichment, SyntheticIdentity,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

// Carry over the existing experimental bridge's narrow preview policy:
fn project(
    claims: &SyntheticClaims,
    scopes: &[LocalScope],
) -> Result<PreSignClaims, PreSignClaimsError> {
    let mut result = PreSignClaims::default();
    for (target, allowed, output) in [
        (ClaimTarget::AccessToken, "membership", &mut result.access),
        (ClaimTarget::IdToken, "display_tier", &mut result.id),
    ] {
        for (name, value) in claims.iter(target) {
            let ClaimValue::Text(value) = value else {
                return Err(PreSignClaimsError);
            };
            if name != allowed
                || !scopes.contains(&LocalScope::Profile)
                || value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(PreSignClaimsError);
            }
            output.insert(name.into(), serde_json::Value::String(value.clone()));
        }
    }
    Ok(result)
}

pub(super) fn grant_hook<E, O>(
    client: LocalClient,
    provider: E,
    observer: O,
) -> PreSignHook
where
    E: SyntheticGrantEnrichment + 'static,
    O: Fn(bool, Duration) + Send + Sync + 'static,
{
    let provider = Arc::new(provider);
    let observer = Arc::new(observer);
    Arc::new(move |subject, client_id, granted_scope| {
        let client = client.clone();
        let provider = Arc::clone(&provider);
        let observer = Arc::clone(&observer);
        Box::pin(async move {
            let started = Instant::now();
            let result = async {
                if client.id().as_str() != client_id {
                    return Err(PreSignClaimsError);
                }
                let identity = SyntheticIdentity::new(subject).map_err(|_| PreSignClaimsError)?;
                let scopes = granted_scope
                    .split_ascii_whitespace()
                    .map(|scope| match scope {
                        "openid" => Ok(LocalScope::OpenId),
                        "profile" => Ok(LocalScope::Profile),
                        _ => Err(PreSignClaimsError),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let context = SyntheticGrantContext::from_adapter(&client, &identity, &scopes)
                    .map_err(|_| PreSignClaimsError)?;
                let proposed =
                    tokio::time::timeout(Duration::from_millis(500), provider.enrich_grant(context))
                        .await
                        .map_err(|_| PreSignClaimsError)?
                        .map_err(|_| PreSignClaimsError)?;
                project(&proposed, &scopes)
            }
            .await;
            observer(result.is_ok(), started.elapsed());
            result
        })
    })
}
