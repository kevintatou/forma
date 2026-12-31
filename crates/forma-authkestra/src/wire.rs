//! Local-preview wire documents for an HTTP host.
//! No native protocol-engine objects are exposed. These serializers neither
//! mount endpoints nor authenticate requests. Never log the token document.

pub mod requests;

use forma::{EngineError, IssuedTokens, OidcMetadata};
use serde_json::{Value, json};

/// Advertise only the fixed code + S256 PKCE, public-client OIDC profile.
/// The HTTP host must mount the advertised locations before serving this.
pub fn discovery_document(metadata: &OidcMetadata) -> Value {
    let scopes: Vec<_> = metadata
        .scopes_supported
        .iter()
        .map(|scope| scope.as_str())
        .collect();
    let mut grants = vec!["authorization_code"];
    if scopes.contains(&"offline_access") {
        grants.push("refresh_token");
    }
    json!({
        "issuer": metadata.issuer,
        "authorization_endpoint": metadata.authorization_endpoint,
        "token_endpoint": metadata.token_endpoint,
        "jwks_uri": metadata.jwks_uri,
        "scopes_supported": scopes,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": grants,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"]
    })
}

/// Exactly one public verification key; never private RSA parameters.
pub fn jwks_document(metadata: &OidcMetadata) -> Value {
    let key = &metadata.signing_key;
    json!({
        "keys": [{
            "kid": key.kid,
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": key.modulus,
            "e": key.exponent
        }]
    })
}

/// Serialize the validated bearer response. Do not invent expiry or scopes
/// for an engine that did not supply them. The caller must set no-store and
/// no-cache headers and must never log this response or its token values.
pub fn token_document(tokens: &IssuedTokens) -> Result<Value, EngineError> {
    let metadata = tokens.bearer_metadata().ok_or(EngineError::Failed)?;
    let scope = metadata
        .granted_scopes()
        .iter()
        .map(|scope| scope.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let mut document = json!({
        "access_token": tokens.access_token(),
        "token_type": "Bearer",
        "expires_in": metadata.expires_in().get(),
        "scope": scope
    });
    if let Some(id_token) = tokens.id_token() {
        document["id_token"] = json!(id_token);
    }
    if let Some(refresh_token) = tokens.refresh_token() {
        document["refresh_token"] = json!(refresh_token);
    }
    Ok(document)
}
