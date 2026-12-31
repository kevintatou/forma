//! Strict, bounded request translation for the local OIDC HTTP profile.
//! This is not a general OAuth parser: unsupported features fail closed.

use forma::{
    AuthorizationCode, AuthorizationRequest, ClientId, CodeExchange, EngineError, GuardedEngine,
    LocalClient, LocalScope, LoopbackRedirect, Nonce, PkceChallenge, PkceVerifier, ProtocolEngine,
    SyntheticIdentity,
};
use std::{collections::BTreeMap, net::SocketAddr};
use url::{Host, Url, form_urlencoded};

const MAX_FORM_BYTES: usize = 4096;
const AUTHORIZE_FIELDS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
];
const TOKEN_FIELDS: &[&str] = &[
    "grant_type",
    "client_id",
    "redirect_uri",
    "code",
    "code_verifier",
];

const REFRESH_FIELDS: &[&str] = &["grant_type", "client_id", "refresh_token"];

/// Decode exactly the known fields. The URL decoder is permissive about
/// malformed escapes and duplicate keys, so check both before using values.
fn fields(raw: &[u8], allowed: &[&str]) -> Result<BTreeMap<String, String>, EngineError> {
    if raw.is_empty()
        || raw.len() > MAX_FORM_BYTES
        || !raw.iter().all(u8::is_ascii_graphic)
        || raw
            .split(|byte| *byte == b'&')
            .any(|part| !part.contains(&b'='))
        || raw.iter().enumerate().any(|(i, byte)| {
            *byte == b'%'
                && !raw
                    .get(i + 1..i + 3)
                    .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(EngineError::InvalidRequest);
    }
    let mut result = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(raw) {
        if !allowed.contains(&name.as_ref())
            || value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            || result
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(EngineError::InvalidRequest);
        }
    }
    if result.len() != allowed.len() {
        return Err(EngineError::InvalidRequest);
    }
    Ok(result)
}

/// Reconstruct using Forma's plain, explicit-loopback callback contract.
/// Compare the full input, never a parser-normalized alias or a prefix.
fn redirect(value: &str) -> Result<LoopbackRedirect, EngineError> {
    let url = Url::parse(value).map_err(|_| EngineError::InvalidRequest)?;
    let address = match url.host() {
        Some(Host::Ipv4(ip)) => ip.into(),
        Some(Host::Ipv6(ip)) => ip.into(),
        _ => return Err(EngineError::InvalidRequest),
    };
    let port = url.port().ok_or(EngineError::InvalidRequest)?;
    let redirect = LoopbackRedirect::new(SocketAddr::new(address, port), url.path())
        .map_err(|_| EngineError::InvalidRequest)?;
    if redirect.as_str() != value {
        return Err(EngineError::InvalidRequest);
    }
    Ok(redirect)
}

/// Retained authorization envelope for either the direct or resumable local
/// journey. Not printable: state, nonce and challenge must never be logged.
pub struct AuthorizationQuery {
    client: ClientId,
    redirect: LoopbackRedirect,
    state: String,
    nonce: Nonce,
    challenge: PkceChallenge,
    profile: bool,
    offline: bool,
}

impl AuthorizationQuery {
    /// Parse the raw query (without '?') before invoking any application code.
    /// Only OIDC code + S256 with nonempty state and nonce is supported.
    pub fn parse(raw: &[u8]) -> Result<Self, EngineError> {
        let fields = fields(raw, AUTHORIZE_FIELDS)?;
        if fields["response_type"] != "code" || fields["code_challenge_method"] != "S256" {
            return Err(EngineError::InvalidRequest);
        }
        // `openid` once, optionally `profile` and `offline_access`, any order.
        let (mut openid, mut profile, mut offline) = (false, false, false);
        for scope in fields["scope"].split(' ') {
            let seen = match scope {
                "openid" => &mut openid,
                "profile" => &mut profile,
                "offline_access" => &mut offline,
                _ => return Err(EngineError::InvalidRequest),
            };
            if std::mem::replace(seen, true) {
                return Err(EngineError::InvalidRequest);
            }
        }
        if !openid {
            return Err(EngineError::InvalidRequest);
        }
        let state = &fields["state"];
        if state.len() > 256 || !state.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(EngineError::InvalidRequest);
        }
        Ok(Self {
            client: ClientId::new(&fields["client_id"]).map_err(|_| EngineError::InvalidRequest)?,
            redirect: redirect(&fields["redirect_uri"])?,
            state: state.clone(),
            nonce: Nonce::new(&fields["nonce"])?,
            challenge: PkceChallenge::s256(&fields["code_challenge"])?,
            profile,
            offline,
        })
    }

    pub fn client(&self) -> &ClientId {
        &self.client
    }

    pub fn redirect(&self) -> &str {
        self.redirect.as_str()
    }

    /// The host must check its code-owned registration before starting or
    /// suspending authentication. The engine rechecks the grant on issuance.
    pub fn validate_client(&self, client: &LocalClient) -> Result<(), EngineError> {
        if self.client() != client.id()
            || self.redirect() != client.redirect().as_str()
            || !client.scopes().contains(&LocalScope::OpenId)
            || (self.profile && !client.scopes().contains(&LocalScope::Profile))
            || (self.offline && !client.scopes().contains(&LocalScope::OfflineAccess))
        {
            return Err(EngineError::InvalidRequest);
        }
        Ok(())
    }

    /// Consume the original envelope after successful synthetic authentication.
    /// The subject is supplied by the app, never by the HTTP request. Return
    /// only a successful exact-redirect location with the original state.
    /// Do not log the result or redirect on failure.
    pub async fn authorize<E: ProtocolEngine>(
        self,
        engine: &GuardedEngine<E>,
        subject: SyntheticIdentity,
    ) -> Result<String, EngineError> {
        let redirect = self.redirect.as_str();
        let mut request = AuthorizationRequest::new(self.client, redirect, subject, self.challenge)
            .with_nonce(self.nonce);
        if self.profile {
            request = request.with_profile_scope();
        }
        if self.offline {
            request = request.with_offline_access();
        }
        let code = engine.authorize(request).await?;
        let mut location = Url::parse(redirect).map_err(|_| EngineError::Failed)?;
        location
            .query_pairs_mut()
            .append_pair("code", code.expose())
            .append_pair("state", &self.state);
        Ok(location.into())
    }
}

/// Parse the public-client authorization-code token form. Unsupported grant
/// types, client credentials, claim/scope overrides and duplicates are refused.
/// The engine must still validate client, exact callback, code and verifier
/// together and consume the code atomically.
pub fn parse_token_form(raw: &[u8]) -> Result<CodeExchange, EngineError> {
    let fields = fields(raw, TOKEN_FIELDS)?;
    if fields["grant_type"] != "authorization_code" {
        return Err(EngineError::InvalidRequest);
    }
    let client = ClientId::new(&fields["client_id"]).map_err(|_| EngineError::InvalidRequest)?;
    let redirect = redirect(&fields["redirect_uri"])?;
    let code = AuthorizationCode::new(&fields["code"])?;
    let verifier = PkceVerifier::new(&fields["code_verifier"])?;
    Ok(CodeExchange::new(client, redirect.as_str(), code, verifier))
}

/// One accepted token request. Not printable: it holds a code or token.
pub enum TokenForm {
    Code(CodeExchange),
    Refresh {
        client: ClientId,
        refresh_token: String,
    },
}

/// Like [`parse_token_form`], and also the public-client refresh form. A
/// refresh cannot ask for a different scope. The host must pass a refresh only
/// to an engine that supports it.
pub fn parse_token_request(raw: &[u8]) -> Result<TokenForm, EngineError> {
    let Ok(mut fields) = fields(raw, REFRESH_FIELDS) else {
        return parse_token_form(raw).map(TokenForm::Code);
    };
    if fields["grant_type"] != "refresh_token" {
        return Err(EngineError::InvalidRequest);
    }
    let client = ClientId::new(&fields["client_id"]).map_err(|_| EngineError::InvalidRequest)?;
    let refresh_token = fields
        .remove("refresh_token")
        .ok_or(EngineError::InvalidRequest)?;
    Ok(TokenForm::Refresh {
        client,
        refresh_token,
    })
}
