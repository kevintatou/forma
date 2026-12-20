//! In-memory test double. It proves application contracts and exercises the
//! suite; it does no real protocol work and is not conformance evidence.

use crate::suite::challenge_for;
use forma::{
    AuthorizationCode, AuthorizationRequest, Capability, CodeExchange, EngineError, IssuedTokens,
    ProtocolEngine,
};
use std::{
    collections::HashMap,
    future::{Future, ready},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

struct Grant {
    client: String,
    redirect: String,
    challenge: String,
    id_token: bool,
}

pub struct InMemoryEngine {
    capabilities: Vec<Capability>,
    counter: AtomicU64,
    grants: Mutex<HashMap<String, Grant>>,
}

impl InMemoryEngine {
    pub fn new(with_id_token: bool) -> Self {
        let mut capabilities = vec![Capability::AuthorizationCode, Capability::PkceS256];
        if with_id_token {
            capabilities.push(Capability::IdToken);
        }
        Self {
            capabilities,
            counter: AtomicU64::new(0),
            grants: Mutex::new(HashMap::new()),
        }
    }
}

impl ProtocolEngine for InMemoryEngine {
    fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    fn authorize(
        &self,
        request: AuthorizationRequest,
    ) -> impl Future<Output = Result<AuthorizationCode, EngineError>> + Send {
        let id = self.counter.fetch_add(1, Ordering::SeqCst);
        let code = format!("double-code-{id}");
        let grant = Grant {
            client: request.client().as_str().to_owned(),
            redirect: request.redirect().to_owned(),
            challenge: request.challenge().as_str().to_owned(),
            id_token: request.wants_id_token(),
        };
        let result = match self.grants.lock() {
            Ok(mut grants) => {
                grants.insert(code.clone(), grant);
                AuthorizationCode::new(code)
            }
            Err(_) => Err(EngineError::Failed),
        };
        ready(result)
    }

    fn exchange(
        &self,
        exchange: CodeExchange,
    ) -> impl Future<Output = Result<IssuedTokens, EngineError>> + Send {
        let result = (|| {
            let mut grants = self.grants.lock().map_err(|_| EngineError::Failed)?;
            // Consume before any check so a failed attempt cannot be retried.
            let grant = grants
                .remove(exchange.code().expose())
                .ok_or(EngineError::InvalidGrant)?;
            let matches = grant.client == exchange.client().as_str()
                && grant.redirect == exchange.redirect()
                && grant.challenge == challenge_for(exchange.verifier().expose()).as_str();
            if !matches {
                return Err(EngineError::InvalidGrant);
            }
            Ok(IssuedTokens::new(
                "double-access-token",
                grant.id_token.then(|| "double-id-token".to_owned()),
            ))
        })();
        ready(result)
    }
}
