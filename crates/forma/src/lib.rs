//! Native, engine-independent developer-preview contracts.
//!
//! This module does not run an identity server or issue tokens. The local
//! authentication API is deliberately synthetic and must not serve real users.

mod claims;
mod engine;
mod flow;
mod journey;
mod local;

pub use claims::{
    ClaimTarget, ClaimValue, SyntheticClaimEnrichment, SyntheticClaimPipeline, SyntheticClaims,
    SyntheticEnrichedIdentity, SyntheticGrantContext, SyntheticGrantEnrichment,
};
pub use engine::{
    AuthorizationCode, AuthorizationRequest, BearerTokenMetadata, Capability, CodeExchange,
    EngineError, GuardedEngine, IssuedTokens, Nonce, OidcMetadata, PkceChallenge, PkceVerifier,
    ProtocolEngine, Rs256PublicKey,
};
pub use flow::{SyntheticCheck, SyntheticFlow};
pub use journey::{
    JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, ProviderProgress,
    SyntheticExternalProvider, SyntheticJourney, SyntheticJourneyStore,
};

pub use local::{
    ClientId, LocalApplication, LocalClient, LocalError, LocalScope, LoopbackRedirect,
    SyntheticAuthentication, SyntheticContext, SyntheticIdentity,
};

#[doc(hidden)]
pub mod preview_inspector;
