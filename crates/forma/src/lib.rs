//! Native, engine-independent developer-preview contracts.
//!
//! This module does not run an identity server or issue tokens. The local
//! authentication API is deliberately synthetic and must not serve real users.

mod claims;
mod engine;
mod extension;
mod flow;
mod journey;
mod local;
mod mock_eid;
mod policy;

pub use claims::{
    ClaimTarget, ClaimValue, SyntheticClaimEnrichment, SyntheticClaimPipeline, SyntheticClaims,
    SyntheticEnrichedIdentity, SyntheticGrantContext, SyntheticGrantEnrichment,
};
pub use engine::{
    AuthorizationCode, AuthorizationRequest, BearerTokenMetadata, Capability, CodeExchange,
    EngineError, GuardedEngine, IssuedTokens, Nonce, OidcMetadata, PkceChallenge, PkceVerifier,
    ProtocolEngine, Rs256PublicKey,
};
pub use extension::{
    EXTENSION_CONTRACT_VERSION, ExtensionBudget, ExtensionCapabilities, ExtensionError,
    ExtensionStop, IncompatibleContract, PackagedExtension, SyntheticExtension,
    SyntheticExtensionCheck, SyntheticExtensionContext, execute_synthetic_extension,
};
pub use flow::{SyntheticCheck, SyntheticFlow};
pub use journey::{
    JourneyBinding, JourneyError, JourneyProgress, JourneyTicket, ProviderProgress, SyntheticClock,
    SyntheticExternalProvider, SyntheticJourney, SyntheticJourneyStore,
};

pub use mock_eid::{MockEid, MockEidOutcome};

pub use local::{
    ClientId, EquivalentAlternative, LocalApplication, LocalClient, LocalError, LocalScope,
    LoopbackRedirect, SyntheticAuthentication, SyntheticContext, SyntheticIdentity,
};

pub use policy::{
    NativePolicy, PolicyAction, PolicyDecision, PolicyDenial, PolicyError, PolicyValue,
    SyntheticPolicyCheck, SyntheticPolicyContext, SyntheticPolicyFacts, SyntheticPolicyProvider,
    evaluate_synthetic_policy,
};

#[doc(hidden)]
pub mod preview_inspector;
