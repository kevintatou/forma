//! Native, engine-independent developer-preview contracts.
//!
//! This module does not run an identity server or issue tokens. The local
//! authentication API is deliberately synthetic and must not serve real users.

mod claims;
mod flow;
mod local;

pub use claims::{
    ClaimTarget, ClaimValue, SyntheticClaimEnrichment, SyntheticClaims, SyntheticEnrichedIdentity,
};
pub use flow::{SyntheticCheck, SyntheticFlow};

pub use local::{
    ClientId, LocalApplication, LocalClient, LocalError, LocalScope, LoopbackRedirect,
    SyntheticAuthentication, SyntheticContext, SyntheticIdentity,
};
