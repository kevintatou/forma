//! A sample component that several applications can share: refuse sign-in for
//! blocked synthetic accounts. Each application supplies its own list.
//!
//! Compose it with [`forma::SyntheticExtensionCheck::packaged`], which refuses
//! it if it was written for another extension contract.

use forma::{
    ExtensionCapabilities, ExtensionError, PackagedExtension, SyntheticExtension,
    SyntheticExtensionContext,
};
use std::collections::BTreeSet;

/// Owns its list, so two applications never share state by accident.
pub struct Blocklist(BTreeSet<String>);

impl Blocklist {
    pub fn new(blocked: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self(blocked.into_iter().map(Into::into).collect())
    }

    /// The only access this component needs: the identity being signed in.
    pub fn capabilities() -> ExtensionCapabilities {
        ExtensionCapabilities::none().with_identity()
    }
}

impl SyntheticExtension for Blocklist {
    async fn execute(&self, context: SyntheticExtensionContext<'_>) -> Result<(), ExtensionError> {
        if self.0.contains(context.identity()?.subject()) {
            return Err(ExtensionError::Rejected);
        }
        Ok(())
    }
}

impl PackagedExtension for Blocklist {
    const CONTRACT_VERSION: u32 = 1;
}
