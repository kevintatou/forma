# Native synthetic claims contract

A small engine-independent SDK experiment related to #12 and #30. Applications implement `SyntheticClaimEnrichment` in normal Rust, with read-only registered client and successful synthetic identity. The application invokes enrichment only after registration and authentication succeed. A failure returns no enriched identity. Claim targets are distinct; duplicate keys are rejected, and common protocol-owned claims cannot be overwritten.

This is not token issuance or a validated OAuth grant. Workshop 07 and the protocol foundation decision remain gates before real tokens. Production still requires typed grant context, per-client/scope/target allowlists, complete profile-specific protected claim handling, bounded execution/result sizes, secret-safe telemetry and provider error handling. Do not copy these preview semantics into the adapter as a complete security policy. No actual token or engine dependency has been added.

Run `cargo test --locked -p forma --test claims_contract`. Five tests exercise target separation, duplicate and reserved-name rejection, valid context, authentication/registration failure and enrichment failure. No requirement completion credit from this partial contract.
