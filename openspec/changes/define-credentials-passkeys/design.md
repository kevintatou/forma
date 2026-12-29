# Design

## Context
Drafted for the v0.5 beta gates in issue #141.

## Decisions (proposed)
- Use a maintained WebAuthn library; write no cryptography of our own. The candidate `webauthn-rs` is MPL-2.0, which `deny.toml` does not allow today: adding it needs an owner-approved, per-crate exception.
- Require user verification. No attestation requirement in beta.
- Register a passkey only after a verified sign-in or a single-use invitation.
