# Design

## Context
Drafted for the v0.5 beta gates in issue #141.

## Decisions
- Use a maintained WebAuthn library; write no cryptography of our own. The candidate `webauthn-rs` is MPL-2.0, which `deny.toml` does not allow today: the owner approved a per-crate exception for it on 2026-12-29, to be added when the library is.
- Require user verification. No attestation requirement in beta.
- Register a passkey only after a verified sign-in or a single-use invitation.
