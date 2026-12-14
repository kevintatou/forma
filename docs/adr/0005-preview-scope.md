# ADR 0005 — Developer preview

Status: voice decisions agreed 2026-12-14; pending PR review.

Rust-only local synthetic demo; authorization code with S256 PKCE; at least one developer-defined authentication component from day one; independent token validation in CI using external client/verifier and appropriate issuer, audience, signature, expiry and nonce checks for the supported token profile. Java later. Retain earlier preview goals for custom claims, CLI and redacted inspection; gate each on product spec approval. No real identities or production use. Protocol selection remains open. Refs FOR-02-001, FOR-05-008, FOR-06-001, FOR-06-009; issues #10–13.
