# ADR 0003 — Runtime and SDK boundaries

Status: voice decisions agreed 2026-12-14; pending PR review.

Rust components execute in-process through Forma-owned contracts and a thin internal protocol adapter. Future non-Rust business components execute out of process through versioned language-neutral contracts. Java is the second SDK; transport (including gRPC versus REST), authentication and isolation details require a later prototype and threat model. Process separation alone is not a security sandbox. No Java dependency in preview. Refs FOR-02-016, FOR-04-003, FOR-04-009. Minimal workspace and additional module details remain proposed, not newly approved.
