# Design

## Context
Workshop 04 approved all six decisions and eight summarized requirements.

## Goals / Non-Goals
Give developers freedom over business behaviour, preserve mandatory security invariants, reduce engine coupling and support replaceable infrastructure. Do not select an engine, language or sandbox mechanism yet.

## Decisions
Use public typed contracts and protected protocol operations. Reject unauthorized claim overrides. Require explicit secure fallbacks. Mark engine-specific escape hatches as nonportable. Scope extension access to authorized capabilities. Document provider migration requirements.

## Risks / Trade-offs
Interfaces alone cannot isolate malicious code. Trust boundaries and enforceable isolation must be validated before supporting untrusted extensions. Engine and storage portability must be demonstrated, not assumed. Escape hatches must not recreate unrestricted interception.

## Example
A claims enricher attempting to overwrite `iss` receives a protected-claim diagnostic and token issuance is rejected. Authorized issuer configuration remains a separate controlled operation.
