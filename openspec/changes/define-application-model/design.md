# Design

## Context
Workshop 02 approved all twelve decisions. Requirement 15 was clarified with a practical example.

## Goals / Non-Goals
Enable reusable ordinary components, native tooling and simple defaults. Do not select an SDK language, engine or extension transport yet.

## Decisions
Explicit composition with optional inspectable discovery; native DI; protected execution boundaries; development reload and controlled production changes; typed scoped state; bounded recovery; authorized client registration; explicitly nonportable escape hatches.

## Risks / Trade-offs
Discovery must not hide conflicts. Reuse must not leak request state. Escape hatches must not recreate interception-script development. Engine integration feasibility requires experiments.

## Practical example
Adding a claim should require only the claims API. Integrating BankID requires the authentication API; moving from Fortanix to AWS KMS requires the cryptographic provider API. Unrelated infrastructure is not mandatory knowledge.
