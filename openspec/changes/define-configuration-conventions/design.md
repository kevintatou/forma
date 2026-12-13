# Design

## Context
Workshop 03 approved all eight decisions. Code defines behaviour; configuration supplies values; infrastructure tools manage infrastructure.

## Goals / Non-Goals
Enable basic local development without mandatory setup, portable environment settings, and safe production validation. Do not invent a configuration programming language or replace Terraform, Vault, Helm, Kubernetes or native configuration libraries.

## Decisions
Use typed externally supplied settings, support secret references, allow explicitly exposed and validated business parameters, distinguish live updates from restart-required changes, and provide redacted diagnostics with deterministic precedence. No mandatory Forma-specific files where code and secure defaults suffice.

## Practical example
A risk policy is ordinary code; its threshold can be an explicitly configurable value. The same application artifact can use local development keys and simulated dependencies locally, and configured production providers elsewhere. These profiles are illustrative, not implemented integrations.

## Risks / Trade-offs
Development defaults must not silently activate in production. Conflicting sources require deterministic resolution. Secret values must not appear in ordinary diagnostics. Security-sensitive changes require authorization, validation and auditing.

## Open Questions
Exact source precedence, configuration naming, supported formats and provider integrations remain implementation decisions.
