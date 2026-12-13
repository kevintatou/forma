# Design

## Context
Workshop 05 approved all seven decisions and resolved ownership uncertainty in favour of explicit authority, conflicting write rejection and emergency disable protection.

## Goals / Non-Goals
Enable code-first composition and authorized runtime metadata management. Do not implement arbitrary dynamic code or force GitOps. Do not assume immediate revocation of offline-validated JWTs.

## Decisions
Support externally managed and registry-managed clients. Reject conflicting changes rather than interrupt the running application. Registry-managed writes use version checks. Shared profiles permit controlled overrides. Emergency disable is an audited protective state that reconciliation cannot clear; explicit authorized re-enablement is required.

## Risks / Trade-offs
Profile changes can affect many clients; validate affected registrations. Credential overlap requires bounded expiry and secure handling. Ownership transfer and concurrent updates need explicit semantics. Revocation capabilities depend on token type and resource-server behaviour.

## Practical example
A Studio edit of a GitOps-owned redirect URI is rejected with the owner and remediation. The existing valid client keeps operating. If compromised, an authorized emergency disable blocks new access even if Git still declares the client enabled.
