# Design

## Context
Workshop 06 approved all seven decisions and Agama-inspired suspension and resumption. Pausing for normal user interaction is distinct from failure recovery.

## Goals / Non-Goals
Conventional language tooling, reusable components, durable checkpoints, safe resumption and test simulation. Do not prescribe a DSL, serialization of arbitrary call stacks, a workflow engine or a specific language.

## Competitor references
- [Janssen Agama documentation](https://docs.jans.io/): investigate RRF/RFAC and continuations as reference behaviour.
- [Keycloak](https://www.keycloak.org/docs/latest/server_development/): authentication composition.
- [authentik](https://docs.goauthentik.io/): flow inspection.
- [OpenIddict](https://github.com/openiddict/openiddict-core): native handler pipelines.
- [Temporal](https://docs.temporal.io/): durable execution concepts, not a required dependency.

These are research references, not verified claims of feature parity.

## Decisions
Use explicit typed state and protected runtime-managed checkpoints. Validate callbacks and prevent duplicate completion. Separate ordinary waits, bounded failure recovery and expiry. Preserve compatible versions or safely restart; security fixes take precedence. Mock providers must not authenticate production users.

## Risks / Trade-offs
Ordinary async/await is not durable by itself. Evaluate checkpoint/state-machine approaches and existing engine facilities before selecting a mechanism. Do not promise arbitrary code replay. Protect state and external side effects.

## Comparative DX acceptance test
Implement equivalent synthetic BankID journeys in Forma and Agama: conditional MFA, normal pause/resume, timeout, invalid/duplicate result, restart, debugging and regression tests. Pin versions and hardware; record commands, code/config changes, edit-to-test latency and diagnosis steps; separate automated timings from human effort. Publish reproducible artifacts and unmeasured items. No claimed improvement until measured.
