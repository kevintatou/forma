# Design

## Context
The founding workshop approved all ten decisions with clarification that AI has no defined product role yet.

## Goals / Non-Goals
- Establish principles and evidence gates.
- Do not select a core language, SDK language, engine, extension transport, persistence model or release scope yet.
- Do not promise engine portability or performance before experiments.

## Decisions
Use one excellent SDK initially; enterprise breadth is a long-term goal. Prefer existing engines and standards implementations; require evidence for replacements. Optional AI may assist developers, but must never be required at runtime or decide identity outcomes.

## Risks / Trade-offs
Enterprise scope can grow uncontrolled; gate releases on narrow use cases. Polyglot abstractions can degrade first-SDK quality; validate them experimentally. Permissive licensing does not solve maintenance; allow sponsorship without requiring monetization.
