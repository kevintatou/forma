# Native journey OpenTelemetry experiment

The candidate wraps the actual Forma synthetic journey and provider contracts
with `tracing` spans. Tests export real OpenTelemetry SDK SpanData through a
local, in-memory fixture exporter. No network collector or change to the core
workspace. Span names and outcomes are fixed; no client names, subject, redirect,
checkpoint, token, credential, provider error messages or arbitrary context.
The export layer selects only the Forma-owned target. This is not a sandbox
against malicious application code, and does not sanitize arbitrary third-party logs.

Candidate versions: tracing 0.1.45, tracing-subscriber 0.3.24,
tracing-opentelemetry 0.34.0 and OpenTelemetry 0.33.1. See
https://docs.rs/crate/tracing-opentelemetry/0.34.0 and
https://docs.rs/opentelemetry_sdk/latest/opentelemetry_sdk/trace/trait.SpanExporter.html.
Exact lock and strict dependency policy required before adoption.

The tests cover actual pause/resume, provider child spans, replay rejection,
cancellation, sensitive sentinels, disabled subscriber and exporter error.
The exporter is synchronous for deterministic testing, NOT a production export
architecture. Production must use bounded asynchronous export with timeout/drop
behavior and no authentication dependency on collector reachability. There is
no cross-process correlation, OTLP network export, metrics/logs or Inspector
replay in this slice. No requirements marked complete.
