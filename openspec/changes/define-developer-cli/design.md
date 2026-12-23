# Design

## Context
Deliver a runnable developer-owned application in minutes, with actionable diagnostics and minimal setup.

## Scope and non-goals
First preview: real loopback scaffold/run/test with the five-minute target in #7; automatic dev keys only. Full hot reload, graphical Inspector and broader diagnostics are staged product targets; production startup never uses dev defaults.

## Cross-spec impact
02 developer-owned entrypoint; 03 configuration; 07 signing; 18 runtime reload; 19 tests; 20 Inspector. Existing approved security and portability boundaries remain in force. No material amendment implied.

## Verification
Use the named scenarios as acceptance criteria. Each implementation slice must link stable requirement IDs, a reviewed PR and applicable passing tests. No current implementation credit implied.
