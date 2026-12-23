# Design

## Context
Make extension development feel native while keeping runtime enforcement explicit and portable across future SDKs.

## Scope and non-goals
First preview: typed Rust components; packages, remote execution and Java support remain staged. Explicit permissions define API capabilities, not a claim that arbitrary in-process code is sandboxed. Isolation/transport must be separately reviewed.

## Cross-spec impact
02 application composition; 04 boundaries; 06 flow integrity; 07/08 claims and policy; 26 extension isolation. Existing approved security and portability boundaries remain in force. No material amendment implied.

## Verification
Use the named scenarios as acceptance criteria. Each implementation slice must link stable requirement IDs, a reviewed PR and applicable passing tests. No current implementation credit implied.
