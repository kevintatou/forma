# Native SDK contract slice

This is a scoped first part of #12 and #10, not the complete walking skeleton. Implements the developer-owned application object, native synthetic authentication contract, explicit local public-client registration, exact matching of constructed loopback callback URIs and client lookup. No protocol dependency or general-purpose URL parser, no engine selected. No mandatory config file, HTTP listener, real authentication, signing, OAuth grant, scope negotiation or token issuance. No requirement verification credit until the complete accepted scope has corresponding evidence.

```sh
cargo run --locked -p forma --example local_application
cargo test --locked -p forma
```

The example registers a client; it does not sign in. Contract tests exercise a developer-owned mock async component, registered context, invalid identifiers and callback inputs, exact redirect matching, duplicate owner protection, denied/invalid synthetic identities, and no component execution when registration checks fail. This intentionally supports only explicit numeric loopback socket addresses and simple path segments. Roomier redirect policies are separate reviewed work using appropriate URL/protocol libraries.

Mapping (partial evidence only): FOR-02-001/002 developer-owned entry and explicit composition; FOR-03-001 no mandatory config; FOR-05-001 local code-owned client; FOR-05-008 scoped local callback checks; FOR-04-003 engine-independent component types. See ADR 0003 and 0005. Registration, OAuth security and release gates still require #11, #12 and #13; no production adoption or real identities. The trait uses native Rust futures and static dispatch; actual execution timeouts, extension isolation, grants and language-neutral transport remain later work.

Next: define a minimal internal adapter and complete #11 security matrix, then connect a selected engine only after reviewed dependency and architecture decisions. Do not copy Authkestra types into the public crate or write protocol/cryptographic logic.
