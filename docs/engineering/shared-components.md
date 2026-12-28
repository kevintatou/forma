# Sharing a component between applications

`forma-blocklist` is a sample: an ordinary Rust crate that refuses sign-in for
blocked synthetic accounts. An application adds the dependency, supplies its
own list and grants only identity access:

```rust
let check = SyntheticExtensionCheck::packaged(
    Blocklist::new(["mallory"]),
    Blocklist::capabilities(),
    budget,
    signal,
)?;
let flow = SyntheticFlow::new(sign_in).then(check);
```

`crates/forma-blocklist/tests/two_apps.rs` composes it into two applications
and checks that each applies only its own list. A component written for another
extension contract is refused when composed (`extension_contract`).

It is trusted code, not sandboxed, and works only in the synthetic preview.
