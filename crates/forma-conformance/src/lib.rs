//! Reusable conformance suite for [`forma::ProtocolEngine`] adapters.
//!
//! Every adapter runs the same cases through [`forma::GuardedEngine`]. The
//! in-memory [`double::InMemoryEngine`] only proves application-level
//! contracts and the suite itself; it is never evidence of protocol
//! conformance. A real adapter must also pass independent token verification
//! outside this crate.

pub mod app;
pub mod double;
pub mod suite;
