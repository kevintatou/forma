//! Local-only synthetic OIDC quickstart. Never deploy publicly.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    forma_native_authkestra_bridge::run_demo()
}
