//! Isolated, synthetic bridge experiment. Not a production adapter.
//!
//! The experiment accepts developer-owned Forma components while keeping
//! protocol implementation details private. Only a fixed loopback test
//! client and mock identity are supported.
#[path = "../examples/support/mod.rs"]
mod support;

use forma::{ClientId, LocalApplication, SyntheticAuthentication, SyntheticGrantEnrichment};
use std::net::SocketAddr;
use tokio::net::TcpListener;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Run the existing fixed synthetic browser fixture.
pub fn run_demo() -> Result<()> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let issuer = format!("http://{address}");
            let app = support::app_on(false, address);
            let router = support::router(app, &issuer, true).await;
            serve(listener, router, &issuer).await
        })
}

/// Run a developer-owned application against the experimental local fixture.
/// This is intentionally not a general-purpose or production OIDC server.
pub fn run_local<A, E>(
    build: impl FnOnce(SocketAddr) -> Result<LocalApplication<A>>,
    enrichment: E,
) -> Result<()>
where
    A: SyntheticAuthentication + 'static,
    E: SyntheticGrantEnrichment + 'static,
{
    run_local_mode(build, enrichment, false)
}

/// Explicit opt-in local mock external-provider fixture. No real e-ID and
/// does not execute the developer's direct authentication component.
pub fn run_local_with_mock_external<A, E>(
    build: impl FnOnce(SocketAddr) -> Result<LocalApplication<A>>,
    enrichment: E,
) -> Result<()>
where
    A: SyntheticAuthentication + 'static,
    E: SyntheticGrantEnrichment + 'static,
{
    run_local_mode(build, enrichment, true)
}

fn run_local_mode<A, E>(
    build: impl FnOnce(SocketAddr) -> Result<LocalApplication<A>>,
    enrichment: E,
    resumable: bool,
) -> Result<()>
where
    A: SyntheticAuthentication + 'static,
    E: SyntheticGrantEnrichment + 'static,
{
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let issuer = format!("http://{address}");
            let app = build(address)?;
            let id = ClientId::new(support::CLIENT)?;
            let client = app.client(&id).ok_or("register the native-demo client")?;
            if client.redirect().as_str() != format!("{issuer}/callback") {
                return Err("register the exact local /callback address".into());
            }
            let trace = match std::env::current_dir() {
                Ok(project) if project.join(".forma-experimental-oidc").is_file() => {
                    match forma::preview_inspector::PreviewTrace::create(&project) {
                        Ok(trace) => Some(trace),
                        Err(_) => {
                            eprintln!(
                                "Local Inspector trace unavailable; continuing synthetic sign-in."
                            );
                            None
                        }
                    }
                }
                _ => None,
            };
            let router =
                support::router_with_trace(app, &issuer, enrichment, trace, resumable).await;
            serve(listener, router, &issuer).await
        })
}

async fn serve(listener: TcpListener, router: axum::Router, issuer: &str) -> Result<()> {
    println!("Forma synthetic development preview: {issuer}/");
    println!("Loopback only. No real credentials. Press Ctrl-C to stop.");
    axum::serve(listener, router).await?;
    Ok(())
}
