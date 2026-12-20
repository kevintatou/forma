//! Local-only synthetic OIDC quickstart. Never deploy publicly.

mod support;

use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let issuer = format!("http://{address}");
    let app = support::app_on(false, address);
    let router = support::router(app, &issuer, true).await;
    println!("Forma synthetic development preview: {issuer}/");
    println!("Loopback only. No real credentials. Press Ctrl-C to stop.");
    axum::serve(listener, router).await?;
    Ok(())
}
