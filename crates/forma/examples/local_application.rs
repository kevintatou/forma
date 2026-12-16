use forma::{
    ClientId, LocalApplication, LocalClient, LocalError, LoopbackRedirect, SyntheticAuthentication,
    SyntheticContext, SyntheticIdentity,
};
use std::future::{Future, ready};

struct DemoLogin;

impl SyntheticAuthentication for DemoLogin {
    fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> impl Future<Output = Result<SyntheticIdentity, LocalError>> + Send {
        ready(SyntheticIdentity::new("synthetic-demo"))
    }
}

fn main() -> Result<(), LocalError> {
    let id = ClientId::new("demo")?;
    let callback = LoopbackRedirect::new(([127, 0, 0, 1], 8080).into(), "/callback")?;
    let mut app = LocalApplication::new(DemoLogin);
    app.register(LocalClient::new(id.clone(), callback).with_profile())?;
    println!(
        "Local synthetic client registered at {} (no HTTP server or tokens)",
        app.client(&id).unwrap().redirect().as_str()
    );
    Ok(())
}
