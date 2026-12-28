//! Start a mock sign-in in one process and finish it in another.
//!
//! cargo run -p forma-sqlite --example durable_journey -- start demo.sqlite
//! cargo run -p forma-sqlite --example durable_journey -- resume demo.sqlite TICKET BINDING
//!
//! Printing the two secrets is for this synthetic demo only.

use forma::{ClientId, LocalClient, LoopbackRedirect, MockEid, MockEidOutcome};
use forma_sqlite::{DurableBinding, DurableJourney, DurableProgress, DurableStore, DurableTicket};
use std::{
    error::Error,
    future::Future,
    num::NonZeroU32,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

// The mock never suspends, so one poll finishes it without an async runtime.
fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("mock unexpectedly suspended"),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [command, path, rest @ ..] = args.as_slice() else {
        return Err("usage: start FILE | resume FILE TICKET BINDING".into());
    };
    let client = LocalClient::new(
        ClientId::new("demo")?,
        LoopbackRedirect::new(([127, 0, 0, 1], 4000).into(), "/callback")?,
    );
    let journey = DurableJourney::new(
        MockEid::new(MockEidOutcome::Approve),
        client,
        NonZeroU32::MIN,
        Duration::from_secs(600),
        DurableStore::open(path)?,
    )?;
    match (*command, rest) {
        ("start", []) => {
            let binding = DurableBinding::generate()?;
            let ticket = finish(journey.start(&binding))?;
            println!("Waiting. Finish from a new process with:");
            println!(
                "  resume {path} {} {}",
                ticket.to_secret(),
                binding.to_secret()
            );
        }
        ("resume", [ticket, binding]) => {
            let ticket = DurableTicket::from_secret(ticket).ok_or("invalid ticket")?;
            let binding = DurableBinding::from_secret(binding).ok_or("invalid binding")?;
            match finish(journey.resume(&ticket, &binding))? {
                DurableProgress::Completed(identity) => {
                    println!("Completed: {}", identity.subject());
                }
                DurableProgress::Waiting(next) => println!("Waiting: {}", next.to_secret()),
            }
        }
        _ => return Err("usage: start FILE | resume FILE TICKET BINDING".into()),
    }
    Ok(())
}
