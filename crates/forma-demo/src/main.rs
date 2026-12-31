//! A local demo of Forma's passkey and session parts. Not for real users.
//!
//! Needs Postgres on this machine: set `FORMA_POSTGRES_URL`.

use forma_bankid::{BankId, Device, Profile, Progress};
use forma_passkeys::{NotHandled, Passkeys, RecoveryStage, Session, Ticket};
use forma_sessions::{Lifetimes, SessionSecret, Sessions};
use std::{collections::HashMap, io::Read, sync::Arc};
use tiny_http::{Header, Method, Request, Response, Server};

const ADDRESS: &str = "127.0.0.1:3000";
const ORIGIN: &str = "http://localhost:3000";
/// The browser session a passkey challenge belongs to, before sign-in.
const CHALLENGE_COOKIE: &str = "forma_demo_challenge";
const MAX_BODY: u64 = 64 * 1024;
const SCRIPT: &str = include_str!("page.js");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    SignUp,
    LogIn,
    Recover,
}

struct Waiting {
    step: Step,
    name: String,
    ticket: Ticket,
}

struct App {
    passkeys: Passkeys,
    sessions: Arc<Sessions>,
    waiting: HashMap<String, Waiting>,
    /// Present when `scripts/demo.sh` could fetch BankID's test certificate.
    bankid: Option<BankId>,
    orders: HashMap<String, forma_bankid::Ticket>,
}

struct Reply {
    status: u16,
    kind: &'static str,
    body: String,
    cookies: Vec<String>,
}

impl Reply {
    fn new(status: u16, kind: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            body: body.into(),
            cookies: Vec::new(),
        }
    }

    fn refused(message: &str) -> Self {
        Self::new(400, "text/plain; charset=utf-8", message)
    }

    fn json(body: String) -> Self {
        Self::new(200, "application/json", body)
    }
}

/// Short plain names keep the demo's pages free of anything to escape.
fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn header<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}

fn cookie(header: &str, name: &str) -> Option<String> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// The browser session a BankID order belongs to.
const BANKID_COOKIE: &str = "forma_demo_bankid";

fn random_id() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn bankid_start(app: &mut App, request: &Request) -> Reply {
    let unavailable = || Reply::refused("BankID is unavailable.");
    let (Some(bankid), Some(address), Some(id)) = (&app.bankid, request.remote_addr(), random_id())
    else {
        return unavailable();
    };
    let Ok(started) = bankid.start(id.as_bytes(), address.ip(), Device::Another, None) else {
        return unavailable();
    };
    if app.orders.len() >= 1000 {
        app.orders.clear();
    }
    app.orders.insert(id.clone(), started.ticket);
    let mut reply = Reply::json("{}".into());
    reply.cookies.push(format!(
        "{BANKID_COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age=300"
    ));
    reply
}

/// Asked every second: the next QR code, or the result.
fn bankid_poll(app: &mut App, id: Option<String>, previous: Option<&SessionSecret>) -> Reply {
    let ended = || Reply::refused("BankID sign-in did not complete. Try again.");
    let (Some(bankid), Some(id)) = (&app.bankid, id) else {
        return ended();
    };
    let Some(ticket) = app.orders.get(&id) else {
        return ended();
    };
    match bankid.collect(id.as_bytes(), ticket) {
        Ok(Progress::Pending(hint)) => {
            let qr = bankid
                .qr_data(id.as_bytes(), ticket)
                .ok()
                .and_then(|data| qrcode::QrCode::new(data).ok())
                .map(|code| {
                    code.render::<qrcode::render::svg::Color>()
                        .min_dimensions(240, 240)
                        .build()
                });
            Reply::json(serde_json::json!({ "hint": hint, "qr": qr }).to_string())
        }
        Ok(Progress::Complete(identity)) => {
            app.orders.remove(&id);
            // A colon keeps these apart from passkey account names.
            let subject = format!("bankid:{}", &identity.subject()[..16]);
            let Ok(secret) = app.sessions.create(&subject, previous) else {
                return Reply::refused("Unavailable.");
            };
            let mut reply = Reply::json(serde_json::json!({ "done": true }).to_string());
            reply.cookies.push(secret.cookie());
            reply
        }
        _ => {
            app.orders.remove(&id);
            ended()
        }
    }
}

fn page(app: &App, secret: Option<&SessionSecret>) -> Reply {
    let signed_in = secret.and_then(|s| app.sessions.subject(s).ok().map(|name| (name, s)));
    let content = match signed_in {
        Some((name, secret)) => format!(
            "<p>Signed in as <strong>{name}</strong>.</p>\
             <form method=\"post\" action=\"/logout\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <button>Log out</button></form>",
            secret.csrf_token()
        ),
        None => {
            let bankid = if app.bankid.is_some() {
                "<p><button id=\"bankid\">Sign in with BankID (test)</button></p>\
                 <div id=\"qr\"></div>"
            } else {
                ""
            };
            "<p><input id=\"name\" placeholder=\"your name\" autocomplete=\"username\"></p>\
             <button id=\"signup\">Sign up with a passkey</button> \
             <button id=\"login\">Log in</button>\
             <p>Lost your passkey? <input id=\"code\" placeholder=\"recovery code\" autocomplete=\"off\"> \
             <button id=\"recover\">Add a new passkey</button></p>\
             <p id=\"message\" role=\"status\"></p>\
             <pre id=\"codes\"></pre>\
             <script src=\"/page.js\"></script>"
                .to_owned()
                .replace("<p id=\"message\"", &format!("{bankid}<p id=\"message\""))
        }
    };
    Reply::new(
        200,
        "text/html; charset=utf-8",
        format!(
            "<!doctype html><meta charset=\"utf-8\"><title>Forma demo</title>\
             <h1>Forma demo</h1><p>Local demo only. Do not use real accounts.</p>{content}"
        ),
    )
}

/// The first half of a passkey exchange: issue a challenge for a new browser
/// session and remember who it was for.
fn start(app: &mut App, body: &str, step: Step) -> Reply {
    let request = serde_json::from_str::<serde_json::Value>(body).ok();
    let name = request
        .as_ref()
        .and_then(|v| v["name"].as_str().map(str::to_owned))
        .filter(|name| valid_name(name));
    let Some(name) = name else {
        return Reply::refused("Use a name of letters, digits or dashes.");
    };
    let mut bytes = [0; 32];
    if getrandom::fill(&mut bytes).is_err() {
        return Reply::refused("Unavailable.");
    }
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let session = Session::new(id.as_bytes());
    let started = match step {
        Step::SignUp => app
            .passkeys
            .start_signup(session, &name)
            .map(|(ticket, c)| (ticket, serde_json::to_string(&c))),
        Step::LogIn => app
            .passkeys
            .start_sign_in(session, &name)
            .map(|(ticket, c)| (ticket, serde_json::to_string(&c))),
        Step::Recover => {
            let code = request
                .as_ref()
                .and_then(|v| v["code"].as_str())
                .unwrap_or_default();
            app.passkeys
                .start_code_recovery(session, &name, code)
                .map(|(ticket, c)| (ticket, serde_json::to_string(&c)))
        }
    };
    let Ok((ticket, Ok(challenge))) = started else {
        return Reply::refused(match step {
            Step::SignUp => "That name is taken.",
            Step::LogIn => "Could not log in.",
            Step::Recover => "That code was not accepted.",
        });
    };
    // Abandoned exchanges are dropped together; their challenges expire anyway.
    if app.waiting.len() >= 1000 {
        app.waiting.clear();
    }
    app.waiting
        .insert(id.clone(), Waiting { step, name, ticket });
    let mut reply = Reply::json(challenge);
    reply.cookies.push(format!(
        "{CHALLENGE_COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age=300"
    ));
    reply
}

/// The second half: verify the browser's answer. Signing up and logging in
/// start a session; recovering only adds a passkey.
fn finish(
    app: &mut App,
    body: &str,
    challenge: Option<String>,
    previous: Option<&SessionSecret>,
    step: Step,
) -> Reply {
    let failed = || Reply::refused("That passkey was not accepted.");
    let Some((id, waiting)) = challenge.and_then(|id| Some((id.clone(), app.waiting.remove(&id)?)))
    else {
        return failed();
    };
    if waiting.step != step {
        return failed();
    }
    let session = Session::new(id.as_bytes());
    let accepted = if step == Step::LogIn {
        serde_json::from_str(body).is_ok_and(|response| {
            app.passkeys
                .finish_sign_in(session, waiting.ticket, &response)
                .is_ok()
        })
    } else {
        serde_json::from_str(body).is_ok_and(|response| {
            app.passkeys
                .finish_registration(session, waiting.ticket, &response)
                .is_ok()
        })
    };
    if !accepted {
        return failed();
    }
    if step == Step::Recover {
        return Reply::json("{}".into());
    }
    // Sign-up has just verified this person, so codes can be made now.
    let codes = if step == Step::SignUp {
        let verified = app.passkeys.verified_by_application(session, &waiting.name);
        app.passkeys
            .new_recovery_codes(session, &verified)
            .map(|codes| codes.codes().to_vec())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let Ok(secret) = app.sessions.create(&waiting.name, previous) else {
        return Reply::refused("Unavailable.");
    };
    let mut reply = Reply::json(serde_json::json!({ "codes": codes }).to_string());
    reply.cookies.push(secret.cookie());
    reply
}

fn handle(app: &mut App, request: &mut Request) -> Reply {
    let cookies = header(request, "Cookie").unwrap_or_default().to_owned();
    let secret = SessionSecret::from_cookie_header(&cookies);
    let path = request.url().to_owned();
    if *request.method() == Method::Get {
        return match path.as_str() {
            "/" => page(app, secret.as_ref()),
            "/page.js" => Reply::new(200, "text/javascript; charset=utf-8", SCRIPT),
            _ => Reply::new(404, "text/plain", "Not found."),
        };
    }
    // Browsers send Origin on every POST: refuse other sites.
    if *request.method() != Method::Post || header(request, "Origin") != Some(ORIGIN) {
        return Reply::refused("Refused.");
    }
    let mut body = String::new();
    if request
        .as_reader()
        .take(MAX_BODY)
        .read_to_string(&mut body)
        .is_err()
    {
        return Reply::refused("Refused.");
    }
    let challenge = cookie(&cookies, CHALLENGE_COOKIE);
    match path.as_str() {
        "/signup/start" => start(app, &body, Step::SignUp),
        "/login/start" => start(app, &body, Step::LogIn),
        "/recover/start" => start(app, &body, Step::Recover),
        "/signup/finish" => finish(app, &body, challenge, secret.as_ref(), Step::SignUp),
        "/login/finish" => finish(app, &body, challenge, secret.as_ref(), Step::LogIn),
        "/recover/finish" => finish(app, &body, challenge, secret.as_ref(), Step::Recover),
        "/bankid/start" => bankid_start(app, request),
        "/bankid/poll" => bankid_poll(app, cookie(&cookies, BANKID_COOKIE), secret.as_ref()),
        "/logout" => {
            let csrf = body.strip_prefix("csrf=").unwrap_or_default();
            let done = secret.is_some_and(|s| app.sessions.logout(&s, csrf).is_ok());
            if !done {
                return Reply::refused("Could not log out.");
            }
            let mut reply = Reply::new(303, "text/plain", "");
            reply.cookies.push(SessionSecret::clear_cookie());
            reply
        }
        _ => Reply::new(404, "text/plain", "Not found."),
    }
}

fn send(request: Request, reply: Reply) {
    let mut response = Response::from_string(reply.body).with_status_code(reply.status);
    let mut headers = vec![
        ("Content-Type", reply.kind.to_owned()),
        ("Cache-Control", "no-store".to_owned()),
        (
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'".to_owned(),
        ),
    ];
    if reply.status == 303 {
        headers.push(("Location", "/".to_owned()));
    }
    headers.extend(reply.cookies.into_iter().map(|c| ("Set-Cookie", c)));
    for (name, value) in headers {
        if let Ok(header) = Header::from_bytes(name, value) {
            response.add_header(header);
        }
    }
    // The browser may have gone away; there is nobody to tell.
    let _ = request.respond(response);
}

fn bankid() -> Result<Option<BankId>, Box<dyn std::error::Error>> {
    let Ok(certificate) = std::env::var("FORMA_BANKID_CERT") else {
        return Ok(None);
    };
    let key = std::fs::read(std::env::var("FORMA_BANKID_KEY")?)?;
    let secret: [u8; 32] = std::fs::read(std::env::var("FORMA_BANKID_SUBJECT_KEY")?)?
        .try_into()
        .map_err(|_| "the subject key must be 32 bytes")?;
    Ok(Some(BankId::test(
        Profile::Development,
        "forma-demo",
        secret,
        &std::fs::read(certificate)?,
        &key,
    )?))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database = std::env::var("FORMA_POSTGRES_URL")
        .map_err(|_| "set FORMA_POSTGRES_URL to a Postgres on this machine")?;
    let file = std::env::var("FORMA_PASSKEY_FILE").unwrap_or_else(|_| "forma-demo.db".into());
    let sessions = Arc::new(Sessions::open(&database, Lifetimes::default())?);
    let ended = sessions.clone();
    // What an application owes on recovery: end logins and tell the owner.
    let passkeys = Passkeys::persistent("localhost", ORIGIN, file)?.on_recovery(move |event| {
        if event.stage == RecoveryStage::Completing {
            ended.revoke_all(event.account).map_err(|_| NotHandled)?;
        }
        println!(
            "Notify {}: recovery {:?} {:?}",
            event.account, event.method, event.stage
        );
        Ok(())
    });
    let bankid = bankid()?;
    let mut app = App {
        bankid,
        orders: HashMap::new(),
        passkeys,
        sessions,
        waiting: HashMap::new(),
    };
    let server = Server::http(ADDRESS).map_err(|_| "port 3000 is in use")?;
    println!("Open {ORIGIN}");
    // One request at a time is enough for a local demo.
    for mut request in server.incoming_requests() {
        let reply = handle(&mut app, &mut request);
        send(request, reply);
    }
    Ok(())
}
