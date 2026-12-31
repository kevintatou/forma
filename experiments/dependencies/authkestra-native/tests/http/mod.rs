//! Over-the-wire rejections by the local HTTP host, including header shapes a
//! browser cannot be made to send. Synthetic loopback only.
use super::*;
use forma::{
    ClientId, GuardedEngine, LocalClient, LocalError, LoopbackRedirect, SyntheticContext,
    SyntheticFlow, SyntheticIdentity,
};
use forma_authkestra::AuthkestraEngine;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use tokio::net::TcpListener;

struct Ada;

impl SyntheticAuthentication for Ada {
    async fn authenticate(
        &self,
        _context: SyntheticContext<'_>,
    ) -> Result<SyntheticIdentity, LocalError> {
        SyntheticIdentity::new("ada")
    }
}

/// Returns the status code and the response headers.
fn send(address: SocketAddr, request: String) -> (u16, String) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut head = Vec::new();
    let mut buffer = [0; 512];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).unwrap();
        assert!(read > 0, "connection closed before response headers");
        head.extend_from_slice(&buffer[..read]);
    }
    let head = String::from_utf8_lossy(&head).to_lowercase();
    let status = head
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head)
}

fn get(path: &str, headers: &str) -> String {
    format!("GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n")
}

fn post(path: &str, headers: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn start(resumable: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = router(
        app_on(false, address),
        &format!("http://{address}"),
        resumable,
    )
    .await;
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (address, task)
}

fn authorize_path(address: SocketAddr) -> String {
    format!(
        "/authorize?client_id=native-demo&redirect_uri=http%3A%2F%2F127.0.0.1%3A{}%2Fcallback\
         &response_type=code&scope=openid+profile&state=s&nonce=n\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        address.port()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorization_requires_own_host_and_same_origin_fetch() {
    let (address, task) = start(false).await;
    let host = format!("Host: {address}\r\n");
    let same = "Sec-Fetch-Site: same-origin\r\n";
    let path = authorize_path(address);

    let (status, head) = send(address, get(&path, &format!("{host}{same}")));
    assert_eq!(status, 303);
    assert!(head.contains("location: "));

    for headers in [
        // DNS rebinding or an alias of the same listener.
        format!("Host: attacker.example:{}\r\n{same}", address.port()),
        format!("Host: localhost:{}\r\n{same}", address.port()),
        format!("{host}{host}{same}"),
        // Cross-site or non-browser navigation.
        host.clone(),
        format!("{host}Sec-Fetch-Site: cross-site\r\n"),
        format!("{host}Sec-Fetch-Site: same-site\r\n"),
        format!("{host}{same}{same}"),
    ] {
        let (status, head) = send(address, get(&path, &headers));
        assert!(matches!(status, 400 | 403), "{status} for {headers:?}");
        assert!(!head.contains("location: "), "{headers:?}");
    }
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_endpoint_rejects_foreign_or_ambiguous_envelopes() {
    let (address, task) = start(false).await;
    let host = format!("Host: {address}\r\n");
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let body = format!(
        "grant_type=authorization_code&client_id=native-demo\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A{}%2Fcallback&code=unknown&code_verifier={VERIFIER}",
        address.port()
    );
    for headers in [
        format!("Host: attacker.example\r\n{form}"),
        format!("{host}Content-Type: application/json\r\n"),
        format!("{host}{form}{form}"),
        format!("{host}{form}Authorization: Basic eDp5\r\n"),
        // Well-formed but unknown code: still refused and never cached.
        format!("{host}{form}"),
    ] {
        let (status, head) = send(address, post("/token", &headers, &body));
        assert_eq!(status, 400, "{headers:?}");
        assert!(head.contains("cache-control: no-store"), "{headers:?}");
    }
    let oversized = "a".repeat(4097);
    let (status, _) = send(
        address,
        post("/token", &format!("{host}{form}"), &oversized),
    );
    assert_eq!(status, 413);
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuation_requires_own_origin_and_a_bound_session() {
    let (address, task) = start(true).await;
    let host = format!("Host: {address}\r\n");
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let body = "csrf=invalid&action=poll";
    let cookie = format!("Cookie: forma_demo_journey={}\r\n", "a".repeat(64));
    for headers in [
        format!("{host}{form}{cookie}"),
        format!("{host}{form}{cookie}Origin: http://attacker.example\r\n"),
        format!("{host}{form}Origin: http://{address}\r\n"),
        format!("{host}{form}{cookie}Origin: http://{address}\r\n"),
    ] {
        let (status, head) = send(address, post("/continue", &headers, body));
        assert_eq!(status, 403, "{headers:?}");
        assert!(!head.contains("set-cookie: "), "{headers:?}");
    }
    task.abort();
}

/// Status and JSON body.
fn exchange(address: SocketAddr, body: &str) -> (u16, Value) {
    let request = post(
        "/token",
        &format!("Host: {address}\r\nContent-Type: application/x-www-form-urlencoded\r\n"),
        body,
    );
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_ascii_whitespace().nth(1).unwrap();
    (status.parse().unwrap(), serde_json::from_str(body).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_token_is_issued_and_rotated_over_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let issuer = format!("http://{address}");
    let redirect = format!("{issuer}/callback");
    let mut app = LocalApplication::new(SyntheticFlow::new(Ada));
    app.register(
        LocalClient::new(
            ClientId::new(CLIENT).unwrap(),
            LoopbackRedirect::new(address, "/callback").unwrap(),
        )
        .with_profile()
        .with_offline_access(),
    )
    .unwrap();
    let key = Command::new("openssl")
        .args(["genpkey", "-algorithm", "RSA", "-pkeyopt"])
        .arg("rsa_keygen_bits:2048")
        .output()
        .unwrap();
    let engine = AuthkestraEngine::new_with_refresh(
        &issuer,
        &key.stdout,
        &[(CLIENT, &redirect)],
        Arc::new(|_| true),
    )
    .await
    .unwrap();
    let router = support::host_router(app, &issuer, GuardedEngine::new(engine), false, None);
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let path = authorize_path(address).replace("openid+profile", "openid+profile+offline_access");
    let headers = format!("Host: {address}\r\nSec-Fetch-Site: same-origin\r\n");
    let location = raw_location(address, &path, &headers);
    let code = Url::parse(&location)
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "code")
        .unwrap()
        .1
        .into_owned();

    let (status, first) = exchange(
        address,
        &format!(
            "grant_type=authorization_code&client_id={CLIENT}\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A{}%2Fcallback&code={code}&code_verifier={VERIFIER}",
            address.port()
        ),
    );
    assert_eq!(status, 200, "{first}");
    let refresh = |token: &str| {
        exchange(
            address,
            &format!("grant_type=refresh_token&client_id={CLIENT}&refresh_token={token}"),
        )
    };
    let old = first["refresh_token"].as_str().unwrap();
    let (status, second) = refresh(old);
    assert_eq!(status, 200, "{second}");
    let new = second["refresh_token"].as_str().unwrap();
    assert_ne!(old, new);
    // Reuse is refused and ends the whole family.
    assert_eq!(refresh(old), (400, json!({"error": "invalid_grant"})));
    assert_eq!(refresh(new).0, 400);
    task.abort();
}

fn raw_location(address: SocketAddr, path: &str, headers: &str) -> String {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(get(path, headers).as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
        .lines()
        .find_map(|line| line.strip_prefix("location: "))
        .unwrap()
        .to_owned()
}
