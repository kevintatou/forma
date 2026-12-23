//! Loopback-only synthetic browser transport. Never deploy publicly.
use super::{
    AuthorizeOutcome, AuthorizeRequest, Host, PreviewOutcome, PreviewStep, PreviewTrace, Shared,
    SyntheticAuthentication, observe,
    resumable::{MockExternal, PendingGrant, Progress},
};
use axum::{
    Form,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use std::{
    collections::HashMap,
    process::Command,
    time::{Duration, Instant},
};

const COOKIE: &str = "forma_demo_journey";
const TTL: Duration = Duration::from_secs(60);
const CAPACITY: usize = 64;

pub(super) struct WebPending {
    grant: PendingGrant,
    operation: u64,
    csrf: String,
    expires: Instant,
}

// Existing experiment already requires OpenSSL. This fixture uses its
// entropy source instead of introducing a new runtime dependency.
fn random_handle() -> Option<String> {
    let output = Command::new("openssl")
        .args(["rand", "-hex", "32"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let value = text.trim();
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())).then(|| value.to_owned())
}

pub(super) fn exact_header(headers: &HeaderMap, name: header::HeaderName, expected: &str) -> bool {
    let all = headers.get_all(name);
    let mut values = all.iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(expected) && values.next().is_none()
}

pub(super) fn own_host(headers: &HeaderMap, issuer: &str) -> bool {
    issuer
        .strip_prefix("http://")
        .is_some_and(|host| exact_header(headers, header::HOST, host))
}

fn own_origin(headers: &HeaderMap, issuer: &str) -> bool {
    own_host(headers, issuer) && exact_header(headers, header::ORIGIN, issuer)
}

fn session(headers: &HeaderMap) -> Option<String> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE).iter() {
        for entry in value.to_str().ok()?.split(';') {
            let Some((name, value)) = entry.trim().split_once('=') else {
                continue;
            };
            if name == COOKIE {
                if found.is_some()
                    || value.len() != 64
                    || !value.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                found = Some(value.to_owned());
            }
        }
    }
    found
}

fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

fn cookie(response: &mut Response, id: &str, max_age: u64) {
    // Loopback HTTP fixture only. Production requires HTTPS and Secure.
    let value =
        format!("{COOKIE}={id}; Path=/continue; HttpOnly; SameSite=Strict; Max-Age={max_age}");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, value.parse().unwrap());
}

fn terminal(response: Response) -> Response {
    let mut response = private(response);
    cookie(&mut response, "", 0);
    response
}

fn waiting(csrf: &str, first: bool) -> Response {
    let (stage, title, action) = if first {
        ("started", "Waiting for identity approval", "Check status")
    } else {
        (
            "pending",
            "Still waiting — progress saved",
            "Approve mock e-ID",
        )
    };
    // Only server-generated hexadecimal CSRF token is interpolated.
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Forma local journey</title>
<style>body{{max-width:34rem;margin:10vh auto;padding:24px;font:18px/1.6 system-ui,sans-serif;color:#191720;background:#faf9f6}}h1{{font-size:38px;letter-spacing:-.05em;line-height:1.1}}button{{background:#191720;color:#fff;border:0;border-radius:32px;padding:14px 24px;font:inherit;cursor:pointer}}small{{color:#655f70}}</style>
<body data-journey="{stage}"><small>Forma · Local-only mock provider</small><h1>{title}</h1>
<p>Forma has saved the original request in the Rust runtime. No authorization code has been issued.</p>
<form method="post" action="/continue"><input type="hidden" name="csrf" value="{csrf}"><button id="poll" name="action" value="poll">{action}</button> <button name="action" value="cancel">Cancel</button></form>
<script>
(async () => {{
    if (sessionStorage.getItem('auto-journey') !== '1') return;
    const token = document.querySelector('input').value;
    const previous = sessionStorage.getItem('previous-csrf');
    const invalid = await fetch('/continue', {{method:'POST',body:new URLSearchParams({{csrf:previous || 'invalid',action:'poll'}})}});
    if (invalid.status !== 403) throw Error('replay/CSRF not rejected');
    sessionStorage.setItem('previous-csrf', token);
    sessionStorage.setItem('journey-stage', '{stage}');
    document.querySelector('form').requestSubmit(document.getElementById('poll'));
}})().catch(() => document.body.dataset.result = 'failed');
</script></body></html>"#
    );
    let mut response = private(Html(html).into_response());
    // Preserve the POST Origin while omitting authorization URL details.
    response
        .headers_mut()
        .insert(header::REFERRER_POLICY, "strict-origin".parse().unwrap());
    *response.status_mut() = StatusCode::ACCEPTED;
    response
}

pub(super) async fn begin<A: SyntheticAuthentication>(
    host: &mut Host<A>,
    headers: &HeaderMap,
    request: AuthorizeRequest,
) -> Response {
    if !own_host(headers, &host.config.issuer)
        || !exact_header(
            headers,
            header::HeaderName::from_static("sec-fetch-site"),
            "same-origin",
        )
    {
        return private(StatusCode::FORBIDDEN.into_response());
    }
    let now = Instant::now();
    let trace = host.trace.clone();
    host.pending.retain(|_, entry| {
        let live = entry.expires > now;
        if !live && let Some(trace) = &trace {
            trace.record(
                entry.operation,
                PreviewStep::JourneyExpire,
                PreviewOutcome::Expired,
                Duration::ZERO,
            );
        }
        live
    });
    if host.pending.len() >= CAPACITY {
        return private(StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    let (Some(id), Some(csrf)) = (random_handle(), random_handle()) else {
        return private(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    if host.pending.contains_key(&id) {
        return private(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let operation = host.trace.as_ref().map_or(0, PreviewTrace::operation);
    let started = Instant::now();
    let grant = PendingGrant::begin(
        &host.app,
        request,
        MockExternal { deny: false },
        host.checkpoints.clone(),
    )
    .await;
    if let Some(trace) = &host.trace {
        trace.record(
            operation,
            PreviewStep::ExternalProviderStart,
            if grant.is_ok() {
                PreviewOutcome::Waiting
            } else {
                PreviewOutcome::Rejected
            },
            started.elapsed(),
        );
    }
    let Ok(grant) = grant else {
        return private(StatusCode::BAD_REQUEST.into_response());
    };
    let mut response = waiting(&csrf, true);
    cookie(&mut response, &id, TTL.as_secs());
    host.pending.insert(
        id,
        WebPending {
            grant,
            operation,
            csrf,
            expires: now + TTL,
        },
    );
    response
}

pub(super) async fn resume<A: SyntheticAuthentication>(
    State(host): State<Shared<A>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let mut host = host.lock().await;
    if !host.resumable || !own_origin(&headers, &host.config.issuer) {
        return private(StatusCode::FORBIDDEN.into_response());
    }
    let Some(id) = session(&headers) else {
        return private(StatusCode::FORBIDDEN.into_response());
    };
    let Some(entry) = host.pending.get(&id) else {
        return private(StatusCode::FORBIDDEN.into_response());
    };
    if entry.expires <= Instant::now() {
        let operation = entry.operation;
        host.pending.remove(&id);
        if let Some(trace) = &host.trace {
            trace.record(
                operation,
                PreviewStep::JourneyExpire,
                PreviewOutcome::Expired,
                Duration::ZERO,
            );
        }
        return terminal(StatusCode::FORBIDDEN.into_response());
    }
    if form.len() != 2
        || form.get("csrf") != Some(&entry.csrf)
        || !matches!(
            form.get("action").map(String::as_str),
            Some("poll" | "cancel")
        )
    {
        return private(StatusCode::FORBIDDEN.into_response());
    }
    // Remove only after validating the browser binding and one-use action.
    let mut entry = host.pending.remove(&id).unwrap();
    if form.get("action").map(String::as_str) == Some("cancel") {
        let started = Instant::now();
        let result = entry.grant.cancel();
        if let Some(trace) = &host.trace {
            trace.record(
                entry.operation,
                PreviewStep::JourneyCancel,
                if result.is_ok() {
                    PreviewOutcome::Cancelled
                } else {
                    PreviewOutcome::Rejected
                },
                started.elapsed(),
            );
        }
        return terminal(
            Html("<p>Sign-in cancelled. <a href='/'>Start again</a></p>").into_response(),
        );
    }
    let ticket = entry.grant.ticket();
    let Host {
        config,
        store,
        trace,
        correlation,
        ..
    } = &mut *host;
    match observe(
        trace.clone(),
        entry.operation,
        entry.grant.resume(&ticket, config, store.as_mut()),
    )
    .await
    {
        Ok(Progress::Waiting) => {
            let Some(csrf) = random_handle() else {
                return terminal(StatusCode::INTERNAL_SERVER_ERROR.into_response());
            };
            let response = waiting(&csrf, false);
            entry.csrf = csrf;
            host.pending.insert(id, entry);
            response
        }
        Ok(Progress::Engine(AuthorizeOutcome::Redirect(url))) => {
            if entry.operation != 0 {
                correlation.issued(
                    &url,
                    entry.operation,
                    Duration::from_secs(config.authorization_code_ttl_secs.max(0) as u64),
                );
            }
            terminal(Redirect::to(&url).into_response())
        }
        _ => terminal(StatusCode::BAD_REQUEST.into_response()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_origin_host_and_unique_cookie_required() {
        let issuer = "http://127.0.0.1:8080";
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:8080".parse().unwrap());
        headers.insert(header::ORIGIN, issuer.parse().unwrap());
        assert!(own_origin(&headers, issuer));
        headers.insert(header::ORIGIN, "http://127.0.0.1:8081".parse().unwrap());
        assert!(!own_origin(&headers, issuer));
        headers.insert(header::ORIGIN, issuer.parse().unwrap());
        headers.append(header::ORIGIN, issuer.parse().unwrap());
        assert!(!own_origin(&headers, issuer));
        let id = "a".repeat(64);
        headers.insert(header::COOKIE, format!("{COOKIE}={id}").parse().unwrap());
        assert_eq!(session(&headers), Some(id.clone()));
        headers.append(header::COOKIE, format!("{COOKIE}={id}").parse().unwrap());
        assert_eq!(session(&headers), None);
    }
}
