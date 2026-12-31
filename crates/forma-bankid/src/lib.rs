//! Swedish BankID authentication, **test environment only**. See workshop 10.
//!
//! - There is no way to configure a production address or certificate trust,
//!   and [`Profile::Production`] is refused.
//! - An order belongs to the browser session that started it.
//! - The personal number is handed to the application once and never kept.
//!   What lasts is [`Identity::subject`], an identifier keyed to the
//!   application.
//! - Any outage, refusal or unexpected answer ends without a sign-in.
//!
//! **Experimental.** Orders are kept in memory. Nothing here links a BankID to
//! an account: do that only from an already signed-in session. A test BankID
//! can be made for any personal number, so it proves nothing about a person.

mod transport;

use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};
use transport::{TestEnvironment, Transport};

const ORDER_TTL: Duration = Duration::from_secs(300);
/// BankID asks for a collect every two seconds.
const COLLECT_INTERVAL: Duration = Duration::from_secs(2);
const MAX_ORDERS: usize = 1_000;

type Orders<'a> = MutexGuard<'a, HashMap<[u8; 32], Order>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BankIdError {
    /// The certificate, key or profile cannot be used.
    Configuration,
    /// The request was refused. Deliberately says no more.
    Rejected,
    /// BankID already has an order running for this person.
    AlreadyInProgress,
    /// Too many orders are open.
    Full,
    Unavailable,
}

impl fmt::Display for BankIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "BankID configuration is invalid",
            Self::Rejected => "BankID request refused",
            Self::AlreadyInProgress => "a BankID order is already in progress",
            Self::Full => "too many BankID orders",
            Self::Unavailable => "BankID is unavailable",
        })
    }
}

impl std::error::Error for BankIdError {}

/// Where the application runs. Test identities must never reach production.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Development,
    Test,
    Production,
}

/// A Swedish personal identity number, twelve digits. Do not store or log it.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonalNumber(String);

impl PersonalNumber {
    pub fn new(digits: &str) -> Result<Self, BankIdError> {
        if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BankIdError::Rejected);
        }
        Ok(Self(digits.into()))
    }

    pub fn digits(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PersonalNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PersonalNumber([redacted])")
    }
}

/// How the person reaches their BankID app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Device {
    /// A phone scans the animated QR code.
    Another,
    /// The app is opened on the device showing the page. The result is refused
    /// unless BankID saw the same IP address as the application did, so that
    /// an order cannot be forwarded to someone else to approve.
    Same,
}

/// Secret handle to one order. Keep it server side or in the same session.
pub struct Ticket([u8; 32]);

/// A started order. Contains no secret used for the QR code.
pub struct Started {
    pub ticket: Ticket,
    /// Opens the BankID app on the same device. Only for [`Device::Same`].
    pub autostart_url: Option<String>,
}

/// A completed authentication. Carries the personal number once.
#[derive(Debug)]
pub struct Identity {
    subject: String,
    personal_number: PersonalNumber,
}

impl Identity {
    /// Stable for one person in one application; safe to store.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Take the number, if the application needs it now.
    pub fn into_personal_number(self) -> PersonalNumber {
        self.personal_number
    }
}

#[derive(Debug)]
pub enum Progress {
    /// Keep polling. The hint is BankID's `hintCode`; expect unknown ones.
    Pending(String),
    Complete(Identity),
    /// Over, without a sign-in.
    Failed(String),
}

#[derive(Clone)]
struct Order {
    session: [u8; 32],
    order_ref: String,
    qr_token: String,
    qr_secret: String,
    end_user_ip: IpAddr,
    device: Device,
    required: Option<PersonalNumber>,
    started: Instant,
    collected: Option<Instant>,
    hint: String,
}

pub struct BankId {
    transport: Box<dyn Transport>,
    /// Keys the stored identifier to this application.
    key: [u8; 32],
    application: String,
    orders: Mutex<HashMap<[u8; 32], Order>>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hmac_hex(key: &[u8], message: &[u8]) -> Result<String, BankIdError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BankIdError::Configuration)?;
    mac.update(message);
    Ok(mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// The content of the animated QR code, as BankID specifies it.
fn qr_content(token: &str, secret: &str, seconds: u64) -> Result<String, BankIdError> {
    let code = hmac_hex(secret.as_bytes(), seconds.to_string().as_bytes())?;
    Ok(format!("bankid.{token}.{seconds}.{code}"))
}

/// Values BankID sends that end up in URLs, QR codes or pages.
fn plain(value: &Value) -> Result<String, BankIdError> {
    value
        .as_str()
        .filter(|v| {
            (1..=128).contains(&v.len())
                && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map(str::to_owned)
        .ok_or(BankIdError::Unavailable)
}

impl BankId {
    /// Connect to BankID's test environment with a test certificate and its
    /// unencrypted key, both PEM. `key` must be 32 random bytes, kept secret
    /// and unchanged: changing it changes every [`Identity::subject`].
    pub fn test(
        profile: Profile,
        application: &str,
        key: [u8; 32],
        certificate_pem: &[u8],
        private_key_pem: &[u8],
    ) -> Result<Self, BankIdError> {
        if profile == Profile::Production {
            return Err(BankIdError::Configuration);
        }
        let transport = TestEnvironment::new(certificate_pem, private_key_pem)?;
        Self::build(Box::new(transport), application, key, Instant::now)
    }

    fn build(
        transport: Box<dyn Transport>,
        application: &str,
        key: [u8; 32],
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Result<Self, BankIdError> {
        if application.is_empty() || application.contains('\0') {
            return Err(BankIdError::Configuration);
        }
        Ok(Self {
            transport,
            key,
            application: application.into(),
            orders: Mutex::default(),
            clock: Box::new(clock),
        })
    }

    fn lock(&self) -> Result<(Orders<'_>, Instant), BankIdError> {
        let mut orders = self.orders.lock().map_err(|_| BankIdError::Unavailable)?;
        let now = (self.clock)();
        orders.retain(|_, order| now.saturating_duration_since(order.started) < ORDER_TTL);
        Ok((orders, now))
    }

    fn call(&self, path: &str, body: &Value) -> Result<Value, BankIdError> {
        let (status, text) = self.transport.post(path, body.to_string())?;
        let value: Value = serde_json::from_str(&text).map_err(|_| BankIdError::Unavailable)?;
        match status {
            200 => Ok(value),
            400 if value["errorCode"] == "alreadyInProgress" => Err(BankIdError::AlreadyInProgress),
            400 => Err(BankIdError::Rejected),
            _ => Err(BankIdError::Unavailable),
        }
    }

    /// Start an authentication. `session` is the browser session's secret and
    /// `end_user_ip` the address the person's device has, as the application
    /// sees it. `required` accepts only that person.
    pub fn start(
        &self,
        session: &[u8],
        end_user_ip: IpAddr,
        device: Device,
        required: Option<&PersonalNumber>,
    ) -> Result<Started, BankIdError> {
        if self.lock()?.0.len() >= MAX_ORDERS {
            return Err(BankIdError::Full);
        }
        let mut body = json!({ "endUserIp": end_user_ip.to_string() });
        if let Some(number) = required {
            body["requirement"] = json!({ "personalNumber": number.digits() });
        }
        let response = self.call("/auth", &body)?;
        let order_ref = plain(&response["orderRef"])?;
        let autostart = plain(&response["autoStartToken"])?;
        let mut ticket = [0; 32];
        getrandom::fill(&mut ticket).map_err(|_| BankIdError::Unavailable)?;
        let (mut orders, now) = self.lock()?;
        orders.insert(
            digest(&ticket),
            Order {
                session: digest(session),
                order_ref,
                qr_token: plain(&response["qrStartToken"])?,
                qr_secret: plain(&response["qrStartSecret"])?,
                end_user_ip,
                device,
                required: required.cloned(),
                started: now,
                collected: None,
                hint: "outstandingTransaction".into(),
            },
        );
        Ok(Started {
            ticket: Ticket(ticket),
            autostart_url: (device == Device::Same)
                .then(|| format!("bankid:///?autostarttoken={autostart}")),
        })
    }

    fn order<'a>(
        orders: &'a mut HashMap<[u8; 32], Order>,
        session: &[u8],
        ticket: &Ticket,
    ) -> Result<&'a mut Order, BankIdError> {
        orders
            .get_mut(&digest(&ticket.0))
            .filter(|order| order.session == digest(session))
            .ok_or(BankIdError::Rejected)
    }

    /// What the QR code should say now. Ask again every second.
    pub fn qr_data(&self, session: &[u8], ticket: &Ticket) -> Result<String, BankIdError> {
        let (mut orders, now) = self.lock()?;
        let order = Self::order(&mut orders, session, ticket)?;
        let seconds = now.saturating_duration_since(order.started).as_secs();
        qr_content(&order.qr_token, &order.qr_secret, seconds)
    }

    /// Ask how the order is going. Calls made sooner than every two seconds
    /// are answered without asking BankID. A completed or failed order is gone.
    pub fn collect(&self, session: &[u8], ticket: &Ticket) -> Result<Progress, BankIdError> {
        let order = {
            let (mut orders, now) = self.lock()?;
            let order = Self::order(&mut orders, session, ticket)?;
            if order
                .collected
                .is_some_and(|at| now.saturating_duration_since(at) < COLLECT_INTERVAL)
            {
                return Ok(Progress::Pending(order.hint.clone()));
            }
            order.collected = Some(now);
            order.clone()
        };
        let response = match self.call("/collect", &json!({ "orderRef": order.order_ref })) {
            Ok(response) => response,
            Err(error) => {
                // An outage can be retried; a refusal cannot.
                if error != BankIdError::Unavailable {
                    self.lock()?.0.remove(&digest(&ticket.0));
                }
                return Err(error);
            }
        };
        let hint = plain(&response["hintCode"]).unwrap_or_else(|_| "unknown".into());
        if response["orderRef"] == order.order_ref.as_str() && response["status"] == "pending" {
            let (mut orders, _) = self.lock()?;
            Self::order(&mut orders, session, ticket)?.hint = hint.clone();
            return Ok(Progress::Pending(hint));
        }
        // Whatever else it says, this order is over, and only once.
        if self.lock()?.0.remove(&digest(&ticket.0)).is_none() {
            return Err(BankIdError::Rejected);
        }
        if response["orderRef"] != order.order_ref.as_str() {
            return Err(BankIdError::Rejected);
        }
        match response["status"].as_str() {
            Some("failed") => Ok(Progress::Failed(hint)),
            Some("complete") => self
                .identity(&order, &response["completionData"])
                .map(Progress::Complete),
            _ => Err(BankIdError::Unavailable),
        }
    }

    fn identity(&self, order: &Order, completion: &Value) -> Result<Identity, BankIdError> {
        let number = completion["user"]["personalNumber"]
            .as_str()
            .ok_or(BankIdError::Rejected)
            .and_then(PersonalNumber::new)?;
        if order
            .required
            .as_ref()
            .is_some_and(|wanted| *wanted != number)
        {
            return Err(BankIdError::Rejected);
        }
        if order.device == Device::Same
            && completion["device"]["ipAddress"]
                .as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                != Some(order.end_user_ip)
        {
            return Err(BankIdError::Rejected);
        }
        let message = format!("{}\0{}", self.application, number.digits());
        Ok(Identity {
            subject: hmac_hex(&self.key, message.as_bytes())?,
            personal_number: number,
        })
    }

    /// Give up an order. It is forgotten even if BankID cannot be told.
    pub fn cancel(&self, session: &[u8], ticket: &Ticket) -> Result<(), BankIdError> {
        let order_ref = {
            let (mut orders, _) = self.lock()?;
            let order_ref = Self::order(&mut orders, session, ticket)?.order_ref.clone();
            orders.remove(&digest(&ticket.0));
            order_ref
        };
        self.call("/cancel", &json!({ "orderRef": order_ref }))
            .map(drop)
    }
}

#[cfg(test)]
mod tests;
