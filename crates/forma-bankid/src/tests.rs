use super::*;
use std::{collections::VecDeque, sync::Arc};

type Answers = Arc<Mutex<VecDeque<Result<(u16, String), BankIdError>>>>;
type Sent = Arc<Mutex<Vec<(String, String)>>>;

struct Fake {
    answers: Answers,
    sent: Sent,
}

impl Transport for Fake {
    fn post(&self, path: &str, body: String) -> Result<(u16, String), BankIdError> {
        self.sent.lock().unwrap().push((path.into(), body));
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(BankIdError::Unavailable))
    }
}

const NUMBER: &str = "200001012384";

struct Test {
    bankid: BankId,
    answers: Answers,
    sent: Sent,
    offset: Arc<Mutex<Duration>>,
}

fn test() -> Test {
    let (answers, sent, offset) = (Answers::default(), Sent::default(), Arc::default());
    let fake = Fake {
        answers: answers.clone(),
        sent: sent.clone(),
    };
    let (start, moved): (_, Arc<Mutex<Duration>>) = (Instant::now(), Arc::clone(&offset));
    let bankid = BankId::build(Box::new(fake), "app", [7; 32], move || {
        start + *moved.lock().unwrap()
    })
    .unwrap();
    Test {
        bankid,
        answers,
        sent,
        offset,
    }
}

impl Test {
    fn answer(&self, status: u16, body: Value) {
        self.answers
            .lock()
            .unwrap()
            .push_back(Ok((status, body.to_string())));
    }

    fn wait(&self) {
        *self.offset.lock().unwrap() += COLLECT_INTERVAL;
    }

    fn start(&self, device: Device, required: Option<&PersonalNumber>) -> Ticket {
        self.answer(
            200,
            json!({"orderRef": "order-1", "autoStartToken": "auto-1",
                   "qrStartToken": "qr-1", "qrStartSecret": "secret-1"}),
        );
        self.bankid
            .start(b"browser", ip(), device, required)
            .unwrap()
            .ticket
    }

    fn collect(&self, ticket: &Ticket) -> Result<Progress, BankIdError> {
        self.bankid.collect(b"browser", ticket)
    }
}

fn ip() -> IpAddr {
    "192.168.1.2".parse().unwrap()
}

fn complete(order: &str, number: &str, address: &str) -> Value {
    json!({"orderRef": order, "status": "complete", "completionData": {
        "user": {"personalNumber": number, "name": "Alex Johnson"},
        "device": {"ipAddress": address}}})
}

#[test]
fn qr_content_matches_the_published_example() {
    // developers.bankid.com/how-to-guides/qr-code
    let token = "67df3917-fa0d-44e5-b327-edcc928297f8";
    let secret = "d28db9a7-4cde-429e-a983-359be676944c";
    for (seconds, code) in [
        (
            0,
            "dc69358e712458a66a7525beef148ae8526b1c71610eff2c16cdffb4cdac9bf8",
        ),
        (
            1,
            "949d559bf23403952a94d103e67743126381eda00f0b3cbddbf7c96b1adcbce2",
        ),
        (
            2,
            "a9e5ec59cb4eee4ef4117150abc58fad7a85439a6a96ccbecc3668b41795b3f3",
        ),
    ] {
        assert_eq!(
            qr_content(token, secret, seconds).unwrap(),
            format!("bankid.{token}.{seconds}.{code}")
        );
    }
}

#[test]
fn a_completed_order_gives_an_application_scoped_subject_once() {
    let t = test();
    let ticket = t.start(Device::Another, None);
    t.answer(
        200,
        json!({"orderRef": "order-1", "status": "pending", "hintCode": "userSign"}),
    );
    assert!(matches!(t.collect(&ticket), Ok(Progress::Pending(h)) if h == "userSign"));
    // Too soon: answered without asking BankID.
    assert!(matches!(t.collect(&ticket), Ok(Progress::Pending(_))));
    assert_eq!(t.sent.lock().unwrap().len(), 2);
    t.wait();
    t.answer(200, complete("order-1", NUMBER, "10.0.0.9"));
    let Ok(Progress::Complete(identity)) = t.collect(&ticket) else {
        panic!("not complete");
    };
    assert_eq!(identity.subject().len(), 64);
    assert!(!identity.subject().contains(NUMBER));
    assert!(!format!("{identity:?}").contains(NUMBER));
    assert_eq!(identity.into_personal_number().digits(), NUMBER);
    assert_eq!(t.collect(&ticket).unwrap_err(), BankIdError::Rejected);

    let other = BankId::build(
        Box::new(Fake {
            answers: t.answers.clone(),
            sent: t.sent.clone(),
        }),
        "other-app",
        [7; 32],
        Instant::now,
    )
    .unwrap();
    let message = |b: &BankId| hmac_hex(&b.key, format!("{}\0{NUMBER}", b.application).as_bytes());
    assert_ne!(message(&t.bankid).unwrap(), message(&other).unwrap());
}

#[test]
fn an_order_belongs_to_its_session() {
    let t = test();
    let ticket = t.start(Device::Another, None);
    assert!(t.bankid.collect(b"someone-else", &ticket).is_err());
    assert!(t.bankid.qr_data(b"someone-else", &ticket).is_err());
    assert!(t.bankid.cancel(b"someone-else", &ticket).is_err());
    assert!(
        t.bankid
            .qr_data(b"browser", &ticket)
            .unwrap()
            .starts_with("bankid.qr-1.0.")
    );
}

#[test]
fn a_result_for_another_order_or_person_is_refused_and_ends_the_order() {
    let wanted = PersonalNumber::new("199001011239").unwrap();
    for (required, body) in [
        (None, complete("order-2", NUMBER, "192.168.1.2")),
        (Some(&wanted), complete("order-1", NUMBER, "192.168.1.2")),
        (None, complete("order-1", "not-a-number", "192.168.1.2")),
    ] {
        let t = test();
        let ticket = t.start(Device::Another, required);
        t.answer(200, body);
        assert_eq!(t.collect(&ticket).unwrap_err(), BankIdError::Rejected);
        t.wait();
        assert_eq!(t.collect(&ticket).unwrap_err(), BankIdError::Rejected);
    }
}

#[test]
fn same_device_needs_the_same_address() {
    for (address, accepted) in [("192.168.1.2", true), ("203.0.113.5", false)] {
        let t = test();
        let ticket = t.start(Device::Same, None);
        t.answer(200, complete("order-1", NUMBER, address));
        assert_eq!(t.collect(&ticket).is_ok(), accepted, "{address}");
    }
}

#[test]
fn failure_outage_and_expiry_never_sign_in() {
    let t = test();
    let ticket = t.start(Device::Another, None);
    // Nothing queued: an outage. The order can be asked about again.
    assert_eq!(t.collect(&ticket).unwrap_err(), BankIdError::Unavailable);
    t.wait();
    t.answer(503, json!({"errorCode": "maintenance"}));
    assert_eq!(t.collect(&ticket).unwrap_err(), BankIdError::Unavailable);
    t.wait();
    t.answer(
        200,
        json!({"orderRef": "order-1", "status": "failed", "hintCode": "userCancel"}),
    );
    assert!(matches!(t.collect(&ticket), Ok(Progress::Failed(h)) if h == "userCancel"));
    assert!(t.collect(&ticket).is_err());

    let old = t.start(Device::Another, None);
    *t.offset.lock().unwrap() += ORDER_TTL;
    assert_eq!(t.collect(&old).unwrap_err(), BankIdError::Rejected);
}

#[test]
fn production_and_bad_certificates_are_refused_at_startup() {
    for profile in [Profile::Production, Profile::Test] {
        assert_eq!(
            BankId::test(profile, "app", [0; 32], b"", b"").err(),
            Some(BankIdError::Configuration)
        );
    }
}

/// Talks to BankID's real test environment. Creates and cancels one order;
/// nobody has to approve anything. Set the two variables to PEM files.
#[test]
#[ignore = "needs the BankID test certificate and the network"]
fn the_real_test_environment_accepts_start_collect_and_cancel() {
    let read = |name| std::fs::read(std::env::var(name).unwrap()).unwrap();
    let bankid = BankId::test(
        Profile::Test,
        "forma-test",
        [1; 32],
        &read("FORMA_BANKID_CERT"),
        &read("FORMA_BANKID_KEY"),
    )
    .unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let started = bankid.start(b"s", ip, Device::Another, None).unwrap();
    let progress = bankid.collect(b"s", &started.ticket).unwrap();
    assert!(
        matches!(&progress, Progress::Pending(h) if h == "outstandingTransaction"),
        "{progress:?}"
    );
    bankid.cancel(b"s", &started.ticket).unwrap();
}
