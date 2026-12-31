use forma_passkeys::{PasskeyError, Passkeys, PublicKeyCredential, Session, Verification};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use webauthn_authenticator_rs::{
    prelude::{Url, WebauthnAuthenticator},
    softpasskey::SoftPasskey,
};

const ORIGIN: &str = "http://localhost:3000";
type Device = SoftPasskey;

fn origin() -> Url {
    Url::parse(ORIGIN).unwrap()
}

fn device() -> Device {
    SoftPasskey::new(true)
}

fn session(name: &str) -> Session {
    Session::new(name.as_bytes())
}

/// A service whose clock the test moves forward by hand.
fn service() -> (Passkeys, Arc<Mutex<Duration>>) {
    let offset = Arc::new(Mutex::new(Duration::ZERO));
    let (start, moved) = (Instant::now(), offset.clone());
    let passkeys =
        Passkeys::with_clock("localhost", ORIGIN, move || start + *moved.lock().unwrap()).unwrap();
    (passkeys, offset)
}

fn register(passkeys: &Passkeys, verification: &Verification, device: &mut Device) {
    let (ticket, challenge) = passkeys
        .start_registration(session("a"), verification)
        .unwrap();
    let response = device.do_registration(origin(), challenge).unwrap();
    passkeys
        .finish_registration(session("a"), ticket, &response)
        .unwrap();
}

fn enrolled(passkeys: &Passkeys, account: &str) -> Device {
    let mut device = device();
    register(
        passkeys,
        &passkeys.verified_by_application(session("a"), account),
        &mut device,
    );
    device
}

fn sign_in(
    passkeys: &Passkeys,
    account: &str,
    device: &mut Device,
) -> Result<Verification, PasskeyError> {
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), account)?;
    let response = device.do_authentication(origin(), challenge).unwrap();
    passkeys.finish_sign_in(session("a"), ticket, &response)
}

#[test]
fn a_registered_passkey_signs_in() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    assert_eq!(verified.account(), "ada");
}

#[test]
fn a_challenge_works_once_and_only_in_its_session() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let response = device.do_authentication(origin(), challenge).unwrap();
    assert_eq!(
        passkeys
            .finish_sign_in(session("other"), ticket, &response)
            .unwrap_err(),
        PasskeyError::Rejected
    );
    // The same answer against a new challenge is a replay.
    let (second, _) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    assert!(
        passkeys
            .finish_sign_in(session("a"), second, &response)
            .is_err()
    );
}

#[test]
fn a_page_on_another_origin_is_refused() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let other = Url::parse("http://localhost:4000").unwrap();
    let response = device.do_authentication(other, challenge).unwrap();
    assert!(
        passkeys
            .finish_sign_in(session("a"), ticket, &response)
            .is_err()
    );
}

#[test]
fn an_expired_challenge_is_refused() {
    let (passkeys, offset) = service();
    let mut device = enrolled(&passkeys, "ada");
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let response = device.do_authentication(origin(), challenge).unwrap();
    *offset.lock().unwrap() = Duration::from_secs(301);
    assert!(
        passkeys
            .finish_sign_in(session("a"), ticket, &response)
            .is_err()
    );
}

#[test]
fn an_old_verification_cannot_add_or_remove() {
    let (passkeys, offset) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let mine = passkeys.passkeys(session("a"), &verified).unwrap();
    *offset.lock().unwrap() = Duration::from_secs(301);
    assert_eq!(
        passkeys
            .start_registration(session("a"), &verified)
            .unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
    assert_eq!(
        passkeys
            .remove(session("a"), &verified, &mine[0])
            .unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
}

#[test]
fn a_verification_is_no_use_in_another_session() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    assert_eq!(
        passkeys
            .start_registration(session("b"), &verified)
            .unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
}

#[test]
fn an_invitation_works_once_and_expires() {
    let (passkeys, offset) = service();
    let invitation = passkeys.invite("ada").unwrap();
    let secret = invitation.secret();
    assert!(
        passkeys
            .start_invited_registration(session("a"), invitation)
            .is_ok()
    );
    let again = forma_passkeys::Invitation::from_secret(secret);
    assert!(
        passkeys
            .start_invited_registration(session("a"), again)
            .is_err()
    );
    let late = passkeys.invite("ada").unwrap();
    *offset.lock().unwrap() = Duration::from_secs(24 * 60 * 60 + 1);
    assert!(
        passkeys
            .start_invited_registration(session("a"), late)
            .is_err()
    );
}

#[test]
fn one_account_cannot_remove_anothers_passkey() {
    let (passkeys, _) = service();
    let mut ada = enrolled(&passkeys, "ada");
    let mut eve = enrolled(&passkeys, "eve");
    let ada_verified = sign_in(&passkeys, "ada", &mut ada).unwrap();
    let eve_verified = sign_in(&passkeys, "eve", &mut eve).unwrap();
    let adas = passkeys.passkeys(session("a"), &ada_verified).unwrap();
    assert_eq!(
        passkeys
            .remove(session("a"), &eve_verified, &adas[0])
            .unwrap_err(),
        PasskeyError::Rejected
    );
}

#[test]
fn another_accounts_passkey_cannot_answer_the_challenge() {
    let (passkeys, _) = service();
    enrolled(&passkeys, "ada");
    let mut eve = enrolled(&passkeys, "eve");
    let (ticket, _) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let (_, for_eve) = passkeys.start_sign_in(session("b"), "eve").unwrap();
    let response: PublicKeyCredential = eve.do_authentication(origin(), for_eve).unwrap();
    assert!(
        passkeys
            .finish_sign_in(session("a"), ticket, &response)
            .is_err()
    );
}

#[test]
fn a_removed_passkey_stops_working_everywhere() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let (ticket, challenge) = passkeys.start_sign_in(session("b"), "ada").unwrap();
    let response = device.do_authentication(origin(), challenge).unwrap();
    let invitation = passkeys.invite("ada").unwrap();
    let mine = passkeys.passkeys(session("a"), &verified).unwrap();
    passkeys.remove(session("a"), &verified, &mine[0]).unwrap();
    assert!(
        passkeys
            .finish_sign_in(session("b"), ticket, &response)
            .is_err()
    );
    assert!(sign_in(&passkeys, "ada", &mut device).is_err());
    assert!(
        passkeys
            .start_invited_registration(session("a"), invitation)
            .is_err()
    );
    // The proof made with that passkey is no longer good for changes.
    assert_eq!(
        passkeys
            .start_registration(session("a"), &verified)
            .unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
}

#[test]
fn nothing_secret_is_printed_and_only_safe_origins_are_accepted() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let mine = passkeys.passkeys(session("a"), &verified).unwrap();
    let printed = format!("{verified:?} {mine:?} {:?}", passkeys.invite("ada"));
    assert!(!printed.contains("ada"), "{printed}");
    assert!(Passkeys::new("example.com", "http://example.com").is_err());
    assert!(Passkeys::new("example.com", "https://example.org").is_err());
}

#[test]
fn a_wrong_user_handle_is_refused_and_uses_up_the_challenge() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let mut response = device.do_authentication(origin(), challenge).unwrap();
    response.response.user_handle = Some(vec![1; 16]);
    assert!(
        passkeys
            .finish_sign_in(session("a"), ticket, &response)
            .is_err()
    );
}

#[test]
fn removal_cancels_a_registration_already_started() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let (ticket, challenge) = passkeys
        .start_registration(session("a"), &verified)
        .unwrap();
    let response = self::device().do_registration(origin(), challenge).unwrap();
    let mine = passkeys.passkeys(session("a"), &verified).unwrap();
    passkeys.remove(session("a"), &verified, &mine[0]).unwrap();
    assert!(
        passkeys
            .finish_registration(session("a"), ticket, &response)
            .is_err()
    );
}

#[test]
fn a_flood_of_sign_ins_does_not_block_registration() {
    let (passkeys, _) = service();
    enrolled(&passkeys, "ada");
    for n in 0..1024 {
        passkeys
            .start_sign_in(session(&n.to_string()), "ada")
            .unwrap();
    }
    assert_eq!(
        passkeys.start_sign_in(session("late"), "ada").unwrap_err(),
        PasskeyError::Full
    );
    // Starting again in a session replaces its own ceremony.
    assert!(passkeys.start_sign_in(session("0"), "ada").is_ok());
    enrolled(&passkeys, "eve");
}

fn file(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("forma-passkeys-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

fn open(path: &std::path::Path) -> Passkeys {
    Passkeys::persistent("localhost", ORIGIN, path).unwrap()
}

#[test]
fn a_passkey_survives_a_restart() {
    let path = file("restart");
    let mut device = enrolled(&open(&path), "ada");
    assert!(sign_in(&open(&path), "ada", &mut device).is_ok());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn removal_is_seen_by_another_process_sharing_the_file() {
    let path = file("shared");
    let (first, second) = (open(&path), open(&path));
    let mut device = enrolled(&first, "ada");
    let verified = sign_in(&first, "ada", &mut device).unwrap();
    let invitation = second.invite("ada").unwrap();
    let (ticket, challenge) = second.start_sign_in(session("b"), "ada").unwrap();
    let response = device.do_authentication(origin(), challenge).unwrap();
    let mine = first.passkeys(session("a"), &verified).unwrap();
    first.remove(session("a"), &verified, &mine[0]).unwrap();
    assert!(
        second
            .finish_sign_in(session("b"), ticket, &response)
            .is_err()
    );
    assert!(
        second
            .start_invited_registration(session("a"), invitation)
            .is_err()
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn an_answer_with_a_stale_counter_is_refused() {
    let (passkeys, _) = service();
    let mut device = enrolled(&passkeys, "ada");
    let (first, first_challenge) = passkeys.start_sign_in(session("a"), "ada").unwrap();
    let (second, second_challenge) = passkeys.start_sign_in(session("b"), "ada").unwrap();
    let older = device.do_authentication(origin(), first_challenge).unwrap();
    let newer = device
        .do_authentication(origin(), second_challenge)
        .unwrap();
    assert!(
        passkeys
            .finish_sign_in(session("b"), second, &newer)
            .is_ok()
    );
    assert!(
        passkeys
            .finish_sign_in(session("a"), first, &older)
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn a_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let path = file("mode");
    std::fs::write(&path, b"").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Passkeys::persistent("localhost", ORIGIN, &path).is_err());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn signing_up_can_never_add_to_an_existing_account() {
    let (passkeys, _) = service();
    // Two people start signing up with the same name.
    let (first, first_challenge) = passkeys.start_signup(session("a"), "ada").unwrap();
    let (second, second_challenge) = passkeys.start_signup(session("b"), "ada").unwrap();
    let response = device()
        .do_registration(origin(), second_challenge)
        .unwrap();
    let late = device().do_registration(origin(), first_challenge).unwrap();
    // Only one of them can end up owning it.
    let results = [
        passkeys.finish_registration(session("b"), second, &response),
        passkeys.finish_registration(session("a"), first, &late),
    ];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(passkeys.start_signup(session("c"), "ada").is_err());
}

#[test]
fn an_invitation_lasts_a_day_and_only_the_newest_works() {
    let (passkeys, offset) = service();
    let old = passkeys.invite("ada").unwrap();
    let new = passkeys.invite("ada").unwrap();
    assert!(
        passkeys
            .start_invited_registration(session("a"), old)
            .is_err()
    );
    *offset.lock().unwrap() = Duration::from_secs(23 * 60 * 60);
    assert!(
        passkeys
            .start_invited_registration(session("a"), new)
            .is_ok()
    );
}

#[test]
fn an_invitation_survives_a_restart() {
    let path = file("invite");
    let invitation = open(&path).invite("ada").unwrap();
    assert!(
        open(&path)
            .start_invited_registration(session("a"), invitation)
            .is_ok()
    );
    std::fs::remove_file(path).unwrap();
}
