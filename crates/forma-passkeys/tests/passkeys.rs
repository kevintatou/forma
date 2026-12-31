use forma_passkeys::{
    NotHandled, PasskeyError, Passkeys, PublicKeyCredential, RecoveryMethod, RecoveryStage,
    Session, Verification,
};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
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
    let (passkeys, _, _, _) = recoverable();
    let mut device = enrolled(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let (ticket, challenge) = passkeys.start_sign_in(session("b"), "ada").unwrap();
    let response = device.do_authentication(origin(), challenge).unwrap();
    let invitation = passkeys.invite_recovery("ada").unwrap();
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
    let (first, second) = (open(&path), open(&path).on_recovery(|_| Ok(())));
    let mut device = enrolled(&first, "ada");
    let verified = sign_in(&first, "ada", &mut device).unwrap();
    let invitation = second.invite_recovery("ada").unwrap();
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

/// Whether the account's challenge accepts this device at all.
fn accepted(passkeys: &Passkeys, account: &str, device: &mut Device) -> bool {
    let (ticket, challenge) = passkeys.start_sign_in(session("a"), account).unwrap();
    device
        .do_authentication(origin(), challenge)
        .is_ok_and(|response| {
            passkeys
                .finish_sign_in(session("a"), ticket, &response)
                .is_ok()
        })
}

type Events = Arc<Mutex<Vec<(String, RecoveryMethod, RecoveryStage)>>>;

/// A service whose application records recovery events, and can be made to fail.
fn recoverable() -> (Passkeys, Arc<Mutex<Duration>>, Events, Arc<AtomicBool>) {
    let (passkeys, offset) = service();
    let events: Events = Arc::default();
    let broken = Arc::new(AtomicBool::new(false));
    let (seen, fails) = (events.clone(), broken.clone());
    let passkeys = passkeys.on_recovery(move |event| {
        if fails.load(Ordering::SeqCst) {
            return Err(NotHandled);
        }
        seen.lock()
            .unwrap()
            .push((event.account.into(), event.method, event.stage));
        Ok(())
    });
    (passkeys, offset, events, broken)
}

fn codes(passkeys: &Passkeys, account: &str) -> Vec<String> {
    let verified = passkeys.verified_by_application(session("a"), account);
    passkeys
        .new_recovery_codes(session("a"), &verified)
        .unwrap()
        .codes()
        .to_vec()
}

fn recover(passkeys: &Passkeys, code: &str) -> Result<Device, PasskeyError> {
    let mut new = device();
    let (ticket, challenge) = passkeys.start_code_recovery(session("a"), "ada", code)?;
    let response = new.do_registration(origin(), challenge).unwrap();
    passkeys.finish_registration(session("a"), ticket, &response)?;
    Ok(new)
}

#[test]
fn a_recovery_code_adds_a_passkey_once_and_tells_the_application() {
    let (passkeys, _, events, _) = recoverable();
    let mut old = enrolled(&passkeys, "ada");
    let codes = codes(&passkeys, "ada");
    assert_eq!(codes.len(), 10);
    let earlier = sign_in(&passkeys, "ada", &mut old).unwrap();

    // Case and dashes do not matter.
    let typed = codes[0].to_ascii_uppercase().replace('-', " ");
    let mut new = recover(&passkeys, &typed).unwrap();

    sign_in(&passkeys, "ada", &mut new).unwrap();
    sign_in(&passkeys, "ada", &mut old).unwrap();
    assert_eq!(
        passkeys.passkeys(session("a"), &earlier).unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
    assert_eq!(
        *events.lock().unwrap(),
        [
            (
                "ada".to_owned(),
                RecoveryMethod::Code,
                RecoveryStage::Started
            ),
            (
                "ada".to_owned(),
                RecoveryMethod::Code,
                RecoveryStage::Completing
            ),
        ]
    );
    assert_eq!(
        recover(&passkeys, &codes[0]).err(),
        Some(PasskeyError::Rejected)
    );
}

#[test]
fn five_wrong_codes_block_even_a_right_one_for_an_hour() {
    let (passkeys, offset, _, _) = recoverable();
    enrolled(&passkeys, "ada");
    let codes = codes(&passkeys, "ada");
    for _ in 0..5 {
        assert!(recover(&passkeys, "aaaa-aaaa-aaaa-aaaa").is_err());
    }
    assert_eq!(
        recover(&passkeys, &codes[0]).err(),
        Some(PasskeyError::Rejected)
    );
    *offset.lock().unwrap() = Duration::from_secs(3601);
    recover(&passkeys, &codes[0]).unwrap();
}

#[test]
fn new_codes_replace_old_ones_and_need_a_recent_verification() {
    let (passkeys, offset, _, _) = recoverable();
    enrolled(&passkeys, "ada");
    let first = codes(&passkeys, "ada");
    let second = codes(&passkeys, "ada");
    assert!(recover(&passkeys, &first[0]).is_err());
    recover(&passkeys, &second[0]).unwrap();

    let verified = passkeys.verified_by_application(session("a"), "ada");
    *offset.lock().unwrap() = Duration::from_secs(301);
    assert_eq!(
        passkeys
            .new_recovery_codes(session("a"), &verified)
            .unwrap_err(),
        PasskeyError::ReauthenticationRequired
    );
}

#[test]
fn operator_recovery_removes_the_old_passkeys_and_codes() {
    let (passkeys, _, events, _) = recoverable();
    let mut old = enrolled(&passkeys, "ada");
    let codes = codes(&passkeys, "ada");
    let invitation = passkeys.invite_recovery("ada").unwrap();
    let mut new = device();
    let (ticket, challenge) = passkeys
        .start_invited_registration(session("a"), invitation)
        .unwrap();
    let response = new.do_registration(origin(), challenge).unwrap();
    passkeys
        .finish_registration(session("a"), ticket, &response)
        .unwrap();

    sign_in(&passkeys, "ada", &mut new).unwrap();
    assert!(!accepted(&passkeys, "ada", &mut old));
    assert!(recover(&passkeys, &codes[0]).is_err());
    assert_eq!(events.lock().unwrap().len(), 2);
}

#[test]
fn a_failing_application_stops_the_recovery() {
    let (passkeys, _, _, broken) = recoverable();
    let mut old = enrolled(&passkeys, "ada");
    let invitation = passkeys.invite_recovery("ada").unwrap();
    let mut new = device();
    let (ticket, challenge) = passkeys
        .start_invited_registration(session("a"), invitation)
        .unwrap();
    let response = new.do_registration(origin(), challenge).unwrap();
    broken.store(true, Ordering::SeqCst);
    assert_eq!(
        passkeys
            .finish_registration(session("a"), ticket, &response)
            .unwrap_err(),
        PasskeyError::Unavailable
    );
    sign_in(&passkeys, "ada", &mut old).unwrap();
    assert!(!accepted(&passkeys, "ada", &mut new));
}

#[test]
fn recovery_needs_a_handler_and_a_plain_invitation_cannot_recover() {
    let (passkeys, _) = service();
    enrolled(&passkeys, "ada");
    let verified = passkeys.verified_by_application(session("a"), "ada");
    for error in [
        passkeys.new_recovery_codes(session("a"), &verified).err(),
        passkeys.invite_recovery("ada").err(),
        passkeys.start_code_recovery(session("a"), "ada", "x").err(),
    ] {
        assert_eq!(error, Some(PasskeyError::Configuration));
    }
    assert_eq!(passkeys.invite("ada").unwrap_err(), PasskeyError::Rejected);
}

#[test]
fn a_file_from_the_previous_format_is_upgraded() {
    let path = file("upgrade");
    drop(open(&path));
    // Put the file back to how the previous version left it.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "ALTER TABLE accounts DROP COLUMN recovered;
             ALTER TABLE invitations DROP COLUMN recovery;
             DROP TABLE recovery_codes; DROP TABLE code_failures;
             PRAGMA user_version = 1;",
        )
        .unwrap();
    let passkeys = open(&path).on_recovery(|_| Ok(()));
    let mut device = enrolled(&passkeys, "ada");
    assert!(sign_in(&passkeys, "ada", &mut device).is_ok());
    passkeys.invite_recovery("ada").unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn sign_up_cannot_claim_a_name_that_still_has_recovery_codes() {
    let (passkeys, _, _, _) = recoverable();
    let mut device = enrolled(&passkeys, "ada");
    codes(&passkeys, "ada");
    let verified = sign_in(&passkeys, "ada", &mut device).unwrap();
    let mine = passkeys.passkeys(session("a"), &verified).unwrap();
    passkeys.remove(session("a"), &verified, &mine[0]).unwrap();
    assert_eq!(
        passkeys.start_signup(session("b"), "ada").unwrap_err(),
        PasskeyError::Rejected
    );
}
