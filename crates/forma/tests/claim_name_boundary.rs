use forma::{ClaimTarget, ClaimValue, LocalError, SyntheticClaims};

#[test]
fn rejected_names_leave_both_targets_unchanged() {
    let mut claims = SyntheticClaims::new();
    let valid = "a".repeat(128);
    let oversized = "a".repeat(129);
    let access = ClaimTarget::AccessToken;
    let id = ClaimTarget::IdToken;

    for (target, flag) in [(access, true), (id, false)] {
        assert_eq!(
            claims.insert(target, valid.as_str(), ClaimValue::Boolean(flag)),
            Ok(())
        );
    }

    for target in [access, id] {
        for name in [oversized.as_str(), "a\0b", "a\nb", "a b", "\u{0430}"] {
            assert_eq!(
                claims.insert(target, name, ClaimValue::Integer(1)),
                Err(LocalError::InvalidClaimName)
            );
            assert_eq!(claims.get(access, name), None);
            assert_eq!(claims.get(id, name), None);
        }
    }

    assert_eq!(claims.get(access, &valid), Some(&ClaimValue::Boolean(true)));
    assert_eq!(claims.get(id, &valid), Some(&ClaimValue::Boolean(false)));
}
