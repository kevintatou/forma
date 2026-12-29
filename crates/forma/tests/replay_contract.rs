use forma::preview_inspector::regression_source;

const START: &str = "1 external_provider_start rejected 1\n";
const POLL: &str = "1 external_provider_start waiting 1\n1 external_provider_poll waiting 1\n1 external_provider_poll rejected 1\n";
const EXPIRED: &str = "1 external_provider_start waiting 1\n1 journey_expire expired 0\n";
const CANCELLED: &str = "1 external_provider_start waiting 1\n1 external_provider_poll waiting 1\n1 journey_cancel cancelled 0\n";

// The committed fixtures are compiled and run here, so generated files are
// known to build and pass.
mod start {
    include!("replay_fixtures/start.rs");
}
mod poll {
    include!("replay_fixtures/poll.rs");
}
mod expired {
    include!("replay_fixtures/expired.rs");
}
mod cancelled {
    include!("replay_fixtures/cancelled.rs");
}

#[test]
fn generated_source_matches_the_compiled_fixtures() {
    for (trace, fixture) in [
        (START, include_str!("replay_fixtures/start.rs")),
        (POLL, include_str!("replay_fixtures/poll.rs")),
        (EXPIRED, include_str!("replay_fixtures/expired.rs")),
        (CANCELLED, include_str!("replay_fixtures/cancelled.rs")),
    ] {
        assert_eq!(regression_source(trace).unwrap().1, fixture);
    }
}

#[test]
fn successful_or_empty_runs_produce_no_test() {
    for trace in [
        "",
        "1 external_provider_start waiting 1\n1 external_provider_poll accepted 1\n",
    ] {
        assert!(regression_source(trace).is_err());
    }
}

#[test]
#[ignore = "regenerates fixtures after an intentional generator change"]
fn write_fixtures() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/replay_fixtures");
    for (name, trace) in [
        ("start", START),
        ("poll", POLL),
        ("expired", EXPIRED),
        ("cancelled", CANCELLED),
    ] {
        std::fs::write(
            dir.join(format!("{name}.rs")),
            regression_source(trace).unwrap().1,
        )
        .unwrap();
    }
}

const REFUSED: &str = "flow 1 login required\ncomponent 1 1 run accepted 0\ncomponent 1 2 run rejected 0 policy_attribute_mismatch\ncondition 1 2 account_active\n";

#[test]
fn a_policy_refusal_becomes_a_test_naming_only_the_rule() {
    let source = regression_source(REFUSED).unwrap().1;
    assert!(source.contains("fn refused_by_account_active()"));
    assert!(source.contains("sign_in_breaking(\"account_active\")"));
}

#[test]
fn a_misplaced_or_unsafe_condition_is_rejected() {
    for trace in [
        "condition 1 2 account_active\n".to_string(),
        REFUSED.replace("account_active", "a\"); panic!(\""),
        REFUSED.replace("policy_attribute_mismatch", "extension_rejected"),
    ] {
        assert!(regression_source(&trace).is_err(), "{trace}");
    }
}
