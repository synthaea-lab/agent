use super::*;

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(std::iter::once("cli").chain(args.iter().copied())).unwrap()
}

fn target() -> SuppressionTarget {
    SuppressionTarget {
        ppid: 4242,
        comm: "bash".into(),
        technique: "T1059.004".into(),
    }
}

#[test]
fn suppress_reads_the_entity_and_the_technique_in_order() {
    let cli = parse(&["suppress", "4242", "bash", "T1059.004"]);

    assert!(matches!(cli.command, Command::Suppress(t) if t == target()));
}

#[test]
fn unsuppress_reads_the_same_target_as_suppress() {
    let cli = parse(&["unsuppress", "4242", "bash", "T1059.004"]);

    assert!(matches!(cli.command, Command::Unsuppress(t) if t == target()));
}

#[test]
fn a_ppid_that_is_not_a_number_is_refused() {
    let parsed = Cli::try_parse_from(["cli", "suppress", "bash", "4242", "T1059.004"]);

    assert!(parsed.is_err());
}

#[test]
fn the_global_flags_apply_to_suppress() {
    let cli = parse(&["suppress", "4242", "bash", "T1059.004", "--json"]);

    assert!(cli.json);
}

#[test]
fn a_new_suppression_says_what_it_silenced() {
    assert_eq!(
        SuppressionChange::Suppress.outcome_line(&target(), true),
        "suppressed T1059.004 on 4242:bash"
    );
}

#[test]
fn a_repeated_suppression_says_nothing_changed() {
    assert_eq!(
        SuppressionChange::Suppress.outcome_line(&target(), false),
        "T1059.004 on 4242:bash already suppressed; nothing changed"
    );
}

#[test]
fn a_lifted_suppression_says_what_it_restored() {
    assert_eq!(
        SuppressionChange::Lift.outcome_line(&target(), true),
        "lifted suppression of T1059.004 on 4242:bash"
    );
}

#[test]
fn lifting_a_suppression_that_was_not_there_says_nothing_changed() {
    assert_eq!(
        SuppressionChange::Lift.outcome_line(&target(), false),
        "T1059.004 on 4242:bash was not suppressed; nothing changed"
    );
}

#[test]
fn enroll_reads_the_token_hostname_and_force_flags() {
    let cli = parse(&[
        "enroll",
        "--token",
        "synenr_abc",
        "--hostname",
        "vm-01",
        "--force",
    ]);

    let expected = EnrollArgs {
        token: Some("synenr_abc".into()),
        hostname: Some("vm-01".into()),
        force: true,
    };
    assert!(matches!(cli.command, Command::Enroll(a) if a == expected));
}

#[test]
fn enroll_defaults_to_no_token_no_hostname_and_no_force() {
    let cli = parse(&["enroll"]);

    let expected = EnrollArgs {
        token: None,
        hostname: None,
        force: false,
    };
    assert!(matches!(cli.command, Command::Enroll(a) if a == expected));
}

#[test]
fn a_token_flag_is_used_in_preference_to_the_environment() {
    let args = EnrollArgs {
        token: Some("from-flag".into()),
        hostname: None,
        force: false,
    };

    assert_eq!(resolve_enrollment_token(&args).unwrap(), "from-flag");
}

#[cfg(unix)]
#[test]
fn the_written_private_key_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested").join("client.key");

    write_private_key(
        &path,
        "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );
}
