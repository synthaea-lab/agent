//! `renameat2(2)` with `RENAME_EXCHANGE` (schema v76): two paths swapped, so both are
//! destinations. The rules that read `new_path` as where a file landed must read `old_path` too.

use super::*;

const SEC: u64 = 1_000_000_000;

fn exchange(old_path: &str, new_path: &str) -> schema::FileRenameEvent {
    schema::FileRenameEvent {
        exchange: true,
        ..file_rename_event_full(500, "mv", old_path, new_path, SEC)
    }
}

fn techniques(alerts: &[crate::Alert]) -> Vec<&'static str> {
    alerts.iter().map(|a| a.technique).collect()
}

#[test]
fn an_exchange_that_puts_a_staged_file_on_a_persistence_path_is_reported_from_either_side() {
    // The payload is staged in /tmp and swapped with a cron job. Whichever path the caller put
    // first, the cron job's directory now holds the payload.
    for (old, new) in [
        ("/tmp/payload", "/etc/cron.d/job"),
        ("/etc/cron.d/job", "/tmp/payload"),
    ] {
        let mut state = RuleState::new();
        let alerts = state.on_file_rename(&exchange(old, new));
        assert_eq!(techniques(&alerts), ["T1053.003"], "{old} <-> {new}");
        assert!(alerts[0].message.contains("/etc/cron.d/job"), "{alerts:?}");
    }
}

#[test]
fn the_same_two_paths_in_a_plain_rename_do_not_report_the_second_move() {
    // The regression this guards: before the flag was carried, the exchange above looked like
    // this, and a cron job moved *out* of its directory is not a write into it.
    let mut state = RuleState::new();
    let plain = file_rename_event_full(500, "mv", "/etc/cron.d/job", "/tmp/payload", SEC);
    assert!(state.on_file_rename(&plain).is_empty());
}

#[test]
fn an_exchange_between_two_files_of_one_persistence_directory_is_an_in_place_save() {
    // The in-place exemption applies to the swapped view as it does to the first.
    let mut state = RuleState::new();
    let alerts = state.on_file_rename(&exchange("/etc/cron.d/job", "/etc/cron.d/job.new"));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn an_exchange_that_touches_no_persistence_path_alerts_on_nothing() {
    let mut state = RuleState::new();
    let alerts = state.on_file_rename(&exchange("/home/u/a.txt", "/home/u/b.txt"));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn an_exchange_into_a_persistence_path_alerts_once_not_once_per_view() {
    let mut state = RuleState::new();
    let alerts = state.on_file_rename(&exchange("/tmp/payload", "/etc/cron.d/job"));
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

/// The encryptor swaps `count` documents with their `.locked` copies, one `renameat2` each.
fn encrypt_by_exchange(count: u32) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..count {
        alerts.extend(state.on_file_rename(&schema::FileRenameEvent {
            exchange: true,
            ..file_rename_event_full(
                600,
                "encryptor",
                &format!("/home/u/f{i}.docx"),
                &format!("/home/u/f{i}.docx.locked"),
                SEC + u64::from(i) * 100_000_000,
            )
        }));
    }
    alerts
}

#[test]
fn an_exchange_is_one_rename_for_the_mass_rename_threshold_not_none() {
    // `renameat2(RENAME_EXCHANGE)` is not a way to rename a thousand files without the counters
    // seeing them: the call is counted like the rename it is.
    let at_threshold = encrypt_by_exchange(RANSOMWARE_RENAME_THRESHOLD);
    assert!(
        at_threshold.iter().any(|a| a.technique == "T1486"),
        "{at_threshold:?}"
    );
}

#[test]
fn an_exchange_is_not_counted_before_the_threshold() {
    // The other bound: the landing rules take a second view of the call, and that view is not a
    // second rename for the counters.
    let below = encrypt_by_exchange(RANSOMWARE_RENAME_THRESHOLD - 1);
    assert!(below.iter().all(|a| a.technique != "T1486"), "{below:?}");
}

#[test]
fn an_exchange_event_swapped_is_the_other_move_as_a_plain_rename() {
    let event = exchange("/tmp/a", "/etc/cron.d/b");
    let other = event.swapped();
    assert_eq!(other.old_path, "/etc/cron.d/b");
    assert_eq!(other.new_path, "/tmp/a");
    assert!(!other.exchange);
    assert_eq!(other.meta, event.meta);
}
