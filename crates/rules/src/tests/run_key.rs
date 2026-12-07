//! RUN-KEY (T1547.001): a value set under a registry `Run` or `RunOnce` key.

use schema::{RegistryKey, RegistrySetEvent, detection::Severity};

use super::*;
use crate::run_key::RUN_KEY_ALERT_WINDOW_NS;

const SECOND_NS: u64 = 1_000_000_000;
const WRITER_PID: u32 = 3584;
const REG_EXE: &str = r"C:\Windows\System32\reg.exe";
const USER_RUN: &str = r"HKU\S-1-5-21-3644723679-829971130-2971406760-1001\Software\Microsoft\Windows\CurrentVersion\Run";
const MACHINE_RUN_ONCE: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce";

/// A write of `value_name` under `key` by `WRITER_PID` at `at_ns`.
fn write_under(key: RegistryKey, value_name: &str, at_ns: u64) -> RegistrySetEvent {
    RegistrySetEvent {
        meta: EventMeta {
            pid: WRITER_PID,
            comm: "reg.exe".to_string(),
            timestamp_ns: at_ns,
            ..meta()
        },
        key,
        value_name: value_name.to_string(),
        data_type: 1,
        ..schema::fixtures::registry_set()
    }
}

fn resolved(path: &str) -> RegistryKey {
    RegistryKey::Resolved {
        path: path.to_string(),
    }
}

fn unresolved(relative_name: &str) -> RegistryKey {
    RegistryKey::Unresolved {
        relative_name: relative_name.to_string(),
    }
}

/// A state in which `WRITER_PID` was exec'd from `reg.exe`.
fn state_with_writer() -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: REG_EXE.to_string(),
        ..exec_event_win(WRITER_PID, 4, "reg.exe", "", 0)
    });
    state
}

#[test]
fn a_value_set_under_a_user_run_key_alerts_medium_naming_the_key_value_and_writer() {
    let mut state = state_with_writer();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1547.001");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in ["value Updater", USER_RUN, REG_EXE, "pid=3584"] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_autostart_key_form_alerts_whatever_its_hive_view_and_case() {
    for key in [
        resolved(MACHINE_RUN_ONCE),
        resolved(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        resolved(r"HKLM\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUNSERVICESONCE"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001"),
        resolved(r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        unresolved(r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        let mut state = RuleState::new();
        let alerts = state.on_registry_set(&write_under(key.clone(), "Updater", 0));
        assert_eq!(alerts.len(), 1, "{key:?} raised {alerts:?}");
    }
}

#[test]
fn a_value_set_under_a_key_that_starts_nothing_stays_quiet() {
    for key in [
        resolved(r"HKU\S-1-5-21-1\Software\SynthaeaScenario"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Runtime"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Sub"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx"),
        resolved(r"HKLM\Software\Vendor\Run"),
        unresolved(""),
    ] {
        let mut state = RuleState::new();
        assert!(
            state
                .on_registry_set(&write_under(key.clone(), "Updater", 0))
                .is_empty(),
            "{key:?} alerted"
        );
    }
}

#[test]
fn the_default_value_is_named_as_such() {
    let mut state = RuleState::new();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "", 0));
    assert!(alerts[0].message.contains("value (Default)"));
}

#[test]
fn a_writer_unknown_to_the_state_is_named_unknown_and_still_alerts() {
    let mut state = RuleState::new();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    assert!(alerts[0].message.contains("image=unknown"));
}

#[test]
fn the_same_value_set_again_within_the_window_alerts_once() {
    let mut state = state_with_writer();
    let first = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let again = state.on_registry_set(&write_under(resolved(USER_RUN), "UPDATER", 10 * SECOND_NS));
    assert_eq!(first.len(), 1);
    assert!(again.is_empty());
}

#[test]
fn the_same_value_set_again_after_the_window_alerts_again() {
    let mut state = state_with_writer();
    state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let later = state.on_registry_set(&write_under(
        resolved(USER_RUN),
        "Updater",
        RUN_KEY_ALERT_WINDOW_NS + SECOND_NS,
    ));
    assert_eq!(later.len(), 1);
}

#[test]
fn distinct_values_from_one_writer_each_alert() {
    let mut state = state_with_writer();
    let first = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let second = state.on_registry_set(&write_under(resolved(MACHINE_RUN_ONCE), "Updater", 0));
    let third = state.on_registry_set(&write_under(resolved(USER_RUN), "Other", 0));
    assert_eq!(first.len() + second.len() + third.len(), 3);
}
