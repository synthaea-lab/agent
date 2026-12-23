//! POWERSHELL-PROFILE (T1546.013): a write to a PowerShell profile on Windows.

use schema::{O_CREAT, O_WRONLY, detection::Severity};

use super::*;
use crate::{Alert, registry_autostart::AUTOSTART_ALERT_WINDOW_NS};

const WRITER_PID: u32 = 5216;
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const USER_PROFILE: &str =
    r"C:\Users\vagrant\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1";

/// A Windows open of `path` with `flags` by `WRITER_PID` at `at_ns`.
fn open_of(path: &str, flags: u32, at_ns: u64) -> FileOpenEvent {
    let mut event = file_open_event_full(WRITER_PID, "powershell.exe", path, flags, at_ns);
    event.meta.user = User::Windows {
        sid: "S-1-5-21-0-0-0-1000".to_string(),
        integrity_level: Some(0x2000),
    };
    event
}

/// A Windows write-intent open of `path` by `WRITER_PID` at `at_ns`.
fn write_of(path: &str, at_ns: u64) -> FileOpenEvent {
    open_of(path, O_CREAT | O_WRONLY, at_ns)
}

/// A state in which `WRITER_PID` was exec'd from PowerShell.
fn state_with_writer() -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: POWERSHELL.to_string(),
        ..exec_event_win(WRITER_PID, 4, "powershell.exe", "", 0)
    });
    state
}

fn profile_alerts(alerts: Vec<Alert>) -> Vec<Alert> {
    alerts
        .into_iter()
        .filter(|alert| alert.technique == "T1546.013")
        .collect()
}

#[test]
fn a_user_profile_write_alerts_medium_naming_the_profile_and_writer() {
    let alerts = profile_alerts(state_with_writer().on_file_open(&write_of(USER_PROFILE, 0)));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in [USER_PROFILE, POWERSHELL, "pid=5216", "PowerShell profile"] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_profile_location_and_host_alerts_whatever_its_drive_prefix_and_case() {
    for path in [
        r"C:\Users\vagrant\Documents\WindowsPowerShell\profile.ps1",
        r"C:\Users\vagrant\Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        r"C:\Users\vagrant\OneDrive\Documents\PowerShell\Microsoft.VSCode_profile.ps1",
        r"C:\Users\vagrant\Documents\WindowsPowerShell\Microsoft.PowerShellISE_profile.ps1",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
        r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        r"C:\Program Files\PowerShell\7\profile.ps1",
        r"C:\Program Files\PowerShell\7-preview\Microsoft.PowerShell_profile.ps1",
        r"D:\USERS\A\DOCUMENTS\WINDOWSPOWERSHELL\PROFILE.PS1",
        r"\\?\C:\Users\vagrant\Documents\WindowsPowerShell\profile.ps1",
    ] {
        let alerts = profile_alerts(RuleState::new().on_file_open(&write_of(path, 0)));
        assert_eq!(alerts.len(), 1, "{path}");
    }
}

#[test]
fn an_append_reported_as_an_open_if_create_alerts() {
    let alerts = profile_alerts(RuleState::new().on_file_open(&open_of(USER_PROFILE, O_CREAT, 0)));
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_write_that_no_powershell_session_runs_does_not_alert() {
    for path in [
        r"C:\Users\vagrant\Documents\WindowsPowerShell\profile.ps1:Zone.Identifier",
        r"C:\Users\vagrant\Documents\WindowsPowerShell\Modules\x\profile.ps1",
        r"C:\Users\vagrant\Documents\WindowsPowerShell\_profile.ps1",
        r"C:\Users\vagrant\Documents\WindowsPowerShell\profile.ps1.bak",
        r"C:\Users\vagrant\Documents\WindowsPowerShell\script.ps1",
        r"C:\Users\vagrant\Documents\profile.ps1",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\profile.ps1",
    ] {
        let alerts = profile_alerts(RuleState::new().on_file_open(&write_of(path, 0)));
        assert!(alerts.is_empty(), "{path}: {alerts:?}");
    }
}

#[test]
fn a_read_of_the_profile_at_session_start_does_not_alert() {
    let alerts = profile_alerts(RuleState::new().on_file_open(&open_of(USER_PROFILE, 0, 0)));
    assert!(alerts.is_empty());
}

#[test]
fn a_profile_path_on_a_unix_host_does_not_alert() {
    let event = file_open_event(
        "/home/a/.config/powershell/Microsoft.PowerShell_profile.ps1",
        O_CREAT | O_WRONLY,
    );
    assert!(profile_alerts(RuleState::new().on_file_open(&event)).is_empty());
}

#[test]
fn the_same_writer_rewriting_the_same_profile_alerts_once_per_window() {
    let mut state = state_with_writer();
    let first = profile_alerts(state.on_file_open(&write_of(USER_PROFILE, 0)));
    let again = profile_alerts(state.on_file_open(&write_of(&USER_PROFILE.to_uppercase(), 1)));
    let after_window =
        profile_alerts(state.on_file_open(&write_of(USER_PROFILE, AUTOSTART_ALERT_WINDOW_NS + 1)));
    assert_eq!((first.len(), again.len(), after_window.len()), (1, 0, 1));
}
