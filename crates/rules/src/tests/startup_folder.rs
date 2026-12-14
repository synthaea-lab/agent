//! STARTUP-FOLDER (T1547.001): a file written directly in a Windows Startup folder.

use schema::{O_CREAT, O_WRONLY, detection::Severity};

use super::*;
use crate::{Alert, registry_autostart::AUTOSTART_ALERT_WINDOW_NS};

const WRITER_PID: u32 = 4120;
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const USER_STARTUP: &str =
    r"C:\Users\vagrant\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
const ALL_USERS_STARTUP: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup";

/// A Windows write-intent open of `path` by `WRITER_PID` at `at_ns`.
fn write_of(path: &str, at_ns: u64) -> FileOpenEvent {
    let mut event = file_open_event_full(
        WRITER_PID,
        "powershell.exe",
        path,
        O_CREAT | O_WRONLY,
        at_ns,
    );
    event.meta.user = User::Windows {
        sid: "S-1-5-21-0-0-0-1000".to_string(),
        integrity_level: Some(0x2000),
    };
    event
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

fn startup_alerts(alerts: Vec<Alert>) -> Vec<Alert> {
    alerts
        .into_iter()
        .filter(|alert| alert.message.contains("Startup folder"))
        .collect()
}

#[test]
fn a_shortcut_written_in_the_user_startup_folder_alerts_medium_naming_the_file_and_writer() {
    let path = format!(r"{USER_STARTUP}\Updater.lnk");
    let alerts = startup_alerts(state_with_writer().on_file_open(&write_of(&path, 0)));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1547.001");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in [path.as_str(), POWERSHELL, "pid=4120"] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_startup_folder_form_alerts_whatever_its_owner_drive_and_case() {
    for path in [
        format!(r"{ALL_USERS_STARTUP}\run.bat"),
        format!(r"{}\RUN.VBS", USER_STARTUP.to_uppercase()),
        r"D:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.exe"
            .to_string(),
        format!(r"\\?\{USER_STARTUP}\x.cmd"),
    ] {
        let alerts = startup_alerts(RuleState::new().on_file_open(&write_of(&path, 0)));
        assert_eq!(alerts.len(), 1, "{path}");
    }
}

#[test]
fn a_write_that_starts_nothing_at_logon_does_not_alert() {
    for path in [
        format!(r"{USER_STARTUP}\desktop.ini"),
        format!(r"{USER_STARTUP}\Updater.lnk:Zone.Identifier"),
        format!(r"{USER_STARTUP}\nested\Updater.lnk"),
        format!(r"{USER_STARTUP}.lnk"),
        r"C:\Users\vagrant\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Accessories\x.lnk"
            .to_string(),
    ] {
        let alerts = startup_alerts(RuleState::new().on_file_open(&write_of(&path, 0)));
        assert!(alerts.is_empty(), "{path}: {alerts:?}");
    }
}

#[test]
fn a_read_only_open_of_a_startup_file_does_not_alert() {
    let mut event = write_of(&format!(r"{USER_STARTUP}\Updater.lnk"), 0);
    event.flags = 0;
    assert!(startup_alerts(RuleState::new().on_file_open(&event)).is_empty());
}

#[test]
fn a_startup_folder_path_on_a_unix_host_does_not_alert() {
    let event = file_open_event(
        "/srv/share/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk",
        O_CREAT | O_WRONLY,
    );
    assert!(startup_alerts(RuleState::new().on_file_open(&event)).is_empty());
}

#[test]
fn the_same_writer_rewriting_the_same_file_alerts_once_per_window() {
    let path = format!(r"{USER_STARTUP}\Updater.lnk");
    let mut state = state_with_writer();
    let first = startup_alerts(state.on_file_open(&write_of(&path, 0)));
    let again = startup_alerts(state.on_file_open(&write_of(&path.to_uppercase(), 1)));
    let after_window =
        startup_alerts(state.on_file_open(&write_of(&path, AUTOSTART_ALERT_WINDOW_NS + 1)));
    assert_eq!((first.len(), again.len(), after_window.len()), (1, 0, 1));
}

#[test]
fn a_second_file_by_the_same_writer_alerts_on_its_own() {
    let mut state = state_with_writer();
    let first = startup_alerts(state.on_file_open(&write_of(&format!(r"{USER_STARTUP}\a.lnk"), 0)));
    let second =
        startup_alerts(state.on_file_open(&write_of(&format!(r"{USER_STARTUP}\b.bat"), 1)));
    assert_eq!((first.len(), second.len()), (1, 1));
}
