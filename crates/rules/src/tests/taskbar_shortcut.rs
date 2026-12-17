//! TASKBAR-SHORTCUT (T1547.009): a shortcut written among the user's pinned programs by anything
//! but Explorer.

use schema::{O_CREAT, O_WRONLY, detection::Severity};

use super::*;
use crate::{Alert, registry_autostart::AUTOSTART_ALERT_WINDOW_NS};

const WRITER_PID: u32 = 4120;
const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const QUICK_LAUNCH: &str =
    r"C:\Users\vagrant\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch";
const TASKBAR_PINS: &str = r"C:\Users\vagrant\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar";

/// A Windows write-intent open of `path` by `pid` named `comm` at `at_ns`.
fn write_by(pid: u32, comm: &str, path: &str, at_ns: u64) -> FileOpenEvent {
    let mut event = file_open_event_full(pid, comm, path, O_CREAT | O_WRONLY, at_ns);
    event.meta.user = User::Windows {
        sid: "S-1-5-21-0-0-0-1000".to_string(),
        integrity_level: Some(0x2000),
    };
    event
}

fn write_of(path: &str, at_ns: u64) -> FileOpenEvent {
    write_by(WRITER_PID, "powershell.exe", path, at_ns)
}

/// A state in which `pid` named `comm` was exec'd from `image`.
fn state_with_exec(pid: u32, comm: &str, image: &str) -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: image.to_string(),
        ..exec_event_win(pid, 4, comm, "", 0)
    });
    state
}

fn state_with_writer() -> RuleState {
    state_with_exec(WRITER_PID, "powershell.exe", POWERSHELL)
}

fn pinned_shortcut_alerts(alerts: Vec<Alert>) -> Vec<Alert> {
    alerts
        .into_iter()
        .filter(|alert| alert.technique == "T1547.009")
        .collect()
}

#[test]
fn a_taskbar_pin_written_by_powershell_alerts_medium_naming_the_file_and_writer() {
    let path = format!(r"{TASKBAR_PINS}\Microsoft Edge.lnk");
    let mut state = state_with_writer();
    let alerts = pinned_shortcut_alerts(state.on_file_open(&write_of(&path, 0)));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in [path.as_str(), POWERSHELL, "pid=4120", "pinned shortcut"] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_pin_location_alerts_whatever_the_case() {
    for path in [
        format!(r"{QUICK_LAUNCH}\Shows Desktop.lnk"),
        format!(r"{QUICK_LAUNCH}\User Pinned\StartMenu\Notepad.lnk"),
        format!(r"{QUICK_LAUNCH}\User Pinned\ImplicitAppShortcuts\69639df789022856\Edge.lnk"),
        format!(r"{TASKBAR_PINS}\FILE EXPLORER.LNK").to_ascii_uppercase(),
    ] {
        let mut state = RuleState::new();
        assert_eq!(
            pinned_shortcut_alerts(state.on_file_open(&write_of(&path, 0))).len(),
            1,
            "{path} not reported"
        );
    }
}

#[test]
fn shortcuts_outside_the_pins_and_other_files_stay_quiet() {
    for path in [
        r"C:\Users\vagrant\Desktop\Microsoft Edge.lnk".to_string(),
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Synthaea.lnk".to_string(),
        format!(r"{QUICK_LAUNCH}\User Pinned\TaskBar.lnk"),
        format!(r"{QUICK_LAUNCH}\desktop.ini"),
        format!(r"{TASKBAR_PINS}\desktop.ini"),
        format!(r"{TASKBAR_PINS}\Edge.lnk:Zone.Identifier"),
        format!(r"{TASKBAR_PINS}\.lnk"),
        format!(r"{QUICK_LAUNCH}\Old\Edge.lnk"),
    ] {
        let mut state = RuleState::new();
        assert!(
            pinned_shortcut_alerts(state.on_file_open(&write_of(&path, 0))).is_empty(),
            "{path} alerted"
        );
    }
}

#[test]
fn a_read_of_a_pinned_shortcut_stays_quiet() {
    let mut event = write_of(&format!(r"{TASKBAR_PINS}\Edge.lnk"), 0);
    event.flags = 0;
    let mut state = RuleState::new();
    assert!(pinned_shortcut_alerts(state.on_file_open(&event)).is_empty());
}

#[test]
fn explorer_pinning_a_program_stays_quiet_when_its_image_is_unknown_or_trusted() {
    let path = format!(r"{TASKBAR_PINS}\Notepad.lnk");
    let mut unknown = RuleState::new();
    assert!(
        pinned_shortcut_alerts(unknown.on_file_open(&write_by(900, "explorer.exe", &path, 0)))
            .is_empty()
    );
    let mut trusted = state_with_exec(900, "explorer.exe", r"C:\Windows\explorer.exe");
    assert!(
        pinned_shortcut_alerts(trusted.on_file_open(&write_by(900, "explorer.exe", &path, 0)))
            .is_empty()
    );
}

#[test]
fn a_renamed_explorer_started_outside_windows_still_alerts() {
    let path = format!(r"{TASKBAR_PINS}\Notepad.lnk");
    let mut state = state_with_exec(
        900,
        "explorer.exe",
        r"C:\Users\vagrant\AppData\Local\Temp\explorer.exe",
    );
    assert_eq!(
        pinned_shortcut_alerts(state.on_file_open(&write_by(900, "explorer.exe", &path, 0))).len(),
        1
    );
}

#[test]
fn a_linux_path_shaped_like_a_pin_stays_quiet() {
    let path = format!(r"{TASKBAR_PINS}\Edge.lnk");
    let event = file_open_event_full(WRITER_PID, "wine", &path, O_CREAT | O_WRONLY, 0);
    let mut state = RuleState::new();
    assert!(pinned_shortcut_alerts(state.on_file_open(&event)).is_empty());
}

#[test]
fn the_same_pin_rewritten_within_the_window_alerts_once_and_again_after_it() {
    let path = format!(r"{TASKBAR_PINS}\Edge.lnk");
    let mut state = state_with_writer();
    let mut count = 0;
    for at_ns in [0, 1_000_000_000, AUTOSTART_ALERT_WINDOW_NS + 1] {
        count += pinned_shortcut_alerts(state.on_file_open(&write_of(&path, at_ns))).len();
    }
    assert_eq!(count, 2);
}
