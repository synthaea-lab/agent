//! INPUT-DEVICE-READ (T1056.001): a read open of a keyboard's evdev node outside the input
//! stack.

use super::*;

const SECOND_NS: u64 = 1_000_000_000;
const KEYBOARD: &str = "/dev/input/event2";

/// A state in which `pid` was exec'd from `image` as `comm`.
fn state_with(pid: u32, comm: &str, image: &str) -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: image.to_string(),
        ..exec_event_full(pid, 1, comm, "", 0)
    });
    state
}

fn open_at(
    state: &mut RuleState,
    pid: u32,
    comm: &str,
    path: &str,
    flags: u32,
    at_s: u64,
) -> Vec<crate::Alert> {
    let mut event = file_open_event_full(pid, comm, path, flags, at_s * SECOND_NS);
    event.meta.ppid = 1;
    state.on_file_open(&event)
}

fn keylogging(alerts: &[crate::Alert]) -> Vec<&crate::Alert> {
    alerts
        .iter()
        .filter(|a| a.technique == "T1056.001")
        .collect()
}

#[test]
fn a_script_reading_a_keyboard_node_alerts_medium_naming_the_node() {
    let mut state = state_with(300, "python3", "/usr/bin/python3.11");
    let alerts = open_at(&mut state, 300, "python3", KEYBOARD, O_RDONLY, 0);
    let found = keylogging(&alerts);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, schema::detection::Severity::Medium);
    assert_eq!(
        found[0].message,
        "pid=300 comm=python3: opened the input device /dev/input/event2 for reading, \
         outside the input stack"
    );
}

#[test]
fn the_input_stack_at_its_system_path_is_silent() {
    for (comm, image) in [
        ("systemd-logind", "/usr/lib/systemd/systemd-logind"),
        ("systemd-udevd", "/usr/lib/systemd/systemd-udevd"),
        ("Xorg", "/usr/lib/xorg/Xorg"),
        ("acpid", "/usr/sbin/acpid"),
    ] {
        let mut state = state_with(301, comm, image);
        let alerts = open_at(&mut state, 301, comm, KEYBOARD, O_RDONLY, 0);
        assert!(keylogging(&alerts).is_empty(), "{image}");
    }
}

#[test]
fn an_input_stack_name_run_from_tmp_alerts() {
    let mut state = state_with(302, "systemd-logind", "/tmp/systemd-logind");
    let alerts = open_at(&mut state, 302, "systemd-logind", KEYBOARD, O_RDONLY, 0);
    assert_eq!(keylogging(&alerts).len(), 1);
}

#[test]
fn a_write_only_open_injecting_events_is_silent() {
    let mut state = state_with(303, "ydotoold", "/usr/bin/ydotoold");
    let alerts = open_at(&mut state, 303, "ydotoold", KEYBOARD, O_WRONLY, 0);
    assert!(keylogging(&alerts).is_empty());
}

#[test]
fn other_input_nodes_are_silent() {
    let mut state = state_with(304, "python3", "/usr/bin/python3.11");
    for path in ["/dev/input/mice", "/dev/input/by-id/usb-kbd-event-kbd"] {
        let alerts = open_at(&mut state, 304, "python3", path, O_RDONLY, 0);
        assert!(keylogging(&alerts).is_empty(), "{path}");
    }
}

#[test]
fn every_keyboard_opened_in_one_window_is_one_alert() {
    let mut state = state_with(305, "python3", "/usr/bin/python3.11");
    let mut alerts = Vec::new();
    for (at_s, node) in [(0, "/dev/input/event2"), (1, "/dev/input/event3")] {
        alerts.extend(open_at(&mut state, 305, "python3", node, O_RDONLY, at_s));
    }
    assert_eq!(keylogging(&alerts).len(), 1);
}
