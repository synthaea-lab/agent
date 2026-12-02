//! REMOTE-THREAD (T1055): a thread one user process started inside another, LSASS aside.

use schema::{RemoteThreadEvent, detection::Severity};

use super::*;
use crate::remote_thread::REMOTE_THREAD_ALERT_WINDOW_NS;

const SECOND_NS: u64 = 1_000_000_000;
const INJECTOR_PID: u32 = 4242;
const TARGET_PID: u32 = 5000;
const NOTEPAD: &str = r"C:\Windows\System32\notepad.exe";
const CSRSS: &str = r"C:\Windows\System32\csrss.exe";

/// A thread `creator` (generation `generation`) started inside `target` at `at_ns`.
fn remote_thread(
    creator: u32,
    generation: Option<u64>,
    target: u32,
    at_ns: u64,
) -> RemoteThreadEvent {
    RemoteThreadEvent {
        meta: EventMeta {
            pid: creator,
            comm: "injector.exe".to_string(),
            timestamp_ns: at_ns,
            process_generation: generation,
            ..meta()
        },
        target_pid: target,
        target_image_path: Some(NOTEPAD.to_string()),
        thread_id: 6876,
        start_address: 0x7ffd_0000_1000,
        ..schema::fixtures::remote_thread()
    }
}

/// A state in which `pid` was exec'd from `image`.
fn state_with_creator(pid: u32, image: &str) -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: image.to_string(),
        ..exec_event_win(pid, 4, "creator.exe", "", 0)
    });
    state
}

#[test]
fn a_thread_started_in_another_user_process_alerts_medium() {
    let mut state = state_with_creator(INJECTOR_PID, r"C:\Users\Public\injector.exe");
    let alerts = state.on_remote_thread(&remote_thread(INJECTOR_PID, None, TARGET_PID, 0));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1055");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in [
        r"image=C:\Users\Public\injector.exe",
        "inside pid=5000",
        NOTEPAD,
        "0x7ffd00001000",
    ] {
        assert!(
            alerts[0].message.contains(part),
            "{part}: {}",
            alerts[0].message
        );
    }
}

#[test]
fn a_creator_or_owner_whose_image_is_unknown_still_alerts_and_says_so() {
    let mut state = RuleState::new();
    let event = RemoteThreadEvent {
        target_image_path: None,
        ..remote_thread(INJECTOR_PID, None, TARGET_PID, 0)
    };
    let alerts = state.on_remote_thread(&event);
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("image=unknown: started")
            && alerts[0]
                .message
                .ends_with("image=unknown at 0x7ffd00001000"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn a_thread_into_lsass_is_left_to_lsass_remote_thread() {
    let mut state = RuleState::new();
    let event = RemoteThreadEvent {
        target_image_path: Some(r"C:\Windows\System32\lsass.exe".to_string()),
        ..remote_thread(INJECTOR_PID, None, 812, 0)
    };
    let alerts = state.on_remote_thread(&event);
    assert_eq!(alerts.len(), 1, "one alert, not one per rule");
    assert_eq!(alerts[0].severity, Severity::High);
}

#[test]
fn a_thread_into_the_system_process_is_the_kernels_and_silent() {
    let mut state = RuleState::new();
    let event = RemoteThreadEvent {
        target_image_path: Some("System".to_string()),
        start_address: 0xffff_f803_1234_5678,
        ..remote_thread(INJECTOR_PID, None, 4, 0)
    };
    assert!(state.on_remote_thread(&event).is_empty());
}

#[test]
fn a_thread_starting_in_kernel_space_is_the_kernels_and_silent() {
    let mut state = state_with_creator(INJECTOR_PID, r"C:\Windows\System32\svchost.exe");
    let event = RemoteThreadEvent {
        target_image_path: Some("Memory Compression".to_string()),
        start_address: 0xffff_f804_9725_2510,
        ..remote_thread(INJECTOR_PID, None, TARGET_PID, 0)
    };
    assert!(state.on_remote_thread(&event).is_empty());
}

#[test]
fn a_thread_starting_at_the_top_of_user_space_still_alerts() {
    let mut state = RuleState::new();
    let event = RemoteThreadEvent {
        start_address: 0x0000_7fff_ffff_0000,
        ..remote_thread(INJECTOR_PID, None, TARGET_PID, 0)
    };
    assert_eq!(state.on_remote_thread(&event).len(), 1);
}

#[test]
fn csrss_at_its_system_path_starting_a_console_control_thread_is_silent() {
    let mut state = state_with_creator(600, CSRSS);
    assert!(
        state
            .on_remote_thread(&remote_thread(600, None, TARGET_PID, 0))
            .is_empty()
    );
}

#[test]
fn csrss_started_before_the_agent_is_known_by_the_image_the_sensor_carries() {
    let event = RemoteThreadEvent {
        creator_image_path: Some(CSRSS.to_string()),
        ..remote_thread(600, None, TARGET_PID, 0)
    };
    assert!(RuleState::new().on_remote_thread(&event).is_empty());
}

#[test]
fn the_exec_time_image_decides_over_the_one_the_event_carries() {
    let mut state = state_with_creator(600, r"C:\Users\Public\csrss.exe");
    let event = RemoteThreadEvent {
        creator_image_path: Some(CSRSS.to_string()),
        ..remote_thread(600, None, TARGET_PID, 0)
    };
    assert_eq!(state.on_remote_thread(&event).len(), 1);
}

#[test]
fn a_creator_named_csrss_elsewhere_or_unseen_still_alerts() {
    let mut elsewhere = state_with_creator(600, r"C:\Users\Public\csrss.exe");
    let event = RemoteThreadEvent {
        meta: EventMeta {
            comm: "csrss.exe".to_string(),
            ..remote_thread(600, None, TARGET_PID, 0).meta
        },
        ..remote_thread(600, None, TARGET_PID, 0)
    };
    assert_eq!(elsewhere.on_remote_thread(&event).len(), 1);
    assert_eq!(
        RuleState::new().on_remote_thread(&event).len(),
        1,
        "the name alone, with no image seen, is no evidence"
    );
}

#[test]
fn one_alert_per_creator_and_owner_per_window() {
    let mut state = RuleState::new();
    let first = remote_thread(INJECTOR_PID, Some(1), TARGET_PID, 0);
    assert_eq!(state.on_remote_thread(&first).len(), 1);
    let elsewhere = RemoteThreadEvent {
        start_address: 0x01d0_0000,
        ..remote_thread(INJECTOR_PID, Some(1), TARGET_PID, SECOND_NS)
    };
    assert!(
        state.on_remote_thread(&elsewhere).is_empty(),
        "another start address in the same process is the same finding"
    );
    assert_eq!(
        state
            .on_remote_thread(&remote_thread(
                INJECTOR_PID,
                Some(1),
                TARGET_PID + 1,
                SECOND_NS
            ))
            .len(),
        1,
        "another owner is its own finding"
    );
    assert_eq!(
        state
            .on_remote_thread(&remote_thread(INJECTOR_PID, Some(2), TARGET_PID, SECOND_NS))
            .len(),
        1,
        "a new process on the recycled pid is its own finding"
    );
    assert_eq!(
        state
            .on_remote_thread(&remote_thread(
                INJECTOR_PID,
                Some(1),
                TARGET_PID,
                REMOTE_THREAD_ALERT_WINDOW_NS + SECOND_NS
            ))
            .len(),
        1,
        "a new window alerts again"
    );
}
