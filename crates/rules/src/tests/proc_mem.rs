//! T1055.009 and T1003.007: a write-intent or read-only open of another process's
//! `/proc/<pid>/mem` (`RuleState::on_file_open`, `ProcMemState`).

use schema::detection::Severity;

use super::{exec_event_full, file_open_event_full};
use crate::{Alert, RuleState};

const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;

const WRITER: u32 = 41_029;
const TARGET: u32 = 41_026;
const SHELL: u32 = 41_000;

fn open_by_writer(state: &mut RuleState, path: &str, flags: u32) -> Vec<Alert> {
    state.on_file_open(&file_open_event_full(WRITER, "python3", path, flags, 1))
}

/// A state that saw the target exec'd by `parent`.
fn state_with_target_parent(parent: u32) -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(TARGET, parent, "sleep", "sleep 60", 0));
    state
}

#[test]
fn a_write_open_of_a_siblings_mem_file_alerts_high_naming_both_processes() {
    let mut state = state_with_target_parent(SHELL);
    let alerts = open_by_writer(&mut state, "/proc/41026/mem", O_RDWR);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1055.009");
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(
        alerts[0].message,
        "pid=41029 comm=python3: opened the memory of pid=41026 for writing (/proc/41026/mem)"
    );
}

#[test]
fn a_write_open_of_an_unknown_processs_mem_file_alerts() {
    let mut state = RuleState::new();
    assert_eq!(
        open_by_writer(&mut state, "/proc/41026/mem", O_WRONLY).len(),
        1
    );
}

#[test]
fn a_threads_mem_file_and_a_non_normalized_spelling_alert() {
    let mut state = state_with_target_parent(SHELL);
    for path in ["/proc/41026/task/41027/mem", "//proc/./41026//mem"] {
        assert_eq!(open_by_writer(&mut state, path, O_RDWR).len(), 1, "{path}");
    }
}

#[test]
fn a_read_only_open_of_a_siblings_mem_file_alerts_credential_scraping_medium() {
    let mut state = state_with_target_parent(SHELL);
    let alerts = open_by_writer(&mut state, "/proc/41026/mem", O_RDONLY);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1003.007");
    assert_eq!(alerts[0].severity, Severity::Medium);
    assert_eq!(
        alerts[0].message,
        "pid=41029 comm=python3: opened the memory of pid=41026 for reading (/proc/41026/mem)"
    );
}

#[test]
fn a_debugger_reading_the_program_it_runs_is_silent() {
    let mut state = state_with_target_parent(WRITER);
    assert!(open_by_writer(&mut state, "/proc/41026/mem", O_RDONLY).is_empty());
}

#[test]
fn a_read_of_the_readers_own_memory_is_silent() {
    let mut state = RuleState::new();
    for path in ["/proc/self/mem", "/proc/41029/mem"] {
        assert!(
            open_by_writer(&mut state, path, O_RDONLY).is_empty(),
            "{path}"
        );
    }
}

#[test]
fn a_debugger_writing_into_the_program_it_runs_is_silent() {
    let mut state = state_with_target_parent(WRITER);
    assert!(open_by_writer(&mut state, "/proc/41026/mem", O_RDWR).is_empty());
}

#[test]
fn a_write_into_the_writers_own_memory_is_silent() {
    let mut state = RuleState::new();
    for path in ["/proc/self/mem", "/proc/thread-self/mem", "/proc/41029/mem"] {
        assert!(
            open_by_writer(&mut state, path, O_RDWR).is_empty(),
            "{path}"
        );
    }
}

#[test]
fn other_files_of_a_process_are_silent() {
    let mut state = state_with_target_parent(SHELL);
    for path in [
        "/proc/41026/maps",
        "/proc/41026/memory",
        "/proc/41026/task/mem",
    ] {
        assert!(
            open_by_writer(&mut state, path, O_RDWR).is_empty(),
            "{path}"
        );
    }
}
