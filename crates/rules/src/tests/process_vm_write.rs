//! T1055: a `process_vm_writev(2)` into another process (`evaluate_process_vm_write`).

use schema::{ProcessVmWriteEvent, detection::Severity};

use crate::evaluate_process_vm_write;

const WRITER: u32 = 41_029;
const TARGET: u32 = 41_026;

fn write_into(target_pid: u32) -> ProcessVmWriteEvent {
    let mut event = schema::fixtures::process_vm_write();
    event.meta.pid = WRITER;
    event.meta.comm = "python3".to_string();
    event.target_pid = target_pid;
    event.local_iov_count = 1;
    event.remote_iov_count = 1;
    event.remote_iov_len = 8;
    event
}

#[test]
fn a_write_into_another_process_alerts_high_naming_both_processes_and_the_size() {
    let alerts = evaluate_process_vm_write(&write_into(TARGET));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1055");
    assert_eq!(alerts[0].severity, Severity::High);
    assert_eq!(
        alerts[0].message,
        "pid=41029 comm=python3: process_vm_writev into the memory of pid=41026, 1 region(s), \
         the first 8 bytes"
    );
}

#[test]
fn a_write_into_the_callers_own_memory_is_silent() {
    assert!(evaluate_process_vm_write(&write_into(WRITER)).is_empty());
}
