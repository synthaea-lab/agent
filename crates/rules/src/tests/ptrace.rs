//! T1055.008: a write into another process's memory or registers by a tracer that attached
//! to it (`RuleState::on_ptrace`).

use schema::{PtraceEvent, detection::Severity};

use crate::RuleState;

const PTRACE_TRACEME: u64 = 0;
const PTRACE_PEEKDATA: u64 = 2;
const PTRACE_POKETEXT: u64 = 4;
const PTRACE_POKEDATA: u64 = 5;
const PTRACE_SETREGS: u64 = 13;
const PTRACE_ATTACH: u64 = 16;
const PTRACE_DETACH: u64 = 17;
const PTRACE_SEIZE: u64 = 0x4206;

const TRACER: u32 = 41_029;
const TARGET: u32 = 41_026;

fn request(tracer: u32, request: u64, target_pid: u32) -> PtraceEvent {
    let mut event = schema::fixtures::ptrace();
    event.meta.pid = tracer;
    event.meta.comm = "python3".to_string();
    event.request = request;
    event.target_pid = target_pid;
    event
}

fn alerts_for(requests: &[(u32, u64, u32)]) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    requests
        .iter()
        .flat_map(|&(tracer, code, target)| state.on_ptrace(&request(tracer, code, target)))
        .collect()
}

#[test]
fn a_write_after_an_attach_alerts_high_naming_both_processes() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_PEEKDATA, TARGET),
        (TRACER, PTRACE_POKEDATA, TARGET),
        (TRACER, PTRACE_DETACH, TARGET),
    ]);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1055.008");
    assert_eq!(alerts[0].severity, Severity::High);
    assert!(alerts[0].message.contains("pid=41029"));
    assert!(alerts[0].message.contains("pid=41026"));
    assert!(alerts[0].message.contains("PTRACE_POKEDATA"));
}

#[test]
fn a_register_write_after_a_seize_alerts() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_SEIZE, TARGET),
        (TRACER, PTRACE_SETREGS, TARGET),
    ]);
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.contains("PTRACE_SETREGS"));
}

#[test]
fn many_writes_in_one_attachment_alert_once() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_POKETEXT, TARGET),
        (TRACER, PTRACE_POKETEXT, TARGET),
        (TRACER, PTRACE_POKEDATA, TARGET),
    ]);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_new_attachment_after_a_detach_alerts_again() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_POKEDATA, TARGET),
        (TRACER, PTRACE_DETACH, TARGET),
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_POKEDATA, TARGET),
    ]);
    assert_eq!(alerts.len(), 2);
}

#[test]
fn reads_after_an_attach_stay_silent() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_PEEKDATA, TARGET),
        (TRACER, PTRACE_DETACH, TARGET),
    ]);
    assert!(alerts.is_empty());
}

#[test]
fn a_debugger_writing_into_the_child_that_asked_to_be_traced_stays_silent() {
    // gdb's `run`: the child calls PTRACE_TRACEME, the debugger then sets breakpoints.
    let alerts = alerts_for(&[
        (TARGET, PTRACE_TRACEME, 0),
        (TRACER, PTRACE_POKETEXT, TARGET),
    ]);
    assert!(alerts.is_empty());
}

#[test]
fn a_write_after_a_detach_stays_silent() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER, PTRACE_DETACH, TARGET),
        (TRACER, PTRACE_POKEDATA, TARGET),
    ]);
    assert!(alerts.is_empty());
}

#[test]
fn another_tracers_attachment_does_not_count() {
    let alerts = alerts_for(&[
        (TRACER, PTRACE_ATTACH, TARGET),
        (TRACER + 1, PTRACE_POKEDATA, TARGET),
    ]);
    assert!(alerts.is_empty());
}
