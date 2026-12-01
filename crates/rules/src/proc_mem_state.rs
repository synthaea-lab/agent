//! T1055.009 proc memory injection, the [`crate::RuleState`] rule that knows each exec'd
//! process's parent and fires when a process opens another one's `/proc/<pid>/mem` for
//! writing.

use schema::{ExecEvent, FileOpenEvent, detection::Severity, has_write_intent};
use store::BoundedMap;

use crate::{Alert, lexical_path::absolute_segments, state::PID_COMM_CAP};

/// The parent of each exec'd process, to tell a debugger writing into the program it runs
/// from a writer reaching into a process it did not start.
pub(crate) struct ProcMemState {
    /// pid → ppid, as of the pid's last exec. LRU-bounded like `RuleState`'s `pid_comm`.
    parents: BoundedMap<u32, u32>,
}

impl ProcMemState {
    pub(crate) fn new() -> Self {
        Self {
            parents: BoundedMap::new(PID_COMM_CAP),
        }
    }

    /// Records the parent of the process `event` starts.
    pub(crate) fn on_exec(&mut self, event: &ExecEvent) {
        self.parents.insert(event.meta.pid, event.meta.ppid);
    }

    /// T1055.009 — Process Injection: Proc Memory. An injector opens the target's
    /// `/proc/<pid>/mem` (or a thread's `/proc/<pid>/task/<tid>/mem`) for writing and writes
    /// its code at an address of the target: no ptrace request and no `process_vm_writev`,
    /// and the kernel lets the write through even to a read-only text page.
    ///
    /// Silent for the writer's own memory (`self`, `thread-self`, its own pid) and for its
    /// own child: gdb writes its breakpoints into the program it runs through this file. A
    /// debugger attaching to a running process alerts, as `PtraceState` does for the same
    /// attach. The sensor reports the open at syscall entry, so a refused attempt alerts
    /// too. A path relative to a directory descriptor (`openat(<fd of /proc/<pid>>, "mem")`)
    /// is not read: the sensor reports it without the directory.
    pub(crate) fn on_file_open(&self, event: &FileOpenEvent) -> Option<Alert> {
        if !has_write_intent(event.flags) {
            return None;
        }
        let target_pid = mem_file_owner(&event.path)?;
        let writer_pid = event.meta.pid;
        if target_pid == writer_pid || self.parents.peek(&target_pid) == Some(&writer_pid) {
            return None;
        }
        Some(Alert {
            technique: "T1055.009",
            severity: Severity::High,
            message: format!(
                "pid={} comm={}: opened the memory of pid={target_pid} for writing ({})",
                event.meta.pid, event.meta.comm, event.path,
            ),
        })
    }
}

/// The pid whose memory `path` names, `/proc/<pid>/mem` or `/proc/<pid>/task/<tid>/mem`, or
/// `None` for any other path, the writer's own `self` and `thread-self` included.
fn mem_file_owner(path: &str) -> Option<u32> {
    let segments = absolute_segments(path)?;
    let pid = match segments.as_slice() {
        ["proc", pid, "mem"] | ["proc", pid, "task", _, "mem"] => *pid,
        _ => return None,
    };
    pid.parse().ok()
}
