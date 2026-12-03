//! Proc memory access, the [`crate::RuleState`] rule that knows each exec'd
//! process's parent and fires when a process opens another one's `/proc/<pid>/mem`: for
//! writing, T1055.009 proc memory injection; for reading, T1003.007 credential scraping.

use schema::{ExecEvent, FileOpenEvent, detection::Severity, has_write_intent};
use store::BoundedMap;

use crate::{Alert, lexical_path::absolute_segments, state::PID_COMM_CAP};

/// The parent of each exec'd process, to tell a debugger reaching into the program it runs
/// from a process reaching into one it did not start.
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

    /// A process opening another one's `/proc/<pid>/mem` (or a thread's
    /// `/proc/<pid>/task/<tid>/mem`): no ptrace request is needed to read or write a process
    /// that way. Silent for the opener's own memory (`self`, `thread-self`, its own pid) and
    /// for its own child: gdb reads and writes the program it runs through this file. A
    /// debugger attaching to a running process alerts, as `PtraceState` does for the same
    /// attach. The sensor reports the open at syscall entry, so a refused attempt alerts too. A
    /// path relative to a directory descriptor (`openat(<fd of /proc/<pid>>, "mem")`) is not
    /// read: the sensor reports it without the directory.
    pub(crate) fn on_file_open(&self, event: &FileOpenEvent) -> Option<Alert> {
        let target_pid = mem_file_owner(&event.path)?;
        let opener_pid = event.meta.pid;
        if target_pid == opener_pid || self.parents.peek(&target_pid) == Some(&opener_pid) {
            return None;
        }
        Some(if has_write_intent(event.flags) {
            injection_alert(event, target_pid)
        } else {
            scraping_alert(event, target_pid)
        })
    }
}

/// T1055.009 — Process Injection: Proc Memory. An injector opens the target's memory for
/// writing and writes its code at an address of the target with an ordinary write(2); the
/// kernel lets it through even to a read-only text page.
fn injection_alert(event: &FileOpenEvent, target_pid: u32) -> Alert {
    Alert {
        technique: "T1055.009",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: opened the memory of pid={target_pid} for writing ({})",
            event.meta.pid, event.meta.comm, event.path,
        ),
    }
}

/// T1003.007 — OS Credential Dumping: Proc Filesystem. A scraper (mimipenguin) reads a
/// password a login daemon, a keyring or a server holds in clear. Medium, not High: a memory
/// profiler or a debugger attaching to a running process reads the same file, and the
/// telemetry cannot tell what the reader looks for.
fn scraping_alert(event: &FileOpenEvent, target_pid: u32) -> Alert {
    Alert {
        technique: "T1003.007",
        severity: Severity::Medium,
        message: format!(
            "pid={} comm={}: opened the memory of pid={target_pid} for reading ({})",
            event.meta.pid, event.meta.comm, event.path,
        ),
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
