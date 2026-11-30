//! T1055.008 ptrace injection, the [`crate::RuleState`] rule that follows each tracer's
//! attachments and fires when the tracer writes into what it attached to.

use schema::{PtraceEvent, detection::Severity};
use store::BoundedMap;

use crate::{Alert, state::PID_COMM_CAP};

/// `<sys/ptrace.h>` requests that start tracing a process the caller did not start.
const PTRACE_ATTACH: u64 = 16;
const PTRACE_SEIZE: u64 = 0x4206;
const PTRACE_DETACH: u64 = 17;

/// `<sys/ptrace.h>` requests that change the tracee: its memory, its user area or its
/// registers. The register numbers are x86's; on aarch64 only `PTRACE_SETREGSET` exists.
const WRITE_REQUESTS: &[(u64, &str)] = &[
    (4, "PTRACE_POKETEXT"),
    (5, "PTRACE_POKEDATA"),
    (6, "PTRACE_POKEUSER"),
    (13, "PTRACE_SETREGS"),
    (15, "PTRACE_SETFPREGS"),
    (0x4205, "PTRACE_SETREGSET"),
];

/// One tracer's hold on one tracee, from its attach to its detach.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Attachment {
    tracer_pid: u32,
    target_pid: u32,
}

/// The attachments seen and whether each one already raised its alert.
pub(crate) struct PtraceState {
    /// Attachment → whether it has alerted. LRU-bounded like `RuleState`'s `pid_comm`:
    /// a tracer that exits without detaching leaves its entry until it is evicted.
    attachments: BoundedMap<Attachment, bool>,
}

impl PtraceState {
    pub(crate) fn new() -> Self {
        Self {
            attachments: BoundedMap::new(PID_COMM_CAP),
        }
    }

    /// T1055.008 — Process Injection: Ptrace System Calls. An injector attaches to a
    /// process it did not start (`PTRACE_ATTACH` or `PTRACE_SEIZE`), then writes its code or
    /// a new instruction pointer into it. A debugger that launches its own program never
    /// attaches (the child asks to be traced with `PTRACE_TRACEME`), and `strace` only reads,
    /// so neither raises this.
    ///
    /// The sensor reports each call at syscall entry, before the kernel decides, so a
    /// refused attempt alerts too: an unprivileged process trying to write into another is
    /// the technique, whether Yama let it or not. One alert per attachment; a detach ends
    /// it, so a second attach and write alerts again.
    pub(crate) fn on_ptrace(&mut self, event: &PtraceEvent) -> Vec<Alert> {
        let attachment = Attachment {
            tracer_pid: event.meta.pid,
            target_pid: event.target_pid,
        };
        match event.request {
            PTRACE_ATTACH | PTRACE_SEIZE => {
                self.attachments.insert(attachment, false);
                Vec::new()
            }
            PTRACE_DETACH => {
                self.attachments.remove(&attachment);
                Vec::new()
            }
            request => self
                .write_alert(attachment, request, event)
                .into_iter()
                .collect(),
        }
    }

    /// The alert for a write request inside an attachment that has not alerted yet.
    fn write_alert(
        &mut self,
        attachment: Attachment,
        request: u64,
        event: &PtraceEvent,
    ) -> Option<Alert> {
        let request_name = write_request_name(request)?;
        let alerted = self.attachments.get_mut(&attachment)?;
        if *alerted {
            return None;
        }
        *alerted = true;
        Some(Alert {
            technique: "T1055.008",
            severity: Severity::High,
            message: format!(
                "pid={} comm={}: wrote into the memory or registers of pid={} after attaching to it ({request_name})",
                event.meta.pid, event.meta.comm, event.target_pid,
            ),
        })
    }
}

/// The name of a request that changes the tracee, or `None` for any other request.
fn write_request_name(request: u64) -> Option<&'static str> {
    WRITE_REQUESTS
        .iter()
        .find(|(code, _)| *code == request)
        .map(|(_, name)| *name)
}
