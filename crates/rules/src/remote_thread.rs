//! REMOTE-THREAD: a thread one user process started inside another (T1055), over the
//! sensor's [`schema::RemoteThreadEvent`], the native Sysmon 8. A thread into LSASS is
//! LSASS-REMOTE-THREAD's ([`crate::lsass`]), High; every other one is this rule's, Medium.
//!
//! The sensor has already dropped a process's own threads, the kernel's, and the initial thread
//! a creator starts in its new child. What reaches this rule is `CreateRemoteThread` and its
//! native equivalents: the injection primitive itself, and the way a debugger breaks into a
//! process it attaches to. Left out here:
//! - a thread into `System` (pid 4): a kernel thread a driver started while running on a user
//!   process's thread, which no user-mode caller can do with a handle;
//! - `csrss.exe` at its system path: the Win32 subsystem starts the console control routine
//!   (`CtrlRoutine`) as a thread in a console process on Ctrl+C or a window close;
//! - a thread whose start address is in kernel space: the sensor reports the kernel's
//!   `StartAddr` only when the thread has no user-mode start (`Win32StartAddr` 0), and
//!   `CreateRemoteThread`/`NtCreateThreadEx` refuse a start outside user space, so no
//!   user-mode injector can produce one. The memory manager's threads in `Memory Compression`
//!   are of this kind.
//!
//! Measured on the Windows 11 lab (build 26200, 2026-12-01): the event logs of 49 scenario runs
//! (one agent each, about 20 minutes in all) held one remote thread, from `taskhostw.exe` into
//! `System`. On 2026-12-02, 23 runs held 9 such threads (`svchost.exe` into `Memory
//! Compression` six times, `svchost.exe` and `taskhostw.exe` into `System` three times), every
//! one starting in kernel space, against the five user-space starts of `remote-thread-inject`.
//! Otherwise the start address is reported, never judged: inside user space the creator
//! chooses it.

use schema::{RemoteThreadEvent, detection::Severity};

use crate::{Alert, lsass::is_lsass_path, windows_image::is_image_at};

/// A named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const REMOTE_THREAD_TECHNIQUE: &str = "T1055";

/// One REMOTE-THREAD alert per (creator pid, process generation, owner pid) per window: the
/// sensor already folds a thread per (creator, owner, 64 KiB of start address) per minute, so
/// this is the bound on one creator starting threads at many addresses in one process.
pub(crate) const REMOTE_THREAD_ALERT_WINDOW_NS: u64 = 300_000_000_000; // 5 min

/// The `System` process: its threads are the kernel's, whoever's thread the driver ran on.
const SYSTEM_PID: u32 = 4;

/// The Win32 subsystem server, below the drive root: it starts the console control routine in
/// console processes.
const CSRSS_HOME: &[&str] = &["windows", "system32", "csrss.exe"];

/// The lowest kernel-space address on 64-bit Windows (x64 and ARM64): user space ends below
/// 128 TiB, so a start address at or above it is not one a user-mode caller can give.
const KERNEL_SPACE_START: u64 = 0x0000_8000_0000_0000;

/// Whether a remote thread started by `creator_image` into `event`'s owner is expected
/// operating-system behaviour. Only a full image or the kernel decides, never `comm`.
fn is_expected(event: &RemoteThreadEvent, creator_image: Option<&str>) -> bool {
    event.target_pid == SYSTEM_PID
        || event.start_address >= KERNEL_SPACE_START
        || creator_image.is_some_and(|image| is_image_at(image, CSRSS_HOME))
}

/// REMOTE-THREAD, before deduplication: the alert a thread started in another process raises,
/// or `None` when the owner is LSASS (LSASS-REMOTE-THREAD's) or the thread is expected.
/// `creator_image` is the creator's exec-time full image, when known.
pub(crate) fn remote_thread_alert(
    event: &RemoteThreadEvent,
    creator_image: Option<&str>,
) -> Option<Alert> {
    let target_image = event.target_image_path.as_deref();
    if target_image.is_some_and(is_lsass_path) || is_expected(event, creator_image) {
        return None;
    }
    let from = creator_image.unwrap_or("unknown");
    let into = target_image.unwrap_or("unknown");
    Some(Alert {
        technique: REMOTE_THREAD_TECHNIQUE,
        severity: Severity::Medium,
        message: format!(
            "pid={} comm={} image={from}: started thread {} inside pid={} image={into} at {:#x}",
            event.meta.pid, event.meta.comm, event.thread_id, event.target_pid, event.start_address,
        ),
    })
}
