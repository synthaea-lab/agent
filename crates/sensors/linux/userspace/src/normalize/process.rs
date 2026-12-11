//! Process records: exec, signals, and one process reaching into another.

use schema::{
    ContainerContext, Event, ExecEvent, MemfdCreateEvent, ProcessVmReadEvent, ProcessVmWriteEvent,
    PtraceEvent, RlimitEvent, SignalEvent,
};
use sensor_linux_wire as wire;

use super::{comm_opt, meta};

/// `image_path` is the authoritative image the kernel loaded (`ExecEvent::image`, from
/// the `sched_process_exec` tracepoint), never `argv[0]`. `argv` is passed in by the
/// caller — the Linux sensor reads it from `/proc/<pid>/cmdline` when it drains the
/// event (issue #152; empty for a process that already exited). `cmdline` is a
/// space-joined rendering of `argv` for display and Sigma matching; consumers that
/// need the exact tokens use `argv` (or `ExecEvent::ml_cmdline`). `parent_comm` is the
/// fork-lineage entry, or `None` when the parent predated the probe and priming
/// missed it. `env_security` is passed in by the caller the same way as `argv` — the
/// Linux sensor reads it from `/proc/<pid>/environ` when it drains the event (issue
/// #363; same drain-time-read tradeoffs as `argv`, see `read_proc_environ_security`),
/// already filtered to the security-relevant allowlist. `argv` is cut to
/// [`schema::ARGV_CAPTURE_BUDGET`] here, the one place every exec passes (#1112).
#[must_use]
pub fn exec(
    event: &wire::ExecEvent,
    boot_epoch_offset_ns: u64,
    mut argv: Vec<String>,
    argv_omitted_bytes: Option<u32>,
    env_security: Vec<(String, String)>,
    container: Option<ContainerContext>,
) -> Event {
    let image_raw = &event.image[..(event.image_len as usize).min(wire::MAX_PATH_LEN)];
    let image_end = image_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(image_raw.len());
    let image_path = String::from_utf8_lossy(&image_raw[..image_end]).into_owned();
    // the argv-window design's truth table: the flag is set exactly when bytes are known to be
    // missing, from
    // the probe's windows (`Some(n > 0)`) or from the budget cut, whose size is not measured.
    let budget_cut = schema::bound_argv(&mut argv);
    let argv_omitted_bytes = if budget_cut { None } else { argv_omitted_bytes };
    let cmdline_truncated = budget_cut || argv_omitted_bytes.is_some_and(|n| n > 0);

    Event::Exec(ExecEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        image_path,
        cmdline: argv.join(" "),
        argv,
        cmdline_truncated,
        argv_omitted_bytes,
        parent_comm: comm_opt(&event.pcomm),
        // eBPF has the parent comm but not its full path: the sensor fills it from its
        // pid-to-image cache (`parent_image`, #768).
        parent_image_path: None,
        parent_cmdline: None,
        spoofed_parent_pid: None, // T1134.004 is Windows-only; the creator is not observable here
        sha256: None,
        signature: None,
        original_file_name: None, // filled by the agent's enrichment stage (#983); Linux has no PE resource anyway
        company_name: None,
        file_description: None,
        product_name: None,
        image_file_id: None,
        image_realpath: None,
        env_security,
    })
}

/// Resolves the renaming process's own executable path (#459 part 1) via
/// `readlink /proc/<pid>/exe`, so `rules`' T1486 mass-rename check can gate a
/// name-keyed exclusion (`sed`/`perl` in-place-edit-with-backup) on evidence
/// instead of trusting `comm` alone — the wire event carries no image path of
/// its own (unlike `ExecEvent`, `rename(2)` isn't an exec, nothing in the
/// kernel hands the probe an image path to read at the tracepoint).
///
/// Two honest limitations, both resulting in `None` rather than a wrong
/// answer: this is a `/proc` read at *normalize* time, after the ring buffer
/// has already delivered the event, so a very short-lived process can have
/// already exited (`ENOENT`) — same race any `/proc/<pid>/*` read from
/// userspace has, unavoidable without kernel-side `d_path` resolution at the
/// tracepoint itself. And unlike `ExecEvent::image_path` (read once, already
/// in hand from the exec tracepoint), this is one extra syscall per
/// `FileRenameEvent` — acceptable at rename-event rates (#82's own write-
/// volume work says the same about `FileWriteEvent`, an even higher-rate
/// event, needing no such read), revisit if a real workload makes it not.
pub(super) fn exe_path_for_pid(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

/// What the sensor resolved about a signal's two processes, which the wire event carries only as
/// pids. `target_image_path` is the caller's, not the wire event's — see this module's
/// `WIRE_VERSION` v12 changelog for why. So is `target_unit` (#1103): the unit the sensor
/// resolved from the cgroup when it put the target on the watch list. `sender_is_watchdog` is
/// the sensor's check of the sender against the agent's watchdog (#322).
#[derive(Debug, Default)]
pub struct SignalParties {
    /// The target's executable.
    pub target_image_path: Option<String>,
    /// The listed security unit the target belongs to.
    pub target_unit: Option<String>,
    /// The sender is the agent's own watchdog.
    pub sender_is_watchdog: bool,
}

/// A wire signal event, with what the sensor resolved about its sender and target.
#[must_use]
pub fn signal(
    event: &wire::SignalEvent,
    boot_epoch_offset_ns: u64,
    parties: SignalParties,
    container: Option<ContainerContext>,
) -> Event {
    Event::Signal(SignalEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        signal: event.signal & !wire::SIGNAL_SENDER_UNRELIABLE,
        target_pid: event.target_pid,
        target_image_path: parties.target_image_path,
        target_unit: parties.target_unit,
        sender_is_watchdog: parties.sender_is_watchdog,
        sender_unreliable: event.signal & wire::SIGNAL_SENDER_UNRELIABLE != 0,
        signals_lost: 0,
    })
}

/// A wire `prlimit64(2)` event (#529), with what the sensor resolved about the target: the same
/// [`SignalParties`] as a signal to a tool (`sender_is_watchdog` is not read).
#[must_use]
pub fn rlimit(
    event: &wire::RlimitEvent,
    boot_epoch_offset_ns: u64,
    target: SignalParties,
    container: Option<ContainerContext>,
) -> Event {
    Event::Rlimit(RlimitEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        target_pid: event.target_pid,
        resource: event.resource,
        soft: event.soft,
        hard: event.hard,
        target_image_path: target.target_image_path,
        target_unit: target.target_unit,
    })
}

/// Signals to security tools the signal ring buffer had no room for, since the last report
/// (`SIGNAL_TOOL_DROPS`, #1103): a `SignalEvent` with `signals_lost` set, which the rules turn into
/// a finding, since a flood ahead of a kill is how a tool is ended unseen. It has no signal and no
/// target (`signal` and `target_pid` are 0, which no kernel event has). `timestamp_ns` is
/// wall-clock time.
#[must_use]
pub fn signals_lost(lost: u64, agent_pid: u32, timestamp_ns: u64) -> Event {
    Event::Signal(SignalEvent {
        meta: schema::EventMeta {
            pid: agent_pid,
            ppid: 0,
            user: schema::User::Unknown,
            timestamp_ns,
            comm: "signal_generate".to_owned(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        signal: 0,
        target_pid: 0,
        target_image_path: None,
        target_unit: None,
        sender_is_watchdog: false,
        sender_unreliable: false,
        signals_lost: lost,
    })
}

/// A process of a listed security unit found outside its unit's cgroup (#358, T1562.001): the
/// sensor's own report, from the rescan, not a signal. Root moves the tool into a cgroup it owns
/// and freezes or starves it there, with no signal and no write to the unit's own files.
///
/// It is a `SignalEvent` so the schema does not change: `signal` is 0 with a `target_unit`,
/// which no kernel event has (`raw_signal_generate` drops `kill -0` for a tool, and the
/// `kill`/`tgkill` probes watch only the agent's pid, which is in no listed unit), and
/// `signals_lost` is 0. The destination cgroup and its freeze and limits are not carried (they are
/// in the agent's log, `unit_procs`). The sender is the agent: who moved the process is not
/// known. `timestamp_ns` is wall-clock time.
#[must_use]
pub fn tool_moved_out(
    target_pid: u32,
    target_unit: &str,
    target_image_path: Option<String>,
    agent_pid: u32,
    timestamp_ns: u64,
) -> Event {
    Event::Signal(SignalEvent {
        meta: schema::EventMeta {
            pid: agent_pid,
            ppid: 0,
            user: schema::User::Unknown,
            timestamp_ns,
            comm: "unit_procs".to_owned(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        signal: 0,
        target_pid,
        target_image_path,
        target_unit: Some(target_unit.to_owned()),
        sender_is_watchdog: false,
        sender_unreliable: false,
        signals_lost: 0,
    })
}

/// Maps a `wire::PtraceEvent` to `Event::Ptrace`. `request`, `addr` and `data` are the raw `ptrace(2)`
/// arguments, unfiltered. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn ptrace(
    event: &wire::PtraceEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::Ptrace(PtraceEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        request: event.request,
        target_pid: event.target_pid,
        addr: event.addr,
        data: event.data,
    })
}

/// Maps a `wire::ProcessVmReadEvent` to `Event::ProcessVmRead`: the target pid and the local and remote
/// iovec counts. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn process_vm_read(
    event: &wire::ProcessVmReadEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::ProcessVmRead(ProcessVmReadEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        target_pid: event.target_pid,
        local_iov_count: event.local_iov_count,
        remote_iov_count: event.remote_iov_count,
        remote_iov_len: event.remote_iov_len,
    })
}

/// Maps a `wire::ProcessVmWriteEvent` to `Event::ProcessVmWrite`: the target pid and the local and remote
/// iovec counts. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn process_vm_write(
    event: &wire::ProcessVmWriteEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::ProcessVmWrite(ProcessVmWriteEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        target_pid: event.target_pid,
        local_iov_count: event.local_iov_count,
        remote_iov_count: event.remote_iov_count,
        remote_iov_len: event.remote_iov_len,
    })
}

/// Maps a `wire::MemfdCreateEvent` to `Event::MemfdCreate`; `name` is the label passed to `memfd_create(2)`,
/// not a path. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn memfd_create(
    event: &wire::MemfdCreateEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let raw = &event.name[..(event.name_len as usize).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Event::MemfdCreate(MemfdCreateEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        name: String::from_utf8_lossy(&raw[..end]).into_owned(),
        flags: event.flags,
        fd: event.fd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::test_support::wire_meta;

    fn wire_exec(image: &[u8], pcomm: &[u8]) -> wire::ExecEvent {
        let mut image_buf = [0u8; wire::MAX_PATH_LEN];
        image_buf[..image.len()].copy_from_slice(image);
        let mut pcomm_buf = [0u8; wire::TASK_COMM_LEN];
        pcomm_buf[..pcomm.len()].copy_from_slice(pcomm);
        wire::ExecEvent {
            meta: wire_meta(b"curl"),
            image: image_buf,
            image_len: image.len() as u16,
            pcomm: pcomm_buf,
            grandparent_pid: 0,
            parent_execd: 0,
            grandparent_generation: 0,
            argv_total: 0,
            argv_head_len: 0,
            argv_tail_len: 0,
            env_count: 0,
            env_flags: 0,
            env_trunc: 0,
            env_ids: [0; sensor_linux_wire::ENV_SLOT_COUNT],
        }
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn exec_keeps_argv_and_joins_cmdline() {
        let event = wire_exec(b"/usr/bin/curl", b"bash");
        let Event::Exec(e) = exec(
            &event,
            500,
            argv(&["curl", "-o", "/tmp/x"]),
            Some(0),
            Vec::new(),
            None,
        ) else {
            panic!("wrong variant")
        };
        assert_eq!(e.argv, ["curl", "-o", "/tmp/x"]);
        assert_eq!(e.cmdline, "curl -o /tmp/x");
        assert!(!e.cmdline_truncated);
        assert_eq!(e.argv_omitted_bytes, Some(0));
        assert_eq!(e.image_path, "/usr/bin/curl");
        assert_eq!(e.parent_comm.as_deref(), Some("bash"));
        assert_eq!(e.meta.timestamp_ns, 1_500, "boot offset applied");
        assert_eq!(
            e.meta.user,
            schema::User::Unix {
                uid: 1000,
                gid: 1000
            }
        );
    }

    /// The argv-window design's truth table, the probe rows: bytes known to lie between the windows set
    /// the
    /// flag; a whole block or an unknown count does not.
    #[test]
    fn omitted_argv_bytes_set_the_truncation_flag_only_when_known_to_be_missing() {
        let event = wire_exec(b"/bin/sh", b"bash");
        for (omitted, flagged) in [(Some(0), false), (Some(2048), true), (None, false)] {
            let Event::Exec(e) = exec(
                &event,
                0,
                argv(&["sh", "-c", "x"]),
                omitted,
                Vec::new(),
                None,
            ) else {
                panic!("wrong variant")
            };
            assert_eq!(e.cmdline_truncated, flagged, "{omitted:?}");
            assert_eq!(e.argv_omitted_bytes, omitted);
        }
    }

    #[test]
    fn exec_cuts_a_padded_argv_and_flags_it() {
        // #1112: an unprivileged exec with ~2 MiB of control bytes once became a
        // 21.6 MB detection, refused for good by the server, taking its whole spool
        // segment with it. Control bytes are the worst case: 6 JSON bytes each.
        let event = wire_exec(b"/bin/sh", b"bash");
        let padding = "\u{1}".repeat(2 * 1024 * 1024);
        let event = exec(
            &event,
            0,
            argv(&["sh", "-c", &padding]),
            Some(0),
            Vec::new(),
            None,
        );
        let Event::Exec(e) = &event else {
            panic!("wrong variant")
        };
        assert!(e.cmdline_truncated);
        assert_eq!(
            e.argv_omitted_bytes, None,
            "a budget cut does not measure what it dropped"
        );
        assert_eq!(e.argv[..2], ["sh", "-c"], "the head is kept");
        assert!(e.cmdline.len() < schema::ARGV_CAPTURE_BUDGET);
        let serialized = serde_json::to_vec(&event).expect("an event serializes");
        assert!(
            serialized.len() < 512 * 1024,
            "one exec serializes to {} bytes",
            serialized.len()
        );
    }

    #[test]
    fn exec_image_path_ignores_spoofed_argv0() {
        // execve("/tmp/evil", {"/usr/sbin/sshd", ...}, ...)
        let event = wire_exec(b"/tmp/evil", b"bash");
        let Event::Exec(e) = exec(
            &event,
            0,
            argv(&["/usr/sbin/sshd", "-D"]),
            None,
            Vec::new(),
            None,
        ) else {
            panic!("wrong variant")
        };
        assert_eq!(
            e.image_path, "/tmp/evil",
            "image is the kernel's, not argv[0]"
        );
        assert_eq!(
            e.argv[0], "/usr/sbin/sshd",
            "argv kept verbatim for analysis"
        );
    }

    #[test]
    fn exec_empty_argv_when_process_already_exited() {
        // /proc/<pid>/cmdline gone by drain time — image_path still authoritative.
        let event = wire_exec(b"/bin/sh", b"bash");
        let Event::Exec(e) = exec(&event, 0, Vec::new(), None, Vec::new(), None) else {
            panic!("wrong variant")
        };
        assert!(e.argv.is_empty());
        assert_eq!(e.cmdline, "");
        assert_eq!(e.image_path, "/bin/sh");
    }

    #[test]
    fn exec_carries_security_env_when_present() {
        let event = wire_exec(b"/usr/bin/ls", b"bash");
        let env = vec![("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string())];
        let Event::Exec(e) = exec(&event, 0, argv(&["ls"]), None, env.clone(), None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.env_security, env);
    }

    #[test]
    fn exec_security_env_empty_for_plain_exec() {
        let event = wire_exec(b"/usr/bin/ls", b"bash");
        let Event::Exec(e) = exec(&event, 0, argv(&["ls"]), None, Vec::new(), None) else {
            panic!("wrong variant")
        };
        assert!(e.env_security.is_empty());
    }

    #[test]
    fn exec_parent_comm_absent_when_lineage_missed() {
        let event = wire_exec(b"/bin/sh", b"");
        let Event::Exec(e) = exec(&event, 0, argv(&["sh"]), None, Vec::new(), None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.parent_comm, None);
    }

    #[test]
    fn exec_carries_container_id_only_when_image_name_unresolved() {
        let event = wire_exec(b"/usr/sbin/nginx", b"");
        let id = "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456".to_string();
        let ctx = ContainerContext {
            id: id.clone(),
            image: None,
            name: None,
        };
        let Event::Exec(e) = exec(&event, 0, argv(&["nginx"]), None, Vec::new(), Some(ctx)) else {
            panic!("wrong variant")
        };
        let container = e.meta.container.expect("container attributed");
        assert_eq!(container.id, id);
        assert_eq!(container.image, None, "socket lookup pending/failed");
        assert_eq!(container.name, None, "socket lookup pending/failed");
    }

    #[test]
    fn exec_carries_container_image_and_name_when_resolved() {
        let event = wire_exec(b"/usr/sbin/nginx", b"");
        let ctx = ContainerContext {
            id: "abc123".to_string(),
            image: Some("nginx:1.27".to_string()),
            name: Some("web1".to_string()),
        };
        let Event::Exec(e) = exec(&event, 0, argv(&["nginx"]), None, Vec::new(), Some(ctx)) else {
            panic!("wrong variant")
        };
        let container = e.meta.container.expect("container attributed");
        assert_eq!(container.image.as_deref(), Some("nginx:1.27"));
        assert_eq!(container.name.as_deref(), Some("web1"));
    }

    #[test]
    fn bare_metal_process_has_no_container() {
        let event = wire_exec(b"/usr/bin/curl", b"bash");
        let Event::Exec(e) = exec(&event, 0, argv(&["curl"]), None, Vec::new(), None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.meta.container, None);
    }

    #[test]
    fn exe_path_for_pid_returns_none_for_a_nonexistent_pid() {
        // Cross-platform: /proc doesn't exist at all on non-Linux, and this
        // pid won't exist as a real process either way — both must degrade
        // to None, not panic or error out through the caller.
        assert_eq!(exe_path_for_pid(u32::MAX), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exe_path_for_pid_resolves_the_calling_processes_own_pid() {
        let resolved = exe_path_for_pid(std::process::id()).expect("this process is real");
        assert!(
            resolved.starts_with('/'),
            "expected an absolute path, got {resolved}"
        );
    }

    #[test]
    fn rlimit_keeps_the_limits_and_names_the_tool() {
        let event = wire::RlimitEvent {
            meta: wire_meta(b"python3"),
            target_pid: 612,
            resource: 0,
            soft: 1,
            hard: u64::MAX,
        };
        let target = SignalParties {
            target_image_path: Some("/usr/sbin/auditd".to_string()),
            target_unit: Some("auditd".to_string()),
            ..SignalParties::default()
        };
        let Event::Rlimit(e) = rlimit(&event, 0, target, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.meta.comm, "python3", "meta must stay the caller");
        assert_eq!(e.target_pid, 612);
        assert_eq!(e.resource, schema::RLIMIT_CPU);
        assert_eq!((e.soft, e.hard), (1, u64::MAX));
        assert_eq!(e.target_unit.as_deref(), Some("auditd"));
        assert_eq!(e.target_image_path.as_deref(), Some("/usr/sbin/auditd"));
    }

    #[test]
    fn signal_meta_is_the_sender_not_the_target() {
        let event = wire::SignalEvent {
            meta: wire_meta(b"bash"),
            signal: 9,
            target_pid: 400,
        };
        let parties = SignalParties {
            target_image_path: Some("/usr/local/bin/synthaea-agent".to_string()),
            ..SignalParties::default()
        };
        let Event::Signal(e) = signal(&event, 0, parties, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.signal, 9);
        assert_eq!(e.target_unit, None);
        assert_eq!(e.target_pid, 400);
        assert_eq!(e.meta.comm, "bash", "meta must stay the sender");
        assert_eq!(
            e.target_image_path.as_deref(),
            Some("/usr/local/bin/synthaea-agent")
        );
    }

    #[test]
    fn the_unreliable_sender_bit_is_stripped_from_the_signal_and_becomes_a_flag() {
        let event = wire::SignalEvent {
            meta: wire_meta(b"python3"),
            signal: 9 | wire::SIGNAL_SENDER_UNRELIABLE,
            target_pid: 612,
        };
        let parties = SignalParties {
            target_unit: Some("auditd".to_string()),
            ..SignalParties::default()
        };
        let Event::Signal(e) = signal(&event, 0, parties, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.signal, 9);
        assert!(e.sender_unreliable);
        let plain = wire::SignalEvent { signal: 9, ..event };
        let Event::Signal(e) = signal(&plain, 0, SignalParties::default(), None) else {
            panic!("wrong variant")
        };
        assert!(!e.sender_unreliable);
    }

    #[test]
    fn lost_signals_become_a_signal_event_carrying_the_count() {
        let Event::Signal(e) = signals_lost(40, 1234, 5) else {
            panic!("wrong variant")
        };
        assert_eq!((e.signals_lost, e.signal, e.target_pid), (40, 0, 0));
        assert_eq!((e.meta.pid, e.meta.timestamp_ns), (1234, 5));
    }

    /// #358: the report of a tool moved out of its unit is the agent's, with no signal, the tool
    /// as target and its unit, the shape the rule reads and no kernel event has.
    #[test]
    fn a_tool_moved_out_becomes_a_signal_event_with_no_signal_and_the_unit() {
        let Event::Signal(e) =
            tool_moved_out(612, "auditd", Some("/usr/sbin/auditd".to_owned()), 1234, 5)
        else {
            panic!("wrong variant")
        };
        assert_eq!((e.signal, e.signals_lost, e.target_pid), (0, 0, 612));
        assert_eq!(e.target_unit.as_deref(), Some("auditd"));
        assert_eq!(e.target_image_path.as_deref(), Some("/usr/sbin/auditd"));
        assert_eq!((e.meta.pid, e.meta.timestamp_ns), (1234, 5));
        assert_eq!(e.meta.comm, "unit_procs");
    }

    #[test]
    fn a_signal_to_a_security_tool_carries_its_unit_and_the_exe_read_at_scan_time() {
        let event = wire::SignalEvent {
            meta: wire_meta(b"pkill"),
            signal: 9,
            target_pid: 612,
        };
        let parties = SignalParties {
            target_image_path: Some("/usr/sbin/auditd".to_string()),
            target_unit: Some("auditd".to_string()),
            ..SignalParties::default()
        };
        let Event::Signal(e) = signal(&event, 0, parties, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.target_pid, 612);
        assert_eq!(e.target_unit.as_deref(), Some("auditd"));
        assert_eq!(e.target_image_path.as_deref(), Some("/usr/sbin/auditd"));
        assert_eq!(e.meta.comm, "pkill", "meta must stay the sender");
    }

    #[test]
    fn a_signal_says_whether_its_sender_is_the_watchdog() {
        let event = wire::SignalEvent {
            meta: wire_meta(b"watchdog"),
            signal: 9,
            target_pid: 400,
        };
        let parties = SignalParties {
            sender_is_watchdog: true,
            ..SignalParties::default()
        };
        let Event::Signal(e) = signal(&event, 0, parties, None) else {
            panic!("wrong variant")
        };
        assert!(e.sender_is_watchdog);
        assert_eq!(e.target_unit, None);
    }
}
