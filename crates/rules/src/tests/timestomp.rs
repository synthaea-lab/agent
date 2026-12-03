//! T1070.006 — explicit file timestamp requests (Windows minifilter, Linux `inode_setattr`).

use schema::{EventMeta, FileSetTimeEvent, User, detection::Severity};

use crate::evaluate_file_set_time;

fn event() -> FileSetTimeEvent {
    FileSetTimeEvent {
        meta: EventMeta {
            pid: 42,
            user: User::Windows {
                sid: String::new(),
                integrity_level: None,
            },
            comm: String::new(),
            ..schema::fixtures::meta()
        },
        path: r"C:\Users\u\invoice.docx".into(),
        last_write_time: Some(132_537_600_000_000_000),
        ..schema::fixtures::file_set_time()
    }
}

#[test]
fn explicit_time_set_is_low_without_a_process_name_exclusion() {
    let mut event = event();
    event.meta.comm = "vssadmin.exe".into();
    let alerts = evaluate_file_set_time(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1070.006");
    assert_eq!(alerts[0].severity, Severity::Low);
    assert!(alerts[0].message.contains(&event.path));
    assert!(!alerts[0].message.contains("vssadmin"));
}

#[test]
fn unchanged_and_automatic_timestamp_fields_do_not_alert() {
    for time in [0, -1, -2] {
        let mut event = event();
        event.creation_time = Some(time);
        event.last_write_time = None;
        assert!(evaluate_file_set_time(&event).is_empty(), "time {time}");
    }
}

#[test]
fn any_explicit_timestamp_field_alerts() {
    for field in 0..4 {
        let mut event = event();
        event.creation_time = None;
        event.last_access_time = None;
        event.last_write_time = None;
        event.change_time = None;
        match field {
            0 => event.creation_time = Some(1),
            1 => event.last_access_time = Some(1),
            2 => event.last_write_time = Some(1),
            _ => event.change_time = Some(1),
        }
        assert_eq!(evaluate_file_set_time(&event).len(), 1, "field {field}");
    }
}

/// Linux (#1036): the `inode_setattr` hook reports a Unix process with a real `comm`, and
/// only the times the caller chose are set.
fn linux_event(comm: &str) -> FileSetTimeEvent {
    FileSetTimeEvent {
        meta: EventMeta {
            pid: 4242,
            user: User::Unix { uid: 0, gid: 0 },
            comm: comm.into(),
            ..schema::fixtures::meta()
        },
        path: "/var/log/auth.log".into(),
        creation_time: None,
        last_access_time: None,
        last_write_time: Some(129_067_776_000_000_000),
        change_time: None,
    }
}

#[test]
fn linux_explicit_mtime_alerts_low_and_names_the_process() {
    let alerts = evaluate_file_set_time(&linux_event("touch"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1070.006");
    assert_eq!(alerts[0].severity, Severity::Low);
    assert!(
        alerts[0].message.contains("comm=touch"),
        "{}",
        alerts[0].message
    );
    assert!(alerts[0].message.contains("/var/log/auth.log"));
}

/// A state that saw `pid` exec `image` (what the sensor reports at exec time), then returns the
/// alerts for one explicit mtime set by that process under `comm`.
fn set_time_after_exec(comm: &str, image: Option<&str>) -> Vec<crate::Alert> {
    use crate::RuleState;
    let mut state = RuleState::new();
    if let Some(image) = image {
        let mut exec = super::exec_event_full(4242, 1, comm, "", 0);
        exec.image_path = image.to_string();
        state.on_exec(&exec);
    }
    state.on_file_set_time(&linux_event(comm))
}

#[test]
fn linux_package_managers_unpacking_files_do_not_alert() {
    for (comm, image) in [
        ("rpm", "/usr/bin/rpm"),
        ("dpkg", "/usr/bin/dpkg"),
        ("dnf", "/usr/bin/dnf"),
        ("apt-get", "/usr/bin/apt-get"),
        ("pacman", "/usr/bin/pacman"),
        ("mandb", "/usr/bin/mandb"),
    ] {
        assert!(set_time_after_exec(comm, Some(image)).is_empty(), "{comm}");
    }
}

#[test]
fn a_renamed_binary_named_like_a_package_manager_still_alerts() {
    // Probe 1: a copy of `touch` exec'd as /tmp/rpm has comm `rpm`, but it is not at a
    // trusted system path.
    assert_eq!(set_time_after_exec("rpm", Some("/tmp/rpm")).len(), 1);
    // Probe 2: the system python3 renamed to `rpm` with prctl(PR_SET_NAME): the exec-time path
    // is trusted, but it is not a binary named `rpm`.
    assert_eq!(
        set_time_after_exec("rpm", Some("/usr/bin/python3")).len(),
        1
    );
}

#[test]
fn a_renamed_binary_named_mandb_still_alerts() {
    assert_eq!(set_time_after_exec("mandb", Some("/tmp/mandb")).len(), 1);
    assert_eq!(
        set_time_after_exec("mandb", Some("/usr/bin/python3")).len(),
        1
    );
}

/// A state that saw `pid` exec `image`, then returns the alerts for one explicit mtime set by
/// `comm` on `path`.
fn set_time_on_after_exec(comm: &str, image: &str, path: &str) -> Vec<crate::Alert> {
    use crate::RuleState;
    let mut state = RuleState::new();
    let mut exec = super::exec_event_full(4242, 1, comm, "", 0);
    exec.image_path = image.to_string();
    state.on_exec(&exec);
    let mut event = linux_event(comm);
    event.path = path.to_string();
    state.on_file_set_time(&event)
}

#[test]
fn crontab_setting_the_time_of_its_scratch_file_does_not_alert() {
    // `/tmp/crontab.XXXXXX`, and `/crontab.XXXXXX` where /tmp is a mount of its own. The match is on
    // the last two segments, so a `tmp` directory elsewhere (`/var/tmp`) counts too.
    for path in [
        "/tmp/crontab.5TU3of",
        "/crontab.5TU3of",
        "/var/tmp/crontab.5TU3of",
    ] {
        assert!(
            set_time_on_after_exec("crontab", "/usr/bin/crontab", path).is_empty(),
            "{path}"
        );
    }
}

#[test]
fn crontab_setting_the_time_of_any_other_file_still_alerts() {
    for path in [
        "/etc/passwd",
        "/tmp/payload",
        "/tmp/crontab",
        "/tmp/crontab.",
        "/tmp/x/crontab.abc",
        "/home/u/crontab.abc",
    ] {
        assert_eq!(
            set_time_on_after_exec("crontab", "/usr/bin/crontab", path).len(),
            1,
            "{path}"
        );
    }
}

#[test]
fn a_renamed_binary_named_crontab_still_alerts_on_the_scratch_path() {
    // A copy of `touch` exec'd as /tmp/crontab, and the system python3 renamed to `crontab`.
    for image in ["/tmp/crontab", "/usr/bin/python3"] {
        assert_eq!(
            set_time_on_after_exec("crontab", image, "/tmp/crontab.abc").len(),
            1,
            "{image}"
        );
    }
}

#[test]
fn a_package_manager_comm_with_no_known_exec_fails_closed() {
    // The sensor never saw the exec (the process predates the agent): unknown is not evidence of
    // /usr/bin/rpm, so it alerts at Low until the process ends.
    let alerts = set_time_after_exec("rpm", None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Low);
}

#[test]
fn linux_a_process_that_only_looks_like_a_package_manager_still_alerts() {
    // Exact `comm` match, not a prefix or substring, even from a trusted path.
    for comm in ["rpmbuild-evil", "dnf.sh", "ndpkg", ""] {
        let image = format!("/usr/bin/{comm}");
        assert_eq!(set_time_after_exec(comm, Some(&image)).len(), 1, "{comm:?}");
    }
}

#[test]
fn linux_a_request_with_no_chosen_time_does_not_alert() {
    let mut event = linux_event("touch");
    event.last_write_time = None;
    assert!(evaluate_file_set_time(&event).is_empty());
}

#[test]
fn linux_one_alert_per_process_per_window_not_one_per_file() {
    use crate::RuleState;
    let mut state = RuleState::new();
    let at = |pid: u32, ts: u64, path: &str| {
        let mut e = linux_event("tar");
        e.meta.pid = pid;
        e.meta.timestamp_ns = ts;
        e.path = path.into();
        e
    };
    // A 3000-file unpack by one process: a single alert, for the first file.
    let first = state.on_file_set_time(&at(7, 1_000, "/srv/a/f0"));
    assert_eq!(first.len(), 1);
    for i in 1..3000u64 {
        assert!(
            state
                .on_file_set_time(&at(7, 1_000 + i * 1_000_000, &format!("/srv/a/f{i}")))
                .is_empty()
        );
    }
    // Another process (a stomping script's next `touch`) alerts on its own.
    assert_eq!(state.on_file_set_time(&at(8, 5_000, "/srv/b")).len(), 1);
    // The same process alerts again once the window has passed.
    assert_eq!(
        state
            .on_file_set_time(&at(7, 1_000 + 61_000_000_000, "/srv/late"))
            .len(),
        1
    );
}

#[test]
fn a_recycled_pid_is_another_process_for_the_dedup() {
    use crate::RuleState;
    let mut state = RuleState::new();
    let mut a = linux_event("touch");
    a.meta.process_generation = Some(1);
    let mut b = linux_event("touch");
    b.meta.process_generation = Some(2);
    assert_eq!(state.on_file_set_time(&a).len(), 1);
    assert_eq!(
        state.on_file_set_time(&b).len(),
        1,
        "same pid, other incarnation"
    );
}

#[test]
fn windows_set_time_events_are_not_deduplicated_per_process() {
    use crate::RuleState;
    let mut state = RuleState::new();
    for _ in 0..3 {
        assert_eq!(state.on_file_set_time(&event()).len(), 1);
    }
}

#[test]
fn the_alert_after_a_window_says_how_many_requests_it_folded() {
    use crate::RuleState;
    let mut state = RuleState::new();
    let at = |ts: u64| {
        let mut e = linux_event("python3");
        e.meta.timestamp_ns = ts;
        e
    };
    let first = state.on_file_set_time(&at(1_000));
    assert_eq!(first.len(), 1);
    assert!(
        !first[0].message.contains("not reported"),
        "{}",
        first[0].message
    );
    for i in 1..=499u64 {
        assert!(state.on_file_set_time(&at(1_000 + i)).is_empty());
    }
    let next = state.on_file_set_time(&at(1_000 + 61_000_000_000));
    assert_eq!(next.len(), 1);
    assert!(
        next[0].message.contains("499 more request(s)"),
        "{}",
        next[0].message
    );
}

/// systemd (pid 1) stamping a `Persistent=true` timer's last trigger (#353), through the same
/// per-process path as every other Linux request.
fn set_time_by_init(path: &str) -> Vec<crate::Alert> {
    let mut event = linux_event("systemd");
    event.meta.pid = 1;
    event.path = path.into();
    crate::RuleState::new().on_file_set_time(&event)
}

#[test]
fn systemd_stamping_a_persistent_timer_does_not_alert() {
    for path in [
        "/var/lib/systemd/timers/stamp-logrotate.timer",
        "/var/lib/systemd/timers/stamp-dnf-makecache.timer",
    ] {
        assert!(set_time_by_init(path).is_empty(), "{path}");
    }
}

/// `daemon-reload` makes systemd (pid 1) set the mtime of `/run/systemd/systemd-units-load`.
#[test]
fn systemd_recording_its_units_load_time_does_not_alert() {
    for path in [
        "/run/systemd/systemd-units-load",
        // The hook's path stops at the mount root, and `/run` is a tmpfs of its own.
        "/systemd/systemd-units-load",
    ] {
        assert!(set_time_by_init(path).is_empty(), "{path}");
    }
}

#[test]
fn the_units_load_file_is_skipped_for_pid_1_only() {
    let mut event = linux_event("systemd");
    event.meta.pid = 4242;
    event.path = "/run/systemd/systemd-units-load".into();
    assert_eq!(
        crate::RuleState::new().on_file_set_time(&event).len(),
        1,
        "a process that merely calls itself systemd is not init"
    );
}

#[test]
fn init_setting_a_time_on_another_file_under_run_systemd_still_alerts() {
    for path in [
        "/run/systemd/other-file",
        "/run/systemd/units-load",
        "/run/other/systemd-units-load",
        "/systemd-units-load",
    ] {
        assert_eq!(set_time_by_init(path).len(), 1, "{path}");
    }
}

#[test]
fn a_timer_stamp_on_a_separate_var_mount_does_not_alert() {
    // The hook's path stops at the mount root: `/var` mounted apart gives `/lib/systemd/...`.
    for path in [
        "/lib/systemd/timers/stamp-fstrim.timer",
        "/systemd/timers/stamp-fstrim.timer",
    ] {
        assert!(set_time_by_init(path).is_empty(), "{path}");
    }
}

#[test]
fn a_long_timer_stamp_name_cut_by_the_probe_does_not_alert() {
    // `stamp-dnf-automatic-install.timer` is over the probe's 31 bytes, so it loses `.timer`.
    let path = "/.../var/lib/systemd/timers/stamp-dnf-automatic-install.tim";
    assert!(set_time_by_init(path).is_empty(), "{path}");
}

#[test]
fn a_stamp_name_without_timer_still_alerts_unless_the_probe_cut_it() {
    for path in [
        // 31 bytes, but the sensor did not mark the path as cut: the name is complete.
        "/var/lib/systemd/timers/stamp-dnf-automatic-install.tim",
        // Marked as cut, but shorter than the probe's limit: this name was not the one cut.
        "/.../var/lib/systemd/timers/stamp-short.tim",
        // Cut to the limit, but not a stamp.
        "/.../var/lib/systemd/timers/other-dnf-automatic-install.tim",
    ] {
        assert_eq!(set_time_by_init(path).len(), 1, "{path}");
    }
}

#[test]
fn pid_1_setting_a_time_anywhere_else_still_alerts() {
    for path in [
        "/etc/passwd",
        "/var/lib/systemd/timers/other.timer",
        "/var/lib/systemd/timers/stamp-x.timer.bak",
        "/var/lib/systemd/timers/sub/stamp-x.timer",
        "/var/lib/systemd/timers-evil/stamp-x.timer",
        "/var/lib/other/timers/stamp-x.timer",
    ] {
        assert_eq!(set_time_by_init(path).len(), 1, "{path}");
    }
}

#[test]
fn a_process_named_systemd_stamping_a_timer_still_alerts() {
    let mut event = linux_event("systemd");
    event.path = "/var/lib/systemd/timers/stamp-logrotate.timer".into();
    assert_eq!(crate::RuleState::new().on_file_set_time(&event).len(), 1);
}
