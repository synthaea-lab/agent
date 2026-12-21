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
    state.on_file_set_time_settled(&linux_event(comm))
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
    let first = state.on_file_set_time_settled(&at(7, 1_000, "/srv/a/f0"));
    assert_eq!(first.len(), 1);
    for i in 1..3000u64 {
        assert!(
            state
                .on_file_set_time_settled(&at(7, 1_000 + i * 1_000_000, &format!("/srv/a/f{i}")))
                .is_empty()
        );
    }
    // Another process (a stomping script's next `touch`) alerts on its own.
    assert_eq!(
        state
            .on_file_set_time_settled(&at(8, 5_000, "/srv/b"))
            .len(),
        1
    );
    // The same process alerts again once the window has passed.
    assert_eq!(
        state
            .on_file_set_time_settled(&at(7, 1_000 + 61_000_000_000, "/srv/late"))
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
    assert_eq!(state.on_file_set_time_settled(&a).len(), 1);
    assert_eq!(
        state.on_file_set_time_settled(&b).len(),
        1,
        "same pid, other incarnation"
    );
}

#[test]
fn windows_set_time_events_are_not_deduplicated_per_process() {
    use crate::RuleState;
    let mut state = RuleState::new();
    for _ in 0..3 {
        assert_eq!(state.on_file_set_time_settled(&event()).len(), 1);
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
    let first = state.on_file_set_time_settled(&at(1_000));
    assert_eq!(first.len(), 1);
    assert!(
        !first[0].message.contains("not reported"),
        "{}",
        first[0].message
    );
    for i in 1..=499u64 {
        assert!(state.on_file_set_time_settled(&at(1_000 + i)).is_empty());
    }
    let next = state.on_file_set_time_settled(&at(1_000 + 61_000_000_000));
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
    crate::RuleState::new().on_file_set_time_settled(&event)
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
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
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
    assert_eq!(
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
        1
    );
}

// ── systemd-timesyncd saving its clock file (default set on Debian 13, 2026-12-16) ──
//
// timesyncd sets the mtime of `/var/lib/systemd/timesync/clock` at every sync. Its `comm` is the
// kernel's 15-byte cut of `systemd-timesyncd`, and it starts before the agent.

const TIMESYNCD: &str = "/usr/lib/systemd/systemd-timesyncd";
const TIMESYNCD_COMM: &str = "systemd-timesyn";
const TIMESYNCD_CLOCK: &str = "/var/lib/systemd/timesync/clock";

#[test]
fn timesyncd_saving_its_clock_file_does_not_alert() {
    // `/systemd/timesync/clock` where `/var/lib` is a mount of its own; `/lib/systemd/` on a host
    // without merged /usr.
    for (image, path) in [
        (TIMESYNCD, TIMESYNCD_CLOCK),
        (TIMESYNCD, "/systemd/timesync/clock"),
        ("/lib/systemd/systemd-timesyncd", TIMESYNCD_CLOCK),
    ] {
        assert!(
            set_time_on_after_exec(TIMESYNCD_COMM, image, path).is_empty(),
            "{image} on {path}"
        );
    }
}

#[test]
#[cfg(target_os = "linux")]
fn timesyncd_started_before_the_agent_is_known_by_the_startup_seed() {
    let mut state = crate::RuleState::new();
    state.seed_processes([(4242, TIMESYNCD_COMM.into(), Some(TIMESYNCD.into()), None)]);
    let mut event = linux_event(TIMESYNCD_COMM);
    event.path = TIMESYNCD_CLOCK.into();
    assert!(state.on_file_set_time(&event).is_empty());
}

#[test]
fn timesyncd_setting_the_time_of_any_other_file_still_alerts() {
    for path in [
        "/var/lib/systemd/timesync/clock.bak",
        "/var/lib/systemd/timesync/other",
        "/var/lib/timesync/clock",
        "/var/lib/systemd/timers/clock",
        "/etc/passwd",
    ] {
        assert_eq!(
            set_time_on_after_exec(TIMESYNCD_COMM, TIMESYNCD, path).len(),
            1,
            "{path}"
        );
    }
}

#[test]
fn a_process_posing_as_timesyncd_still_alerts_on_the_clock_file() {
    // A copy exec'd from /tmp, the system python3 renamed with PR_SET_NAME, and a basename that
    // only starts like the real one.
    for image in [
        "/tmp/systemd-timesyncd",
        "/usr/bin/python3",
        "/usr/lib/systemd/systemd-timesyncd-x",
    ] {
        assert_eq!(
            set_time_on_after_exec(TIMESYNCD_COMM, image, TIMESYNCD_CLOCK).len(),
            1,
            "{image}"
        );
    }
}

#[test]
fn timesyncd_with_no_known_image_fails_closed() {
    // The settled path: with no exec and no seed, `on_file_set_time` would hold the event back
    // for an exec that may still be in flight.
    let mut event = linux_event(TIMESYNCD_COMM);
    event.path = TIMESYNCD_CLOCK.into();
    assert_eq!(
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
        1
    );
}

// ── logrotate compressed archives and shadow-utils backups (Fedora 43, 2026-12-17) ──

#[test]
fn logrotate_stamping_compressed_rotated_archives_is_silent() {
    for (image, path) in [
        (
            "/usr/bin/logrotate",
            "/.../home/edr-lab/synthaea-scenario-logrotate-Izo/app.log.1.gz",
        ),
        ("/usr/sbin/logrotate", "/var/log/messages-20261217.xz"),
        ("/sbin/logrotate", "/var/log/audit/audit.log.1.zst"),
    ] {
        assert!(
            set_time_on_after_exec("logrotate", image, path).is_empty(),
            "{image} -> {path}"
        );
    }
}

#[test]
fn logrotate_stamping_non_archive_or_untrusted_image_still_alerts() {
    for path in [
        "/var/log/messages",
        "/usr/bin/implant",
        "/var/log/../tmp/evil.gz",
        ".gz",
    ] {
        assert_eq!(
            set_time_on_after_exec("logrotate", "/usr/bin/logrotate", path).len(),
            1,
            "{path}"
        );
    }
    for image in [
        "/tmp/logrotate",
        "/usr/../tmp/logrotate",
        "/opt/x/logrotate",
        "/usr/local/sbin/logrotate",
        "/usr/bin/python3",
    ] {
        assert_eq!(
            set_time_on_after_exec("logrotate", image, "/var/log/app.log.1.gz").len(),
            1,
            "{image}"
        );
    }
    let mut event = linux_event("logrotate");
    event.path = "/var/log/app.log.1.gz".into();
    assert_eq!(
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
        1
    );
}

#[test]
fn shadow_utils_stamping_etc_backup_files_is_silent() {
    for (comm, image, path) in [
        ("useradd", "/usr/sbin/useradd", "/etc/passwd-"),
        ("useradd", "/usr/sbin/useradd", "/etc/shadow-"),
        ("usermod", "/usr/sbin/usermod", "/etc/group-"),
        ("usermod", "/usr/sbin/usermod", "/etc/gshadow-"),
        ("userdel", "/usr/sbin/userdel", "/etc/subuid-"),
        ("userdel", "/usr/sbin/userdel", "/etc/subgid-"),
        ("passwd", "/usr/bin/passwd", "/etc/shadow-"),
    ] {
        assert!(
            set_time_on_after_exec(comm, image, path).is_empty(),
            "{image} -> {path}"
        );
    }
}

#[test]
fn shadow_utils_stamping_other_files_or_untrusted_image_still_alerts() {
    for path in [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/passwd-bak",
        "/tmp/passwd-",
    ] {
        assert_eq!(
            set_time_on_after_exec("useradd", "/usr/sbin/useradd", path).len(),
            1,
            "{path}"
        );
    }
    for image in [
        "/tmp/useradd",
        "/usr/../tmp/useradd",
        "/opt/x/useradd",
        "/usr/local/sbin/useradd",
        "/usr/bin/touch",
    ] {
        assert_eq!(
            set_time_on_after_exec("useradd", image, "/etc/passwd-").len(),
            1,
            "{image}"
        );
    }
    let mut event = linux_event("useradd");
    event.path = "/etc/passwd-".into();
    assert_eq!(
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
        1
    );
}

// ── update-alternatives run by hand (Debian 13 and Ubuntu 26.04 live tests, 2026-12-21) ──
//
// `update-alternatives --install` stamps `/etc/alternatives/<name>` and the public link
// (`/usr/local/bin/<name>`) through `utimensat`, outside any package manager's lineage. `comm` is
// the kernel's 15-byte cut of the name.

const ALTERNATIVES_COMM: &str = "update-alternat";
const ALTERNATIVES: &str = "/usr/bin/update-alternatives";

#[test]
fn update_alternatives_stamping_its_links_is_silent() {
    for image in [
        ALTERNATIVES,
        "/bin/update-alternatives",
        "/usr/sbin/update-alternatives",
        "/sbin/update-alternatives",
    ] {
        for path in [
            "/etc/alternatives/ebg-test",
            "/usr/local/bin/ebg-test",
            "/usr/local/sbin/ebg-test",
            "/usr/bin/ebg-test",
            "/usr/sbin/ebg-test",
            "/usr/share/man/man1/ebg-test.1.gz",
            "/usr/share/man/fr/man1/ebg-test.1.gz",
            "/usr/local/share/man/man1/ebg-test.1.gz",
        ] {
            assert!(
                set_time_on_after_exec(ALTERNATIVES_COMM, image, path).is_empty(),
                "{image} -> {path}"
            );
        }
    }
}

#[test]
fn update_alternatives_stamping_anything_else_still_alerts() {
    // Not a link the tool manages: a log, a credential, a persistence file, a staging path, the
    // directories themselves, a nested path below a binary directory, and a `..` that leaves one.
    for path in [
        "/var/log/auth.log",
        "/etc/shadow",
        "/etc/passwd",
        "/etc/cron.d/job",
        "/etc/systemd/system/x.service",
        "/tmp/ebg-test",
        "/etc/alternatives/",
        "/etc/alternatives",
        "/etc/alternatives/sub/ebg-test",
        "/usr/bin/",
        "/usr/bin/sub/ebg-test",
        "/usr/bin/../../etc/shadow",
        "/etc/alternatives/../shadow",
        "/etc/alternatives/./ebg-test",
        "/usr/local//bin/ebg-test",
        "/usr/share/man/../../../etc/shadow",
        "/usr/share/man/",
        "/usr/share/man/man1/",
        "/opt/bin/ebg-test",
        "/home/u/.local/bin/ebg-test",
        "/root/.bashrc",
    ] {
        assert_eq!(
            set_time_on_after_exec(ALTERNATIVES_COMM, ALTERNATIVES, path).len(),
            1,
            "{path}"
        );
    }
}

#[test]
fn a_process_posing_as_update_alternatives_still_alerts_on_its_links() {
    // A copy exec'd from /tmp or a local prefix, the system python3 or touch renamed with
    // PR_SET_NAME, a `..` in the image path, and a basename that only starts like the real one.
    for image in [
        "/tmp/update-alternatives",
        "/usr/../tmp/update-alternatives",
        "/usr/local/bin/update-alternatives",
        "/opt/x/update-alternatives",
        "/usr/bin/python3",
        "/usr/bin/touch",
        "/usr/bin/update-alternatives-x",
    ] {
        for path in ["/etc/alternatives/ebg-test", "/usr/local/bin/ebg-test"] {
            assert_eq!(
                set_time_on_after_exec(ALTERNATIVES_COMM, image, path).len(),
                1,
                "{image} -> {path}"
            );
        }
    }
}

#[test]
fn update_alternatives_with_no_known_image_fails_closed() {
    // The settled path: with no exec and no seed, `on_file_set_time` would hold the event back
    // for an exec that may still be in flight.
    let mut event = linux_event(ALTERNATIVES_COMM);
    event.path = "/etc/alternatives/ebg-test".into();
    assert_eq!(
        crate::RuleState::new()
            .on_file_set_time_settled(&event)
            .len(),
        1
    );
}

// ── children of a package manager and Debian's initramfs builder (lab, 2026-12-03) ──
//
// A dpkg upgrade that rebuilt the initramfs on Debian 12 raised T1070.006 ×838: `tar` extracting
// a control archive and `update-alternatives` under dpkg, and one `cp -p` per module copied by
// `mkinitramfs` and its hooks. The dedup is per process, and each `cp` is its own process.

/// An exec of `image` by `pid` under `ppid`, carrying the sensor's exec-time parent image.
fn exec_under(pid: u32, ppid: u32, image: &str, parent_image: Option<&str>) -> schema::ExecEvent {
    let comm = image.rsplit('/').next().unwrap_or(image);
    let mut exec = super::exec_event_full(pid, ppid, comm, "", u64::from(pid));
    exec.image_path = image.to_string();
    exec.parent_image_path = parent_image.map(str::to_string);
    exec
}

fn set_time_by(pid: u32, comm: &str) -> FileSetTimeEvent {
    let mut event = linux_event(comm);
    event.meta.pid = pid;
    event
}

#[test]
fn tar_under_dpkg_extracting_a_control_archive_does_not_alert() {
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(100, 1, "/usr/bin/dpkg", None));
    state.on_exec(&exec_under(101, 100, "/usr/bin/tar", Some("/usr/bin/dpkg")));
    assert!(
        state
            .on_file_set_time_settled(&set_time_by(101, "tar"))
            .is_empty()
    );
}

#[test]
fn update_alternatives_from_a_maintainer_script_does_not_alert() {
    // dpkg → sh <postinst> → update-alternatives: the walk climbs past the shell.
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(100, 1, "/usr/bin/dpkg", None));
    state.on_exec(&exec_under(101, 100, "/bin/sh", Some("/usr/bin/dpkg")));
    state.on_exec(&exec_under(
        102,
        101,
        "/usr/bin/update-alternatives",
        Some("/bin/sh"),
    ));
    assert!(
        state
            .on_file_set_time_settled(&set_time_by(102, "update-alternat"))
            .is_empty()
    );
}

#[test]
fn mkinitramfs_copying_modules_with_cp_p_does_not_alert() {
    // The cp's parent is a forked subshell of the script, whose exec the rules never saw: only
    // the exec-time parent image names the builder (the lab shape).
    for parent in [
        "/usr/sbin/mkinitramfs",
        "/usr/share/initramfs-tools/hooks/udev",
        "/usr/share/initramfs-tools/hooks/klibc-utils",
    ] {
        let mut state = crate::RuleState::new();
        state.on_exec(&exec_under(18_500, 18_452, "/usr/bin/cp", Some(parent)));
        assert!(
            state
                .on_file_set_time_settled(&set_time_by(18_500, "cp"))
                .is_empty(),
            "{parent}"
        );
    }
}

#[test]
fn dracut_install_and_its_children_setting_times_do_not_alert() {
    // Rocky 9.7 (lab, 2026-12-04): 208 requests from `dracut-install`, `cp` and `touch` under
    // `/bin/dracut`, and from helpers under /usr/lib/dracut.
    for parent in [
        "/bin/dracut",
        "/usr/bin/dracut",
        "/usr/lib/dracut/dracut-install",
        "/usr/lib/dracut/modules.d/99base/module-setup.sh",
    ] {
        let mut state = crate::RuleState::new();
        state.on_exec(&exec_under(
            18_500,
            18_452,
            "/usr/lib/dracut/dracut-install",
            Some(parent),
        ));
        assert!(
            state
                .on_file_set_time_settled(&set_time_by(18_500, "dracut-install"))
                .is_empty(),
            "{parent}"
        );
    }
}

#[test]
fn a_dracut_build_does_not_cover_a_stranger_that_names_itself_dracut() {
    for parent in [
        "/tmp/dracut",
        "/etc/dracut.conf.d/evil",
        "/usr/lib/dracut/../../../tmp/x",
        "/home/user/dracut",
    ] {
        let mut state = crate::RuleState::new();
        state.on_exec(&exec_under(500, 499, "/usr/bin/cp", Some(parent)));
        assert_eq!(
            state
                .on_file_set_time_settled(&set_time_by(500, "cp"))
                .len(),
            1,
            "{parent}"
        );
    }
}

#[test]
fn a_cp_under_a_local_or_fake_initramfs_builder_still_alerts() {
    for parent in [
        // A hook an administrator (or an intruder with root) drops: not shipped by the package.
        "/etc/initramfs-tools/hooks/evil",
        "/tmp/mkinitramfs",
        "/usr/share/initramfs-tools/../../../tmp/x",
        "/usr/bin/bash",
    ] {
        let mut state = crate::RuleState::new();
        state.on_exec(&exec_under(500, 499, "/usr/bin/cp", Some(parent)));
        assert_eq!(
            state
                .on_file_set_time_settled(&set_time_by(500, "cp"))
                .len(),
            1,
            "{parent}"
        );
    }
}

#[test]
fn a_touch_from_an_interactive_shell_still_alerts() {
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(600, 1, "/usr/bin/bash", None));
    state.on_exec(&exec_under(
        601,
        600,
        "/usr/bin/touch",
        Some("/usr/bin/bash"),
    ));
    assert_eq!(
        state
            .on_file_set_time_settled(&set_time_by(601, "touch"))
            .len(),
        1
    );
}

#[test]
fn a_reexec_away_from_the_initramfs_builder_loses_the_skip() {
    // The pid is recorded at exec: a later exec of the same pid under another parent is
    // another incarnation and alerts.
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        700,
        699,
        "/usr/bin/cp",
        Some("/usr/sbin/mkinitramfs"),
    ));
    state.on_exec(&exec_under(700, 1, "/usr/bin/touch", Some("/usr/bin/bash")));
    assert_eq!(
        state
            .on_file_set_time_settled(&set_time_by(700, "touch"))
            .len(),
        1
    );
}

#[test]
fn a_cp_whose_time_request_beats_its_exec_is_known_by_its_parent() {
    // The exec-enrichment race (lab, 2026-12-03): the second `cp` of a build subshell sends its
    // time request before its exec reaches the rules; the subshell is known from the first `cp`.
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        18_500,
        18_452,
        "/usr/bin/cp",
        Some("/usr/sbin/mkinitramfs"),
    ));
    let mut early = set_time_by(18_501, "cp");
    early.meta.ppid = 18_452;
    assert!(state.on_file_set_time_settled(&early).is_empty());
}

#[test]
fn a_cp_run_by_find_inside_the_build_does_not_alert() {
    // `find … -exec cp -p` in a hook: the cp's parent is find, whose parent is the builder.
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        800,
        799,
        "/usr/bin/find",
        Some("/usr/sbin/mkinitramfs"),
    ));
    state.on_exec(&exec_under(801, 800, "/usr/bin/cp", Some("/usr/bin/find")));
    assert!(
        state
            .on_file_set_time_settled(&set_time_by(801, "cp"))
            .is_empty()
    );
}

#[test]
fn an_unrelated_process_whose_parent_is_unknown_still_alerts() {
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        18_500,
        18_452,
        "/usr/bin/cp",
        Some("/usr/sbin/mkinitramfs"),
    ));
    let mut other = set_time_by(900, "touch");
    other.meta.ppid = 899;
    assert_eq!(state.on_file_set_time_settled(&other).len(), 1);
}

#[test]
fn a_cp_of_the_builder_process_is_known_before_its_own_exec() {
    // dpkg's trigger (lab, 2026-12-03): update-initramfs execs mkinitramfs, whose cp children
    // send their time requests long before their execs reach the rules.
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        37_564,
        37_555,
        "/usr/sbin/mkinitramfs",
        Some("/usr/sbin/update-initramfs"),
    ));
    let mut early = set_time_by(37_594, "cp");
    early.meta.ppid = 37_564;
    assert!(state.on_file_set_time_settled(&early).is_empty());
}

// ── the queue of requests waiting for their writer's exec ──

fn at_ns(mut event: FileSetTimeEvent, timestamp_ns: u64) -> FileSetTimeEvent {
    event.meta.timestamp_ns = timestamp_ns;
    event
}

#[test]
fn a_request_before_its_exec_waits_and_is_judged_with_the_exec() {
    // The lab shape: the first cp of a build subshell, whose parent nothing names yet. Its exec,
    // carrying the builder as parent image, arrives after the request.
    let mut state = crate::RuleState::new();
    let request = at_ns(set_time_by(18_501, "cp"), 1_000);
    assert!(state.on_file_set_time(&request).is_empty());
    let mut exec = exec_under(18_501, 18_452, "/usr/bin/cp", Some("/usr/sbin/mkinitramfs"));
    exec.meta.timestamp_ns = 900;
    state.on_exec(&exec);
    assert!(
        state
            .take_due_set_times(1_000 + crate::settime::SET_TIME_DEFER_NS)
            .is_empty()
    );
}

#[test]
fn a_request_whose_exec_never_comes_alerts_once_the_wait_is_over() {
    let mut state = crate::RuleState::new();
    let request = at_ns(set_time_by(4_242, "touch"), 1_000);
    assert!(state.on_file_set_time(&request).is_empty());
    assert!(
        state
            .take_due_set_times(999 + crate::settime::SET_TIME_DEFER_NS)
            .is_empty(),
        "not due yet"
    );
    // Any event moves the clock, not only an exec: here, the timestamp the sink passes.
    let due = state.take_due_set_times(1_000 + crate::settime::SET_TIME_DEFER_NS);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.meta.pid, 4_242, "attributed to its own event");
    assert_eq!(due[0].1.technique, "T1070.006");
}

#[test]
fn a_request_from_a_known_process_is_judged_at_once() {
    let mut state = crate::RuleState::new();
    state.on_exec(&exec_under(
        601,
        600,
        "/usr/bin/touch",
        Some("/usr/bin/bash"),
    ));
    assert_eq!(state.on_file_set_time(&set_time_by(601, "touch")).len(), 1);
}

#[test]
fn a_full_queue_judges_its_oldest_request_instead_of_dropping_it() {
    let mut state = crate::RuleState::new();
    for i in 0..=crate::settime::SET_TIME_PENDING_CAP {
        let pid = 100_000 + u32::try_from(i).expect("cap fits a pid");
        assert!(
            state
                .on_file_set_time(&at_ns(set_time_by(pid, "touch"), 1_000))
                .is_empty()
        );
    }
    let due = state.take_due_set_times(0);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0.meta.pid, 100_000);
}
