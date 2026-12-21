//! dnf, dnf5 and yum plugins as persistence (T1546.016): the plugin configuration and code
//! locations, the command line that points a package manager at a plugin directory, and what the
//! package-install gate makes of a package manager that was.

use schema::{FileRenameEvent, LinkKind, O_CREAT, O_WRONLY, detection::Severity};

use super::*;

fn write_by(pid: u32, path: &str) -> FileOpenEvent {
    let mut event = file_open_event(path, O_WRONLY | O_CREAT);
    event.meta.pid = pid;
    event
}

fn exec_of(pid: u32, ppid: u32, image: &str, cmdline: &str) -> ExecEvent {
    let comm = image.rsplit('/').next().unwrap_or(image);
    let mut event = exec_event_full(pid, ppid, comm, cmdline, u64::from(pid));
    event.image_path = image.to_string();
    event
}

fn raised(alerts: &[crate::Alert], technique: &str) -> bool {
    alerts.iter().any(|a| a.technique == technique)
}

// ── the locations ───────────────────────────────────────────────────────────────

#[test]
fn every_dnf_and_yum_plugin_location_is_a_t1546_016_persistence_path() {
    for path in [
        // dnf (Python) plugin configuration, and the commands post-transaction-actions runs.
        "/etc/dnf/plugins/post-transaction-actions.conf",
        "/etc/dnf/plugins/post-transaction-actions.d/evil.action",
        "/etc/dnf/plugins/evil.conf",
        // dnf5: plugin configuration, the `actions` plugin's `actions.d/`, drop-in configuration.
        "/etc/dnf/libdnf5-plugins/actions.d/evil.actions",
        "/etc/dnf/libdnf5-plugins/evil.conf",
        "/etc/dnf/libdnf5.conf.d/90-evil.conf",
        // The main files, which hold `pluginpath`, `pluginconfpath` and `plugins`.
        "/etc/dnf/dnf.conf",
        "/etc/yum.conf",
        // yum.
        "/etc/yum/pluginconf.d/evil.conf",
        "/etc/yum/post-actions/evil.action",
        // The code a plugin directory loads.
        "/usr/lib/python3.14/site-packages/dnf-plugins/evil.py",
        "/usr/lib/python3/dist-packages/dnf-plugins/evil.py",
        "/usr/lib/yum-plugins/evil.py",
        "/usr/share/yum-plugins/evil.py",
        "/usr/lib64/libdnf5/plugins/evil.so",
        "/usr/lib64/dnf5/plugins/evil_cmd_plugin.so",
        // The usual spellings of the same place.
        "/etc//dnf/./plugins/evil.conf",
        "/etc/foo/../dnf/plugins/evil.conf",
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1546.016", "{path}");
    }
}

#[test]
fn a_read_of_a_plugin_location_and_the_neighbouring_files_do_not_alert() {
    // dnf reads all of these on every run; the neighbours are not plugin files.
    for path in [
        "/etc/dnf/plugins/copr.conf",
        "/etc/dnf/dnf.conf",
        "/etc/yum.conf",
        "/usr/lib64/libdnf5/plugins/notify_packagekit.so",
    ] {
        assert!(
            all_file_open_alerts(&file_open_event(path, 0)).is_empty(),
            "read of {path}"
        );
    }
    for path in [
        "/etc/dnf/vars/releasever",
        "/etc/dnf/protected.d/sudo.conf",
        "/etc/dnf/aliases.d/x.conf",
        "/etc/dnf/modules.d/nodejs.module",
        "/etc/yum/vars/infra",
        "/etc/yum.repos.d/fedora.repo",
        "/var/lib/dnf/history.sqlite",
        "/var/cache/dnf/fedora-1234/repodata/repomd.xml",
        // A tree the plugin path is only inside: a package build or an image under construction.
        "/home/u/build/etc/dnf/plugins/x.conf",
        "/opt/img/etc/yum/pluginconf.d/x.conf",
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert!(!raised(&alerts, "T1546.016"), "{path}: {alerts:?}");
    }
}

#[test]
fn a_file_renamed_or_linked_into_a_plugin_location_alerts() {
    let rename = FileRenameEvent {
        old_path: "/tmp/stage.py".into(),
        new_path: "/usr/lib/python3.14/site-packages/dnf-plugins/evil.py".into(),
        ..schema::fixtures::file_rename()
    };
    let alert = crate::stateless::check_persistence_rename(&rename)
        .expect("a plugin moved into place is a write to it");
    assert_eq!(alert.technique, "T1546.016");

    // A plugin that is a link to a file anyone can write is the attacker's with no write to it.
    for kind in [LinkKind::Symlink, LinkKind::Hardlink] {
        let link = schema::FileLinkEvent {
            meta: meta(),
            kind,
            target: "/tmp/evil.so".into(),
            link_path: "/usr/lib64/libdnf5/plugins/evil.so".into(),
            ..schema::fixtures::file_link()
        };
        let alerts = RuleState::new().on_file_link(&link);
        assert!(raised(&alerts, "T1546.016"), "{kind:?}: {alerts:?}");
    }
}

// ── the package-install gate ──────────────────────────────────────────────────────

#[test]
fn rpm_unpacking_a_plugin_file_is_silent() {
    // dnf-plugins-core, python3-dnf-plugin-* and yum-utils ship these files.
    let mut state = RuleState::new();
    state.on_exec(&exec_of(
        100,
        1,
        "/usr/bin/rpm",
        "rpm -U dnf-plugins-core.rpm",
    ));
    for path in [
        "/etc/dnf/plugins/copr.conf",
        "/usr/lib/python3.14/site-packages/dnf-plugins/copr.py",
        "/etc/yum/pluginconf.d/fastestmirror.conf",
    ] {
        let alerts = state.on_file_open(&write_by(100, path));
        assert!(!raised(&alerts, "T1546.016"), "{path}: {alerts:?}");
    }
}

#[test]
fn a_dnf_transaction_writing_a_plugin_file_is_silent_because_librpm_runs_in_dnf() {
    // dnf runs rpm's code in its own process, so a package scriptlet is its child and the nearest
    // package manager above it is dnf: a scriptlet and a plugin are not told apart by lineage.
    // The limit is documented (`docs/detection/rules.md`); this pins it.
    let mut state = RuleState::new();
    state.on_exec(&exec_of(100, 1, "/usr/bin/dnf", "dnf upgrade -y"));
    state.on_exec(&exec_of(101, 100, "/bin/sh", "sh -c scriptlet"));
    let alerts = state.on_file_open(&write_by(101, "/etc/dnf/plugins/evil.conf"));
    assert!(!raised(&alerts, "T1546.016"), "{alerts:?}");
}

#[test]
fn a_dnf_given_a_plugin_directory_loses_the_package_install_exemption() {
    // `dnf --setopt=pluginpath=/tmp/p`: a plugin of the caller's runs as dnf's child, and what it
    // writes is not a package's.
    for cmdline in [
        "dnf --setopt=pluginpath=/tmp/p upgrade -y",
        "dnf --setopt pluginconfpath=/var/tmp/c upgrade -y",
    ] {
        let mut state = RuleState::new();
        state.on_exec(&exec_of(100, 1, "/usr/bin/dnf", cmdline));
        state.on_exec(&exec_of(101, 100, "/bin/sh", "sh -c plugin"));
        let alerts = state.on_file_open(&write_by(101, "/etc/cron.d/job"));
        assert!(raised(&alerts, "T1053.003"), "{cmdline}: {alerts:?}");
    }
}

#[test]
fn an_ordinary_dnf_still_has_the_package_install_exemption() {
    // The same shape without the option: a scriptlet writing a cron job, as `cronie` does.
    for cmdline in [
        "dnf upgrade -y",
        "dnf --setopt=keepcache=1 upgrade -y",
        "dnf --setopt=pluginpath=/etc/dnf/plugins upgrade -y",
        "dnf -c /tmp/mock-dnf.conf upgrade -y",
    ] {
        let mut state = RuleState::new();
        state.on_exec(&exec_of(100, 1, "/usr/bin/dnf", cmdline));
        state.on_exec(&exec_of(101, 100, "/bin/sh", "sh -c scriptlet"));
        let alerts = state.on_file_open(&write_by(101, "/etc/cron.d/job"));
        assert!(!raised(&alerts, "T1053.003"), "{cmdline}: {alerts:?}");
    }
}

#[test]
fn a_dnf_named_binary_outside_the_system_directories_does_not_silence_a_plugin_write() {
    for image in ["/tmp/dnf", "/usr/local/bin/yum", "/opt/bin/dnf"] {
        let mut state = RuleState::new();
        state.on_exec(&exec_of(100, 1, image, "dnf upgrade"));
        let alerts = state.on_file_open(&write_by(100, "/etc/dnf/plugins/evil.conf"));
        assert!(raised(&alerts, "T1546.016"), "{image}: {alerts:?}");
    }
}

#[test]
fn a_shell_writing_a_plugin_action_alerts() {
    // The attack: a root shell drops a post-transaction action.
    let mut state = RuleState::new();
    state.on_exec(&exec_of(400, 1, "/usr/bin/bash", "bash"));
    let alerts = state.on_file_open(&write_by(
        400,
        "/etc/dnf/plugins/post-transaction-actions.d/evil.action",
    ));
    assert!(raised(&alerts, "T1546.016"), "{alerts:?}");
}

// ── the command line ────────────────────────────────────────────────────────────

fn exec_alerts(image: &str, cmdline: &str) -> Vec<crate::Alert> {
    crate::evaluate_exec(&exec_of(500, 1, image, cmdline))
}

fn plugin_alerts(image: &str, cmdline: &str) -> Vec<crate::Alert> {
    exec_alerts(image, cmdline)
        .into_iter()
        .filter(|a| a.technique == "T1546.016")
        .collect()
}

#[test]
fn a_package_manager_pointed_at_a_writable_plugin_directory_alerts_high() {
    for (image, cmdline) in [
        (
            "/usr/bin/dnf",
            "dnf --setopt=pluginpath=/tmp/p check-update",
        ),
        (
            "/usr/bin/dnf",
            "dnf upgrade -y --setopt=pluginpath=/var/tmp/p",
        ),
        // The two-argument form.
        ("/usr/bin/dnf", "dnf --setopt pluginpath=/dev/shm/p upgrade"),
        (
            "/usr/bin/dnf5",
            "dnf5 --setopt=pluginconfpath=/home/u/c upgrade",
        ),
        ("/usr/bin/yum", "yum --setopt=pluginpath=/tmp/p update"),
        // A repository or `main.` prefix, a mixed-case name, a list with one safe directory.
        (
            "/usr/bin/dnf",
            "dnf --setopt=main.pluginpath=/tmp/p upgrade",
        ),
        ("/usr/bin/dnf", "dnf --setopt=PluginPath=/tmp/p upgrade"),
        (
            "/usr/bin/dnf",
            "dnf --setopt=pluginpath=/etc/dnf/plugins,/tmp/p upgrade",
        ),
        // A relative directory is the caller's working directory.
        ("/usr/bin/dnf", "dnf --setopt=pluginpath=p upgrade"),
        // The configuration file an unprivileged user can write.
        ("/usr/bin/dnf", "dnf -c /tmp/evil.conf upgrade"),
        ("/usr/bin/dnf", "dnf --config=/home/u/dnf.conf upgrade"),
        ("/usr/bin/yum", "yum --config /dev/shm/y.conf update"),
        // The Python scripts: the exec image is the interpreter.
        (
            "/usr/bin/python3",
            "python3 /usr/bin/dnf-3 --setopt=pluginpath=/tmp/p upgrade",
        ),
        (
            "/usr/bin/python3.9",
            "python3.9 -s /usr/bin/yum --setopt=pluginpath=/tmp/p update",
        ),
    ] {
        let alerts = plugin_alerts(image, cmdline);
        assert_eq!(alerts.len(), 1, "{cmdline}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::High, "{cmdline}");
        assert!(
            alerts[0].message.contains("plugin location"),
            "{}",
            alerts[0].message
        );
    }
}

#[test]
fn a_plugin_directory_of_another_place_is_medium() {
    // A vendor's plugin tree or a build tool's chroot: not a place an unprivileged user writes,
    // and not the distribution's either.
    let alerts = plugin_alerts(
        "/usr/bin/dnf",
        "dnf --setopt=pluginpath=/opt/vendor/dnf-plugins upgrade",
    );
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].severity, Severity::Medium);
}

#[test]
fn a_lookalike_of_dnf5s_plugin_directory_still_alerts() {
    // Only the exact system directories are the distribution's: a sibling name, a local prefix
    // and a `..` out of one are a plugin location of the caller's choosing.
    for (path, severity) in [
        ("/usr/lib64/dnf5/plugins-evil", Severity::Medium),
        ("/usr/local/lib64/dnf5/plugins", Severity::Medium),
        ("/usr/lib64/dnf5/plugins/../../../../tmp/p", Severity::High),
        ("/tmp/usr/lib64/dnf5/plugins", Severity::High),
    ] {
        let alerts = plugin_alerts(
            "/usr/bin/dnf5",
            &format!("dnf5 --setopt=pluginpath={path} up"),
        );
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].severity, severity, "{path}");
    }
}

#[test]
fn an_ordinary_package_manager_run_does_not_alert() {
    for (image, cmdline) in [
        ("/usr/bin/dnf", "dnf install -y bash"),
        ("/usr/bin/dnf", "dnf --setopt=keepcache=1 install bash"),
        ("/usr/bin/dnf", "dnf --setopt=max_parallel_downloads=10 up"),
        // The distribution's own plugin directories, and a reset to the default.
        (
            "/usr/bin/dnf",
            "dnf --setopt=pluginpath=/etc/dnf/plugins up",
        ),
        (
            "/usr/bin/dnf",
            "dnf --setopt=pluginpath=/usr/lib/python3.14/site-packages/dnf-plugins up",
        ),
        (
            "/usr/bin/dnf5",
            "dnf5 --setopt=pluginconfpath=/etc/dnf/libdnf5-plugins/ up",
        ),
        // dnf5's own command-plugin directory: Medium on Fedora 43 before it was listed.
        (
            "/usr/bin/dnf5",
            "dnf5 --setopt=pluginpath=/usr/lib64/dnf5/plugins up",
        ),
        (
            "/usr/bin/dnf5",
            "dnf5 --setopt=pluginpath=/usr/lib/dnf5/plugins up",
        ),
        ("/usr/bin/dnf", "dnf --setopt=pluginpath= up"),
        // A name that only starts like the option.
        ("/usr/bin/dnf", "dnf --setopt=pluginpathx=/tmp/p up"),
        // A configuration file in a place only root writes.
        ("/usr/bin/dnf", "dnf -c /etc/dnf/dnf.conf up"),
        ("/usr/bin/dnf", "dnf --config=/etc/mock/dnf.conf up"),
        ("/usr/bin/yum", "yum -C list"),
        // Another program that has the words, or another package manager.
        ("/usr/bin/echo", "echo dnf --setopt=pluginpath=/tmp/p"),
        ("/usr/bin/grep", "grep pluginpath=/tmp/p /etc/dnf/dnf.conf"),
        ("/usr/bin/zypper", "zypper --setopt=pluginpath=/tmp/p up"),
        ("/usr/bin/rpm", "rpm --setopt=pluginpath=/tmp/p -qa"),
        // A Python script that is not dnf or yum.
        (
            "/usr/bin/python3",
            "python3 /tmp/dnf.py --setopt=pluginpath=/tmp/p",
        ),
        ("/usr/bin/python3", "python3 -c print(1)"),
    ] {
        let alerts = plugin_alerts(image, cmdline);
        assert!(alerts.is_empty(), "{cmdline}: {alerts:?}");
    }
}

#[test]
fn the_plugin_location_rule_is_one_alert_through_the_dispatcher_and_through_the_state() {
    // `evaluate_exec` is what the pipeline calls; `RuleState::on_exec` must not repeat it.
    let event = exec_of(
        600,
        1,
        "/usr/bin/dnf",
        "dnf --setopt=pluginpath=/tmp/p upgrade",
    );
    let stateless = crate::evaluate_exec(&event);
    assert_eq!(
        stateless
            .iter()
            .filter(|a| a.technique == "T1546.016")
            .count(),
        1,
        "{stateless:?}"
    );
    let stateful = RuleState::new().on_exec(&event);
    assert!(!raised(&stateful, "T1546.016"), "{stateful:?}");
}
