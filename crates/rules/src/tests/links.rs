//! Links as a way around the path rules (schema v76): `symlink(2)`, `link(2)` and the `*at` forms.
//! A read or a write through a link names the link and not the file, so the creation of the link
//! is where the rules look.

use schema::{FileLinkEvent, LinkKind};

use super::*;
use crate::evaluate_file_link;

fn link(kind: LinkKind, target: &str, link_path: &str) -> FileLinkEvent {
    FileLinkEvent {
        meta: meta(),
        kind,
        target: target.into(),
        link_path: link_path.into(),
        ..schema::fixtures::file_link()
    }
}

fn symlink(target: &str, link_path: &str) -> FileLinkEvent {
    link(LinkKind::Symlink, target, link_path)
}

fn hardlink(target: &str, link_path: &str) -> FileLinkEvent {
    link(LinkKind::Hardlink, target, link_path)
}

fn from_image(mut event: FileLinkEvent, image: &str) -> FileLinkEvent {
    event.executable_path = Some(image.into());
    event
}

fn techniques(alerts: &[crate::Alert]) -> Vec<&'static str> {
    alerts.iter().map(|a| a.technique).collect()
}

// ── a link to a credential file ────────────────────────────────────────────

#[test]
fn a_symlink_in_tmp_to_the_shadow_file_alerts_high() {
    let alerts = evaluate_file_link(&symlink("/etc/shadow", "/tmp/.x"));
    assert_eq!(techniques(&alerts), ["T1003.008"]);
    assert_eq!(alerts[0].severity, schema::detection::Severity::High);
    assert!(alerts[0].message.contains("/tmp/.x") && alerts[0].message.contains("/etc/shadow"));
}

#[test]
fn every_staging_and_web_directory_makes_a_credential_link_high() {
    for place in [
        "/tmp/l",
        "/var/tmp/l",
        "/dev/shm/l",
        "/var/www/html/l",
        "/srv/l",
    ] {
        let alerts = evaluate_file_link(&symlink("/etc/shadow", place));
        assert_eq!(
            alerts[0].severity,
            schema::detection::Severity::High,
            "{place}"
        );
    }
}

#[test]
fn a_hard_link_to_the_shadow_file_alerts_like_a_symlink() {
    let alerts = evaluate_file_link(&hardlink("/etc/shadow", "/var/tmp/s"));
    assert_eq!(techniques(&alerts), ["T1003.008"]);
    assert!(alerts[0].message.contains("hard link"));
}

#[test]
fn the_shadow_file_is_reported_wherever_the_link_is_but_medium_away_from_staging() {
    let alerts = evaluate_file_link(&symlink("/etc/shadow", "/home/u/notes"));
    assert_eq!(techniques(&alerts), ["T1003.008"]);
    assert_eq!(alerts[0].severity, schema::detection::Severity::Medium);
}

#[test]
fn a_relative_symlink_target_is_read_from_the_links_own_directory() {
    // `/tmp/a/link` → `../../etc/shadow` is `/etc/shadow`, whatever the creator's cwd was.
    let alerts = evaluate_file_link(&symlink("../../etc/shadow", "/tmp/a/link"));
    assert_eq!(techniques(&alerts), ["T1003.008"]);
}

#[test]
fn a_dotdot_that_stays_inside_a_staging_tree_does_not_reach_the_shadow_file() {
    let alerts = evaluate_file_link(&symlink("../shadow", "/tmp/a/link"));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn a_proc_root_alias_is_read_as_the_file_it_reaches() {
    let alerts = evaluate_file_link(&symlink("/proc/self/root/etc/shadow", "/tmp/l"));
    assert_eq!(techniques(&alerts), ["T1003.008"]);
}

#[test]
fn the_backup_the_account_tools_keep_is_not_a_credential_link() {
    assert!(evaluate_file_link(&hardlink("/etc/shadow", "/etc/shadow-")).is_empty());
    assert!(evaluate_file_link(&hardlink("/etc/gshadow", "/etc/gshadow-")).is_empty());
}

#[test]
fn a_link_to_a_file_that_is_not_a_credential_is_not_reported() {
    assert!(evaluate_file_link(&symlink("/etc/hosts", "/tmp/h")).is_empty());
    assert!(evaluate_file_link(&symlink("/etc/shadow.lock", "/tmp/h")).is_empty());
    assert!(evaluate_file_link(&symlink("/usr/bin/python3", "/tmp/py")).is_empty());
}

#[test]
fn a_ssh_key_linked_into_tmp_alerts_with_the_key_technique() {
    let alerts = evaluate_file_link(&symlink("/home/u/.ssh/id_ed25519", "/tmp/k"));
    assert_eq!(techniques(&alerts), ["T1552.004"]);
}

#[test]
fn a_home_credential_link_away_from_staging_needs_a_creator_outside_the_system() {
    // `rsync --link-dest` and `cp -al` hard-link a whole home directory: from a system image,
    // away from staging, that is a backup.
    let backup = hardlink("/home/u/.aws/credentials", "/backup/u/.aws/credentials");
    let from_rsync = from_image(backup.clone(), "/usr/bin/rsync");
    assert!(evaluate_file_link(&from_rsync).is_empty());
    // The same link, from a binary run out of /tmp, is not.
    let from_dropper = from_image(backup.clone(), "/tmp/x");
    assert_eq!(
        techniques(&evaluate_file_link(&from_dropper)),
        ["T1552.001"]
    );
    // A creator the sensor could not resolve is no evidence.
    assert!(evaluate_file_link(&backup).is_empty());
}

#[test]
fn a_link_between_two_names_of_one_credential_kind_is_housekeeping() {
    let rotation = symlink("/home/u/.ssh/id_rsa", "/root/.ssh/id_ed25519");
    assert!(evaluate_file_link(&rotation).is_empty());
}

// ── the target as the alert shows it ───────────────────────────────────────

#[test]
fn an_unfolded_credential_target_is_shown_folded_with_the_written_form() {
    // The live test (Fedora 43, 2026-12-21) printed `/tmp/../etc/shadow`: the classification was
    // right, the message was not readable.
    for (target, written) in [
        ("/tmp/../etc/shadow", "/tmp/../etc/shadow"),
        ("../etc/shadow", "../etc/shadow"),
        ("/etc/./shadow", "/etc/./shadow"),
        ("/proc/self/root/etc/shadow", "/proc/self/root/etc/shadow"),
    ] {
        let alerts = evaluate_file_link(&symlink(target, "/tmp/l"));
        assert_eq!(techniques(&alerts), ["T1003.008"], "{target}");
        let message = &alerts[0].message;
        assert!(
            message.contains(&format!("(/etc/shadow (written as {written}))")),
            "{target}: {message}"
        );
        assert!(!message.contains("file (/tmp/"), "{target}: {message}");
    }
}

#[test]
fn a_target_already_folded_is_shown_once() {
    let alerts = evaluate_file_link(&symlink("/etc/shadow", "/tmp/l"));
    assert!(
        alerts[0].message.contains("credential file (/etc/shadow)"),
        "{}",
        alerts[0].message
    );
    assert!(
        !alerts[0].message.contains("written as"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn the_folded_target_is_shown_for_a_staging_link_and_a_link_into_persistence() {
    let staging = evaluate_file_link(&symlink("/etc/../etc/cron.d/job", "/tmp/job"));
    assert_eq!(techniques(&staging), ["T1053.003"]);
    assert!(
        staging[0]
            .message
            .contains("/etc/cron.d/job (written as /etc/../etc/cron.d/job)"),
        "{}",
        staging[0].message
    );
    let mut state = RuleState::new();
    let into = state.on_file_link(&symlink("/tmp/a/../payload", "/etc/cron.d/job"));
    assert_eq!(techniques(&into), ["T1053.003"]);
    assert!(
        into[0]
            .message
            .contains("-> /tmp/payload (written as /tmp/a/../payload)"),
        "{}",
        into[0].message
    );
}

// ── a staging link to a persistence file ───────────────────────────────────

#[test]
fn a_staging_link_to_a_cron_file_alerts_medium() {
    let alerts = evaluate_file_link(&symlink("/etc/cron.d/job", "/tmp/job"));
    assert_eq!(techniques(&alerts), ["T1053.003"]);
    assert_eq!(alerts[0].severity, schema::detection::Severity::Medium);
}

#[test]
fn a_staging_link_to_a_profile_or_authorized_keys_names_that_technique() {
    let profile = evaluate_file_link(&symlink("/root/.bashrc", "/var/tmp/rc"));
    assert_eq!(techniques(&profile), ["T1546.004"]);
    let keys = evaluate_file_link(&symlink("/root/.ssh/authorized_keys", "/dev/shm/k"));
    assert_eq!(techniques(&keys), ["T1098.004"]);
}

#[test]
fn a_staging_link_to_a_system_binary_is_what_every_virtualenv_does() {
    assert!(evaluate_file_link(&symlink("/usr/bin/python3", "/tmp/venv/bin/python")).is_empty());
    assert!(evaluate_file_link(&symlink("/bin/sh", "/tmp/sh")).is_empty());
}

#[test]
fn a_link_from_staging_to_staging_or_from_elsewhere_is_not_reported() {
    assert!(evaluate_file_link(&symlink("/tmp/x/.bashrc", "/tmp/y")).is_empty());
    assert!(evaluate_file_link(&symlink("/etc/cron.d/job", "/home/u/job")).is_empty());
}

#[test]
fn a_staging_initramfs_tree_with_systemd_subdirs_is_not_persistence_for_build_tree() {
    let mut state = RuleState::new();
    let dracut_path = "/var/tmp/dracut.7eOEWY/initramfs/usr/lib/systemd/system/sysinit.target.wants/systemd-journald.service";

    // Outside the initramfs build tree, the same path still alerts.
    let outside = symlink("../systemd-journald.service", dracut_path);
    assert_eq!(techniques(&state.on_file_link(&outside)), ["T1543.002"]);

    // Directory-symlink alias under /tmp (e.g. /tmp/r -> /root, then /tmp/r/.bashrc -> /tmp/rc)
    // must still alert.
    let alias = symlink("/tmp/rc", "/tmp/r/.bashrc");
    assert_eq!(techniques(&state.on_file_link(&alias)), ["T1546.004"]);

    // Inside a dracut build tree, symlinks into the initramfs staging dir are quiet.
    let mut dracut_exec = schema::ExecEvent {
        image_path: "/usr/bin/dracut".into(),
        cmdline: "dracut --force".into(),
        argv: vec!["dracut".into(), "--force".into()],
        parent_comm: Some("bash".into()),
        parent_image_path: Some("/usr/bin/bash".into()),
        ..schema::fixtures::exec()
    };
    dracut_exec.meta.pid = 500;
    dracut_exec.meta.ppid = 1;
    dracut_exec.meta.comm = "dracut".into();
    dracut_exec.meta.process_generation = Some(10);
    dracut_exec.meta.parent_process_generation = Some(1);
    state.on_exec(&dracut_exec);

    dracut_exec.meta.pid = 501;
    dracut_exec.meta.ppid = 500;
    dracut_exec.meta.comm = "dracut-install".into();
    dracut_exec.meta.process_generation = Some(11);
    dracut_exec.meta.parent_process_generation = Some(10);
    dracut_exec.image_path = "/usr/lib/dracut/dracut-install".into();
    dracut_exec.parent_image_path = Some("/usr/bin/dracut".into());
    state.on_exec(&dracut_exec);

    let mut inside = symlink("../systemd-journald.service", dracut_path);
    inside.meta.pid = 501;
    inside.meta.ppid = 500;
    inside.meta.process_generation = Some(11);
    inside.meta.parent_process_generation = Some(10);
    assert!(state.on_file_link(&inside).is_empty());
}

// ── a persistence location or a binary that is a link to a user's file ─────

#[test]
fn a_cron_file_that_links_to_tmp_alerts_high_once_the_package_gate_is_passed() {
    let mut state = RuleState::new();
    let alerts = state.on_file_link(&symlink("/tmp/payload", "/etc/cron.d/job"));
    assert_eq!(techniques(&alerts), ["T1053.003"]);
    assert_eq!(alerts[0].severity, schema::detection::Severity::High);
}

#[test]
fn a_hard_link_into_a_persistence_path_is_reported_like_a_symlink() {
    let mut state = RuleState::new();
    let alerts = state.on_file_link(&hardlink("/dev/shm/p", "/etc/ld.so.preload"));
    assert_eq!(techniques(&alerts), ["T1574.006"]);
}

#[test]
fn a_system_binary_replaced_by_a_link_to_tmp_is_t1554() {
    let mut state = RuleState::new();
    let alerts = state.on_file_link(&symlink("/tmp/evil-sudo", "/usr/bin/sudo"));
    assert_eq!(techniques(&alerts), ["T1554"]);
}

#[test]
fn a_unit_that_links_to_a_file_in_tmp_is_a_service_persistence() {
    let mut state = RuleState::new();
    let alerts = state.on_file_link(&symlink(
        "/tmp/evil.service",
        "/etc/systemd/system/evil.service",
    ));
    assert_eq!(techniques(&alerts), ["T1543.002"]);
}

#[test]
fn enabling_a_vendor_unit_is_not_persistence() {
    // `systemctl enable` makes exactly this link, on every install.
    let mut state = RuleState::new();
    let wants = symlink(
        "/usr/lib/systemd/system/cron.service",
        "/etc/systemd/system/multi-user.target.wants/cron.service",
    );
    assert!(state.on_file_link(&wants).is_empty());
    let relative = symlink(
        "../cron.service",
        "/etc/systemd/system/multi-user.target.wants/cron.service",
    );
    assert!(state.on_file_link(&relative).is_empty());
}

#[test]
fn an_alternatives_link_and_a_packages_own_binary_link_are_not_persistence() {
    let mut state = RuleState::new();
    assert!(
        state
            .on_file_link(&symlink("/etc/alternatives/editor", "/usr/bin/editor"))
            .is_empty()
    );
    assert!(
        state
            .on_file_link(&symlink("/opt/app/bin/app", "/usr/bin/app"))
            .is_empty()
    );
}

#[test]
fn a_dotfile_manager_linking_a_profile_to_its_repository_is_not_persistence() {
    let mut state = RuleState::new();
    let stow = symlink("/home/u/dotfiles/bashrc", "/home/u/.bashrc");
    assert!(state.on_file_link(&stow).is_empty());
    // ... but a profile that links to /tmp is one, whoever's home it is in.
    let hijack = symlink("/tmp/rc", "/home/u/.bashrc");
    assert_eq!(techniques(&state.on_file_link(&hijack)), ["T1546.004"]);
}

#[test]
fn a_system_persistence_path_that_links_into_a_home_directory_alerts() {
    let mut state = RuleState::new();
    let alerts = state.on_file_link(&symlink("/home/u/job", "/etc/cron.d/job"));
    assert_eq!(techniques(&alerts), ["T1053.003"]);
}

#[test]
fn a_link_under_an_unwatched_directory_is_not_a_persistence_link() {
    let mut state = RuleState::new();
    assert!(
        state
            .on_file_link(&symlink("/tmp/tool", "/usr/local/bin/tool"))
            .is_empty()
    );
}

#[test]
fn a_package_manager_and_its_maintainer_scripts_may_link_into_persistence_paths() {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: "/usr/bin/dpkg".into(),
        ..exec_event_full(100, 1, "dpkg", "", 0)
    });
    state.on_exec(&ExecEvent {
        image_path: "/usr/bin/bash".into(),
        ..exec_event_full(101, 100, "postinst", "", 0)
    });
    let mut event = symlink("/tmp/x", "/etc/cron.d/job");
    event.meta.pid = 101;
    event.meta.ppid = 100;
    assert!(state.on_file_link(&event).is_empty());
    // The same link from a writer outside any package manager is reported.
    let mut other = event.clone();
    other.meta.pid = 900;
    other.meta.ppid = 1;
    assert_eq!(techniques(&state.on_file_link(&other)), ["T1053.003"]);
}

#[test]
fn the_package_gate_does_not_hide_a_link_to_a_credential_file() {
    // The gate is for the persistence-path rule only: dpkg has no reason to link to a shadow file.
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: "/usr/bin/dpkg".into(),
        ..exec_event_full(100, 1, "dpkg", "", 0)
    });
    let mut event = symlink("/etc/shadow", "/tmp/s");
    event.meta.pid = 100;
    assert_eq!(techniques(&state.on_file_link(&event)), ["T1003.008"]);
}

#[test]
fn the_stateless_dispatcher_leaves_the_package_gated_rule_to_the_state() {
    // `evaluate_file_link` must never raise the persistence-path rule by itself: that would
    // bypass the package-manager gate for every caller that does not go through `RuleState`.
    assert!(evaluate_file_link(&symlink("/tmp/payload", "/etc/cron.d/job")).is_empty());
}

#[test]
fn a_relative_link_path_the_sensor_could_not_resolve_raises_nothing_by_guessing() {
    let mut state = RuleState::new();
    assert!(
        state
            .on_file_link(&symlink("/tmp/payload", "job"))
            .is_empty()
    );
    assert!(state.on_file_link(&symlink("../payload", "job")).is_empty());
    assert!(
        state
            .on_file_link(&hardlink("payload", "/etc/cron.d/job"))
            .is_empty()
    );
}
