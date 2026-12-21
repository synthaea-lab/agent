//! `FileLinkEvent` (schema v76): how a link's target is read, which is not the way a rename's
//! paths are: a symlink's target is relative to the link's own directory.

use schema::{EventMeta, FileLinkEvent, FileRenameEvent, LinkKind, User};

fn meta() -> EventMeta {
    EventMeta {
        pid: 1,
        ppid: 0,
        user: User::Unix { uid: 0, gid: 0 },
        timestamp_ns: 0,
        comm: "ln".into(),
        container: None,
        process_generation: None,
        parent_process_generation: None,
    }
}

fn link(kind: LinkKind, target: &str, link_path: &str) -> FileLinkEvent {
    FileLinkEvent {
        meta: meta(),
        kind,
        target: target.into(),
        link_path: link_path.into(),
        executable_path: None,
    }
}

#[test]
fn an_absolute_target_is_its_own_resolution() {
    for kind in [LinkKind::Symlink, LinkKind::Hardlink] {
        let e = link(kind, "/etc/shadow", "relative/name");
        assert_eq!(e.resolved_target().as_deref(), Some("/etc/shadow"));
    }
}

#[test]
fn a_relative_symlink_target_is_joined_to_the_directory_of_the_link() {
    let e = link(LinkKind::Symlink, "../cron.d/job", "/etc/cron.daily/job");
    assert_eq!(
        e.resolved_target().as_deref(),
        Some("/etc/cron.daily/../cron.d/job")
    );
    // A link at the root has the root as its directory.
    let at_root = link(LinkKind::Symlink, "etc/passwd", "/l");
    assert_eq!(at_root.resolved_target().as_deref(), Some("/etc/passwd"));
}

#[test]
fn a_relative_target_is_not_guessed_when_the_link_path_is_not_absolute() {
    // The sensor could not resolve the caller's directory: there is nothing to join to.
    assert_eq!(
        link(LinkKind::Symlink, "../x", "name").resolved_target(),
        None
    );
}

#[test]
fn a_relative_hard_link_target_is_relative_to_a_directory_the_event_does_not_carry() {
    assert_eq!(
        link(LinkKind::Hardlink, "payload", "/etc/cron.d/job").resolved_target(),
        None
    );
}

#[test]
fn an_empty_target_resolves_to_nothing() {
    assert_eq!(
        link(LinkKind::Symlink, "", "/tmp/l").resolved_target(),
        None
    );
}

#[test]
fn the_link_kind_serializes_as_a_word() {
    assert_eq!(
        serde_json::to_value(LinkKind::Symlink).unwrap(),
        serde_json::json!("symlink")
    );
    assert_eq!(
        serde_json::to_value(LinkKind::Hardlink).unwrap(),
        serde_json::json!("hardlink")
    );
}

#[test]
fn swapping_an_exchange_twice_is_the_original_paths_as_a_plain_rename() {
    let exchange = FileRenameEvent {
        meta: meta(),
        old_path: "/a".into(),
        new_path: "/b".into(),
        exchange: true,
        executable_path: None,
    };
    let back = exchange.swapped().swapped();
    assert_eq!(
        (back.old_path.as_str(), back.new_path.as_str()),
        ("/a", "/b")
    );
    assert!(!back.exchange, "a swapped view is an ordinary rename");
}
