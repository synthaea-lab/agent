//! T1553.005 — a file whose mark-of-the-web was removed (`FileDelete` of its
//! `:Zone.Identifier` stream: `Unblock-File`, `Remove-Item -Stream`) executed
//! within the window (#442).

use schema::{EventMeta, ExecEvent, FileDeleteEvent, FileQuarantineEvent, User};

use super::meta;
use crate::{RuleState, exclusions::QUARANTINE_EXEC_WINDOW_NS};

const DOWNLOAD: &str = r"C:\Users\u\Downloads\invoice.exe";

fn windows_meta(pid: u32, comm: &str, timestamp_ns: u64) -> EventMeta {
    EventMeta {
        pid,
        timestamp_ns,
        comm: comm.into(),
        user: User::Windows {
            sid: "S-1-5-21-0-0-0-1000".into(),
            integrity_level: None,
        },
        ..meta()
    }
}

fn delete(meta: EventMeta, path: &str) -> FileDeleteEvent {
    let mut event = schema::fixtures::file_delete();
    event.meta = meta;
    event.path = path.into();
    event
}

fn unblock(stream_path: &str, timestamp_ns: u64) -> FileDeleteEvent {
    delete(
        windows_meta(777, "powershell.exe", timestamp_ns),
        stream_path,
    )
}

fn run(image_path: &str, timestamp_ns: u64) -> ExecEvent {
    ExecEvent {
        meta: windows_meta(4242, "invoice.exe", timestamp_ns),
        image_path: image_path.into(),
        ..schema::fixtures::exec()
    }
}

fn stream(host: &str) -> String {
    format!("{host}:Zone.Identifier")
}

#[test]
fn executing_a_file_after_its_mark_was_removed_alerts() {
    let mut state = RuleState::new();
    assert!(
        state
            .on_file_delete(&unblock(&stream(DOWNLOAD), 0))
            .is_empty()
    );
    let alerts = state.on_exec(&run(DOWNLOAD, 30_000_000_000));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1553.005");
    assert_eq!(alerts[0].severity, schema::detection::Severity::High);
    let message = &alerts[0].message;
    assert!(
        message.contains("removed by pid=777 comm=powershell.exe"),
        "{message}"
    );
    assert!(message.contains("30.0s"), "{message}");
    assert!(message.contains("origin: unrecorded"), "{message}");
}

#[test]
fn removing_a_mark_alone_does_not_alert() {
    // `Unblock-File` over a downloaded module tree is routine.
    let mut state = RuleState::new();
    for i in 0..50 {
        let host = format!(r"C:\Users\u\Documents\WindowsPowerShell\Modules\M\f{i}.ps1");
        assert!(state.on_file_delete(&unblock(&stream(&host), i)).is_empty());
    }
}

#[test]
fn the_data_stream_type_suffix_and_case_are_ignored() {
    let mut state = RuleState::new();
    state.on_file_delete(&unblock(
        r"c:\users\u\downloads\INVOICE.EXE:zone.identifier:$DATA",
        0,
    ));
    assert_eq!(state.on_exec(&run(DOWNLOAD, 1)).len(), 1);
}

#[test]
fn the_origin_url_is_quoted_when_the_mark_was_seen() {
    let mut state = RuleState::new();
    state.on_file_quarantine(&FileQuarantineEvent {
        meta: windows_meta(10, "msedge.exe", 0),
        path: DOWNLOAD.into(),
        origin_url: Some("https://example.test/invoice.exe".into()),
        ..schema::fixtures::file_quarantine()
    });
    state.on_file_delete(&unblock(&stream(DOWNLOAD), 1));
    let exec = run(DOWNLOAD, 2);
    let alerts = state.on_exec(&exec);
    // Marked, then unmarked, then run: both techniques, one alert each. T1204.002
    // waits for the image's signature (#441); T1553.005 does not.
    let gated = state
        .on_exec_signature_gated(&exec)
        .map(crate::SignatureGatedAlert::unverified);
    assert_eq!(gated.map(|a| a.technique), Some("T1204.002"));
    let techniques: Vec<_> = alerts.iter().map(|a| a.technique).collect();
    assert_eq!(techniques, ["T1553.005"]);
    assert!(
        alerts[0]
            .message
            .contains("origin: https://example.test/invoice.exe")
    );
}

#[test]
fn exec_past_the_window_stays_silent() {
    let mut state = RuleState::new();
    state.on_file_delete(&unblock(&stream(DOWNLOAD), 0));
    assert!(
        state
            .on_exec(&run(DOWNLOAD, QUARANTINE_EXEC_WINDOW_NS + 1))
            .is_empty()
    );
}

#[test]
fn rerunning_the_unblocked_file_alerts_once() {
    let mut state = RuleState::new();
    state.on_file_delete(&unblock(&stream(DOWNLOAD), 0));
    assert_eq!(state.on_exec(&run(DOWNLOAD, 1)).len(), 1);
    assert!(state.on_exec(&run(DOWNLOAD, 2)).is_empty());
}

#[test]
fn deleting_the_file_itself_or_another_stream_is_not_a_mark_removal() {
    let mut state = RuleState::new();
    for path in [
        DOWNLOAD.to_string(),
        format!("{DOWNLOAD}:SmartScreen"),
        ":Zone.Identifier".to_string(),
        r"C:\Users\u\Downloads\:Zone.Identifier".to_string(),
    ] {
        state.on_file_delete(&unblock(&path, 0));
    }
    assert!(state.on_exec(&run(DOWNLOAD, 1)).is_empty());
}

#[test]
fn a_remover_whose_token_was_unreadable_still_counts() {
    // `cmd /c "powershell Unblock-File x.exe & x.exe"`: the unblocking
    // process is gone before the sensor reads its token.
    let mut state = RuleState::new();
    state.on_file_delete(&delete(
        EventMeta {
            pid: 778,
            timestamp_ns: 0,
            comm: "powershell.exe".into(),
            user: User::Unknown,
            ..meta()
        },
        &stream(DOWNLOAD),
    ));
    let alerts = state.on_exec(&run(DOWNLOAD, 1_000_000_000));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1553.005");
}

#[test]
fn a_unix_users_delete_named_like_a_windows_stream_is_ignored() {
    let mut state = RuleState::new();
    let unix = EventMeta {
        user: User::Unix {
            uid: 1000,
            gid: 1000,
        },
        ..meta()
    };
    state.on_file_delete(&delete(unix.clone(), &stream(DOWNLOAD)));
    assert!(
        state
            .on_exec(&ExecEvent {
                meta: unix,
                image_path: DOWNLOAD.into(),
                ..schema::fixtures::exec()
            })
            .is_empty()
    );
}

#[test]
fn a_unix_delete_named_like_a_stream_is_ignored() {
    let mut state = RuleState::new();
    state.on_file_delete(&delete(meta(), "/tmp/x:Zone.Identifier"));
    assert!(
        state
            .on_exec(&ExecEvent {
                meta: meta(),
                image_path: "/tmp/x".into(),
                ..schema::fixtures::exec()
            })
            .is_empty()
    );
}

// ── the stream renamed instead of deleted (the minifilter reports it, #136) ─────

fn rename_stream(old_path: &str, new_path: &str, timestamp_ns: u64) -> schema::FileRenameEvent {
    schema::FileRenameEvent {
        meta: EventMeta {
            // The minifilter knows the pid and nothing else.
            pid: 779,
            timestamp_ns,
            comm: String::new(),
            user: User::Unknown,
            ..meta()
        },
        old_path: old_path.into(),
        new_path: new_path.into(),
        exchange: false,
        executable_path: None,
    }
}

#[test]
fn executing_a_file_after_its_mark_stream_was_renamed_away_alerts() {
    let mut state = RuleState::new();
    state.on_file_rename(&rename_stream(
        &stream(DOWNLOAD),
        &format!("{DOWNLOAD}:hidden"),
        0,
    ));
    let alerts = state.on_exec(&run(DOWNLOAD, 30_000_000_000));
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].technique, "T1553.005");
    assert!(
        alerts[0].message.contains("removed by pid=779"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn a_stream_renamed_onto_another_file_still_strips_the_first_one() {
    let mut state = RuleState::new();
    state.on_file_rename(&rename_stream(
        &stream(DOWNLOAD),
        &stream(r"C:\Users\u\Downloads\other.exe"),
        0,
    ));
    assert_eq!(state.on_exec(&run(DOWNLOAD, 1)).len(), 1);
}

#[test]
fn a_stream_renamed_in_place_with_a_case_change_removed_nothing() {
    let mut state = RuleState::new();
    state.on_file_rename(&rename_stream(
        &stream(DOWNLOAD),
        &format!("{}:zone.identifier:$DATA", DOWNLOAD.to_uppercase()),
        0,
    ));
    assert!(state.on_exec(&run(DOWNLOAD, 1)).is_empty());
}

#[test]
fn renaming_a_file_or_another_stream_is_not_a_mark_removal() {
    let mut state = RuleState::new();
    state.on_file_rename(&rename_stream(
        DOWNLOAD,
        r"C:\Users\u\Downloads\renamed.exe",
        0,
    ));
    state.on_file_rename(&rename_stream(
        &format!("{DOWNLOAD}:hidden"),
        &format!("{DOWNLOAD}:other"),
        0,
    ));
    assert!(state.on_exec(&run(DOWNLOAD, 1)).is_empty());
}

#[test]
fn renaming_a_mark_stream_alone_does_not_alert_or_exceed_the_window() {
    let mut state = RuleState::new();
    let alerts = state.on_file_rename(&rename_stream(
        &stream(DOWNLOAD),
        &format!("{DOWNLOAD}:hidden"),
        0,
    ));
    assert!(alerts.is_empty(), "{alerts:?}");
    assert!(
        state
            .on_exec(&run(DOWNLOAD, QUARANTINE_EXEC_WINDOW_NS + 1))
            .is_empty()
    );
}

#[test]
fn a_unix_rename_named_like_a_stream_is_ignored() {
    let mut state = RuleState::new();
    let mut event = rename_stream("/tmp/x:Zone.Identifier", "/tmp/y", 0);
    event.meta.user = User::Unix {
        uid: 1000,
        gid: 1000,
    };
    state.on_file_rename(&event);
    assert!(
        state
            .on_exec(&ExecEvent {
                image_path: "/tmp/x".into(),
                ..schema::fixtures::exec()
            })
            .is_empty()
    );
}
