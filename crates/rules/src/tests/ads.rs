//! T1564.004 — Hide Artifacts: NTFS File Attributes. A write-intent open on an
//! alternate data stream (#136 ADS slice 1).

use schema::{EventMeta, FileOpenEvent, O_CREAT, O_WRONLY, User};

use crate::check_alternate_data_stream_write;

fn open(path: &str, flags: u32) -> FileOpenEvent {
    let mut event = FileOpenEvent {
        path: path.into(),
        flags,
        ..schema::fixtures::file_open()
    };
    event.meta.user = User::Windows {
        sid: "S-1-5-21-0-0-0-1000".into(),
        integrity_level: None,
    };
    event
}

/// A write-intent open by the `LocalSystem` account (`S-1-5-18`), as the sensor reports
/// Defender's token.
fn system_open(path: &str) -> FileOpenEvent {
    let mut event = open(path, O_WRONLY | O_CREAT);
    event.meta.user = User::Windows {
        sid: "S-1-5-18".into(),
        integrity_level: Some(0x4000),
    };
    event
}

fn unix_open(path: &str, flags: u32) -> FileOpenEvent {
    FileOpenEvent {
        meta: EventMeta {
            user: User::Unix {
                uid: 1000,
                gid: 1000,
            },
            ..schema::fixtures::file_open().meta
        },
        path: path.into(),
        flags,
    }
}

#[test]
fn writing_a_named_stream_alerts() {
    let alert = check_alternate_data_stream_write(&open(r"C:\Users\u\notes.txt:hidden", O_WRONLY))
        .expect("named stream write should alert");
    assert_eq!(alert.technique, "T1564.004");
    assert_eq!(alert.severity, schema::detection::Severity::Medium);
    assert!(alert.message.contains("\"hidden\""), "{}", alert.message);
    assert!(alert.message.contains("notes.txt"), "{}", alert.message);
}

#[test]
fn creating_a_named_stream_alerts() {
    assert!(
        check_alternate_data_stream_write(&open(
            r"C:\ProgramData\svc.dat:payload",
            O_WRONLY | O_CREAT
        ))
        .is_some()
    );
}

#[test]
fn a_zone_identifier_write_does_not_alert() {
    // Every browser/mail client/Explorer marks a download this way — #365/#439
    // already track this stream specifically; it is not a new signal here.
    assert!(
        check_alternate_data_stream_write(&open(
            r"C:\Users\u\Downloads\invoice.exe:Zone.Identifier",
            O_WRONLY | O_CREAT,
        ))
        .is_none()
    );
}

#[test]
fn the_zone_identifier_exclusion_is_case_insensitive_and_ignores_the_type_tag() {
    assert!(
        check_alternate_data_stream_write(&open(
            r"c:\users\u\downloads\invoice.exe:zone.identifier:$DATA",
            O_WRONLY,
        ))
        .is_none()
    );
}

#[test]
fn a_defender_wof_compressed_cache_write_does_not_alert() {
    // benign-edge-update-check: MsMpEng.exe (LocalSystem) materializes its signature cache as
    // a WofCompressedData stream, ~10 writes per definition update — the Windows Overlay
    // Filter's transparent compression, not a hidden payload.
    assert!(
        check_alternate_data_stream_write(&system_open(
            r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\mpcache-ab12cd.bin.01:WofCompressedData",
        ))
        .is_none()
    );
}

#[test]
fn the_wof_exclusion_is_case_insensitive_and_ignores_the_type_tag() {
    assert!(
        check_alternate_data_stream_write(&system_open(
            r"C:\ProgramData\cache.bin:wofcompresseddata:$DATA",
        ))
        .is_none()
    );
}

#[test]
fn a_wof_stream_written_by_a_non_system_user_still_alerts() {
    // Anti-spoof: the stream name alone is not evidence — a payload hiding in a
    // `:WofCompressedData` stream as an ordinary (or even administrator) user, not
    // LocalSystem, must still fire. `open` is an interactive-user token.
    let alert = check_alternate_data_stream_write(&open(
        r"C:\Users\u\invoice.pdf:WofCompressedData",
        O_WRONLY | O_CREAT,
    ))
    .expect("a non-SYSTEM WofCompressedData write must alert");
    assert_eq!(alert.technique, "T1564.004");
}

#[test]
fn a_system_payload_in_an_evil_stream_still_alerts() {
    // The exclusion is scoped to the WofCompressedData stream name: LocalSystem writing a
    // genuinely hidden `:evil` stream is still the T1564.004 signal.
    let alert = check_alternate_data_stream_write(&system_open(r"C:\Windows\Temp\host.exe:evil"))
        .expect("a SYSTEM write to a non-WOF named stream must alert");
    assert!(alert.message.contains("\"evil\""), "{}", alert.message);
}

#[test]
fn a_unix_colon_in_a_file_name_does_not_alert() {
    // A colon is ordinary in a Linux/macOS file name (a timestamp, a log
    // name) and must not be read as an NTFS stream on a host that has none
    // (#943 review).
    for path in [
        "/tmp/backup-2026-10-21T10:30:00.tar.gz",
        "/tmp/build:cache",
        "/var/log/app:error.log",
    ] {
        assert!(
            check_alternate_data_stream_write(&unix_open(path, O_WRONLY | O_CREAT)).is_none(),
            "{path}"
        );
    }
}

#[test]
fn the_files_own_unnamed_stream_opened_explicitly_does_not_alert() {
    // `file.txt::$DATA` names the file's own default stream, not a hidden
    // one — the colon here is a type-tag separator with an empty stream
    // name, not a real stream (#943 review).
    assert!(
        check_alternate_data_stream_write(&open(r"C:\Temp\file.txt::$DATA", O_WRONLY)).is_none()
    );
}

#[test]
fn a_plain_file_write_does_not_alert() {
    assert!(check_alternate_data_stream_write(&open(r"C:\Temp\plain.txt", O_WRONLY)).is_none());
}

#[test]
fn a_read_only_open_does_not_alert_even_with_a_stream_path() {
    // The sensor itself never emits a read-only open as a `FileOpenEvent`
    // (`flags == 0` is filtered before dispatch), but the check stays correct
    // on its own in case a future caller ever passes one through directly.
    assert!(check_alternate_data_stream_write(&open(r"C:\Temp\f.txt:odd", 0)).is_none());
}

#[test]
fn a_bare_stream_with_no_base_name_does_not_alert() {
    // Same malformed shapes `motw_removal` already treats as not a real stream.
    for path in [
        r":odd".to_string(),
        r"C:\Users\u\Downloads\:odd".to_string(),
    ] {
        assert!(
            check_alternate_data_stream_write(&open(&path, O_WRONLY)).is_none(),
            "{path}"
        );
    }
}

#[test]
fn a_trailing_colon_with_nothing_after_it_does_not_alert() {
    assert!(check_alternate_data_stream_write(&open(r"C:\Temp\f.txt:", O_WRONLY)).is_none());
}

#[test]
fn the_drive_letter_colon_alone_is_not_a_stream() {
    assert!(check_alternate_data_stream_write(&open(r"C:\Temp\plain.txt", O_WRONLY)).is_none());
}
