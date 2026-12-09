//! Defense Evasion (TA0005): command lines not captured whole, hidden data streams,
//! raw volume access, masquerading, process injection.

use schema::{
    ExecEvent, FileOpenEvent, ProcessVmWriteEvent, RawVolumeOpenEvent, detection::Severity,
};

use crate::{Alert, has_write_intent};

/// Bytes of the kept command line quoted in a [`check_truncated_cmdline`] alert:
/// enough to recognise the interpreter and the shape of the padding, without
/// putting up to 32 KiB of attacker-chosen text into every alert message.
const TRUNCATED_CMDLINE_QUOTE_BYTES: usize = 256;

/// T1027.010 — Obfuscated Files or Information: Command Obfuscation, sub-case a
/// command line the sensor could not capture whole, so every content rule (the
/// `base64` decode, encoded `PowerShell`, the Sigma content) is blind to part of it.
/// Padding is attacker-controlled on both sides, so no fixed window (head, or head
/// and tail) can guarantee the payload is kept; the cut itself is the signal. Two
/// causes, graded and worded apart:
///
/// - **The bytes between the Linux probe's head and tail windows**
///   (`argv_omitted_bytes = Some(n > 0)`): any argument block over 4 KiB. **Low**. The
///   window was 1 KiB at first, sized on samples where at most 3 of 3,451 execs exceeded it;
///   a host that compiles exceeds it at every link (`collect2`, `ld`), so it grew to 4 KiB,
///   which no command line in those samples reached (the largest was 1,661 bytes).
/// - **Any other cut** (`argv_omitted_bytes = None`): the 32 KiB budget of #1112
///   (Alpine sample: p99.9 347 B, max 1,661 B, none over 4 KiB), or a sensor that
///   keeps a bounded number of arguments (macOS ES). **Medium**: none was benign in
///   that sample. The size of such a cut is not measured, so the message does not
///   claim one.
///
/// `cmdline_truncated == false` means "no cut seen", not "the whole command line
/// was seen": a process gone before its argv was read has an empty argv and no
/// flag (<https://github.com/synthaea-lab/agent/issues/48>), so this rule cannot see that case.
#[must_use]
pub(crate) fn check_truncated_cmdline(event: &ExecEvent) -> Option<Alert> {
    if !event.cmdline_truncated {
        return None;
    }
    let mut quote_end = event.cmdline.len().min(TRUNCATED_CMDLINE_QUOTE_BYTES);
    while !event.cmdline.is_char_boundary(quote_end) {
        quote_end -= 1;
    }
    let (severity, cause) = match event.argv_omitted_bytes {
        Some(omitted) if omitted > 0 => (
            Severity::Low,
            format!("{omitted} bytes between its head and its tail were not captured"),
        ),
        _ => (
            Severity::Medium,
            "it was cut at capture, by an amount the sensor did not measure".to_owned(),
        ),
    };
    Some(Alert {
        technique: "T1027.010",
        severity,
        message: format!(
            "pid={} comm={} image={}: command line not captured whole, {cause}; content \
             rules did not see all of it ({} bytes kept, {} args): {}",
            event.meta.pid,
            event.meta.comm,
            event.image_path,
            event.cmdline.len(),
            event.argv.len(),
            &event.cmdline[..quote_end],
        ),
    })
}

/// T1564.004 (#136, ADS slice 1) — Hide Artifacts: NTFS File Attributes. A
/// write-intent open on an NTFS alternate data stream: the final path
/// component carries a `:streamname` suffix, which only exists as a way to
/// attach a second, normally-invisible data fork to a file (`dir`/Explorer
/// show only the unnamed stream's size; the named one does not appear in a
/// directory listing). Malware uses this to stash a payload, a dropped tool,
/// or staged exfil data on a file that still looks ordinary.
///
/// Windows only: the colon-suffixed stream syntax is NTFS-specific. The
/// sensor already restricts `FileOpenEvent` to write-intent opens
/// ([`has_write_intent`]; a pure read never reaches this far), so every event
/// here already represents something being written into the stream, not
/// merely read back.
///
/// **The one documented, high-volume exception is `Zone.Identifier`**: every
/// browser, mail client, and Explorer's own "download from the internet"
/// marking writes one on nearly every downloaded file (`#365`/`#439`
/// already track this stream specifically for the mark-of-the-web). Excluding
/// it by name is the same evidence-gated-exclusion bar the rest of this crate
/// holds everything else to (`CLAUDE.md`) — it is the only stream name with
/// that evidence today. Other legitimate stream producers (backup tools,
/// some antivirus quarantine formats, older Office OLE property sets) are a
/// known, accepted gap until one is actually observed and named, the same
/// unbounded-tail trade-off the kill-gate design documents for `policy`'s interpreter
/// blocklist. Severity is Medium, not High, for the same reason: a named
/// stream alone is a weak, easily-legitimate signal without more context.
///
/// **The second named exception is `WofCompressedData`, gated on the writer's
/// token**: the Windows Overlay Filter keeps a transparently-compressed file's
/// bytes in that stream, and Defender's `MsMpEng.exe` materializes its signature
/// cache this way (`benign-edge-update-check`: ~10 writes per definition update).
/// Unlike `Zone.Identifier`, the stream name alone is not enough evidence — a
/// payload could name its hidden stream `WofCompressedData` — so it is excluded
/// only when the open is a `LocalSystem` one, the account WOF/system compression
/// runs under. The token is not name-spoofable, so a payload hiding in a
/// `:WofCompressedData` stream as any ordinary (even administrator) user still
/// alerts. Admin-initiated `compact.exe` WOF compression under a non-SYSTEM token
/// is the same accepted, not-yet-observed gap as the other stream producers.
/// `S-1-5-18`, the `LocalSystem` account: the identity Defender's `MsMpEng.exe` and the
/// system's own WOF compression run under. The sensor reads the real token SID, so this is
/// the writer's actual identity, not a claimed name.
fn is_local_system(user: &schema::User) -> bool {
    matches!(user, schema::User::Windows { sid, .. } if sid == "S-1-5-18")
}

/// The stream Explorer writes on the `xml_file (N).xml` files it creates in the user's
/// `%TEMP%` for a few minutes after each logon, two a minute (Windows 11 lab, build 26200: every
/// boot of 2026-12-07 to 2026-12-09, empty files, raising T1564.004 in whichever scenario ran
/// then). Excluded only on that whole shape, and only while the writer's image is unknown or
/// trusted ([`policy::name_exclusion_applies`]): Explorer starts before the agent, so its image
/// is usually unknown, but a renamed `explorer.exe` the agent saw start elsewhere still alerts.
fn is_explorer_post_logon_streamed_file_state(
    event: &FileOpenEvent,
    base: &str,
    stream: &str,
    writer_image: Option<&str>,
) -> bool {
    stream.eq_ignore_ascii_case("StreamedFileState")
        && event.meta.comm.eq_ignore_ascii_case("explorer.exe")
        && is_explorer_xml_file_name(base)
        && is_directly_in_a_user_temp_directory(&event.path)
        && policy::name_exclusion_applies(writer_image)
}

/// `xml_file.xml` or `xml_file (N).xml`, the names Explorer gives its post-logon files.
fn is_explorer_xml_file_name(base: &str) -> bool {
    let base = base.to_ascii_lowercase();
    base == "xml_file.xml"
        || base
            .strip_prefix("xml_file (")
            .and_then(|rest| rest.strip_suffix(").xml"))
            .is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            })
}

/// Whether `path`'s parent directory is a user's `...\AppData\Local\Temp`, not a subdirectory.
fn is_directly_in_a_user_temp_directory(path: &str) -> bool {
    path.rsplit_once('\\').is_some_and(|(parent, _)| {
        parent
            .to_ascii_lowercase()
            .ends_with(r"\appdata\local\temp")
    })
}

/// `writer_image` is the writer's exec-time full image, when the rules saw its exec.
#[must_use]
pub(crate) fn check_alternate_data_stream_write(
    event: &FileOpenEvent,
    writer_image: Option<&str>,
) -> Option<Alert> {
    // The colon-suffixed stream syntax is NTFS-specific; a colon is ordinary
    // in a Linux or macOS file name (a timestamp, a log name) and must not be
    // read as a stream there (#943 review).
    if !matches!(event.meta.user, schema::User::Windows { .. }) || !has_write_intent(event.flags) {
        return None;
    }
    let name = event.path.rsplit(['\\', '/']).next().unwrap_or("");
    // The drive-letter colon (`C:`) never appears after the last separator;
    // only a real stream suffix does. A bare `name:` with nothing after it,
    // or a name starting with `:` (no base file name), is not a real stream.
    let (base, rest) = name.split_once(':')?;
    if base.is_empty() || rest.is_empty() {
        return None;
    }
    // A type tag (`:$DATA`, `:$INDEX_ALLOCATION`, ...) can follow the stream
    // name; strip it the same way Windows's own `dir /r` output does.
    // `file.txt::$DATA` (an explicit, unremarkable open of the file's own
    // unnamed stream) leaves `stream` empty rather than a real name — not a
    // hidden stream, so it must not alert either (#943 review).
    let stream = rest.split_once(':').map_or(rest, |(stream, _tag)| stream);
    if stream.is_empty() || stream.eq_ignore_ascii_case("Zone.Identifier") {
        return None;
    }
    // The Windows Overlay Filter's compressed-bytes stream, excluded only when written as
    // LocalSystem — the account WOF/system compression (Defender's signature cache) runs
    // under. Keyed on the token, never the name, so a payload stashing data in a
    // `:WofCompressedData` stream as any other user still alerts. See the module doc.
    if stream.eq_ignore_ascii_case("WofCompressedData") && is_local_system(&event.meta.user) {
        return None;
    }
    if is_explorer_post_logon_streamed_file_state(event, base, stream, writer_image) {
        return None;
    }
    Some(Alert {
        technique: "T1564.004",
        severity: Severity::Medium,
        message: format!(
            "pid={} comm={}: wrote to alternate data stream {stream:?} of {base} — \
             data hidden outside the file's visible contents",
            event.meta.pid, event.meta.comm,
        ),
    })
}

/// T1006 — Direct Volume Access: mounted logical-volume open. This is requested
/// access, not proof of granted rights or subsequent raw I/O; the event carries no trusted image.
#[must_use]
pub fn evaluate_raw_volume_open(event: &RawVolumeOpenEvent) -> Vec<Alert> {
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_WRITE_EA: u32 = 0x0000_0010;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;
    const DELETE: u32 = 0x0001_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const READ_CAPABILITIES: u32 = 0xA000_0029; // FILE_READ_DATA/EA, FILE_EXECUTE, GENERIC_READ/EXECUTE
    // Every right that can modify the volume's data or its own protection, not just the
    // narrower "write data" case (#1007 review, SherlockOmss): a caller with WRITE_DAC or
    // WRITE_OWNER alone can reassign the volume's ACL/owner and grant itself write access
    // in a second step, and DELETE/FILE_WRITE_EA/FILE_WRITE_ATTRIBUTES are real tamper
    // capabilities a narrower mask would silently drop (e.g. `0x100` alone used to alert
    // on nothing).
    const WRITE_CAPABILITIES: u32 = FILE_WRITE_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_APPEND_DATA
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    let severity = if event.desired_access & (WRITE_CAPABILITIES | MAXIMUM_ALLOWED) != 0 {
        // MAXIMUM_ALLOWED resolves to whatever the caller's token grants; a caller able to
        // open a raw volume at all already needs an elevated privilege (SeBackupPrivilege or
        // administrator), so in practice this almost always includes write — bucketing it
        // with read-only understates it (#1007 review).
        Some(Severity::Medium)
    } else if event.desired_access & READ_CAPABILITIES != 0 {
        Some(Severity::Low)
    } else {
        None
    };
    severity
        .into_iter()
        .map(|severity| Alert {
            technique: "T1006",
            severity,
            message: format!(
                "pid={} comm={}: opened mounted volume {} with requested access {:#010x}",
                event.meta.pid, event.meta.comm, event.volume, event.desired_access,
            ),
        })
        .collect()
}

/// System-binary names an attacker impersonates, with the directory prefixes
/// the real binary lives under. Unix side (Linux + macOS — both checked, a
/// path matching either platform's legitimate home is fine; the *mismatch*
/// is the signal, not the platform).
///
/// The shells also list `/usr/sbin/` and `/sbin/`: on a merged-`/usr` system (Fedora 43) `/usr/sbin`
/// is a symlink to `/usr/bin`, and a `PATH` that lists it first, as root's usually does, execs
/// `/usr/sbin/sh`, the same file as `/usr/bin/sh` under the name it was called by (#305). The
/// image path the sensor reports is not resolved, so the prefix is all there is to compare. A
/// real, separate `/usr/sbin/sh` is accepted too; no distribution ships one, and writing there
/// takes root.
const MASQUERADE_UNIX: &[(&str, &[&str])] = &[
    (
        "bash",
        &[
            "/bin/",
            "/usr/bin/",
            "/usr/local/bin/",
            "/usr/sbin/",
            "/sbin/",
        ],
    ),
    ("sh", &["/bin/", "/usr/bin/", "/usr/sbin/", "/sbin/"]),
    ("zsh", &["/bin/", "/usr/bin/", "/usr/sbin/", "/sbin/"]),
    (
        "sshd",
        &[
            "/usr/sbin/",
            "/usr/libexec/",
            "/usr/lib/ssh/",
            "/usr/lib/openssh/",
        ],
    ),
    ("sudo", &["/usr/bin/", "/bin/"]),
    ("systemd", &["/usr/lib/systemd/", "/lib/systemd/"]),
    ("launchd", &["/sbin/"]),
    ("cron", &["/usr/sbin/", "/usr/bin/"]),
    ("login", &["/usr/bin/", "/bin/"]),
];

/// Windows side — compared case-insensitively (NTFS is), against lowercase
/// prefixes.
const MASQUERADE_WINDOWS: &[(&str, &[&str])] = &[
    (
        "svchost.exe",
        &["c:\\windows\\system32\\", "c:\\windows\\syswow64\\"],
    ),
    ("lsass.exe", &["c:\\windows\\system32\\"]),
    ("services.exe", &["c:\\windows\\system32\\"]),
    ("csrss.exe", &["c:\\windows\\system32\\"]),
    ("winlogon.exe", &["c:\\windows\\system32\\"]),
    ("smss.exe", &["c:\\windows\\system32\\"]),
    (
        "explorer.exe",
        &["c:\\windows\\", "c:\\windows\\syswow64\\"],
    ),
    (
        "powershell.exe",
        &[
            "c:\\windows\\system32\\windowspowershell\\",
            "c:\\windows\\syswow64\\windowspowershell\\",
        ],
    ),
    (
        "rundll32.exe",
        &["c:\\windows\\system32\\", "c:\\windows\\syswow64\\"],
    ),
];

/// T1036.005 — Masquerading: Match Legitimate Name or Location. A binary
/// *named* like a core system process executing from outside that binary's
/// legitimate directories (`svchost.exe` in a temp dir, `bash` in
/// `/tmp`). The name lists are deliberately short and high-value: every
/// entry is a binary attackers actually impersonate, and the allowed-prefix
/// sets are the platform's real install locations — no heuristics, so the
/// only false-positive surface is a user legitimately naming their own
/// binary `lsass.exe`, which is itself worth an alert.
///
/// Relative or truncated paths (the Linux `dfd` limitation
/// [`check_persistence_write`](super::check_persistence_write) documents) are
/// skipped, not guessed: a masquerade verdict needs the real absolute location.
#[must_use]
pub(crate) fn check_masquerading(event: &ExecEvent) -> Option<Alert> {
    let path = &event.image_path;
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    if name.is_empty() {
        return None;
    }

    let (matched, allowed): (&str, &[&str]) = if path.starts_with('/') {
        let entry = MASQUERADE_UNIX.iter().find(|(n, _)| *n == name)?;
        (entry.0, entry.1)
    } else {
        // Windows paths only — anything else (relative, dfd-truncated) is
        // skipped per the doc above.
        let lower_name = name.to_ascii_lowercase();
        let drive_absolute = path.as_bytes().get(1) == Some(&b':');
        if !drive_absolute {
            return None;
        }
        let entry = MASQUERADE_WINDOWS.iter().find(|(n, _)| *n == lower_name)?;
        (entry.0, entry.1)
    };

    let lower_path = path.to_ascii_lowercase();
    // `image_path` is the unresolved `bprm->filename`, so a prefix proves nothing
    // when the path can still climb out of it: `/usr/bin/../../tmp/x/sh` starts
    // with `/usr/bin/` and runs from `/tmp/x`. A `.` or `..` component means the
    // location is unproven, so the path is never treated as legitimate.
    let has_dot_component = lower_path
        .split(['/', '\\'])
        .any(|component| component == "." || component == "..");
    let legitimate =
        !has_dot_component && allowed.iter().any(|prefix| lower_path.starts_with(prefix));
    if legitimate {
        return None;
    }
    Some(Alert {
        technique: "T1036.005",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: system-binary name `{matched}` executing from outside its \
             legitimate location: {path}",
            event.meta.pid, event.meta.comm,
        ),
    })
}

/// T1036.006 — Masquerading: Space after Filename. An executable whose file name ends in a
/// whitespace character (`report.txt `, `invoice.pdf\u{a0}`): a file manager or a listing
/// shows the name as a document, while the kernel runs it as the program it is. No
/// distribution or toolchain ships a program named that way, so the name alone is the signal.
///
/// Whitespace is Unicode's (`char::is_whitespace`): the no-break and typographic spaces hide
/// as well as an ASCII space. A zero-width character (U+200B, U+FEFF) is not whitespace and is
/// not caught here. Windows strips trailing spaces from Win32 paths, so this is a Unix-side
/// signal in practice.
#[must_use]
pub(crate) fn check_space_after_filename(event: &ExecEvent) -> Option<Alert> {
    let path = &event.image_path;
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    let last = name.chars().next_back()?;
    if !last.is_whitespace() || name.trim().is_empty() {
        return None;
    }
    Some(Alert {
        technique: "T1036.006",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: program whose file name ends in whitespace ({}): {path:?}",
            event.meta.pid,
            event.meta.comm,
            last.escape_unicode(),
        ),
    })
}

/// T1055 — Process Injection: `process_vm_writev(2)` into another process. One call copies
/// a whole buffer into the target's address space, with no attach and no stop, so the
/// ptrace rule ([`crate::RuleState::on_ptrace`]) never sees it: it is the write half of
/// shellcode injection on Linux. The kernel applies the ptrace access check (Yama
/// included), so outside an injector only a debugger, a checkpointer or an MPI runtime
/// sharing buffers between its own ranks calls it on another process; none of those runs
/// on a monitored server unnoticed.
///
/// The sensor reports the call at syscall entry, before the kernel decides, so a refused
/// attempt alerts too, as for ptrace. A process writing into itself is not injection.
#[must_use]
pub fn evaluate_process_vm_write(event: &ProcessVmWriteEvent) -> Vec<Alert> {
    if event.target_pid == event.meta.pid {
        return Vec::new();
    }
    vec![Alert {
        technique: "T1055",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: process_vm_writev into the memory of pid={}, {} region(s), the first {} bytes",
            event.meta.pid,
            event.meta.comm,
            event.target_pid,
            event.remote_iov_count,
            event.remote_iov_len,
        ),
    }]
}
