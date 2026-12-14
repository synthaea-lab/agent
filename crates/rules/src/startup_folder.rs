//! STARTUP-FOLDER (T1547.001), over the Windows file sensor's [`schema::FileOpenEvent`]: a file
//! created or overwritten directly in a Startup folder, the user's
//! (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`) or every user's
//! (`%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup`). Explorer opens every file
//! there at each logon (a shortcut, a script, a program), so a file dropped there runs at the
//! next logon with no registry write at all, and the per-user folder needs no elevation.
//!
//! Read from the path alone, case-insensitively, whatever the drive or prefix: only a file
//! directly in the folder, which is all Explorer starts. Two writes are not reported because
//! they start nothing: `desktop.ini`, the folder's own display settings, and a named stream
//! (`file:stream`), which Explorer never opens as the file (a hidden stream is T1564.004's).
//! No writer is left out, by image or by path, for the same reason as the registry autostart
//! locations ([`crate::registry_autostart`]): an installer that adds itself there does what an
//! attacker does, so it is reported and left to the analyst.
//!
//! A file moved into the folder from the same volume is a rename, which the Kernel-File
//! provider does not report: that form is not covered.

use schema::{FileOpenEvent, User, detection::Severity, has_write_intent};

use crate::Alert;

/// Named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const STARTUP_FOLDER_TECHNIQUE: &str = "T1547.001";

/// The folder's path below the profile or `ProgramData`, lowercase.
const STARTUP_FOLDER: &str = r"\microsoft\windows\start menu\programs\startup";

/// The folder's own display settings, which the shell reads and never starts.
const FOLDER_SETTINGS_FILE: &str = "desktop.ini";

/// A write-intent open of a file Explorer starts at logon: what STARTUP-FOLDER deduplicates
/// and reports.
pub(crate) struct StartupFolderWrite<'event> {
    event: &'event FileOpenEvent,
}

impl StartupFolderWrite<'_> {
    /// The written file, lowercase as NTFS compares names.
    pub(crate) fn deduplication_key(&self) -> String {
        self.event.path.to_ascii_lowercase()
    }

    /// The alert, before deduplication. `writer_image` is the writer's exec-time full image,
    /// when known.
    pub(crate) fn alert(&self, writer_image: Option<&str>) -> Alert {
        let event = self.event;
        Alert {
            technique: STARTUP_FOLDER_TECHNIQUE,
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={} image={}: wrote {} in a Startup folder, started at every logon",
                event.meta.pid,
                event.meta.comm,
                writer_image.unwrap_or("unknown"),
                event.path,
            ),
        }
    }
}

/// The Startup folder write `event` is, `None` when it writes nothing Explorer starts.
pub(crate) fn startup_folder_write(event: &FileOpenEvent) -> Option<StartupFolderWrite<'_>> {
    let on_windows = matches!(event.meta.user, User::Windows { .. });
    (on_windows && has_write_intent(event.flags) && is_started_at_logon(&event.path))
        .then_some(StartupFolderWrite { event })
}

/// Whether `path` names a file directly in a Startup folder that Explorer starts.
fn is_started_at_logon(path: &str) -> bool {
    let Some((folder, name)) = path.rsplit_once('\\') else {
        return false;
    };
    folder.to_ascii_lowercase().ends_with(STARTUP_FOLDER)
        && !name.is_empty()
        && !name.contains(':')
        && !name.eq_ignore_ascii_case(FOLDER_SETTINGS_FILE)
}
