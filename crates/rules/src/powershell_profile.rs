//! POWERSHELL-PROFILE (T1546.013), over the Windows file sensor's [`schema::FileOpenEvent`]: a
//! write to a PowerShell profile, the script every PowerShell session started without
//! `-NoProfile` runs before its first command. A user's profiles live in their Documents
//! (`WindowsPowerShell\` for Windows PowerShell, `PowerShell\` for PowerShell 7), every user's
//! in the engine's own folder (`System32\WindowsPowerShell\v1.0\`, its `SysWOW64` twin,
//! `Program Files\PowerShell\7\`). A line added there runs in every later session of that user,
//! or of every user, with no registry write, and the per-user profile needs no elevation.
//!
//! A profile is `profile.ps1` (every host) or `<host>_profile.ps1` (one host:
//! `Microsoft.PowerShell_profile.ps1`, the ISE's, VS Code's), read from the path alone,
//! case-insensitively, whatever the drive or prefix, so a Documents folder moved elsewhere
//! (to `OneDrive`) is still read. An append is covered: `Add-Content` and `>>` open with
//! `FILE_OPEN_IF`, which the sensor reports as a create. No writer is left out, for the same
//! reason as the registry autostart locations ([`crate::registry_autostart`]): a tool that adds
//! itself to the profile (a package manager's shell hook, a prompt theme) does what an attacker
//! does, so it is reported and left to the analyst.
//!
//! An existing profile opened for write without a create disposition (`FILE_OPEN` with write
//! access) reaches the rules as a read: a profile patched in place that way is not covered.
//! PowerShell 7's profile on Linux and macOS (`~/.config/powershell/`) is not read.

use schema::{FileOpenEvent, User, detection::Severity, has_write_intent};

use crate::Alert;

/// Named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const POWERSHELL_PROFILE_TECHNIQUE: &str = "T1546.013";

/// The folders PowerShell loads profiles from, lowercase, as the end of the parent's path: a
/// user's Documents folders, then the engines' own.
const PROFILE_FOLDERS: [&str; 5] = [
    r"\windowspowershell",
    r"\powershell",
    r"\windowspowershell\v1.0",
    r"\powershell\7",
    r"\powershell\7-preview",
];

/// The profile every host loads.
const ALL_HOSTS_PROFILE: &str = "profile.ps1";
/// The end of the profile one host loads, `<host id>_profile.ps1`.
const ONE_HOST_PROFILE_SUFFIX: &str = "_profile.ps1";

/// A write-intent open of a PowerShell profile: what POWERSHELL-PROFILE deduplicates and
/// reports.
pub(crate) struct PowerShellProfileWrite<'event> {
    event: &'event FileOpenEvent,
}

impl PowerShellProfileWrite<'_> {
    /// The written profile, lowercase as NTFS compares names.
    pub(crate) fn deduplication_key(&self) -> String {
        self.event.path.to_ascii_lowercase()
    }

    /// The alert, before deduplication. `writer_image` is the writer's exec-time full image,
    /// when known.
    pub(crate) fn alert(&self, writer_image: Option<&str>) -> Alert {
        let event = self.event;
        Alert {
            technique: POWERSHELL_PROFILE_TECHNIQUE,
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={} image={}: wrote PowerShell profile {}, run by every PowerShell session that loads it",
                event.meta.pid,
                event.meta.comm,
                writer_image.unwrap_or("unknown"),
                event.path,
            ),
        }
    }
}

/// The PowerShell profile write `event` is, `None` when it writes no profile.
pub(crate) fn powershell_profile_write(
    event: &FileOpenEvent,
) -> Option<PowerShellProfileWrite<'_>> {
    let on_windows = matches!(event.meta.user, User::Windows { .. });
    (on_windows && has_write_intent(event.flags) && is_powershell_profile(&event.path))
        .then_some(PowerShellProfileWrite { event })
}

/// Whether `path` names a profile file directly in a folder PowerShell loads profiles from. A
/// named stream (`profile.ps1:stream`) is not the file PowerShell runs.
fn is_powershell_profile(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some((folder, name)) = lower.rsplit_once('\\') else {
        return false;
    };
    let profile_name = name == ALL_HOSTS_PROFILE
        || (name.ends_with(ONE_HOST_PROFILE_SUFFIX) && name.len() > ONE_HOST_PROFILE_SUFFIX.len());
    profile_name
        && PROFILE_FOLDERS
            .iter()
            .any(|profile_folder| folder.ends_with(profile_folder))
}
