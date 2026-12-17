//! TASKBAR-SHORTCUT (T1547.009), over the Windows file sensor's [`schema::FileOpenEvent`]: a
//! shortcut written among the user's pinned programs, `%APPDATA%\Microsoft\Internet
//! Explorer\Quick Launch\User Pinned\` (`TaskBar`, `StartMenu`, `ImplicitAppShortcuts`) or
//! directly in `Quick Launch`. The user starts what a pinned shortcut names every time they
//! click it, so a shortcut rewritten there to start a payload (and the real program after it)
//! runs with no registry write, at no elevation.
//!
//! Only these folders are read. The Desktop and the Start Menu's `Programs` hold shortcuts every
//! installer creates, and the sensor reports a new shortcut and one rewritten over an existing
//! one alike (both an overwrite-if create), so a write there says nothing on its own. Pins are
//! Explorer's own: it writes them when the user pins a program, and installers do not. A write
//! by Explorer is left out, while its image is unknown or trusted
//! ([`policy::name_exclusion_applies`]): Explorer starts before the agent, so its image is
//! usually unknown, but a renamed `explorer.exe` the agent saw start elsewhere still alerts.
//!
//! An existing shortcut opened for write without a create disposition (`FILE_OPEN` with write
//! access) reaches the rules as a read: a shortcut patched in place is not covered. The shell's
//! own `IShellLink` save, which every tool that edits a shortcut goes through, rewrites the file.

use schema::{FileOpenEvent, User, detection::Severity, has_write_intent};

use crate::Alert;

/// Named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const SHORTCUT_MODIFICATION_TECHNIQUE: &str = "T1547.009";

/// The pinned programs' folder below the profile, lowercase.
const QUICK_LAUNCH: &str = r"\microsoft\internet explorer\quick launch";
/// The folder below [`QUICK_LAUNCH`] Explorer keeps every pin in, one folder per place.
const USER_PINNED: &str = "user pinned";
const SHORTCUT_EXTENSION: &str = ".lnk";
const EXPLORER: &str = "explorer.exe";

/// A write-intent open of a pinned shortcut: what TASKBAR-SHORTCUT deduplicates and reports.
pub(crate) struct PinnedShortcutWrite<'event> {
    event: &'event FileOpenEvent,
}

impl PinnedShortcutWrite<'_> {
    /// The written file, lowercase as NTFS compares names.
    pub(crate) fn deduplication_key(&self) -> String {
        self.event.path.to_ascii_lowercase()
    }

    /// Whether the writer is Explorer pinning a program: its name, and an image that is unknown
    /// or trusted. `writer_image` is the writer's exec-time full image, when known.
    pub(crate) fn is_explorer_pinning(&self, writer_image: Option<&str>) -> bool {
        self.event.meta.comm.eq_ignore_ascii_case(EXPLORER)
            && policy::name_exclusion_applies(writer_image)
    }

    /// The alert, before deduplication. `writer_image` is the writer's exec-time full image,
    /// when known.
    pub(crate) fn alert(&self, writer_image: Option<&str>) -> Alert {
        let event = self.event;
        Alert {
            technique: SHORTCUT_MODIFICATION_TECHNIQUE,
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={} image={}: wrote pinned shortcut {}, started when the user clicks it",
                event.meta.pid,
                event.meta.comm,
                writer_image.unwrap_or("unknown"),
                event.path,
            ),
        }
    }
}

/// The pinned shortcut write `event` is, `None` when it writes no pinned shortcut.
pub(crate) fn pinned_shortcut_write(event: &FileOpenEvent) -> Option<PinnedShortcutWrite<'_>> {
    let on_windows = matches!(event.meta.user, User::Windows { .. });
    (on_windows && has_write_intent(event.flags) && is_pinned_shortcut(&event.path))
        .then_some(PinnedShortcutWrite { event })
}

/// Whether `path` names a shortcut directly in `Quick Launch` or anywhere below its
/// `User Pinned` folder. A named stream is not the shortcut Explorer opens.
fn is_pinned_shortcut(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some((_, below_quick_launch)) = lower.split_once(QUICK_LAUNCH) else {
        return false;
    };
    let components: Vec<&str> = below_quick_launch.split('\\').skip(1).collect();
    // A file directly in `Quick Launch`, or in a place's folder (`TaskBar`, ...) below `User Pinned`.
    let is_pin_location = matches!(components.as_slice(), [_] | [USER_PINNED, _, _, ..]);
    let name = components.last().copied().unwrap_or_default();
    is_pin_location
        && name.len() > SHORTCUT_EXTENSION.len()
        && name.ends_with(SHORTCUT_EXTENSION)
        && !name.contains(':')
}
