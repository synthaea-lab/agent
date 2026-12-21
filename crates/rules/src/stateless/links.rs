//! Links as a way around the path rules: `symlink(2)`, `symlinkat(2)`, `link(2)` and `linkat(2)`
//! ([`FileLinkEvent`], schema v76).
//!
//! Every path rule reads the path the process passed to `open` or `rename`, and the kernel
//! resolves a link behind its back. An `open` of `/tmp/x` reports `/tmp/x` whatever it points
//! at, the sensor drops a read under `/tmp` before it reaches a ring, and a write through the
//! link lands on a persistence file or a system binary the rules never saw named. The creation
//! of the link is the one event that holds both ends, so the rules here read it:
//!
//! - [`check_link_credential`]: the target is a credential file, which
//!   [`crate::credfiles::classify`] knows how to name. The read the open-based CREDENTIAL-READ
//!   cannot see.
//! - [`check_link_to_persistence`]: a link in a staging directory points at a persistence file.
//!   A write through the link lands on it with no open of the persistence path.
//! - [`check_link_into_persistence`]: the new name is a persistence location or a system binary,
//!   and the target is a file an unprivileged user wrote or can write. The persistence file is
//!   an attacker's with no write to it. Gated on the creator's package-manager lineage by
//!   `RuleState`, like a write to the same place.
//!
//! A link to a file in a system directory is how a package manager, `update-alternatives` and
//! `systemctl enable` work, so no rule reads a link on its own: each needs a target that is a
//! credential, a persistence file, or a place anyone can write. Lexical only: a link's target
//! that is itself a link is not followed.

use schema::{FileLinkEvent, LinkKind, detection::Severity};

use super::persistence::{COMPROMISE_HOST_SOFTWARE_BINARY, persistence_location_or_dir};
use crate::{Alert, credfiles};

/// Directories any user can create files in, as path segments: where a payload is staged, and
/// where the sensor's path filter drops a read.
const STAGING_DIRECTORIES: &[&[&str]] = &[&["tmp"], &["var", "tmp"], &["dev", "shm"]];

/// Directories a web server serves, where a link to a credential file is a way to publish it.
const EXPOSED_DIRECTORIES: &[&[&str]] = &[&["var", "www"], &["srv"]];

/// Home directories: a place a user writes, but also where a dotfile manager puts a link to its
/// own repository (`~/.bashrc` → `~/dotfiles/bashrc`), so a target there is judged against where
/// the link is.
const HOME_DIRECTORIES: &[&[&str]] = &[&["home"], &["root"]];

/// Whether `path`, read lexically, is `dirs` or below one of them.
fn under(path: &str, dirs: &[&[&str]]) -> bool {
    crate::lexical_path::absolute_segments(path)
        .is_some_and(|segments| dirs.iter().any(|dir| segments.starts_with(dir)))
}

/// A short name for what a link is, for the alert message.
fn noun(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Symlink => "symlink",
        LinkKind::Hardlink => "hard link",
    }
}

/// The target as an analyst reads it: the path the kernel resolves, folded lexically
/// (`/tmp/../etc/shadow` is `/etc/shadow`), with the target as the caller wrote it added in
/// parentheses when that is not the folded path (`../etc/shadow`, `/tmp/../etc/shadow`).
fn shown_target(event: &FileLinkEvent, resolved: &str) -> String {
    let folded = crate::lexical_path::normalize_lexical_path(resolved);
    if folded == event.target {
        folded
    } else {
        format!("{folded} (written as {})", event.target)
    }
}

/// The credential file a link points at (CREDENTIAL-READ's other half, T1003.008, T1552.004,
/// T1552.001, T1555 and T1539 by what the target is).
///
/// A read through the link reports the link's name, so the open-based rule never sees the
/// credential, and a link under `/tmp` is read without even that event. Raised when the link is
/// made, not when it is read, as a credential file has no business behind another name:
///
/// - **a shadow file**: always. Nothing but the shadow-utils copies it, to a name that is itself a
///   shadow file (`/etc/shadow-`), which is not reported.
/// - **any other credential file** (SSH key, cloud or registry credentials, browser store): when the
///   link is somewhere anyone can read it, a staging or web directory, or when its creator's image
///   is outside the system directories (the exclusion of CREDENTIAL-READ, so `rsync --link-dest`
///   or `cp -al` over a home directory stays quiet). A creator the sensor could not resolve
///   (`ln` is gone before its `/proc` is read) is not evidence, so only the first applies.
///
/// High when the link is in a staging or web directory, Medium elsewhere, like CREDENTIAL-READ.
/// The target is read lexically; a relative symlink target is joined to the link's directory.
#[must_use]
pub(crate) fn check_link_credential(event: &FileLinkEvent) -> Option<Alert> {
    let target = event.resolved_target()?;
    let kind = credfiles::classify(&target)?;
    let shown = shown_target(event, &target);
    // A copy of the file kept under a name of the same kind (`/etc/shadow-`, the backup the
    // account tools keep) is the file's own housekeeping.
    if credfiles::classify(&event.link_path) == Some(kind) {
        return None;
    }
    let exposed = under(&event.link_path, STAGING_DIRECTORIES)
        || under(&event.link_path, EXPOSED_DIRECTORIES);
    let from_outside_the_system =
        credfiles::image_outside_system_dirs(event.executable_path.as_deref());
    if kind != credfiles::CredFile::Shadow && !exposed && !from_outside_the_system {
        return None;
    }
    let (severity, place) = if exposed {
        (Severity::High, ", in a staging or web directory")
    } else {
        (Severity::Medium, "")
    };
    Some(Alert {
        technique: kind.technique(),
        severity,
        message: format!(
            "pid={} comm={}: {} {} created pointing at a credential file ({shown}){place}: a \
             read through it names the link, not the file",
            event.meta.pid,
            event.meta.comm,
            noun(event.kind),
            event.link_path,
        ),
    })
}

/// A link in a staging directory that points at a persistence file (cron, a systemd unit, a
/// shell profile, `authorized_keys`, `ld.so.preload`, ...).
///
/// A write to `/tmp/job` is not a write to a persistence path as far as the open-based rule
/// reads it, and a write under `/tmp` is never dropped by the sensor, so it is seen and ignored.
/// The link is the preparation of that write, or of a privileged program writing through it (a
/// classic symlink attack on a file a root process writes in `/tmp`). Medium: the persistence
/// file is not changed yet. Not reported for a system binary directory (`ln -s /usr/bin/python3
/// /tmp/py` is what every virtual environment does) nor when the target is itself in staging.
#[must_use]
pub(crate) fn check_link_to_persistence(event: &FileLinkEvent) -> Option<Alert> {
    if !under(&event.link_path, STAGING_DIRECTORIES) {
        return None;
    }
    let target = event.resolved_target()?;
    if under(&target, STAGING_DIRECTORIES) {
        return None;
    }
    let (technique, pattern) = persistence_location_or_dir(&target)?;
    if technique == COMPROMISE_HOST_SOFTWARE_BINARY {
        return None;
    }
    let shown = shown_target(event, &target);
    Some(Alert {
        technique,
        severity: Severity::Medium,
        message: format!(
            "pid={} comm={}: {} {} in a staging directory points at a persistence path \
             ({pattern}): {shown}; a write through it reaches that file under another name",
            event.meta.pid,
            event.meta.comm,
            noun(event.kind),
            event.link_path,
        ),
    })
}

/// A link whose name is a persistence location or a system binary and whose target is a file an
/// unprivileged user wrote: `ln -sf /tmp/x /etc/cron.d/job`, `ln -s /tmp/sudo /usr/bin/sudo`,
/// `systemctl link /tmp/x.service`. The persistence file, or the binary every user runs, is the
/// attacker's with no write to it, which the open-based persistence rule never sees.
///
/// The target is judged by where it is: a staging directory always, a home directory unless the
/// link is in one too (a dotfile manager's `~/.bashrc` → `~/dotfiles/bashrc`). A target in a
/// system directory is what an enabled unit, an alternative or a package's own link is, and is
/// not reported. High, the technique of the location. The package-manager lineage gate is
/// `RuleState`'s.
#[must_use]
pub(crate) fn check_link_into_persistence(event: &FileLinkEvent) -> Option<Alert> {
    let (technique, pattern) = persistence_location_or_dir(&event.link_path)?;
    let target = event.resolved_target()?;
    let place = if under(&target, STAGING_DIRECTORIES) {
        "a staging directory"
    } else if under(&target, HOME_DIRECTORIES) && !under(&event.link_path, HOME_DIRECTORIES) {
        "a home directory"
    } else {
        return None;
    };
    let shown = shown_target(event, &target);
    Some(Alert {
        technique,
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: {} created in a known persistence path ({pattern}) pointing into {place}: \
             {} -> {shown}",
            event.meta.pid,
            event.meta.comm,
            noun(event.kind),
            event.link_path,
        ),
    })
}
