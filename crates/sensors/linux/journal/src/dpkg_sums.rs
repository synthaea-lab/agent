//! Whether a systemd unit file is exactly the one a Debian package installed, by the MD5 that
//! dpkg recorded for it in `/var/lib/dpkg/info/<package>.md5sums`.
//!
//! A package upgrade rewrites its unit files, so their change time is new for a day and
//! [`crate::persistence::UnitPersistenceTracker`] took the distribution's own units for new ones:
//! after a systemd upgrade on Debian 12, `systemd-tmpfiles-clean.service` was reported as a unit
//! new on the host when its timer started it (lab, 2026-12-03). A file whose content still matches
//! its package's checksum was put there by the package manager. One edited by hand, or not shipped
//! by any package, does not match and stays a finding.
//!
//! Only dpkg is read: RPM keeps its checksums in its database, not in files, and is not covered.
//! Root can rewrite a `.md5sums` file as easily as a unit file; this tells a package's file from
//! anything else, it does not protect against root. Conffiles (`/etc`) are not in `.md5sums` and
//! are never taken for the package's.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::SystemTime,
};

use md5::{Digest, Md5};

/// Where dpkg keeps each package's file list and checksums.
pub(crate) const DPKG_INFO_DIRECTORY: &str = "/var/lib/dpkg/info";

/// Only the lines of a `.md5sums` file under a systemd directory are kept.
const KEPT_PATH_PART: &str = "/systemd/";

/// Checksums kept, at most; past it, a unit file is no longer recognized as a package's (it is
/// reported, as before this check existed). Debian 12 ships about 1500.
const MAX_SUMS: usize = 65_536;

/// A `.md5sums` file or a unit file larger than this is not read.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The checksums dpkg recorded for the files under a systemd directory, reloaded when the info
/// directory changes (every package install, upgrade or removal touches it).
#[derive(Debug, Default)]
pub(crate) struct PackageSums {
    info_directory: PathBuf,
    loaded_at: Option<SystemTime>,
    sums: HashMap<String, String>,
}

impl PackageSums {
    /// The checksums of the dpkg database at `info_directory`.
    pub(crate) fn at(info_directory: impl Into<PathBuf>) -> Self {
        Self {
            info_directory: info_directory.into(),
            loaded_at: None,
            sums: HashMap::new(),
        }
    }

    /// Whether `file` is a regular file whose MD5 is the one its package recorded.
    pub(crate) fn is_pristine(&mut self, file: &Path) -> bool {
        self.reload_if_changed();
        let Some(path) = file.to_str() else {
            return false;
        };
        let Some(expected) = self.sums.get(&usr_form(path)) else {
            return false;
        };
        let Ok(metadata) = std::fs::symlink_metadata(file) else {
            return false;
        };
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return false;
        }
        std::fs::read(file).is_ok_and(|bytes| hex(&Md5::digest(&bytes)) == *expected)
    }

    fn reload_if_changed(&mut self) {
        let modified = std::fs::metadata(&self.info_directory)
            .and_then(|metadata| metadata.modified())
            .ok();
        if modified.is_some() && modified == self.loaded_at {
            return;
        }
        self.loaded_at = modified;
        self.sums.clear();
        let Ok(entries) = std::fs::read_dir(&self.info_directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .is_none_or(|extension| extension != "md5sums")
                || entry
                    .metadata()
                    .is_ok_and(|metadata| metadata.len() > MAX_FILE_BYTES)
            {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (sum, file) in text.lines().filter_map(parse_line) {
                if self.sums.len() >= MAX_SUMS {
                    tracing::warn!(
                        cap = MAX_SUMS,
                        "dpkg checksums: cap reached, later unit files are not recognized"
                    );
                    return;
                }
                self.sums
                    .insert(usr_form(&format!("/{file}")), sum.to_string());
            }
        }
    }
}

/// `<32 hex digits>  <path relative to />` for a path under a systemd directory.
fn parse_line(line: &str) -> Option<(&str, &str)> {
    let (sum, file) = line.split_once("  ")?;
    (sum.len() == 32
        && sum.bytes().all(|byte| byte.is_ascii_hexdigit())
        && file.contains(KEPT_PATH_PART))
    .then_some((sum, file))
}

/// `/lib/...` as `/usr/lib/...`: Debian 12's packages still ship units under `/lib`, which
/// usrmerge makes the same directory as `/usr/lib`, and the unit lookup reads both spellings.
fn usr_form(path: &str) -> String {
    match path.strip_prefix("/lib/") {
        Some(rest) => format!("/usr/lib/{rest}"),
        None => path.to_string(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: &str = "[Unit]\nDescription=x\n";

    /// A temporary root with a dpkg info directory and a unit file, and the unit's path.
    fn fixture(name: &str, recorded: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("dpkg-sums-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let info = root.join("info");
        let units = root.join("lib/systemd/system");
        std::fs::create_dir_all(&info).expect("info dir");
        std::fs::create_dir_all(&units).expect("unit dir");
        let unit = units.join("x.service");
        std::fs::write(&unit, UNIT).expect("unit");
        let relative = unit
            .to_str()
            .expect("utf-8 temp path")
            .trim_start_matches('/');
        std::fs::write(
            info.join("x.md5sums"),
            format!("{recorded}  {relative}\nffffffffffffffffffffffffffffffff  usr/share/doc/x/copyright\n"),
        )
        .expect("md5sums");
        (info, unit)
    }

    fn md5_of(text: &str) -> String {
        hex(&Md5::digest(text.as_bytes()))
    }

    #[test]
    fn a_unit_file_matching_its_package_checksum_is_pristine() {
        let (info, unit) = fixture("match", &md5_of(UNIT));
        assert!(PackageSums::at(info).is_pristine(&unit));
    }

    #[test]
    fn a_unit_file_edited_after_install_is_not_pristine() {
        let (info, unit) = fixture("edited", &md5_of(UNIT));
        std::fs::write(&unit, "[Service]\nExecStart=/tmp/x\n").expect("edit");
        assert!(!PackageSums::at(info).is_pristine(&unit));
    }

    #[test]
    fn a_unit_file_no_package_lists_is_not_pristine() {
        let (info, unit) = fixture("unlisted", &md5_of(UNIT));
        let other = unit.with_file_name("y.service");
        std::fs::write(&other, UNIT).expect("unit");
        assert!(!PackageSums::at(info).is_pristine(&other));
    }

    #[test]
    fn a_symlink_to_a_pristine_file_is_not_pristine_itself() {
        let (info, unit) = fixture("symlink", &md5_of(UNIT));
        let link = unit.with_file_name("x-alias.service");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&unit, &link).expect("symlink");
        assert!(!PackageSums::at(info).is_pristine(&link));
    }

    #[test]
    fn a_new_checksum_is_read_after_the_info_directory_changes() {
        // dpkg replaces `<package>.md5sums` by a rename, which changes the directory's mtime.
        let (info, unit) = fixture("reload", "00000000000000000000000000000000");
        let mut sums = PackageSums::at(&info);
        assert!(!sums.is_pristine(&unit));
        let relative = unit
            .to_str()
            .expect("utf-8")
            .trim_start_matches('/')
            .to_string();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let staged = info.join("x.md5sums-new");
        std::fs::write(
            &staged,
            format!(
                "{}  {relative}
",
                md5_of(UNIT)
            ),
        )
        .expect("md5sums");
        std::fs::rename(&staged, info.join("x.md5sums")).expect("rename");
        assert!(sums.is_pristine(&unit));
    }

    #[test]
    fn lib_and_usr_lib_are_one_directory() {
        assert_eq!(
            usr_form("/lib/systemd/system/x"),
            "/usr/lib/systemd/system/x"
        );
        assert_eq!(
            usr_form("/usr/lib/systemd/system/x"),
            "/usr/lib/systemd/system/x"
        );
        assert_eq!(usr_form("/etc/systemd/system/x"), "/etc/systemd/system/x");
    }

    #[test]
    fn malformed_lines_and_paths_outside_systemd_are_ignored() {
        assert!(parse_line("abc  lib/systemd/system/x").is_none());
        assert!(parse_line("0123456789abcdef0123456789abcdef  usr/bin/ls").is_none());
        assert!(parse_line("0123456789abcdef0123456789abcdef lib/systemd/system/x").is_none());
        assert_eq!(
            parse_line("0123456789abcdef0123456789abcdef  lib/systemd/system/x"),
            Some(("0123456789abcdef0123456789abcdef", "lib/systemd/system/x"))
        );
    }
}
