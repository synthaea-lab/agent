//! Maps the start of a systemd unit that is new on the host into `schema::FileOpenEvent`
//! with [`schema::FLAG_PERSISTENCE_SYSTEMD_ARTIFACT`] set — the Linux side of the same "reuse
//! `FileOpenEvent` + a flag" shape `sensor-windows-eventlog` uses for its own service-install
//! event (7045, `FLAG_PERSISTENCE_ARTIFACT`).
//!
//! journald's `JOB_TYPE=start`/`JOB_RESULT=done` fires on *every* start of a unit, install or
//! routine restart alike, unlike Windows' 7045, which is written once, at registration. So a
//! start is reported only when the unit's definition is new on the host: one of its files
//! changed within [`RECENTLY_DEFINED`] of the start, or it has no file at all (a transient
//! unit). A unit the distribution installed long ago and a timer starts today is routine.
//! So is one a package upgrade rewrote today: a unit whose recently changed files are all regular
//! files still matching the checksums dpkg recorded for them ([`crate::dpkg_sums`]) is the
//! distribution's (after a systemd upgrade, `systemd-tmpfiles-clean.service` was reported for a
//! day, lab 2026-12-03). RPM's checksums are not read.
//!
//! A unit a `systemd --user` manager starts is looked up in the user unit directories, not the
//! system ones: Rocky and Fedora ship `grub-boot-success.service` in `/usr/lib/systemd/user`,
//! and read against the system directories it had no file and passed for a transient unit.
//! A transient unit is a finding too, except the one a package trigger makes to start
//! `man-db-cache-update` ([`BENIGN_TRANSIENT_EXEC_STARTS`]), read from the unit's own file, or from
//! the manager's message when the unit has already ended ([`BENIGN_TRANSIENT_MESSAGE_ENDS`]).
//! `.scope` and `.slice` units are never reported: the manager builds them at run time, no unit
//! file defines one and none survives a boot, so a login session (`session-14.scope`) is not
//! persistence, however many a host opens.
//!
//! Until 2026-11-28 "new" meant "first start this agent process has seen", so every unit
//! started once per agent lifetime alerted: Debian's `apt-daily.service`, started by its
//! timer, did in the lab.
use std::collections::HashSet;

use schema::{Event, EventMeta, FLAG_PERSISTENCE_SYSTEMD_ARTIFACT, FileOpenEvent, User};

use crate::{JournalEvent, JournalRecord};

/// How long after its definition last changed a unit's start still counts as the start of a
/// new unit. Long enough for a unit installed now and started by a timer or at the next boot;
/// short enough that the distribution's own units are not new forever. Provisional: chosen by
/// reasoning, not from a measured distribution of install-to-start delays.
const RECENTLY_DEFINED_SECS: u64 = 24 * 60 * 60;

/// How many reported units are remembered so a restart is not reported again. Past it, a
/// recently defined unit is reported at each start: more alerts, never fewer.
const REPORTED_CAP: usize = 4096;

/// When the files that define a unit last changed.
pub trait UnitDefinitions {
    /// Seconds since the Unix epoch at which the newest file defining `unit` last changed,
    /// or `None` when no file defines it.
    fn last_changed_secs(&self, unit: &str) -> Option<u64>;

    /// The same for a unit started by the manager that `user_manager` names: a `systemd --user`
    /// manager reads other directories than the system one. The default answers as the system
    /// manager would, for a source that does not tell the two apart.
    fn last_changed_secs_for(&self, unit: &str, user_manager: bool) -> Option<u64> {
        let _ = user_manager;
        self.last_changed_secs(unit)
    }

    /// Whether every file defining `unit` that changed at or after `since_secs` is a regular file
    /// a package installed, unchanged since: a package upgrade, not a new definition. The
    /// default knows no packages.
    fn is_distribution_definition(&self, unit: &str, user_manager: bool, since_secs: u64) -> bool {
        let _ = (unit, user_manager, since_secs);
        false
    }

    /// The `ExecStart=` line of the transient unit `unit`, as the manager wrote it, or `None`
    /// when there is no transient file (the unit is gone, or never was one). The default knows
    /// no transient units.
    fn transient_exec_start(&self, unit: &str) -> Option<String> {
        let _ = unit;
        None
    }
}

/// The only transient commands that are not a finding: what a package trigger runs through
/// `systemd-run` to start a distribution unit. `man-db`'s trigger (`man-db.spec`) runs
/// `systemd-run /usr/bin/systemctl start man-db-cache-update` whenever a package ships a man
/// page, so every `dnf install` of one made a `run-r<hex>.service` that raised T1543.002
/// (`benign-dnf-install` on Rocky 9). The line is what the manager wrote from the real argv, not
/// the unit's `Description=`, which `systemd-run --description` lets anyone choose. Matched
/// whole: the command only starts a unit the distribution defines, so running it gains nothing.
const BENIGN_TRANSIENT_EXEC_STARTS: &[&str] =
    &[r#""/usr/bin/systemctl" "start" "man-db-cache-update""#];

/// How the manager's `Started <unit> - <description>.` message ends for that same command: the
/// description is the command line (`/usr/bin/systemctl start man-db-cache-update`), with a
/// `[systemd-run] ` prefix from systemd 258 on.
///
/// Used only when the unit is already gone, so its file cannot be read. The man-db unit lives
/// 0.2 to 0.6 s and the journal record reaches the tracker later than that (Fedora 43: 1 of the 2
/// units of an install, lab 2026-12-02). A unit that has ended cannot persist, and one that is
/// still loaded is judged on its real `ExecStart=`, so a payload that keeps running behind a
/// borrowed `--description` is still reported. What the description lets through is a transient
/// unit that ended before the agent looked.
const BENIGN_TRANSIENT_MESSAGE_ENDS: &[&str] = &[" /usr/bin/systemctl start man-db-cache-update."];

/// Reports the first start of each unit whose definition is new on the host.
pub struct UnitPersistenceTracker<D = HostUnitDefinitions> {
    definitions: D,
    reported: HashSet<String>,
}

impl UnitPersistenceTracker {
    /// A tracker that reads unit definitions from this host's systemd directories.
    #[must_use]
    pub fn new() -> Self {
        Self::reading(HostUnitDefinitions::default())
    }
}

impl Default for UnitPersistenceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl<D: UnitDefinitions> UnitPersistenceTracker<D> {
    /// A tracker that asks `definitions` when a unit's files last changed.
    #[must_use]
    pub fn reading(definitions: D) -> Self {
        Self {
            definitions,
            reported: HashSet::new(),
        }
    }

    /// `record`/`event` come from the same [`crate::classify::classify`] call
    /// as [`crate::auth::to_auth_event`] ([`crate::tail::ClassifiedJournal`]
    /// always yields them paired). Returns `Some` only for a
    /// [`JournalEvent::UnitStarted`] of a unit that is new on the host and has not been
    /// reported yet.
    #[must_use]
    pub fn observe(&mut self, record: &JournalRecord, event: &JournalEvent) -> Option<Event> {
        let JournalEvent::UnitStarted { unit } = event else {
            return None;
        };
        let unit = unit.clone()?;
        if is_runtime_cgroup_unit(&unit) {
            return None;
        }
        if self.reported.contains(&unit) || !self.is_new_on_the_host(&unit, record) {
            return None;
        }
        if self.reported.len() < REPORTED_CAP {
            self.reported.insert(unit.clone());
        }
        Some(Event::FileOpen(FileOpenEvent {
            meta: EventMeta {
                // Job-completion records are emitted by the system (or user)
                // manager itself — PID 1 for the system manager, the only case
                // this crate currently tails (see the crate doc's Status
                // section on `UNIT` vs `USER_UNIT`). Not fabricated: this is
                // what the reporting process always is for this record shape,
                // not a guess at unknown data.
                pid: record
                    .pid
                    .as_deref()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(1),
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: record.realtime_us.saturating_mul(1_000),
                comm: unit.clone(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: unit,
            flags: FLAG_PERSISTENCE_SYSTEMD_ARTIFACT,
        }))
    }

    /// Whether `unit`, started at `record`'s time, was defined recently or by no file.
    fn is_new_on_the_host(&self, unit: &str, record: &JournalRecord) -> bool {
        let started_secs = record.realtime_us / 1_000_000;
        match self
            .definitions
            .last_changed_secs_for(unit, record.from_user_manager)
        {
            Some(changed_secs) => {
                started_secs.saturating_sub(changed_secs) <= RECENTLY_DEFINED_SECS
                    && !self.definitions.is_distribution_definition(
                        unit,
                        record.from_user_manager,
                        started_secs.saturating_sub(RECENTLY_DEFINED_SECS),
                    )
            }
            // No file defines it: a transient unit. Only the system manager's are read, and a
            // unit whose file is gone by now stays a finding.
            None => {
                record.from_user_manager
                    || match self.definitions.transient_exec_start(unit) {
                        Some(line) => !BENIGN_TRANSIENT_EXEC_STARTS.contains(&line.as_str()),
                        // Gone already: only the manager's own message is left to read.
                        None => !BENIGN_TRANSIENT_MESSAGE_ENDS
                            .iter()
                            .any(|end| record.message.ends_with(end)),
                    }
            }
        }
    }
}

/// Whether `unit` is a cgroup container the manager builds at run time: a login session
/// (`session-14.scope`), a user's slice (`user-1000.slice`). No unit file defines one, which is
/// what would make [`UnitPersistenceTracker`] take it for a transient unit.
fn is_runtime_cgroup_unit(unit: &str) -> bool {
    unit.ends_with(".scope") || unit.ends_with(".slice")
}

/// The unit files of this host's system manager and of the `systemd --user` managers, and the
/// checksums dpkg recorded for the ones its packages installed.
#[derive(Debug, Default)]
pub struct HostUnitDefinitions {
    #[cfg(unix)]
    package_sums: std::cell::RefCell<Option<crate::dpkg_sums::PackageSums>>,
}

/// Where the system manager reads unit files from. The generator directories are last: a
/// unit made there at boot from `/etc/fstab` or an init script has a file, so it is not taken
/// for a transient unit.
#[cfg(unix)]
const UNIT_DIRECTORIES: &[&str] = &[
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.early",
    "/run/systemd/generator",
    "/run/systemd/generator.late",
];

/// Where a `systemd --user` manager reads unit files the distribution or the administrator
/// installed. A user's own `~/.config/systemd/user` is left out on purpose: a unit there is
/// the user's, written by the user or by whoever runs as them, so it has no file here and is
/// reported when it starts.
#[cfg(unix)]
const USER_UNIT_DIRECTORIES: &[&str] = &[
    "/etc/systemd/user",
    "/run/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
    "/lib/systemd/user",
];

/// The file names that can define `unit`: its own, and its template's for an instance
/// (`getty@tty1.service` is defined by `getty@.service`).
#[cfg(unix)]
fn defining_names(unit: &str) -> Vec<String> {
    let mut names = vec![unit.to_string()];
    if let Some((template, instance_and_type)) = unit.split_once('@')
        && let Some((instance, unit_type)) = instance_and_type.rsplit_once('.')
        && !instance.is_empty()
    {
        names.push(format!("{template}@.{unit_type}"));
    }
    names
}

#[cfg(unix)]
impl UnitDefinitions for HostUnitDefinitions {
    /// The newest inode change among the unit's files and its drop-ins, in every directory:
    /// the change time, not the modification time, which `touch` can set to the past.
    fn last_changed_secs(&self, unit: &str) -> Option<u64> {
        newest_change_in(UNIT_DIRECTORIES, unit)
    }

    fn last_changed_secs_for(&self, unit: &str, user_manager: bool) -> Option<u64> {
        newest_change_in(
            if user_manager {
                USER_UNIT_DIRECTORIES
            } else {
                UNIT_DIRECTORIES
            },
            unit,
        )
    }

    /// The unit's files and drop-ins that changed since `since_secs`, each read against dpkg's
    /// checksums ([`crate::dpkg_sums`]); `false` when none changed, so a recent change this
    /// cannot see (a removed file) stays a finding.
    fn is_distribution_definition(&self, unit: &str, user_manager: bool, since_secs: u64) -> bool {
        let directories = if user_manager {
            USER_UNIT_DIRECTORIES
        } else {
            UNIT_DIRECTORIES
        };
        let recent: Vec<std::path::PathBuf> = defining_files(directories, unit)
            .into_iter()
            .filter(|file| newest_change_of(file).is_some_and(|changed| changed >= since_secs))
            .collect();
        if recent.is_empty() {
            return false;
        }
        let mut cache = self.package_sums.borrow_mut();
        let sums = cache.get_or_insert_with(|| {
            crate::dpkg_sums::PackageSums::at(crate::dpkg_sums::DPKG_INFO_DIRECTORY)
        });
        recent.iter().all(|file| sums.is_pristine(file))
    }

    fn transient_exec_start(&self, unit: &str) -> Option<String> {
        // A unit name is a file name: refuse anything that would walk out of the directory.
        if unit.is_empty() || unit.contains('/') || unit.starts_with('.') {
            return None;
        }
        let file =
            std::fs::read_to_string(std::path::Path::new(TRANSIENT_DIRECTORY).join(unit)).ok()?;
        // The manager writes an empty `ExecStart=` to reset the list, then the command: the
        // last non-empty one is the command, and only a unit with a single command qualifies.
        let mut commands = file
            .lines()
            .filter_map(|line| line.strip_prefix("ExecStart="))
            .filter(|command| !command.is_empty());
        let command = commands.next()?;
        commands.next().is_none().then(|| command.to_string())
    }
}

/// Where the system manager keeps the units `systemd-run` creates, for as long as they are loaded.
#[cfg(unix)]
const TRANSIENT_DIRECTORY: &str = "/run/systemd/transient";

/// The newest change among the files that define `unit` in any of `directories`.
#[cfg(unix)]
fn newest_change_in(directories: &[&str], unit: &str) -> Option<u64> {
    defining_files(directories, unit)
        .iter()
        .filter_map(|file| newest_change_of(file))
        .max()
}

/// Every file that defines `unit` in `directories`: each unit file found, and the files of its
/// drop-in directory (`<unit file>.d/`).
#[cfg(unix)]
fn defining_files(directories: &[&str], unit: &str) -> Vec<std::path::PathBuf> {
    let names = defining_names(unit);
    let mut files = Vec::new();
    for directory in directories {
        for name in &names {
            let unit_file = std::path::Path::new(directory).join(name);
            if std::fs::symlink_metadata(&unit_file).is_ok() {
                files.push(unit_file.clone());
            }
            let mut drop_in_directory = unit_file.into_os_string();
            drop_in_directory.push(".d");
            files.extend(
                std::fs::read_dir(&drop_in_directory)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.path()),
            );
        }
    }
    files
}

#[cfg(not(unix))]
impl UnitDefinitions for HostUnitDefinitions {
    /// No systemd here: nothing defines a unit.
    fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
        None
    }
}

/// The newer inode change of `file` and of what it links to.
#[cfg(unix)]
fn newest_change_of(file: &std::path::Path) -> Option<u64> {
    [std::fs::symlink_metadata(file), std::fs::metadata(file)]
        .into_iter()
        .flatten()
        .filter_map(|metadata| u64::try_from(std::os::unix::fs::MetadataExt::ctime(&metadata)).ok())
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_record;

    fn record_with(fields: &[(&str, &str)]) -> JournalRecord {
        let mut obj = serde_json::Map::new();
        obj.insert("__CURSOR".into(), "c".into());
        obj.insert("__REALTIME_TIMESTAMP".into(), "1000".into());
        obj.insert("MESSAGE".into(), "irrelevant for this mapping test".into());
        for (k, v) in fields {
            obj.insert((*k).to_string(), (*v).into());
        }
        let line = serde_json::to_string(&obj).unwrap();
        parse_record(&line).unwrap()
    }

    /// Every unit is transient: no file defines it.
    struct NoUnitFile;

    impl UnitDefinitions for NoUnitFile {
        fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
            None
        }
    }

    /// Every unit's definition last changed at this time.
    struct ChangedAt(u64);

    impl UnitDefinitions for ChangedAt {
        fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
            Some(self.0)
        }
    }

    /// Every unit's definition changed at this time, by a package upgrade that left every
    /// changed file as its package shipped it.
    struct UpgradedByPackage(u64);

    impl UnitDefinitions for UpgradedByPackage {
        fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
            Some(self.0)
        }

        fn is_distribution_definition(&self, _unit: &str, _user: bool, since_secs: u64) -> bool {
            self.0 >= since_secs
        }
    }

    #[test]
    fn a_distribution_unit_rewritten_by_a_package_upgrade_is_not_reported() {
        // Lab, debian12 2026-12-03: after a systemd upgrade the timer of
        // systemd-tmpfiles-clean.service started it and it was reported as new on the host.
        let (record, event) = started("systemd-tmpfiles-clean.service");
        let started_secs = record.realtime_us / 1_000_000;
        let mut tracker = UnitPersistenceTracker::reading(UpgradedByPackage(started_secs - 3600));
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_unit_changed_within_the_day_by_anything_else_is_still_reported() {
        let (record, event) = started("evil.service");
        let started_secs = record.realtime_us / 1_000_000;
        let mut tracker = UnitPersistenceTracker::reading(ChangedAt(started_secs - 3600));
        assert!(tracker.observe(&record, &event).is_some());
    }

    /// A unit file only the user manager's directories hold, as `grub-boot-success.service`
    /// is on Rocky and Fedora: old, and absent from the system directories.
    struct UserUnitOnly(u64);

    impl UnitDefinitions for UserUnitOnly {
        fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
            None
        }

        fn last_changed_secs_for(&self, _unit: &str, user_manager: bool) -> Option<u64> {
            user_manager.then_some(self.0)
        }
    }

    const DAY_SECS: u64 = 24 * 60 * 60;
    /// A start a year after the epoch, so a definition can be older than it.
    const STARTED_SECS: u64 = 365 * DAY_SECS;

    fn started(unit: &str) -> (JournalRecord, JournalEvent) {
        let realtime_us = (STARTED_SECS * 1_000_000).to_string();
        let record = record_with(&[("__REALTIME_TIMESTAMP", &realtime_us)]);
        let event = JournalEvent::UnitStarted {
            unit: Some(unit.into()),
        };
        (record, event)
    }

    #[test]
    fn a_unit_the_distribution_installed_long_ago_is_not_reported_when_a_timer_starts_it() {
        let (record, event) = started("apt-daily.service");
        let mut tracker = UnitPersistenceTracker::reading(ChangedAt(STARTED_SECS - 90 * DAY_SECS));
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_unit_defined_within_the_last_day_is_reported_once() {
        let (record, event) = started("backdoor.service");
        let mut tracker = UnitPersistenceTracker::reading(ChangedAt(STARTED_SECS - DAY_SECS));
        assert!(tracker.observe(&record, &event).is_some());
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_unit_defined_just_over_a_day_ago_is_not_reported() {
        let (record, event) = started("old.service");
        let mut tracker = UnitPersistenceTracker::reading(ChangedAt(STARTED_SECS - DAY_SECS - 1));
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_definition_stamped_after_the_start_counts_as_recent() {
        // A clock that stepped back, or a file written while the job completed.
        let (record, event) = started("skewed.service");
        let mut tracker = UnitPersistenceTracker::reading(ChangedAt(STARTED_SECS + 60));
        assert!(tracker.observe(&record, &event).is_some());
    }

    #[test]
    fn a_login_session_scope_and_a_slice_are_never_reported() {
        // No file defines either, which would pass for a transient unit; every SSH login
        // opens a session scope.
        let record = record_with(&[]);
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        for unit in [
            "session-14.scope",
            "init.scope",
            "user-1000.slice",
            "background.slice",
        ] {
            let event = JournalEvent::UnitStarted {
                unit: Some(unit.into()),
            };
            assert!(tracker.observe(&record, &event).is_none(), "{unit}");
        }
    }

    #[test]
    fn a_transient_service_is_still_reported() {
        // `systemd-run` makes a `.service` with no file: that stays a finding.
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("run-r1234.service".into()),
        };
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        assert!(tracker.observe(&record, &event).is_some());
    }

    /// Every unit is transient and runs this command.
    struct TransientRunning(&'static str);

    impl UnitDefinitions for TransientRunning {
        fn last_changed_secs(&self, _unit: &str) -> Option<u64> {
            None
        }

        fn transient_exec_start(&self, _unit: &str) -> Option<String> {
            Some(self.0.to_string())
        }
    }

    #[test]
    fn the_transient_unit_of_the_man_db_trigger_is_not_reported() {
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("run-r7aab9228e5194edea8073de53d495faf.service".into()),
        };
        let mut tracker = UnitPersistenceTracker::reading(TransientRunning(
            r#""/usr/bin/systemctl" "start" "man-db-cache-update""#,
        ));
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_transient_unit_running_anything_else_is_still_reported() {
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("run-r1234.service".into()),
        };
        for command in [
            r#""/tmp/payload""#,
            r#""/usr/bin/systemctl" "start" "man-db-cache-update" "x""#,
            r#""/usr/bin/systemctl" "start" "sshd""#,
            r#""/usr/bin/systemctl" "start" "man-db-cache-update-evil""#,
            "",
        ] {
            let mut tracker = UnitPersistenceTracker::reading(TransientRunning(command));
            assert!(tracker.observe(&record, &event).is_some(), "{command}");
        }
    }

    fn man_db_unit_started(message: &str) -> (JournalRecord, JournalEvent) {
        (
            record_with(&[("MESSAGE", message)]),
            JournalEvent::UnitStarted {
                unit: Some("run-p1515-i12468.service".into()),
            },
        )
    }

    #[test]
    fn an_ended_man_db_transient_unit_is_not_reported_on_either_systemd_wording() {
        // The unit lived 170 ms and its file is gone when the record is read.
        for message in [
            "Started run-p1515-i12468.service - [systemd-run] /usr/bin/systemctl start man-db-cache-update.",
            "Started /usr/bin/systemctl start man-db-cache-update.",
        ] {
            let (record, event) = man_db_unit_started(message);
            let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
            assert!(tracker.observe(&record, &event).is_none(), "{message}");
        }
    }

    #[test]
    fn an_ended_transient_unit_with_another_message_is_still_reported() {
        for message in [
            "Started run-p1515-i12468.service - /tmp/payload.",
            "Started run-p1515-i12468.service - /usr/bin/systemctl start man-db-cache-update-evil.",
            "Started run-p1515-i12468.service - /usr/bin/systemctl start man-db-cache-update.x",
            "",
        ] {
            let (record, event) = man_db_unit_started(message);
            let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
            assert!(tracker.observe(&record, &event).is_some(), "{message}");
        }
    }

    #[test]
    fn a_loaded_transient_unit_is_judged_on_its_command_not_on_its_description() {
        // A payload that keeps running behind the man-db description: the file is readable, so
        // the real command decides.
        let (record, event) = man_db_unit_started(
            "Started run-p1515-i12468.service - [systemd-run] /usr/bin/systemctl start man-db-cache-update.",
        );
        let mut tracker = UnitPersistenceTracker::reading(TransientRunning(r#""/tmp/payload""#));
        assert!(tracker.observe(&record, &event).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_transient_unit_name_cannot_walk_out_of_the_transient_directory() {
        for unit in ["", "../../etc/passwd", "a/b.service", ".hidden.service"] {
            assert!(
                HostUnitDefinitions::default()
                    .transient_exec_start(unit)
                    .is_none()
            );
        }
    }

    fn started_by_the_user_manager(unit: &str) -> (JournalRecord, JournalEvent) {
        let realtime_us = (STARTED_SECS * 1_000_000).to_string();
        let record = record_with(&[
            ("__REALTIME_TIMESTAMP", &realtime_us),
            ("USER_UNIT", unit),
            ("_COMM", "systemd"),
        ]);
        assert!(record.from_user_manager);
        let event = JournalEvent::UnitStarted {
            unit: Some(unit.into()),
        };
        (record, event)
    }

    #[test]
    fn a_user_manager_unit_the_distribution_installed_long_ago_is_not_reported() {
        let (record, event) = started_by_the_user_manager("grub-boot-success.service");
        let mut tracker =
            UnitPersistenceTracker::reading(UserUnitOnly(STARTED_SECS - 90 * DAY_SECS));
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn a_user_manager_unit_changed_within_the_last_day_is_reported() {
        let (record, event) = started_by_the_user_manager("backdoor.service");
        let mut tracker = UnitPersistenceTracker::reading(UserUnitOnly(STARTED_SECS - 60));
        assert!(tracker.observe(&record, &event).is_some());
    }

    #[test]
    fn the_system_manager_does_not_read_the_user_directories() {
        // The same name started by the system manager has no file there: still transient.
        let (record, event) = started("grub-boot-success.service");
        let mut tracker =
            UnitPersistenceTracker::reading(UserUnitOnly(STARTED_SECS - 90 * DAY_SECS));
        assert!(tracker.observe(&record, &event).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn the_user_unit_directories_are_distribution_ones_and_not_a_home_directory() {
        assert!(USER_UNIT_DIRECTORIES.contains(&"/usr/lib/systemd/user"));
        assert!(
            USER_UNIT_DIRECTORIES
                .iter()
                .all(|directory| directory.starts_with("/usr")
                    || directory.starts_with("/etc")
                    || directory.starts_with("/run")
                    || directory.starts_with("/lib"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_instance_is_defined_by_its_template_too() {
        assert_eq!(
            defining_names("getty@tty1.service"),
            ["getty@tty1.service", "getty@.service"]
        );
        assert_eq!(defining_names("cron.service"), ["cron.service"]);
        assert_eq!(defining_names("odd@.service"), ["odd@.service"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_drop_in_written_now_makes_an_old_unit_file_recent() {
        let directory = std::env::temp_dir().join(format!("unit-defs-{}", std::process::id()));
        let drop_ins = directory.join("demo.service.d");
        std::fs::create_dir_all(&drop_ins).unwrap();
        let directories = [directory.to_str().unwrap()];
        assert_eq!(newest_change_in(&directories, "demo.service"), None);

        std::fs::write(drop_ins.join("override.conf"), "[Service]\n").unwrap();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let changed_secs =
            newest_change_in(&directories, "demo.service").expect("the drop-in defines the unit");
        assert!(
            now_secs.abs_diff(changed_secs) <= 5,
            "{changed_secs} vs {now_secs}"
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn first_start_of_a_unit_is_reported() {
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("sshd.service".into()),
        };
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        let Some(Event::FileOpen(file_open)) = tracker.observe(&record, &event) else {
            panic!("first start of a unit must be reported");
        };
        assert_eq!(file_open.meta.comm, "sshd.service");
        assert_eq!(file_open.path, "sshd.service");
        assert_eq!(file_open.flags, FLAG_PERSISTENCE_SYSTEMD_ARTIFACT);
    }

    #[test]
    fn second_start_of_the_same_unit_is_not_reported_again() {
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("cron.service".into()),
        };
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        assert!(tracker.observe(&record, &event).is_some());
        assert!(
            tracker.observe(&record, &event).is_none(),
            "a routine restart of an already-seen unit must not re-alert"
        );
    }

    #[test]
    fn different_units_are_tracked_independently() {
        let record = record_with(&[]);
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        let sshd = JournalEvent::UnitStarted {
            unit: Some("sshd.service".into()),
        };
        let cron = JournalEvent::UnitStarted {
            unit: Some("cron.service".into()),
        };
        assert!(tracker.observe(&record, &sshd).is_some());
        assert!(tracker.observe(&record, &cron).is_some());
    }

    #[test]
    fn unit_stopped_or_failed_is_never_reported() {
        // Only a start is ever "case-attachable persistence context" — a stop
        // or a failed start is not a new artifact appearing.
        let record = record_with(&[]);
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        let stopped = JournalEvent::UnitStopped {
            unit: Some("sshd.service".into()),
        };
        let failed = JournalEvent::UnitFailed {
            unit: Some("broken.service".into()),
        };
        assert!(tracker.observe(&record, &stopped).is_none());
        assert!(tracker.observe(&record, &failed).is_none());
    }

    #[test]
    fn missing_unit_name_is_not_reported() {
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted { unit: None };
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        assert!(tracker.observe(&record, &event).is_none());
    }

    #[test]
    fn reporter_pid_defaults_to_the_system_manager() {
        // No `_PID` field on a real job-completion record (see `record.rs`'s
        // own real-capture test) — pid 1 is not a fabrication here, it's what
        // the system manager always is.
        let record = record_with(&[]);
        let event = JournalEvent::UnitStarted {
            unit: Some("sshd.service".into()),
        };
        let mut tracker = UnitPersistenceTracker::reading(NoUnitFile);
        let Some(Event::FileOpen(file_open)) = tracker.observe(&record, &event) else {
            panic!("must report");
        };
        assert_eq!(file_open.meta.pid, 1);
    }
}
