//! Persistence (TA0003): writes to persistence paths, and the OS records of a task,
//! service, account, systemd unit or launch item being created.

use schema::{
    BpfEvent, ExecEvent, FLAG_PERSISTENCE_ACCOUNT_ARTIFACT, FLAG_PERSISTENCE_ARTIFACT,
    FLAG_PERSISTENCE_BTM_ARTIFACT, FLAG_PERSISTENCE_SYSTEMD_ARTIFACT,
    FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN, FLAG_PERSISTENCE_TASK_ARTIFACT,
    FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT, FileOpenEvent, FileRenameEvent, KernelModuleAction,
    KernelModuleEvent, detection::Severity,
};

use crate::{Alert, has_write_intent};

/// Each persistence location maps to its own ATT&CK technique. The first cut
/// tagged every path `T1037.004/T1053.003`, but none of them is an RC script
/// (T1037.004), and only the cron path is T1053.003 (#495).
const UNIX_SHELL_CONFIG_MODIFICATION: &str = "T1546.004";
const CRON: &str = "T1053.003";
const SYSTEMD_SERVICE: &str = "T1543.002";
/// A systemd timer schedules a unit to run later or on a calendar: a scheduled job, not a
/// service. Every timer the lab scheduled (a unit file pair, `systemd-run --on-active` and
/// `--on-calendar`, as root and as a user) was reported as T1543.002 (debian12, 2026-12-04).
const SYSTEMD_TIMER: &str = "T1053.006";
const SSH_AUTHORIZED_KEYS: &str = "T1098.004";
/// T1546.016, Event Triggered Execution: Installer Packages. APT runs the commands its
/// configuration names (`DPkg::Pre-Invoke`, `DPkg::Post-Invoke`, `APT::Update::Pre-Invoke`,
/// …) as root, through `sh -c`, on every run, including the unattended ones `apt-daily.timer`
/// starts. Elastic's persistence primer files APT hooks under this technique.
const INSTALLER_PACKAGES: &str = "T1546.016";
/// The paths added with the macOS sensor (#32) keep the original tag until their
/// mapping is confirmed on that side (#495).
const MACOS_PATHS_PENDING_REVIEW: &str = "T1037.004/T1053.003";

/// Write-intent opens on known persistence paths, each with its technique. The first match
/// wins, so `/etc/profile.d/` keeps its entry ahead of the `/etc/profile` file. dpkg and rpm
/// write many of these on every upgrade of the package that owns the file (a PAM module, a
/// vendor unit, `/etc/skel/.bashrc`), so `RuleState` reports a write only when the writer's
/// lineage holds no package manager (`RuleState::check_persistence_write`). A malicious
/// package installs through that same path: that is T1546.016, not watched here. An APT hook
/// is T1546.016 too, and is watched: its configuration file below, and the hook's own writes,
/// which `RuleState` does not exempt when the nearest package manager above the writer is an
/// APT front end rather than dpkg. Windows Run
/// keys are registry writes, read by [`crate::registry_autostart`]. The system binary directories (T1554)
/// are matched by segments after this list ([`SYSTEM_BINARY_DIRECTORIES`]).
const PERSISTENCE_PATH_PATTERNS: &[(&str, &str)] = &[
    (UNIX_SHELL_CONFIG_MODIFICATION, ".bashrc"),
    // zsh config is the same technique as bash's, and zsh runs on Linux as much as
    // on macOS: this entry is not platform-gated (#499 review).
    (UNIX_SHELL_CONFIG_MODIFICATION, ".zshrc"),
    (UNIX_SHELL_CONFIG_MODIFICATION, "/etc/profile.d/"),
    (CRON, "/etc/cron.d/"),
    // The other places cron reads a job from, each a bypass of the /etc/cron.d/ entry alone
    // (lab, 2026-11-30): the system crontab, the run-parts directories, and the per-user
    // crontabs `crontab(1)` installs (Debian's `crontabs/<user>`, RHEL's `cron/<user>`).
    (CRON, "/etc/crontab"),
    (CRON, "/etc/cron.hourly/"),
    (CRON, "/etc/cron.daily/"),
    (CRON, "/etc/cron.weekly/"),
    (CRON, "/etc/cron.monthly/"),
    (CRON, "/etc/cron.yearly/"),
    (CRON, "/var/spool/cron/"),
    // fcron tables (alternative cron daemon).
    (CRON, "/etc/fcrontab"),
    (CRON, "/var/spool/fcron/"),
    // anacron's table: each line names a command and a period in days, run as root. RHEL's
    // cronie-anacron starts anacron from `/etc/cron.hourly/0anacron`; Debian's anacron package
    // from `/etc/cron.d/anacron` and `anacron.timer`. A job added there needs no write under
    // any cron directory above. `/var/spool/anacron/` holds only timestamps, not jobs.
    (CRON, "/etc/anacrontab"),
    (SYSTEMD_SERVICE, "/etc/systemd/system/"),
    // A key added there logs in without a password. The substring also covers
    // `authorized_keys2`, which sshd reads by default too. A key file replaced by a
    // rename is [`check_persistence_rename`]'s; one `AuthorizedKeysFile` names
    // elsewhere is not covered.
    (SSH_AUTHORIZED_KEYS, ".ssh/authorized_keys"),
    // macOS (issue #32): substring match deliberately catches the per-user
    // (`~/Library/...`) and system (`/Library/...`) launchd directories alike.
    (MACOS_PATHS_PENDING_REVIEW, "/Library/LaunchAgents/"),
    (MACOS_PATHS_PENDING_REVIEW, "/Library/LaunchDaemons/"),
    (MACOS_PATHS_PENDING_REVIEW, "/etc/periodic/"),
    // at(1) jobs — rare on modern macOS, which is exactly why a write there
    // is signal.
    (MACOS_PATHS_PENDING_REVIEW, "/var/at/tabs/"),
    // The locations added on 2026-12-03 (lab: none raised anything before), packages ship
    // most of them too.
    // Read by the dynamic linker of every process; `/etc/ld.so.conf` also covers
    // `/etc/ld.so.conf.d/`, the search path an implanted library hides in.
    (DYNAMIC_LINKER_HIJACKING, "/etc/ld.so.preload"),
    (DYNAMIC_LINKER_HIJACKING, "/etc/ld.so.conf"),
    // A service configuration (`/etc/pam.d/<service>`, the legacy `/etc/pam.conf`) or a
    // module (`<libdir>/security/pam_*.so`, whose directory differs per distribution).
    (PLUGGABLE_AUTHENTICATION_MODULES, "/etc/pam.d/"),
    (PLUGGABLE_AUTHENTICATION_MODULES, "/etc/pam.conf"),
    (PLUGGABLE_AUTHENTICATION_MODULES, "/security/pam_"),
    // Vendor units (`/usr/lib/systemd/system/`, `/lib/...` before usrmerge), user units in
    // every place systemd reads them (`/etc/systemd/user/`, `~/.config/systemd/user/`,
    // `~/.local/share/systemd/user/`, `/usr/lib/systemd/user/`), and generators, which
    // systemd runs at every boot and daemon-reload.
    (SYSTEMD_SERVICE, "/lib/systemd/system/"),
    (SYSTEMD_SERVICE, "/systemd/user/"),
    (SYSTEMD_SERVICE, "/systemd/system-generators/"),
    (SYSTEMD_SERVICE, "/systemd/user-generators/"),
    // Login and logout files of bash and zsh, and the system-wide profile. `/.profile`
    // keeps its slash so that a `*.profile` file elsewhere is not a shell profile.
    (UNIX_SHELL_CONFIG_MODIFICATION, "/.profile"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".bash_profile"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".bash_login"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".bash_logout"),
    (UNIX_SHELL_CONFIG_MODIFICATION, "/etc/profile"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".zprofile"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".zshenv"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".zlogin"),
    (UNIX_SHELL_CONFIG_MODIFICATION, ".zlogout"),
    (UNIX_SHELL_CONFIG_MODIFICATION, "/etc/zsh/"),
    // `/etc/udev/rules.d/` and the vendor `/usr/lib/udev/rules.d/` (`/lib/...` before
    // usrmerge): udev runs a rule's RUN+= program as root on a matching device event.
    (UDEV_RULES, "/udev/rules.d/"),
    (XDG_AUTOSTART, "/xdg/autostart/"),
    (XDG_AUTOSTART, "/.config/autostart/"),
    // Debian's `/etc/rc.local`, RHEL's `/etc/rc.d/rc.local`.
    (RC_SCRIPTS, "/rc.local"),
    // Debian's `/etc/init.d/`, RHEL's `/etc/rc.d/init.d/`.
    (BOOT_OR_LOGON_INITIALIZATION_SCRIPTS, "/init.d/"),
    // `/etc/sudoers`, `/etc/sudoers.d/` and visudo's `/etc/sudoers.tmp`.
    (SUDO, "/etc/sudoers"),
    // APT's configuration: the `apt.conf` file and, through the same substring, every file of
    // `/etc/apt/apt.conf.d/` (as `/etc/ld.so.conf` covers `ld.so.conf.d/`). A hook declared
    // there runs as root at the next `apt`/`apt-get` run. dpkg writes the files packages ship
    // (`20listchanges`, `50unattended-upgrades`) as `.dpkg-new`, under its own lineage, which
    // `RuleState` exempts; an administrator's own file (a proxy setting) is reported, like an
    // edit of `/etc/sudoers`. A hook given on the command line (`-o`) or in a file `APT_CONFIG`
    // names writes nothing here: its writes are what `RuleState` reports.
    (INSTALLER_PACKAGES, "/etc/apt/apt.conf"),
    // dpkg's own configuration, `dpkg.cfg`, `dpkg.cfg.d/` and `~/.dpkg.cfg`: a
    // `pre-invoke`/`post-invoke`/`status-logger` line there runs a command as dpkg's child at
    // every run, under the exemption `RuleState` gives dpkg's tree.
    (INSTALLER_PACKAGES, "/etc/dpkg/dpkg.cfg"),
    (INSTALLER_PACKAGES, "/.dpkg.cfg"),
    // rpm's macro and rc files: `/etc/rpm/macros*`, distribution `/usr/lib/rpm/macros.d/`,
    // `/etc/rpmrc`, `/usr/lib/rpm/rpmrc`, and any user's `~/.rpmmacros`, `~/.rpmrc` or
    // `~/.config/rpm/macros`. A macro holding `%(…)` (or an rpmrc `macrofiles:` pointing to
    // one) runs a shell command whenever rpm, or dnf through librpm, expands it.
    (INSTALLER_PACKAGES, "/etc/rpm/macros"),
    (INSTALLER_PACKAGES, "/rpm/macros.d/"),
    (INSTALLER_PACKAGES, "/.rpmmacros"),
    (INSTALLER_PACKAGES, "/.config/rpm/macros"),
    (INSTALLER_PACKAGES, "/etc/rpmrc"),
    (INSTALLER_PACKAGES, "/rpm/rpmrc"),
    (INSTALLER_PACKAGES, "/.rpmrc"),
    // pacman's alpm hook directories: `/etc/pacman.d/hooks/` and `/usr/share/libalpm/hooks/`.
    (INSTALLER_PACKAGES, "/etc/pacman.d/hooks/"),
    (INSTALLER_PACKAGES, "/libalpm/hooks/"),
    // dnf, dnf5 and yum plugins, which run inside the package manager as root on every
    // transaction (the nightly `dnf-makecache` and `dnf-automatic` timers included). Their
    // configuration: dnf's `/etc/dnf/plugins/` (also the `post-transaction-actions.d/` whose
    // `.action` files name a command per transaction), dnf5's `/etc/dnf/libdnf5-plugins/`
    // (the `actions.d/` of its `actions` plugin) and yum's `/etc/yum/pluginconf.d/` and
    // `/etc/yum/post-actions/`; the main files, which hold `pluginpath`, `pluginconfpath` and
    // `plugins`: `/etc/dnf/dnf.conf`, `/etc/dnf/libdnf5.conf.d/` and `/etc/yum.conf`. And the code
    // they load: the Python modules of `…/site-packages/dnf-plugins/` and yum's
    // `/usr/lib/yum-plugins/`, the shared objects of dnf5's `…/libdnf5/plugins/` and
    // `…/dnf5/plugins/`. A package's own plugin files are written under rpm's lineage, which
    // `RuleState` exempts, like the APT and rpm entries above; an administrator's edit of
    // `dnf.conf` (a proxy, a mirror option) is reported, like an edit of `/etc/apt/apt.conf`.
    (INSTALLER_PACKAGES, "/etc/dnf/plugins/"),
    (INSTALLER_PACKAGES, "/etc/dnf/libdnf5-plugins/"),
    (INSTALLER_PACKAGES, "/etc/dnf/libdnf5.conf.d/"),
    (INSTALLER_PACKAGES, "/etc/dnf/dnf.conf"),
    (INSTALLER_PACKAGES, "/etc/yum/pluginconf.d/"),
    (INSTALLER_PACKAGES, "/etc/yum/post-actions/"),
    (INSTALLER_PACKAGES, "/etc/yum.conf"),
    (INSTALLER_PACKAGES, "/dnf-plugins/"),
    (INSTALLER_PACKAGES, "/yum-plugins/"),
    (INSTALLER_PACKAGES, "/libdnf5/plugins/"),
    (INSTALLER_PACKAGES, "/dnf5/plugins/"),
];

/// A dnf, dnf5 or yum run told where its plugins are (`--setopt=pluginpath=DIR`,
/// `--setopt=pluginconfpath=DIR`), or to read a configuration file an unprivileged user can write
/// (`-c /tmp/x.conf`, which can set the same options). Every Python module or shared object in
/// the directory runs inside the package manager, as the user who runs it, which is root for an
/// install or an update: code execution through a trusted, signed binary that writes nothing a
/// path rule reads (T1546.016, like the plugin configuration files of `PERSISTENCE_PATH_PATTERNS`).
///
/// The program is read from the exec image (`dnf5`, `yum`), or, for the Python `dnf` and `yum`
/// scripts, from the first argument the interpreter runs (`python3 /usr/bin/dnf …`). A directory
/// of the distribution's own plugins (`policy::package_manager_plugin_locations` leaves them out) and
/// an empty value are not reported; a directory an unprivileged user can write into, or a relative
/// one, is High, any other is Medium (a build tool's private tree, a vendor's plugin directory).
/// The configuration file is judged only by where it is: its content is not visible. Reported
/// whoever runs it: the option is no use to an unprivileged user, so who uses it is the signal.
#[must_use]
pub(crate) fn check_package_manager_plugin_location(event: &ExecEvent) -> Option<Alert> {
    let (manager, args) = plugin_loading_invocation(event)?;
    let locations = policy::package_manager_plugin_locations(&args);
    let config = policy::package_manager_config_file(&args)
        .filter(|file| policy::is_user_writable_path(file));
    let (severity, what) = if let Some(location) = locations.iter().find(|l| l.is_user_writable()) {
        (
            Severity::High,
            format!("{}={}", location.option, location.directory),
        )
    } else if let Some(location) = locations.first() {
        (
            Severity::Medium,
            format!("{}={}", location.option, location.directory),
        )
    } else {
        (Severity::High, format!("a configuration file {}", config?))
    };
    Some(Alert {
        technique: INSTALLER_PACKAGES,
        severity,
        message: format!(
            "pid={} comm={}: {manager} run with a plugin location of the caller's choosing \
             ({what}): what it holds runs inside the package manager: {}",
            event.meta.pid, event.meta.comm, event.cmdline,
        ),
    })
}

/// The plugin-loading package manager an exec runs and its arguments (after the program, case
/// kept): the image itself, or the script a Python interpreter is given (`/usr/bin/dnf-3` is a
/// Python script, so its exec image is `python3`).
fn plugin_loading_invocation(event: &ExecEvent) -> Option<(String, Vec<String>)> {
    let program = crate::recon::program(event);
    let args = crate::recon::args_cased(event);
    if policy::is_plugin_loading_package_manager(&program) {
        return Some((program, args));
    }
    if !program.starts_with("python") {
        return None;
    }
    let script = args.iter().position(|arg| !arg.starts_with('-'))?;
    let name = args[script]
        .rsplit('/')
        .next()
        .unwrap_or(&args[script])
        .to_ascii_lowercase();
    policy::is_plugin_loading_package_manager(&name).then(|| (name, args[script + 1..].to_vec()))
}

const DYNAMIC_LINKER_HIJACKING: &str = "T1574.006";
const PLUGGABLE_AUTHENTICATION_MODULES: &str = "T1556.003";
const UDEV_RULES: &str = "T1546.017";
const XDG_AUTOSTART: &str = "T1547.013";
const RC_SCRIPTS: &str = "T1037.004";
/// ATT&CK has no sub-technique for System V init scripts; the parent is the honest tag.
const BOOT_OR_LOGON_INITIALIZATION_SCRIPTS: &str = "T1037";
const SUDO: &str = "T1548.003";

const AT_JOB: &str = "T1053.002";

/// The at(1) queues: `at` writes one file per job there, which `atd` runs at its time. Measured
/// on Debian 12 (at 3.2.5, lab 2026-12-03): `at` creates `atjobs/a<job><time>` with
/// `O_WRONLY|O_CREAT|O_EXCL`, for root and for any user, and rewrites the queue's sequence
/// counter `atjobs/.SEQ`; `atd` only reads a job file when it runs it, and writes the job's output
/// under [`AT_OUTPUT_SPOOL`]. Measured on Rocky 9.7 (at 3.1.23, lab 2026-12-04): the same shape
/// in RHEL's `/var/spool/at/` (`a0000101c8d7ed`, flags 705, as an ordinary user; `.SEQ` opened
/// twice), whose output directory `/var/spool/at/spool/` is a subdirectory, so no job file name
/// has a `/`. So a write to a job file is a job being scheduled, by whoever wrote it, and the dot
/// files are the queue's own bookkeeping.
const AT_JOB_SPOOLS: &[&str] = &["/var/spool/cron/atjobs/", "/var/spool/at/"];

/// Where Debian's `atd` writes the output of the job it runs: not a schedule.
const AT_OUTPUT_SPOOL: &str = "/var/spool/cron/atspool/";

/// RHEL's output directory inside the queue, `/var/spool/at/spool`: a directory, not a job.
const AT_OUTPUT_DIR: &str = "spool";

/// The at(1) job `path` schedules, if it is a job file of the queue.
fn at_job_location(path: &str, unresolved: bool) -> Option<Option<(&'static str, &'static str)>> {
    if holds_location(path, AT_OUTPUT_SPOOL, unresolved) {
        return Some(None);
    }
    AT_JOB_SPOOLS.iter().find_map(|spool| {
        let name = rooted_rest(path, spool, unresolved)?;
        Some(
            (!name.is_empty()
                && !name.starts_with('.')
                && !name.contains('/')
                && name != AT_OUTPUT_DIR)
                .then_some((AT_JOB, *spool)),
        )
    })
}

pub(super) const COMPROMISE_HOST_SOFTWARE_BINARY: &str = "T1554";

/// The directories of the programs the distribution ships, as path segments, with the form an
/// alert shows. An intruder with root trojans a binary every user or service runs (`sshd`,
/// `sudo`, `ls`) by writing over it, or swaps it atomically by renaming a staged copy over it;
/// dpkg and rpm write here on every upgrade, which the package-manager lineage gate covers.
/// `/bin` and `/sbin` are the same directories on a merged-`/usr` system, but not on an older
/// one, and the sensor reports the path as the writer spelled it.
///
/// Only a file directly in the directory: the open cannot tell a new file from an existing one,
/// so a program an administrator installs there by hand (`install`, `make install` with
/// `PREFIX=/usr`) is reported too. `/usr/local/bin`, which is the administrator's, and the
/// libraries under `/usr/lib` are not watched: how often legitimate software writes there
/// outside a package manager is not measured.
const SYSTEM_BINARY_DIRECTORIES: &[(&[&str], &str)] = &[
    (&["usr", "bin"], "/usr/bin/"),
    (&["usr", "sbin"], "/usr/sbin/"),
    (&["bin"], "/bin/"),
    (&["sbin"], "/sbin/"),
];

/// The system binary directory `path` names a file of, read lexically
/// ([`crate::lexical_path::absolute_segments`]) so that `/usr/bin/./sshd`, `/usr//bin/sshd` or
/// `/proc/self/root/usr/bin/sshd` is that file too. Below an unresolved `cwd` or descriptor
/// link (`unresolved`), the directory suffix is matched, as [`holds_location`] does for rooted
/// patterns. A relative path is not judged.
fn system_binary_location(path: &str, unresolved: bool) -> Option<(&'static str, &'static str)> {
    let segments = crate::lexical_path::absolute_segments(path)?;
    let (_, directory) = segments.split_last()?;
    SYSTEM_BINARY_DIRECTORIES
        .iter()
        .find(|(target, _)| {
            if unresolved {
                directory.ends_with(target)
            } else {
                *target == directory
            }
        })
        .map(|(_, shown)| (COMPROMISE_HOST_SOFTWARE_BINARY, *shown))
}

/// The first persistence location `path` holds, with its technique.
///
/// The path is normalized lexically first ([`crate::lexical_path::normalize_lexical_path`])
/// so obfuscated paths such as `/etc//cron.d/evil`, `/etc/foo/../cron.d/evil`,
/// `/etc/./crontab`, or `/proc/self/root/etc/cron.d/evil` cannot bypass the pattern match,
/// and non-persistence traversals such as `/etc/cron.d/../hosts` do not false-positive.
fn persistence_location(path: &str) -> Option<(&'static str, &'static str)> {
    // A relative path reaches the rules only when the working directory was not resolved. It
    // is rooted before normalization when it climbs above its own start (`../../etc/cron.d/x`,
    // `./../x`, `a/../../x`, `../../proc/self/root/etc/cron.d/x`: the kernel walks toward `/`)
    // so `/proc/<pid>/root` and `cwd`/`fd` aliases after the climb are handled too; otherwise
    // `bin/foo` or `etc/cron.d/sample` in a build tree stays relative.
    let rooted_raw = (!path.starts_with('/') && crate::lexical_path::climbs_above_start(path))
        .then(|| format!("/{path}"));
    let effective_raw = rooted_raw.as_deref().unwrap_or(path);
    let normalized = crate::lexical_path::normalize_lexical_path(effective_raw);
    let candidate = if normalized == ".profile" {
        format!("/{normalized}")
    } else {
        normalized
    };
    let unresolved = crate::lexical_path::through_unresolved_alias(effective_raw);
    // Before the list: the at spool is under the cron spool, which the cron entry matches.
    if let Some(at_job) = at_job_location(&candidate, unresolved) {
        return at_job;
    }
    PERSISTENCE_PATH_PATTERNS
        .iter()
        .find(|(_, pattern)| holds_location(&candidate, pattern, unresolved))
        .copied()
        .map(|(technique, pattern)| {
            if technique == SYSTEMD_SERVICE && is_timer_unit_file(&candidate) {
                (SYSTEMD_TIMER, pattern)
            } else {
                (technique, pattern)
            }
        })
        // Pass the original `path` (NOT the synthetically rooted `candidate`) so
        // `system_binary_location` preserves its contract of never judging relative paths.
        .or_else(|| system_binary_location(path, unresolved))
}

/// Whether the normalized `path` is in the persistence location `pattern`. A pattern under
/// `/etc/` or `/var/` names one place from the root, so it must start the path: the same
/// segments inside a build or staging tree (`debian/pkg/etc/cron.d/x`, a `DESTDIR`, a
/// debootstrap target) are not that place. macOS reports those directories under `/private`
/// (or `/System/Volumes/Data/private`), which is accepted. A path that continues below a
/// working-directory or descriptor link (`unresolved`, see
/// [`crate::lexical_path::through_unresolved_alias`]) is relative to a directory the rules
/// cannot know, so the pattern is searched anywhere in it, as before anchoring. The prefix still
/// extends past the pattern on purpose: `/etc/ld.so.conf` covers `ld.so.conf.d/`,
/// `/etc/sudoers` covers `sudoers.d/` and `sudoers.tmp`, and `/etc/crontab` covers the
/// `.dpkg-new` an atomic save renames from, which [`check_persistence_rename`] needs to
/// recognise. Any other pattern names a place wherever it is (`.bashrc`,
/// `/lib/systemd/system/`, `/init.d/`) and matches anywhere in the path.
fn holds_location(path: &str, pattern: &str, unresolved: bool) -> bool {
    rooted_rest(path, pattern, unresolved).is_some()
}

/// What follows `pattern` in `path`, by the matching [`holds_location`] describes.
fn rooted_rest<'p>(path: &'p str, pattern: &str, unresolved: bool) -> Option<&'p str> {
    if !(pattern.starts_with("/etc/") || pattern.starts_with("/var/")) || unresolved {
        return path.split_once(pattern).map(|(_, rest)| rest);
    }
    MACOS_SYSTEM_PREFIXES
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix)?.strip_prefix(pattern))
}

/// The prefixes a rooted location may follow: none, and the macOS spellings of `/etc` and
/// `/var` (links into `/private`, itself on the Data volume).
const MACOS_SYSTEM_PREFIXES: &[&str] = &["", "/private", "/System/Volumes/Data/private"];

/// Whether a file of a systemd unit directory defines or overrides a timer: `<name>.timer`, or
/// a drop-in under `<name>.timer.d/`.
fn is_timer_unit_file(path: &str) -> bool {
    path.ends_with(".timer") || path.contains(".timer.d/")
}

/// The technique of a systemd unit by its name: a timer schedules a job (T1053.006), any other
/// unit is a service the host now runs (T1543.002).
fn systemd_unit_technique(unit: &str) -> &'static str {
    if unit.ends_with(".timer") {
        SYSTEMD_TIMER
    } else {
        SYSTEMD_SERVICE
    }
}

/// The alert for a write-intent open of a persistence location.
fn persistence_write_alert(
    event: &FileOpenEvent,
    (technique, matched_pattern): (&'static str, &'static str),
) -> Option<Alert> {
    if !has_write_intent(event.flags) {
        return None;
    }
    Some(Alert {
        technique,
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: write to a known persistence path ({matched_pattern}): {}",
            event.meta.pid, event.meta.comm, event.path,
        ),
    })
}

/// Matches `path`, or `path + "/"` when `path` has no trailing slash so write-intent opens
/// (such as `O_TMPFILE`) or renames targeting a watched directory itself (`/etc/cron.d`,
/// `/etc/systemd/system`) are caught even though directory patterns end with `/`.
pub(super) fn persistence_location_or_dir(path: &str) -> Option<(&'static str, &'static str)> {
    persistence_location(path).or_else(|| {
        (!path.ends_with('/'))
            .then(|| persistence_location(&format!("{path}/")))
            .flatten()
    })
}

/// Linux eBPF `MAX_PATH_LEN - 1`: a path of this length filled the probe's path buffer and
/// may have been truncated before the target filename.
const EBPF_TRUNCATED_PATH_LEN: usize = 255;

/// Minimum byte shrinkage from redundant segments (`/./`, `//`, `..`, nested `/proc/self/root`)
/// required to classify a buffer-filling path as padding-truncation evasion rather than a
/// legitimately deep path.
const MIN_PADDING_TRUNCATION_SHRINK: usize = 32;

/// Minimum count of redundant padding sequences (`/./`, `//`, `/..`, `/proc/`) in a
/// buffer-filling path to classify it as padding-truncation evasion without false-positiving
/// on legitimate deep build paths that contain a few `..` segments.
const MIN_PADDING_SEQUENCES: usize = 8;

/// Whether `path` filled the eBPF path buffer (`>= 255` bytes) with redundant segments
/// (`/./`, `//`, `/tmp/../tmp/…`, nested `/proc/self/root/…`) that shrink away under lexical
/// normalization and hide the real tail of the path.
fn is_padded_truncated_path(path: &str) -> bool {
    if path.len() < EBPF_TRUNCATED_PATH_LEN {
        return false;
    }
    let normalized = crate::lexical_path::normalize_lexical_path(path);
    let redundant_sequences = path.matches("/./").count()
        + path.matches("//").count()
        + path.matches("/..").count()
        + path.matches("/proc/").count();
    path.len().saturating_sub(normalized.len()) >= MIN_PADDING_TRUNCATION_SHRINK
        && redundant_sequences >= MIN_PADDING_SEQUENCES
}

/// The `open` collector reports the path the caller wrote, and the userspace normalizer makes a
/// relative one absolute from `/proc` (wire v30). A process that has already exited when the event
/// is normalized leaves the raw relative path, so the substring filter still tolerates it as long
/// as the meaningful path fragment (e.g. `.bashrc`) is present verbatim: a directory-only
/// pattern such as `/etc/cron.d/` is then missed.
///
/// The match before the package-manager lineage gate, which `RuleState` applies.
#[must_use]
pub(crate) fn check_persistence_write(event: &FileOpenEvent) -> Option<Alert> {
    if let Some(location) = persistence_location_or_dir(&event.path) {
        return persistence_write_alert(event, location);
    }
    if has_write_intent(event.flags) && is_padded_truncated_path(&event.path) {
        return Some(Alert {
            technique: "T1036",
            severity: Severity::High,
            message: format!(
                "pid={} comm={}: write to padded truncated path (possible path-filter/persistence evasion): {}",
                event.meta.pid, event.meta.comm, event.path,
            ),
        });
    }
    None
}

/// A file renamed into a persistence location: `mv` of a file staged on the same
/// filesystem is a rename, with no open under the location, so
/// [`check_persistence_write`] never saw it (lab, 2026-11-30, `/etc/cron.d/`).
///
/// A rename whose source is already in the same location is the atomic save of a file
/// that [`check_persistence_write`] reported when it was written there (`crontab(1)`'s
/// temporary file, dpkg's `.dpkg-new`): not reported twice.
#[must_use]
pub(crate) fn check_persistence_rename(event: &FileRenameEvent) -> Option<Alert> {
    let Some((technique, matched_pattern)) = persistence_location_or_dir(&event.new_path) else {
        if is_padded_truncated_path(&event.new_path) {
            return Some(Alert {
                technique: "T1036",
                severity: Severity::High,
                message: format!(
                    "pid={} comm={}: file renamed to padded truncated path (possible path-filter/persistence evasion): {} -> {}",
                    event.meta.pid, event.meta.comm, event.old_path, event.new_path,
                ),
            });
        }
        return None;
    };
    // Suppress only atomic in-place saves inside the same normalized parent directory
    // (e.g. `/etc/cron.d/.tmp` -> `/etc/cron.d/job`), never cross-directory renames from a
    // staging path that merely contains the same substring (`/tmp/etc/cron.d/x` -> `/etc/cron.d/x`).
    // A side reached through `/proc/<pid>/root` or containing `..` is never an in-place save,
    // even when its normalized parent is the same: `/proc/<chrooted pid>/root/etc/cron.d/x` or
    // `/etc/cron.d/link/../evil` (where `link` is a symlink) can move a file from outside the
    // watched directory.
    let has_dotdot = |p: &str| p.split('/').any(|s| s == "..");
    let through_alias = crate::lexical_path::crosses_proc_root_alias(&event.old_path)
        || crate::lexical_path::crosses_proc_root_alias(&event.new_path)
        || has_dotdot(&event.old_path)
        || has_dotdot(&event.new_path);
    let same_parent = !through_alias
        && crate::lexical_path::normalized_parent(&event.old_path)
            .zip(crate::lexical_path::normalized_parent(&event.new_path))
            .is_some_and(|(old_dir, new_dir)| old_dir == new_dir);
    if same_parent
        && persistence_location(&event.old_path).is_some_and(|(_, from)| from == matched_pattern)
    {
        return None;
    }
    Some(Alert {
        technique,
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: file renamed into a known persistence path ({matched_pattern}): \
             {} -> {}",
            event.meta.pid, event.meta.comm, event.old_path, event.new_path,
        ),
    })
}

/// T1053.005 — Scheduled Task/Job: Scheduled Task. A Windows scheduled task was
/// just created (Security log event 4698, "A scheduled task was created"). It
/// flows through `FileOpenEvent` (`FLAG_PERSISTENCE_TASK_ARTIFACT`) rather than a
/// dedicated `Event::Persistence` variant so no `SCHEMA_VERSION` bump forces every
/// consumer to grow a match arm.
///
/// The signal is deterministic: `sensor-windows-eventlog` pushes this exact
/// `FileOpenEvent` iff Windows wrote a 4698, and 4698 is only emitted when a
/// scheduled task is actually created via any Windows-supported path
/// (`schtasks.exe`, `New-ScheduledTask*`, Task Scheduler COM, the Task Scheduler
/// UI). The flag **is** the signal — no substring or path heuristic needed, no
/// audit-subcategory guessing (the sensor also enables the required subcategory
/// itself, "Other Object Access Events").
///
/// A creation the sensor marked triggerless (`FLAG_PERSISTENCE_TASK_TRIGGERLESS`: a readable
/// definition with no `<Triggers>` child) is not persistence — a task with no trigger runs only
/// when something starts it on demand (`schtasks /Run`, `Start-ScheduledTask`) and never
/// re-executes on its own, so it is suppressed (benign-scheduled-task corpus scenario). The
/// discriminator is authoritative: Windows writes the full task definition into the 4698, a
/// persistence task must carry a trigger to re-execute, and the sensor leaves the bit unset
/// when it could not read the definition, so an uncertain creation still alerts.
///
/// Alert content carries the task's action path (`event.path`) and the task's
/// leaf name (`event.meta.comm`) so an analyst can jump straight from the alert
/// to the persistence artifact for triage/removal via
/// `schtasks /Delete /TN <name> /F`.
#[must_use]
pub(crate) fn check_scheduled_task_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_TASK_ARTIFACT == 0 {
        return None;
    }
    if event.flags & schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS != 0 {
        return None;
    }
    Some(Alert {
        technique: "T1053.005",
        severity: Severity::Medium,
        message: format!(
            "task={} pid={}: scheduled task persistence created — action path: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// Action-path fragments (lowercase) that make a scheduled-task *update* worth an
/// alert: user-writable staging directories, and script hosts / proxy-execution
/// binaries a hijacked task is typically repointed at. Uncalibrated against fleet
/// traffic (first cut, 2026-09-23) — revisit once real 4702 volume is observed.
///
/// Matched against the path with `/` normalized to `\`. Task actions are stored
/// as written, so the directories also appear as their unexpanded `%VAR%` tokens
/// — the usual shape of a user-level task. The agent runs as SYSTEM and cannot
/// expand per-user variables reliably, so the tokens are matched as-is (#399
/// review).
const TASK_HIJACK_ACTION_PATTERNS: &[&str] = &[
    r"\appdata\",
    r"\temp\",
    r"\downloads\",
    r"\users\public\",
    r"\programdata\",
    "%temp%",
    "%tmp%",
    "%appdata%",
    "%localappdata%",
    "%public%",
    "%userprofile%",
    "%programdata%",
    "cmd.exe",
    "powershell",
    "pwsh",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
];

/// The two patterns of [`TASK_HIJACK_ACTION_PATTERNS`] that name a program whose argument is
/// the code it runs.
fn is_dll_loader(pattern: &str) -> bool {
    matches!(pattern, "rundll32" | "regsvr32")
}

/// Where Windows keeps its own DLLs, as a task action writes it (lowercase).
const SYSTEM_DLL_DIRECTORIES: &[&str] = &[
    r"%windir%\system32\",
    r"%systemroot%\system32\",
    r"c:\windows\system32\",
    r"%windir%\syswow64\",
    r"%systemroot%\syswow64\",
    r"c:\windows\syswow64\",
];

/// Whether every `rundll32`/`regsvr32` in the (lowercase) action loads a DLL from the system
/// directory. Windows' own tasks do exactly that and are rewritten by Windows itself: the
/// Program Compatibility Assistant updates `PcaPatchDbTask`
/// (`rundll32.exe %windir%\system32\PcaSvc.dll,PcaPatchSdbTask`) after a boot (lab,
/// 2026-11-28). A hijack points the loader at a DLL somewhere a user can write; writing into
/// the system directory needs the rights that make a task unnecessary.
///
/// A loader with no argument, or one this cannot read, is not excused.
fn loads_only_system_dlls(action_lower: &str) -> bool {
    let mut loaders = 0;
    for loader in ["rundll32", "regsvr32"] {
        for (at, _) in action_lower.match_indices(loader) {
            loaders += 1;
            if !loaded_dll(&action_lower[at + loader.len()..]).is_some_and(|dll| {
                SYSTEM_DLL_DIRECTORIES
                    .iter()
                    .any(|dir| dll.starts_with(dir))
            }) {
                return false;
            }
        }
    }
    loaders > 0
}

/// The DLL a loader is given: the first argument after the program name that is not a
/// switch, up to the comma that separates it from an export.
fn loaded_dll(after_loader: &str) -> Option<&str> {
    let arguments = after_loader.strip_prefix(".exe").unwrap_or(after_loader);
    let arguments = arguments.strip_prefix('"').unwrap_or(arguments);
    arguments
        .split_whitespace()
        .map(|argument| argument.trim_matches('"'))
        .find(|argument| !argument.starts_with('/') && !argument.starts_with('-'))
        .map(|argument| argument.split(',').next().unwrap_or(argument))
        .filter(|dll| !dll.is_empty())
}

/// The (lowercase) action without the Defender platform directories its programs are in.
/// Each platform update repoints Defender's four tasks at the new release's `MpCmdRun.exe`
/// under `\ProgramData\Microsoft\Windows Defender\Platform\<version>\` (lab, 2026-11-28: four
/// High alerts on a machine nobody touched). Only the directory is taken out: what the task
/// runs from it, and every other action, is still read against the patterns.
fn without_defender_platform_directories(action_lower: &str) -> String {
    let root = policy::DEFENDER_PLATFORM_ROOT;
    let mut kept = String::with_capacity(action_lower.len());
    let mut rest = action_lower;
    while let Some(at) = rest.find(root) {
        let after_root = &rest[at + root.len()..];
        let drive_at = rest[..at].char_indices().next_back();
        let directory = drive_at
            .filter(|(_, drive)| drive.is_ascii_alphabetic())
            .zip(policy::defender_platform_version_len(after_root));
        match directory {
            Some(((drive_start, _), version_len)) => {
                kept.push_str(&rest[..drive_start]);
                rest = &after_root[version_len..];
            }
            None => {
                kept.push_str(&rest[..at + root.len()]);
                rest = after_root;
            }
        }
    }
    kept.push_str(rest);
    kept
}

/// T1053.005 — Scheduled Task/Job: Scheduled Task, task-hijack sub-case: an
/// *existing* scheduled task's action was rewritten (Security log event 4702, "A
/// scheduled task was updated"). Sibling of [`check_scheduled_task_persistence`]
/// (4698, creation), distinct marker `FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT`.
///
/// Unlike the creation rule, the flag alone is not enough: Windows rewrites its own
/// tasks routinely, and `schtasks /create` itself emits 4702 as part of its
/// registration (lab, 2026-09-22) — alerting on every 4702 would bury the signal.
/// The rule therefore also requires the new action path to match
/// `TASK_HIJACK_ACTION_PATTERNS`, and does not count a DLL loader that loads only from the
/// system directory ([`loads_only_system_dlls`]) nor the directory of a Defender platform
/// release ([`without_defender_platform_directories`]). A benign creation that also matches still fires
/// the 4698 rule on its own event, so the pair can double-report one `schtasks
/// /create` pointed at a suspicious path — accepted: correlation groups them.
///
/// `event.path` joins **every** action of the new definition (#443), so the gate
/// matches a malicious second action behind a benign first one. An update whose
/// action the sensor could not read (`FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN`)
/// alerts without the gate: routine rewrites keep a readable `Exec`/`ComHandler`,
/// and the placeholder path would otherwise let an unreadable action slip past
/// the pattern check — same stance as #422 for creation.
///
/// Alert content carries the task's leaf name (`event.meta.comm`) and its new
/// action path (`event.path`), for triage via `schtasks /Query /TN <name> /XML`.
#[must_use]
pub(crate) fn check_scheduled_task_update_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT == 0 {
        return None;
    }
    let reason = if event.flags & FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN == 0 {
        let path_lower = without_defender_platform_directories(
            &event.path.to_ascii_lowercase().replace('/', r"\"),
        );
        *TASK_HIJACK_ACTION_PATTERNS
            .iter()
            .filter(|pattern| !(is_dll_loader(pattern) && loads_only_system_dlls(&path_lower)))
            .find(|pattern| path_lower.contains(*pattern))?
    } else {
        "action unreadable"
    };
    Some(Alert {
        technique: "T1053.005",
        severity: Severity::High,
        message: format!(
            "task={} pid={}: existing scheduled task repointed ({reason}) — new action \
             path: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// T1543.003 — Create or Modify System Process: Windows Service. A Windows service
/// was just installed (Security log event 7045, "A service was installed in the
/// system") — same eventlog-polling pipeline as T1053.005. Flows
/// through `FileOpenEvent` with `FLAG_PERSISTENCE_ARTIFACT` (distinct bit from
/// `FLAG_PERSISTENCE_TASK_ARTIFACT`, so the two techniques never cross-fire).
///
/// The signal is deterministic: `sensor-windows-eventlog` pushes this exact
/// `FileOpenEvent` iff Windows wrote a 7045, and 7045 is emitted on any
/// service install path (`sc.exe create`, `New-Service`, the Service Control
/// Manager API, an MSI installer's service registration). The flag **is** the
/// signal — no heuristic on service name, image path or start type here; the
/// System log (not Security) provides 7045 unconditionally, no audit
/// subcategory to enable.
///
/// Alert content carries the service's image path (`event.path`) and the
/// service name (`event.meta.comm`) so an analyst can jump straight from the
/// alert to the persistence artifact for triage/removal via
/// `sc.exe delete <name>`.
#[must_use]
pub(crate) fn check_service_install_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_ARTIFACT == 0 {
        return None;
    }
    Some(Alert {
        technique: "T1543.003",
        severity: Severity::High,
        message: format!(
            "service={} pid={}: service persistence installed — image path: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// T1136.001 — Create Account: Local Account. A Windows local user account was
/// just created (Security log event 4720, "A user account was created") — same
/// eventlog-polling pipeline as T1053.005 and T1543.003. Flows
/// through `FileOpenEvent` with `FLAG_PERSISTENCE_ACCOUNT_ARTIFACT` (distinct
/// bit from the two other persistence flags, so the three techniques never
/// cross-fire off a single event).
///
/// The signal is deterministic: `sensor-windows-eventlog` pushes this exact
/// `FileOpenEvent` iff Windows wrote a 4720 on THIS machine, and 4720 is
/// emitted on any local account creation path (`net user /add`, `New-LocalUser`,
/// the Local Users MMC applet, the `NetUserAdd` Win32 API). Domain account
/// creation writes 4720 on the domain controller, not the reporting machine —
/// out of scope regardless (T1136.002).
///
/// Alert content carries the new account's SAM name (`event.meta.comm`) and its
/// SID (`event.path`) so an analyst can jump straight from the alert to
/// `net user <name> /delete` for triage. The SID (rather than a path) survives
/// an attacker renaming the account before triage runs.
#[must_use]
pub(crate) fn check_account_creation_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_ACCOUNT_ARTIFACT == 0 {
        return None;
    }
    Some(Alert {
        technique: "T1136.001",
        severity: Severity::High,
        message: format!(
            "account={} pid={}: local account persistence created — sid: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// T1543.002 — Create or Modify System Process: Systemd Service. A systemd unit
/// whose definition is new on the host was just observed starting —
/// `sensor-linux-journal`'s `persistence::UnitPersistenceTracker` (issue #93),
/// the Linux sibling of `check_service_install_persistence`'s Windows T1543.003.
/// Flows through `FileOpenEvent` with `FLAG_PERSISTENCE_SYSTEMD_ARTIFACT`
/// (distinct bit, so this never cross-fires with the three Windows persistence
/// techniques off a single event). A `.timer` unit is T1053.006 instead: it schedules a job
/// (`systemd-run --on-active`/`--on-calendar` starts one with no unit file anywhere a write
/// rule watches).
///
/// Unlike the Windows signal, this is an approximation, not a deterministic
/// "just installed" fact: journald's `JOB_TYPE=start`/`JOB_RESULT=done` fires on
/// every start of a unit, install or routine restart alike — the tracker reports
/// a start only when the unit's files changed within a day or no file defines it,
/// and once per agent lifetime. See [`FLAG_PERSISTENCE_SYSTEMD_ARTIFACT`]'s own
/// doc.
///
/// Alert content carries the unit name from both `event.meta.comm` and
/// `event.path` (journald's job-completion record has no image-path equivalent
/// to Windows' 7045, so there is no second field to distinguish them).
#[must_use]
pub(crate) fn check_systemd_service_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_SYSTEMD_ARTIFACT == 0 {
        return None;
    }
    Some(Alert {
        technique: systemd_unit_technique(&event.path),
        severity: Severity::Medium,
        message: format!(
            "unit={} pid={}: systemd unit new on this host started — unit: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// T1543.001/.004, T1547.015 — Create or Modify System Process: Launch
/// Agent/Daemon, and Boot or Logon Autostart: Login Items. macOS Background
/// Task Management just registered a launch item (`EndpointSecurity`'s
/// `BTM_LAUNCH_ITEM_ADD`, `sensor-macos`, issue #32) — the macOS sibling of
/// `check_service_install_persistence`'s Windows 7045. Flows through
/// `FileOpenEvent` with `FLAG_PERSISTENCE_BTM_ARTIFACT` (distinct bit, so this
/// never cross-fires with the other persistence techniques off a single
/// event).
///
/// Like the Windows signal (and unlike the Linux systemd approximation), this
/// is a registration-time fact from the OS: BTM emits it when the item is
/// added, whatever the path taken (plist drop, `SMAppService`, MDM). The flag
/// **is** the signal — no path heuristic here; a raw plist write into a
/// launchd directory is the separate, complementary
/// [`check_persistence_write`] signal (see the flag's doc in `schema` for why
/// the two are not duplicates).
///
/// Alert content carries the persistence payload (`event.path` — the
/// executable resolved from the launchd plist when BTM provides it, else the
/// item URL) and the instigating process (`event.meta.comm`), so an analyst
/// can jump straight to triage via `sfltool dumpbtm` / removal in System
/// Settings → Login Items.
#[must_use]
pub(crate) fn check_btm_launch_item_persistence(event: &FileOpenEvent) -> Option<Alert> {
    if event.flags & FLAG_PERSISTENCE_BTM_ARTIFACT == 0 {
        return None;
    }
    Some(Alert {
        technique: "T1543.001/T1547.015",
        severity: Severity::Medium,
        message: format!(
            "instigator={} pid={}: macOS launch item registered — payload: {}",
            event.meta.comm, event.meta.pid, event.path,
        ),
    })
}

/// The directories a distribution, DKMS and `modprobe` load modules from. The path is the
/// sensor's `/proc/<pid>/fd` link, so it is already canonical: no `..` or symlink to resolve.
const MODULE_TREES: &[&str] = &["/lib/modules/", "/usr/lib/modules/"];

/// T1547.006 — Kernel Modules and Extensions. A module loaded with `finit_module(2)` from a
/// file outside the module tree: a rootkit drops its `.ko` in a writable directory and loads
/// it from there, where `modprobe` only ever loads from the tree.
///
/// A load whose file the sensor could not resolve (the loader closed the descriptor before
/// the drain), an `init_module(2)` from memory and an unload are not judged here: how often a
/// legitimate host produces each is not measured yet.
#[must_use]
pub fn evaluate_kernel_module(event: &KernelModuleEvent) -> Vec<Alert> {
    let Some(path) = staged_module_path(event) else {
        return Vec::new();
    };
    vec![Alert {
        technique: "T1547.006",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: kernel module loaded from outside the module tree: {path}",
            event.meta.pid, event.meta.comm,
        ),
    }]
}

/// The file a `finit_module(2)` load read, when it lies outside every module tree.
fn staged_module_path(event: &KernelModuleEvent) -> Option<&str> {
    if event.action != KernelModuleAction::LoadFd {
        return None;
    }
    let path = event.path.as_deref()?;
    let in_module_tree = MODULE_TREES.iter().any(|tree| path.starts_with(tree));
    (!in_module_tree).then_some(path)
}

/// Linux `<linux/bpf.h>` `BPF_PROG_LOAD` command number (`5`).
const BPF_PROG_LOAD_CMD: u32 = 5;

/// Legitimate Linux system, container, and security daemons that routinely load eBPF
/// programs (`cgroup`, `socket`, `xdp`, or tracing filters).
const BPF_PROG_LOAD_ALLOWED_COMMS: &[&str] = &[
    "systemd",
    "systemd-journal",
    "systemd-udevd",
    "systemd-logind",
    "systemd-network",
    "systemd-resolve",
    "systemd-executo",
    "dockerd",
    "containerd",
    "runc",
    "crio",
    "cilium-agent",
    "kube-proxy",
    "firewalld",
    "falco",
    "synthaea-agent",
];

/// T1014 — Rootkit / eBPF Program Load. Detects `bpf(BPF_PROG_LOAD)` (`cmd == 5`) by a
/// process outside the allowlisted system/container daemons. `BPF_MAP_CREATE` and
/// `BPF_PROG_ATTACH` are not alerted on alone to avoid noise.
#[must_use]
pub fn evaluate_bpf_operation(event: &BpfEvent) -> Vec<Alert> {
    if event.cmd != BPF_PROG_LOAD_CMD {
        return Vec::new();
    }
    if BPF_PROG_LOAD_ALLOWED_COMMS.contains(&event.meta.comm.as_str()) {
        return Vec::new();
    }
    vec![Alert {
        technique: "T1014",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: eBPF program loaded via bpf(BPF_PROG_LOAD) by non-system process",
            event.meta.pid, event.meta.comm,
        ),
    }]
}

#[cfg(test)]
mod bpf_tests {
    use schema::{BpfEvent, EventMeta, User};

    use super::*;

    fn bpf_event(comm: &str, cmd: u32) -> BpfEvent {
        BpfEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_000,
                comm: comm.to_string(),
                process_generation: Some(1),
                parent_process_generation: Some(1),
                container: None,
            },
            cmd,
        }
    }

    #[test]
    fn alerts_on_non_system_bpf_prog_load() {
        let alerts = evaluate_bpf_operation(&bpf_event("bpfloader", 5));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].technique, "T1014");
        assert_eq!(alerts[0].severity, Severity::High);
    }

    #[test]
    fn ignores_non_load_bpf_commands_and_allowlisted_daemons() {
        assert!(evaluate_bpf_operation(&bpf_event("bpfloader", 0)).is_empty());
        assert!(evaluate_bpf_operation(&bpf_event("bpfloader", 8)).is_empty());
        assert!(evaluate_bpf_operation(&bpf_event("systemd", 5)).is_empty());
        assert!(evaluate_bpf_operation(&bpf_event("dockerd", 5)).is_empty());
        assert!(evaluate_bpf_operation(&bpf_event("containerd", 5)).is_empty());
    }
}

#[cfg(test)]
mod persistence_lexical_path_tests {
    use schema::{EventMeta, FileOpenEvent, FileRenameEvent, User};

    use super::{check_persistence_rename, check_persistence_write};

    fn meta() -> EventMeta {
        EventMeta {
            pid: 1234,
            ppid: 100,
            user: User::Unix { uid: 0, gid: 0 },
            timestamp_ns: 1_000,
            comm: "sh".to_string(),
            process_generation: Some(1),
            parent_process_generation: Some(1),
            container: None,
        }
    }

    fn write_open(path: &str) -> FileOpenEvent {
        FileOpenEvent {
            meta: meta(),
            path: path.to_string(),
            flags: 0o101, // O_WRONLY | O_CREAT
        }
    }

    #[test]
    fn catches_dotdot_dot_double_slash_and_proc_root_persistence_bypasses() {
        let cases = [
            ("/etc//cron.d/evil", "T1053.003"),
            ("/etc/./cron.d/evil", "T1053.003"),
            ("/etc/foo/../cron.d/evil", "T1053.003"),
            ("/tmp/../etc/./crontab", "T1053.003"),
            ("/proc/self/root/etc//cron.d/evil", "T1053.003"),
            ("/proc/self/root/proc/self/root/usr/bin/sshd", "T1554"),
            ("/proc/self/task/1234/root/usr/bin/sshd", "T1554"),
            ("/proc/thread-self/root/etc/cron.d/evil", "T1053.003"),
            ("/proc/thread-self/root/usr/bin/sshd", "T1554"),
            (
                "/proc/42/root/etc/./systemd/system/evil.service",
                "T1543.002",
            ),
            ("/home/alice/.ssh/foo/../authorized_keys", "T1098.004"),
            ("/home/alice/./.bashrc", "T1546.004"),
            ("../../../etc/cron.d/evil", "T1053.003"),
            (".profile", "T1546.004"),
            (".ssh/./authorized_keys", "T1098.004"),
            ("foo/../.bashrc", "T1546.004"),
            // Climbing above the start, however spelled, roots the path (cwd unresolved).
            ("./../etc/cron.d/evil", "T1053.003"),
            ("foo/../../etc/cron.d/evil", "T1053.003"),
            ("./.profile", "T1546.004"),
            ("../../../etc/anacrontab", "T1053.003"),
            ("/etc/cron.yearly/evil", "T1053.003"),
            ("/etc/fcrontab", "T1053.003"),
            ("/var/spool/fcron/root", "T1053.003"),
            // Write-intent open (e.g. O_TMPFILE) directly on a watched directory without `/`.
            ("/etc/cron.d", "T1053.003"),
            ("/var/spool/cron", "T1053.003"),
            // macOS reports /etc and /var under /private, possibly on the Data volume.
            (
                "/private/etc/periodic/daily/999.evil",
                "T1037.004/T1053.003",
            ),
            ("/private/var/at/tabs/root", "T1037.004/T1053.003"),
            (
                "/System/Volumes/Data/private/var/at/tabs/root",
                "T1037.004/T1053.003",
            ),
            // A /proc root link is `/` even before a `..`.
            ("/proc/self/root/../etc/cron.d/evil", "T1053.003"),
            ("/proc/1/root/../var/spool/cron/crontabs/root", "T1053.003"),
            ("/proc/self/root/../var/spool/at/a0001", "T1053.002"),
            // Below a working-directory or descriptor link the base is unknown: the pattern is
            // searched anywhere, as before anchoring (including after a `..` and for T1554).
            ("/proc/1/cwd/etc/cron.d/evil", "T1053.003"),
            ("/proc/self/cwd/etc/sudoers.d/evil", "T1548.003"),
            ("/proc/42/task/43/cwd/etc/crontab", "T1053.003"),
            ("/dev/fd/3/etc/cron.d/evil", "T1053.003"),
            ("/proc/self/fd/3/etc/ld.so.preload", "T1574.006"),
            ("/proc/1/cwd/var/spool/at/a0001", "T1053.002"),
            ("/proc/self/cwd/../etc/cron.d/evil", "T1053.003"),
            ("/proc/self/fd/3/../../etc/sudoers.d/evil", "T1548.003"),
            ("/dev/fd/3/../etc/cron.d/evil", "T1053.003"),
            ("/proc/1/cwd/usr/bin/sshd", "T1554"),
            ("/proc/self/cwd/../usr/bin/sshd", "T1554"),
            // Relative path climbing above start and then crossing a `/proc/<pid>/root` link.
            ("../../proc/self/root/etc/cron.d/evil", "T1053.003"),
            ("../proc/1/root/etc/sudoers.d/evil", "T1548.003"),
        ];
        for (path, expected) in cases {
            let alert = check_persistence_write(&write_open(path))
                .unwrap_or_else(|| panic!("expected persistence alert for {path}"));
            assert_eq!(alert.technique, expected, "wrong technique for {path}");
        }
    }

    #[test]
    fn catches_obfuscated_rename_into_cron_and_ignores_traversals_out_of_cron() {
        let rename = FileRenameEvent {
            meta: meta(),
            old_path: "/tmp/staged".to_string(),
            new_path: "/etc/foo/../cron.d/evil".to_string(),
            exchange: false,
            executable_path: None,
        };
        let alert = check_persistence_rename(&rename).expect("obfuscated rename must alert");
        assert_eq!(alert.technique, "T1053.003");

        // Staging path containing `/etc/cron.d/` in `/tmp` must NOT suppress the rename into real `/etc/cron.d/`.
        let staged_bypass = FileRenameEvent {
            meta: meta(),
            old_path: "/tmp/etc/cron.d/evil".to_string(),
            new_path: "/etc/cron.d/evil".to_string(),
            exchange: false,
            executable_path: None,
        };
        assert!(
            check_persistence_rename(&staged_bypass).is_some(),
            "cross-directory rename from /tmp/etc/cron.d/evil must not be suppressed"
        );

        // Renames through a descriptor link, from a chroot through its /proc root link, or
        // replacing an entire watched directory in place.
        for (old_path, new_path) in [
            ("/tmp/x", "/proc/1/cwd/etc/cron.d/x"),
            ("/tmp/x", "/proc/self/cwd/../etc/cron.d/x"),
            ("/proc/4242/root/etc/cron.d/x", "/etc/cron.d/x"),
            ("/etc/cron.d/.x", "/proc/self/root/etc/cron.d/x"),
            ("/tmp/staged", "/etc/cron.d"),
            ("/tmp/staged", "/etc/systemd/system"),
            // A `..` segment in either side is never suppressed as an in-place save: `link`
            // could be a symlink into `/tmp`.
            ("/etc/cron.d/link/../evil", "/etc/cron.d/job"),
        ] {
            let rename = FileRenameEvent {
                meta: meta(),
                old_path: old_path.to_string(),
                new_path: new_path.to_string(),
                exchange: false,
                executable_path: None,
            };
            assert!(
                check_persistence_rename(&rename).is_some(),
                "{old_path} -> {new_path} must alert"
            );
        }

        // Atomic in-place save inside `/etc/cron.d/` still stays suppressed.
        let atomic_save = FileRenameEvent {
            meta: meta(),
            old_path: "/etc/cron.d/.job.tmp".to_string(),
            new_path: "/etc/cron.d/job".to_string(),
            exchange: false,
            executable_path: None,
        };
        assert!(check_persistence_rename(&atomic_save).is_none());

        // Resolves to `/etc/hosts`, NOT inside `/etc/cron.d/`.
        assert!(check_persistence_write(&write_open("/etc/cron.d/../hosts")).is_none());

        // A rooted location's segments inside a build or staging tree are not that location.
        for staged in [
            "/home/u/pkg/debian/cron/etc/cron.d/job",
            "/var/tmp/rpmbuild/BUILDROOT/x/etc/crontab",
            "/srv/chroot/etc/sudoers.d/admin",
            "/home/u/src/x/var/spool/cron/crontabs/root",
            "/home/u/src/x/var/spool/at/a0001",
            "/opt/img/etc/apt/apt.conf.d/99x",
        ] {
            assert!(
                check_persistence_write(&write_open(staged)).is_none(),
                "{staged} is not a persistence location"
            );
        }

        // Relative build/repo paths must NOT falsely trigger T1554 or rooted persistence rules.
        for safe_relative in [
            "bin/foo",
            "./bin/foo",
            "usr/bin/foo",
            "etc/cron.d/sample",
            "a/b/../etc/cron.d/sample",
        ] {
            assert!(
                check_persistence_write(&write_open(safe_relative)).is_none(),
                "relative path {safe_relative} must not false-positive"
            );
        }
    }

    #[test]
    fn catches_padded_truncated_write_and_rename_paths_without_fp_on_deep_paths() {
        // 255-byte `/./` padding attack (truncated before `/etc/cron.d/x` by eBPF MAX_PATH_LEN).
        let padded = "/.".repeat(127) + "/";
        assert_eq!(padded.len(), 255);
        let alert = check_persistence_write(&write_open(&padded))
            .expect("padded truncated write must alert");
        assert_eq!(alert.technique, "T1036");

        let slash_padded = "/".repeat(255);
        let alert = check_persistence_write(&write_open(&slash_padded))
            .expect("slash-padded truncated write must alert");
        assert_eq!(alert.technique, "T1036");

        let dotdot_padded = "/tmp/..".repeat(37);
        assert!(dotdot_padded.len() >= 255);
        let alert = check_persistence_write(&write_open(&dotdot_padded))
            .expect("dotdot-padded truncated write must alert");
        assert_eq!(alert.technique, "T1036");

        let proc_root_padded = "/proc/self/root".repeat(17);
        assert_eq!(proc_root_padded.len(), 255);
        let alert = check_persistence_write(&write_open(&proc_root_padded))
            .expect("nested /proc/self/root truncated write must alert");
        assert_eq!(alert.technique, "T1036");

        let padded_rename = FileRenameEvent {
            meta: meta(),
            old_path: "/tmp/staged".to_string(),
            new_path: padded.clone(),
            exchange: false,
            executable_path: None,
        };
        let alert =
            check_persistence_rename(&padded_rename).expect("padded truncated rename must alert");
        assert_eq!(alert.technique, "T1036");

        // Read-only open of a padded path does not alert here.
        let mut ro = write_open(&padded);
        ro.flags = 0; // O_RDONLY
        assert!(check_persistence_write(&ro).is_none());

        // Legitimate deep 260-byte path with no `/./` or `//` padding stays silent, even with
        // a few `..` segments from a build system.
        let deep = format!(
            "/home/user/project/node_modules/{}/index.js",
            "a".repeat(230)
        );
        assert!(deep.len() >= 255);
        assert!(check_persistence_write(&write_open(&deep)).is_none());

        let deep_build = format!(
            "/home/user/workspace/project/{}/long_dir_one/long_dir_two/long_dir_three/long_dir_four/../../../../shared/generated/out.o",
            "sub/".repeat(40)
        );
        assert!(deep_build.len() >= 255);
        assert!(check_persistence_write(&write_open(&deep_build)).is_none());
    }
}
