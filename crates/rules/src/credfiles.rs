//! Credential-file reads (#377): which paths hold credentials, which readers have a reason to
//! open them, and the per-pid alert window of CREDENTIAL-READ ([`CredentialReads::check`]).
//!
//! The sensor reports the raw `openat` argument, so only an **absolute** path is classified:
//! `cd /etc && cat shadow` opens the relative `shadow` and is not seen, and a read through a
//! symlink (`/tmp/x` → `/etc/shadow`) names the link. The first is a gap of the telemetry, not of
//! the rule; the second is closed where the link is made, not where it is read
//! ([`crate::stateless::check_link_credential`] classifies the link's target with
//! [`classify`]). Absolute paths are normalised lexically (`//`, `/./`, `/../`, a
//! `/proc/<pid>/root` alias) so the cheap evasions of the exact string do not work.

use schema::{FileOpenEvent, detection::Severity};
use store::BoundedMap;

use crate::{
    Alert,
    exclusions::{CREDENTIAL_READ_ALERT_WINDOW_NS, SERVICE_COMM_PREFIXES, SERVICE_COMMS},
    sliding::SlidingCounter,
    state::{COUNTER_CAP, PidFact},
};

/// A kind of credential file, which decides the technique and the question asked of the reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CredFile {
    /// `/etc/shadow` and `/etc/gshadow` (and their `-` backups): T1003.008.
    Shadow,
    /// An SSH private key in a home directory: T1552.004.
    PrivateKey,
    /// Cloud, registry, VCS and database credentials kept in a home directory: T1552.001.
    HomeCredentials,
    /// A macOS keychain database: T1555.001.
    Keychain,
    /// A browser's saved logins, the key that decrypts them, or its autofill store: T1555.003.
    BrowserLogins,
    /// A browser's cookie store, which holds its live web sessions: T1539.
    BrowserCookies,
}

/// Named constants, not literals inside a `match`: `tools/attack-coverage.py` reads a
/// technique from a `technique` field or from a string constant of this shape.
const SHADOW_TECHNIQUE: &str = "T1003.008";
const PRIVATE_KEY_TECHNIQUE: &str = "T1552.004";
const HOME_CREDENTIALS_TECHNIQUE: &str = "T1552.001";
const KEYCHAIN_TECHNIQUE: &str = "T1555.001";
const BROWSER_LOGINS_TECHNIQUE: &str = "T1555.003";
const BROWSER_COOKIES_TECHNIQUE: &str = "T1539";

impl CredFile {
    pub(crate) fn technique(self) -> &'static str {
        match self {
            Self::Shadow => SHADOW_TECHNIQUE,
            Self::PrivateKey => PRIVATE_KEY_TECHNIQUE,
            Self::HomeCredentials => HOME_CREDENTIALS_TECHNIQUE,
            Self::Keychain => KEYCHAIN_TECHNIQUE,
            Self::BrowserLogins => BROWSER_LOGINS_TECHNIQUE,
            Self::BrowserCookies => BROWSER_COOKIES_TECHNIQUE,
        }
    }
}

/// Key file names under `~/.ssh` (the `.pub` halves are public and not listed).
const PRIVATE_KEY_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

/// Credential files below a home directory, as path segments. Each is a file a tool keeps a
/// secret in, readable by the user that owns it.
const HOME_CREDENTIAL_FILES: &[&[&str]] = &[
    &[".aws", "credentials"],
    &[".git-credentials"],
    &[".netrc"],
    &[".pgpass"],
    &[".docker", "config.json"],
    &[".kube", "config"],
    &[".azure", "accessTokens.json"],
    &[".config", "gcloud", "credentials.db"],
    &[".config", "gcloud", "application_default_credentials.json"],
];

/// A macOS keychain database, below `/Users/<user>` as segments (`*` is any one segment):
/// the login keychain in both of its formats, and the data-protection keychain, which lives in
/// a per-device directory.
const MACOS_KEYCHAIN_FILES: &[&[&str]] = &[
    &["Library", "Keychains", "login.keychain-db"],
    &["Library", "Keychains", "login.keychain"],
    &["Library", "Keychains", "*", "keychain-2.db"],
];

/// Where a Chromium-family browser keeps its profiles, below a home directory, as segments: on
/// macOS under `~/Library/Application Support`, on Linux under `~/.config`. Each profile
/// (`Default`, `Profile 2`) is one directory below its root, and the family shares the file names.
const CHROMIUM_PROFILE_ROOTS: &[&[&str]] = &[
    &["Library", "Application Support", "Google", "Chrome"],
    &["Library", "Application Support", "Microsoft Edge"],
    &[
        "Library",
        "Application Support",
        "BraveSoftware",
        "Brave-Browser",
    ],
    &["Library", "Application Support", "Chromium"],
    &[".config", "google-chrome"],
    &[".config", "chromium"],
    &[".config", "microsoft-edge"],
    &[".config", "BraveSoftware", "Brave-Browser"],
];

/// Where Firefox keeps its profiles, below a home directory (each profile, `ab12.default`, is
/// one directory below).
const FIREFOX_PROFILE_ROOTS: &[&[&str]] = &[
    &["Library", "Application Support", "Firefox", "Profiles"],
    &[".mozilla", "firefox"],
];

/// A Chromium profile's saved logins and autofill data. Cookies moved from the profile into
/// `Network/` in Chrome 96; both places are listed.
const CHROMIUM_LOGIN_FILES: &[&[&str]] =
    &[&["Login Data"], &["Login Data For Account"], &["Web Data"]];
const CHROMIUM_COOKIE_FILES: &[&[&str]] = &[&["Cookies"], &["Network", "Cookies"]];

/// A Firefox profile's saved logins and the key that decrypts them, kept apart.
const FIREFOX_LOGIN_FILES: &[&[&str]] = &[&["logins.json"], &["key4.db"]];
const FIREFOX_COOKIE_FILES: &[&[&str]] = &[&["cookies.sqlite"]];

/// Whether `rest` is one of `files` in a profile directory directly below one of `roots`.
fn in_a_browser_profile(roots: &[&[&str]], files: &[&[&str]], rest: &[&str]) -> bool {
    roots.iter().any(|root| {
        rest.strip_prefix(*root).is_some_and(|below_root| {
            matches!(below_root.split_first(),
                Some((profile, file)) if !profile.is_empty() && files.contains(&file))
        })
    })
}

/// The browser store `rest` (below a home directory) names, when it names one.
fn classify_browser_store(rest: &[&str]) -> Option<CredFile> {
    if in_a_browser_profile(CHROMIUM_PROFILE_ROOTS, CHROMIUM_LOGIN_FILES, rest)
        || in_a_browser_profile(FIREFOX_PROFILE_ROOTS, FIREFOX_LOGIN_FILES, rest)
    {
        return Some(CredFile::BrowserLogins);
    }
    (in_a_browser_profile(CHROMIUM_PROFILE_ROOTS, CHROMIUM_COOKIE_FILES, rest)
        || in_a_browser_profile(FIREFOX_PROFILE_ROOTS, FIREFOX_COOKIE_FILES, rest))
    .then_some(CredFile::BrowserCookies)
}

/// Whether `rest` is one of `patterns`, where a `*` pattern segment matches any one segment.
fn matches_any(patterns: &[&[&str]], rest: &[&str]) -> bool {
    patterns.iter().any(|pattern| {
        pattern.len() == rest.len()
            && pattern
                .iter()
                .zip(rest)
                .all(|(p, segment)| *p == "*" || p == segment)
    })
}

/// The credential file `path` names, when it names one.
pub(crate) fn classify(path: &str) -> Option<CredFile> {
    let segments = crate::lexical_path::absolute_segments(path)?;
    match segments.as_slice() {
        ["etc", "shadow" | "gshadow" | "shadow-" | "gshadow-"] => Some(CredFile::Shadow),
        ["Library", "Keychains", "System.keychain"] => Some(CredFile::Keychain),
        ["root", rest @ ..] => classify_in_home(rest),
        ["home" | "Users", user, rest @ ..] if !user.is_empty() => classify_in_home(rest),
        _ => None,
    }
}

fn classify_in_home(rest: &[&str]) -> Option<CredFile> {
    if let [".ssh", name] = rest
        && PRIVATE_KEY_NAMES.contains(name)
    {
        return Some(CredFile::PrivateKey);
    }
    if matches_any(MACOS_KEYCHAIN_FILES, rest) {
        return Some(CredFile::Keychain);
    }
    if let Some(store) = classify_browser_store(rest) {
        return Some(store);
    }
    HOME_CREDENTIAL_FILES
        .contains(&rest)
        .then_some(CredFile::HomeCredentials)
}

/// Whether an open with these `open(2)` flags can read the file: anything but write-only.
pub(crate) fn can_read(flags: u32) -> bool {
    const O_ACCMODE: u32 = 0o3;
    const O_WRONLY: u32 = 0o1;
    flags & O_ACCMODE != O_WRONLY
}

/// The kernel keeps 15 bytes of a process name (`TASK_COMM_LEN` is 16, with the NUL).
const COMM_LEN: usize = 15;

/// Whether `comm` is the (possibly truncated) name `name`.
fn comm_is(comm: &str, name: &str) -> bool {
    comm == name || name.get(..COMM_LEN) == Some(comm)
}

/// Programs that read the shadow files as part of authenticating, changing or listing an
/// account: the `shadow-utils` tools, the PAM helpers and the logon front ends (sshd, login,
/// sudo, su, cron's PAM account check, the display managers' session workers). Not complete:
/// a site's own PAM service (an FTP or mail daemon, `saslauthd`) is not here and alerts once
/// per window, which is where an operator tunes it.
///
/// Matched against the **basename of the exec-time image** at a trusted system path (a name
/// alone is a rename away from being excluded, CLAUDE.md), and only against `comm` when the
/// sensor gave no image for the process (see [`is_auth_stack`]).
const AUTH_STACK: &[&str] = &[
    "login",
    "sshd",
    "sshd-session",
    "sshd-auth",
    "sudo",
    "su",
    "runuser",
    "sulogin",
    "passwd",
    "chpasswd",
    "chage",
    "chfn",
    "chsh",
    "gpasswd",
    "newgrp",
    "sg",
    "newusers",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "groupmod",
    "groupdel",
    "groupmems",
    "vipw",
    "vigr",
    "pwck",
    "grpck",
    "pwconv",
    "pwunconv",
    "grpconv",
    "grpunconv",
    "unix_chkpwd",
    "unix_update",
    "polkit-agent-helper-1",
    "cron",
    "crond",
    "atd",
    "systemd-sysusers",
    "cockpit-session",
    "gdm-session-worker",
    "lightdm",
    "sddm-helper",
];

/// `systemd` holds a user's PAM session open in a child it names `(sd-pam)` (its image stays
/// the `systemd` binary), and that child runs the account check. `systemd` itself is not in
/// [`AUTH_STACK`], so the exception is this one `comm`.
const SD_PAM_COMM: &str = "(sd-pam)";
const SD_PAM_IMAGE: &str = "systemd";

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether a reader of the shadow files is part of the authentication stack.
///
/// `image` is the pid's exec-time image path when known. A known image must sit at a trusted
/// system path **and** be one of [`AUTH_STACK`]: the process's own `comm` is then irrelevant,
/// so `prctl(PR_SET_NAME, "sshd")` in a script interpreter buys nothing, and an `sshd` copied
/// to `/tmp` is not excluded. With no known image the name is all there is, and the exclusion
/// applies on it (`policy::name_exclusion_applies`: a sensor limitation is not evidence of
/// masquerade).
pub(crate) fn is_auth_stack(comm: &str, image: Option<&str>) -> bool {
    let is_sd_pam = match image {
        Some(path) if !path.is_empty() => {
            policy::name_exclusion_applies(Some(path))
                && basename(path) == SD_PAM_IMAGE
                && comm == SD_PAM_COMM
        }
        _ => comm == SD_PAM_COMM,
    };
    is_sd_pam || is_listed_program(AUTH_STACK, comm, image)
}

/// Whether the process is one of `programs`: by the basename of its exec-time image at a
/// trusted system path when the sensor gave one, by its `comm` only when it gave none. See
/// [`is_auth_stack`] for why a known image outranks the name.
pub(crate) fn is_listed_program(programs: &[&str], comm: &str, image: Option<&str>) -> bool {
    match image {
        Some(path) if !path.is_empty() => {
            policy::name_exclusion_applies(Some(path)) && programs.contains(&basename(path))
        }
        _ => programs.iter().any(|name| comm_is(comm, name)),
    }
}

/// Package-configuration tools that open the shadow files incidentally, not to authenticate.
/// `dpkg-preconfigure` runs `debconf` on every `apt-get install`; debconf's
/// `Debconf::Config::load` calls `getpwuid($>)` to locate the per-user `~/.debconfrc`
/// (`/usr/share/perl5/Debconf/Config.pm`), and Perl's `getpwuid`, run as root, fills the
/// password field from `/etc/shadow` through `getspnam` — the nsswitch.conf → passwd → shadow
/// sequence seen on every install (benign-apt-install corpus, debian12, 2026-11-30). Kept apart
/// from [`AUTH_STACK`] because these tools authenticate nobody; the decision is in
/// `docs/detection/rules.md`.
///
/// Matched **only** against the basename of the exec-time image at a trusted system path, never
/// against `comm`: these are `#!`-interpreter scripts, so the kernel records the script path as
/// the image (`bprm->filename`) while `comm` is the spoofable script name. A copy under `/tmp`,
/// or a `prctl(PR_SET_NAME, "dpkg-preconfigure")` on an attacker binary, does not match — and,
/// unlike [`AUTH_STACK`], an unknown image is not excluded here, because `comm` is never trusted.
const PACKAGE_CONFIG_TOOLS: &[&str] = &["dpkg-preconfigure"];

/// Whether the shadow reader is a package-configuration tool reading the file incidentally
/// (see [`PACKAGE_CONFIG_TOOLS`]). Image-keyed only: a known image must sit at a trusted system
/// path ([`policy::name_exclusion_applies`]) and have one of the tools as its basename; an
/// unknown image is not excluded, so a renamed process cannot take the exclusion by its `comm`.
fn reads_shadow_for_package_config(image: Option<&str>) -> bool {
    match image {
        Some(path) if !path.is_empty() => {
            policy::name_exclusion_applies(Some(path))
                && PACKAGE_CONFIG_TOOLS.contains(&basename(path))
        }
        _ => false,
    }
}

/// Account services that read the shadow files to describe accounts, not to authenticate.
/// `accounts-daemon` (accountsservice) reloads its user list, from `/etc/shadow`,
/// `/etc/passwd` and the login records, about ten seconds after a login session opens or
/// closes (fedora41, 2026-12-03), so every login raised T1003.008.
///
/// Matched like [`PACKAGE_CONFIG_TOOLS`]: the basename of the exec-time image at a trusted
/// system path (rejecting `..` traversal components), never `comm`. The daemon usually
/// starts before the agent, whose start-up seed of running processes records its image.
const ACCOUNT_SERVICES: &[&str] = &["accounts-daemon"];

/// Exact installed paths of `systemd-userwork` (worker of `systemd-userdbd`), which reads
/// `/etc/shadow` on every `sudo` / privileged userdb lookup on Fedora (reopened #480;
/// decision and `userdbctl` limitation documented in `docs/detection/rules.md`).
///
/// Matched by exact path only (never by basename under `/opt/` or `/usr/local/`, never by
/// `comm`, and never with `..` components).
const USERDB_WORKER_PATHS: &[&str] = &[
    "/usr/lib/systemd/systemd-userwork",
    "/lib/systemd/systemd-userwork",
];

/// Whether the shadow reader is an account service (see [`ACCOUNT_SERVICES`] and
/// [`USERDB_WORKER_PATHS`]). Image-keyed only: an unknown image is not excluded.
fn reads_shadow_for_account_listing(image: Option<&str>) -> bool {
    match image {
        Some(path) if !path.is_empty() && !path.split('/').any(|c| c == "..") => {
            USERDB_WORKER_PATHS.contains(&path)
                || (policy::name_exclusion_applies(Some(path))
                    && ACCOUNT_SERVICES.contains(&basename(path)))
        }
        _ => false,
    }
}

/// Whether an image path the sensor reported lies outside the system directories, where only
/// a privileged installer writes: a home directory, `/tmp`, `/var/tmp`, `/dev/shm`. An unknown
/// path is not "outside": the absence of evidence is not evidence.
pub(crate) fn image_outside_system_dirs(image: Option<&str>) -> bool {
    image.is_some_and(|p| !p.is_empty() && !policy::name_exclusion_applies(Some(p)))
}

/// (pid, kind of credential file) → the last CREDENTIAL-READ alert: one alert per window, not
/// one per open. LRU-bounded like every other counter.
pub(crate) struct CredentialReads {
    alerts: BoundedMap<(u32, CredFile), SlidingCounter>,
}

impl CredentialReads {
    pub(crate) fn new() -> Self {
        Self {
            alerts: BoundedMap::new(COUNTER_CAP),
        }
    }

    /// CREDENTIAL-READ (#377), on the file opens of a Unix host: T1003.008 for the shadow files,
    /// T1552.004 for an SSH private key, T1552.001 for the other credential files of a home
    /// directory, T1555.003 for a browser's saved logins and T1539 for its cookies (Chromium family
    /// and Firefox, on Linux and macOS), and on macOS T1555.001 for a keychain database (see this
    /// module for the paths and what the sensor cannot see).
    ///
    /// Only a read counts: a write-only open (`ssh-keygen` writing a key, `passwd` rewriting
    /// the file) is not one. Who may read differs by file, because who legitimately does
    /// differs:
    /// - The **shadow files** have a short, fixed list of readers (the authentication stack,
    ///   `AUTH_STACK`, the package-configuration tools of `PACKAGE_CONFIG_TOOLS` that read
    ///   them incidentally, and the account services of `ACCOUNT_SERVICES`); anything else that opens them alerts. Medium, not High:
    ///   an administrator's `cat`, a backup or integrity tool (`tar`, `rsync`, `rpm -V`,
    ///   AIDE) and a PAM service the list lacks look the same, and none is excluded here
    ///   because each is also what an attacker runs.
    /// - A **home credential file, keychain or browser store** has no fixed list: `python3` with `boto3`, `terraform`,
    ///   `kubectl`, `git` and `ssh` all read their own, from `/usr/bin`. So a read alerts only
    ///   when the reader is *unexpected* in a way the telemetry can show: a web or database
    ///   service (or a child of one), or a binary run from outside the system directories
    ///   (`/tmp`, a home directory, `/dev/shm`). Not caught: a system binary (`cat`, `tar`) run
    ///   by an intruder, and a tool a developer installed under their home (`~/.local/bin`,
    ///   `~/go/bin`) alerts although it is theirs, its own credentials read by its own
    ///   binary. Both are the price of not alerting on every `aws` call. On macOS the Apple
    ///   daemons that read a keychain and the browsers installed in `/Applications` run from
    ///   the system directories, so they should stay quiet (not observed on a Mac); a browser
    ///   installed under `~/Applications` alerts on its own store.
    ///
    /// One alert per (pid, kind) per [`CREDENTIAL_READ_ALERT_WINDOW_NS`]. No file content and
    /// no command line goes into the message, only the path the process asked for.
    pub(crate) fn check(
        &mut self,
        event: &FileOpenEvent,
        pid_comm: &BoundedMap<u32, PidFact>,
        pid_image_path: &BoundedMap<u32, PidFact>,
    ) -> Option<Alert> {
        if !can_read(event.flags) {
            return None;
        }
        let kind = classify(&event.path)?;
        let image = reader_image(pid_image_path, &event.meta);
        let comm = event.meta.comm.as_str();
        let why = match kind {
            CredFile::Shadow
                if is_auth_stack(comm, image)
                    || reads_shadow_for_package_config(image)
                    || reads_shadow_for_account_listing(image) =>
            {
                return None;
            }
            CredFile::Shadow => "outside the authentication stack",
            CredFile::PrivateKey
            | CredFile::HomeCredentials
            | CredFile::Keychain
            | CredFile::BrowserLogins
            | CredFile::BrowserCookies => {
                if reader_under_service(pid_comm, &event.meta) {
                    "a web or database service or its child"
                } else if image_outside_system_dirs(image) {
                    "a binary outside the system directories"
                } else {
                    return None;
                }
            }
        };
        let ts = event.meta.timestamp_ns;
        let counter = self
            .alerts
            .get_or_insert_with((event.meta.pid, kind), SlidingCounter::default);
        if !counter.try_alert(ts, CREDENTIAL_READ_ALERT_WINDOW_NS) {
            return None;
        }
        Some(Alert {
            technique: kind.technique(),
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={comm}: opened {} for reading from {why}",
                event.meta.pid, event.path,
            ),
        })
    }
}

/// The image the pid was exec'd from, else its parent's: a child that forked and never
/// exec'd (an older `sshd`'s privilege-separated child) is the same binary as its parent,
/// and is in no exec table of its own.
pub(crate) fn reader_image<'a>(
    pid_image_path: &'a BoundedMap<u32, PidFact>,
    meta: &schema::EventMeta,
) -> Option<&'a str> {
    PidFact::current(pid_image_path, meta.pid, meta.process_generation)
        .or_else(|| PidFact::current(pid_image_path, meta.ppid, meta.parent_process_generation))
}

/// Whether `event` is a read of a shadow file by a process whose own exec has not reached the
/// rules yet, so that the exclusions of [`CredentialReads::check`], all read from the reader's
/// image, cannot be applied. Such a read waits for the exec
/// (`RuleState::take_due_shadow_reads`): `dpkg-preconfigure` read `/etc/shadow` 19 events
/// before its exec arrived during an `apt-get install` and raised T1003.008, judged by its
/// parent's image (benign-apt-install, debian12, 2026-12-04).
pub(crate) fn shadow_read_waits_for_exec(
    event: &FileOpenEvent,
    pid_image_path: &BoundedMap<u32, PidFact>,
) -> bool {
    can_read(event.flags)
        && classify(&event.path) == Some(CredFile::Shadow)
        && PidFact::current(
            pid_image_path,
            event.meta.pid,
            event.meta.process_generation,
        )
        .is_none()
}

/// Whether `pid`'s own name, or its parent's, is a web or database service: a daemon with
/// no business in a user's credential files, and the process a webshell runs under. The
/// name comes from the exec table, not from the event's `comm`, which is the thread's
/// (`one_connection` for a `mysqld` worker).
fn reader_under_service(pid_comm: &BoundedMap<u32, PidFact>, meta: &schema::EventMeta) -> bool {
    let is_service = |comm: &str| {
        SERVICE_COMMS.contains(&comm)
            || SERVICE_COMM_PREFIXES
                .iter()
                .any(|prefix| comm.starts_with(prefix))
    };
    [
        PidFact::current(pid_comm, meta.pid, meta.process_generation),
        PidFact::current(pid_comm, meta.ppid, meta.parent_process_generation),
    ]
    .into_iter()
    .flatten()
    .any(is_service)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_of_the_shadow_path_classify_as_the_shadow_path() {
        for path in [
            "/etc/shadow",
            "/etc//shadow",
            "/etc/./shadow",
            "/etc/../etc/shadow",
            "/proc/1/root/etc/shadow",
            "/proc/self/root/etc/shadow",
            "/etc/gshadow",
            "/etc/shadow-",
            "/etc/gshadow-",
        ] {
            assert_eq!(classify(path), Some(CredFile::Shadow), "{path}");
        }
    }

    #[test]
    fn near_misses_of_the_shadow_path_do_not_classify() {
        for path in [
            "shadow",
            "etc/shadow",
            "/etc/passwd",
            "/etc/shadowfoo",
            "/etc/shadow.bak",
            "/etc/shadow/x",
            "/usr/etc/shadow",
            "/proc/x/root/etc/shadow",
            "/proc/root/etc/shadow",
            "",
        ] {
            assert_eq!(classify(path), None, "{path}");
        }
    }

    #[test]
    fn home_credential_files_classify_by_kind() {
        assert_eq!(
            classify("/home/alice/.ssh/id_ed25519"),
            Some(CredFile::PrivateKey)
        );
        assert_eq!(classify("/root/.ssh/id_rsa"), Some(CredFile::PrivateKey));
        assert_eq!(
            classify("/home/alice/.aws/credentials"),
            Some(CredFile::HomeCredentials)
        );
        assert_eq!(
            classify("/Users/bob/.config/gcloud/credentials.db"),
            Some(CredFile::HomeCredentials)
        );
        assert_eq!(
            classify("/home/alice//.aws/./credentials"),
            Some(CredFile::HomeCredentials)
        );
    }

    #[test]
    fn macos_keychains_and_browser_stores_classify_by_kind() {
        for path in [
            "/Users/bob/Library/Keychains/login.keychain-db",
            "/Users/bob/Library/Keychains/login.keychain",
            "/Users/bob/Library/Keychains/6F1B2C3D-0000-4000-8000-000000000001/keychain-2.db",
            "/Library/Keychains/System.keychain",
        ] {
            assert_eq!(classify(path), Some(CredFile::Keychain), "{path}");
        }
        for path in [
            "/Users/bob/Library/Application Support/Google/Chrome/Default/Login Data",
            "/Users/bob/Library/Application Support/Microsoft Edge/Default/Login Data",
            "/Users/bob/Library/Application Support/Firefox/Profiles/ab12.default/key4.db",
            "/Users/bob/Library/Application Support/Firefox/Profiles/ab12.default/logins.json",
        ] {
            assert_eq!(classify(path), Some(CredFile::BrowserLogins), "{path}");
        }
        for path in [
            "/Users/bob/Library/Application Support/Google/Chrome/Profile 2/Network/Cookies",
            "/Users/bob/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
            "/Users/bob/Library/Application Support/Firefox/Profiles/ab12.default/cookies.sqlite",
        ] {
            assert_eq!(classify(path), Some(CredFile::BrowserCookies), "{path}");
        }
    }

    #[test]
    fn linux_browser_logins_and_cookies_classify_by_kind() {
        for path in [
            "/home/alice/.config/google-chrome/Default/Login Data",
            "/home/alice/.config/chromium/Profile 1/Web Data",
            "/home/alice/.config/microsoft-edge/Default/Login Data For Account",
            "/root/.config/BraveSoftware/Brave-Browser/Default/Login Data",
            "/home/alice/.mozilla/firefox/ab12.default-release/logins.json",
            "/home/alice/.mozilla/firefox/ab12.default-release/key4.db",
        ] {
            assert_eq!(classify(path), Some(CredFile::BrowserLogins), "{path}");
        }
        for path in [
            "/home/alice/.config/google-chrome/Default/Cookies",
            "/home/alice/.config/google-chrome/Default/Network/Cookies",
            "/home/alice/.config/chromium/Default/Network/Cookies",
            "/home/alice/.mozilla/firefox/ab12.default-release/cookies.sqlite",
        ] {
            assert_eq!(classify(path), Some(CredFile::BrowserCookies), "{path}");
        }
    }

    #[test]
    fn linux_neighbours_of_the_browser_stores_do_not_classify() {
        for path in [
            "/home/alice/.config/google-chrome/Default/History",
            "/home/alice/.config/google-chrome/Cookies",
            "/home/alice/.config/google-chrome/Local State",
            "/home/alice/.mozilla/firefox/cookies.sqlite",
            "/home/alice/.mozilla/firefox/ab12.default-release/places.sqlite",
            "/home/alice/.mozilla/firefox/ab12.default-release/cookies.sqlite-wal",
            "/home/alice/snap/firefox/x/cookies.sqlite",
            "/var/lib/app/.mozilla/firefox/ab12.default/cookies.sqlite",
        ] {
            assert_eq!(classify(path), None, "{path}");
        }
    }

    #[test]
    fn macos_neighbours_of_the_keychain_and_browser_stores_do_not_classify() {
        for path in [
            "/Users/bob/Library/Keychains/login.keychain-db.bak",
            "/Users/bob/Library/Keychains",
            "/Users/bob/Library/Keychains/x/y/keychain-2.db",
            "/Users/bob/Library/Application Support/Google/Chrome/Default/Bookmarks",
            "/Users/bob/Library/Application Support/Google/Chrome/Default/History",
            "/Users/bob/Library/Application Support/Firefox/Profiles/ab12.default/places.sqlite",
            "/Users/bob/Library/Application Support/Google/Chrome/Login Data",
        ] {
            assert_eq!(classify(path), None, "{path}");
        }
    }

    #[test]
    fn public_halves_and_neighbours_of_credential_files_do_not_classify() {
        for path in [
            "/home/alice/.ssh/id_rsa.pub",
            "/home/alice/.ssh/known_hosts",
            "/home/alice/.ssh/config",
            "/home/alice/.aws/config",
            "/home/alice/.kube/cache/x",
            "/home/.aws/credentials",
            "/home/alice/projects/.aws/credentials",
            "/var/lib/app/.ssh/id_rsa",
        ] {
            assert_eq!(classify(path), None, "{path}");
        }
    }

    #[test]
    fn only_a_write_only_open_cannot_read() {
        assert!(can_read(0));
        assert!(can_read(0o2));
        assert!(can_read(0o2 | 0o100));
        assert!(!can_read(0o1));
        assert!(!can_read(0o1 | 0o100 | 0o1000));
    }

    #[test]
    fn a_truncated_comm_is_the_same_name() {
        assert!(comm_is("polkit-agent-he", "polkit-agent-helper-1"));
        assert!(comm_is("sshd", "sshd"));
        assert!(!comm_is("polkit", "polkit-agent-helper-1"));
        assert!(!comm_is("sshdx", "sshd"));
    }
}
